//go:build integration

package container

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Empirical proof of limits.network.egress on a real Incus host. Each test
// creates its own uniquely named instance(s) (never a coi-* one), deletes them
// on exit, and measures what a byte sink bound to the bridge gateway address
// receives from an unthrottled in-guest sender. A failed connect FAILS a test.

const egressTestImage = "coi-default"

// --- sink -------------------------------------------------------------------

type egressSample struct {
	at    time.Time
	total int64
}

// egressSink counts the bytes received on one TCP or UDP port and samples the
// running total every 50 ms.
type egressSink struct {
	port    int
	total   atomic.Int64
	first   atomic.Int64 // unix nano of the first byte, 0 = none yet
	mu      sync.Mutex
	samples []egressSample
	stop    chan struct{}
	closers []func()
}

func (s *egressSink) add(n int) {
	s.first.CompareAndSwap(0, time.Now().UnixNano())
	s.total.Add(int64(n))
}

func (s *egressSink) sampler() {
	tk := time.NewTicker(50 * time.Millisecond)
	defer tk.Stop()
	for {
		select {
		case <-s.stop:
			return
		case now := <-tk.C:
			s.mu.Lock()
			s.samples = append(s.samples, egressSample{now, s.total.Load()})
			s.mu.Unlock()
		}
	}
}

func (s *egressSink) close() {
	close(s.stop)
	for _, c := range s.closers {
		c()
	}
}

func newEgressSink(t *testing.T, gw string, udp bool) *egressSink {
	t.Helper()
	s := &egressSink{stop: make(chan struct{})}
	if udp {
		pc, err := net.ListenPacket("udp4", gw+":0")
		if err != nil {
			t.Fatalf("listen udp on %s: %v", gw, err)
		}
		s.port = pc.LocalAddr().(*net.UDPAddr).Port
		s.closers = append(s.closers, func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 65536)
			for {
				n, _, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				s.add(n)
			}
		}()
	} else {
		ln, err := net.Listen("tcp4", gw+":0")
		if err != nil {
			t.Fatalf("listen tcp on %s: %v", gw, err)
		}
		s.port = ln.Addr().(*net.TCPAddr).Port
		s.closers = append(s.closers, func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				s.closers = append(s.closers, func() { _ = c.Close() })
				go func() {
					buf := make([]byte, 65536)
					for {
						n, err := c.Read(buf)
						if n > 0 {
							s.add(n)
						}
						if err != nil {
							return
						}
					}
				}()
			}
		}()
	}
	go s.sampler()
	t.Cleanup(s.close)
	return s
}

// bitsPerSec is the received rate between from and to seconds after the first
// byte.
func (s *egressSink) bitsPerSec(t *testing.T, from, to float64) float64 {
	t.Helper()
	f := s.first.Load()
	if f == 0 {
		t.Fatalf("sink :%d received no byte at all (a failed connect fails the test)", s.port)
	}
	t0 := time.Unix(0, f)
	at := func(sec float64) int64 {
		want := t0.Add(time.Duration(sec * float64(time.Second)))
		s.mu.Lock()
		defer s.mu.Unlock()
		var last int64
		for _, sm := range s.samples {
			if sm.at.After(want) {
				break
			}
			last = sm.total
		}
		return last
	}
	return float64(at(to)-at(from)) * 8 / (to - from)
}

// --- instances --------------------------------------------------------------

func egressGateway(t *testing.T) string {
	t.Helper()
	network, err := IncusOutput("profile", "device", "get", "default", "eth0", "network")
	if err != nil || strings.TrimSpace(network) == "" {
		t.Skipf("default profile eth0 is not a managed network (%v)", err)
	}
	addr, err := IncusOutput("network", "get", strings.TrimSpace(network), "ipv4.address")
	if err != nil || addr == "" {
		t.Fatalf("no ipv4.address on network %s: %v", network, err)
	}
	ip, _, err := net.ParseCIDR(strings.TrimSpace(addr))
	if err != nil {
		t.Fatalf("bad gateway %q: %v", addr, err)
	}
	return ip.String()
}

func egressName(t *testing.T, tag string) string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return "egresstest-" + tag + "-" + hex.EncodeToString(b)
}

func requireEgressHost(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("incus"); err != nil {
		t.Skip("incus not found")
	}
	if !Available() {
		t.Skip("incus daemon not running")
	}
	if ok, err := ImageExists(egressTestImage); err != nil || !ok {
		t.Skipf("image %s not found", egressTestImage)
	}
}

// startEgressInstance creates and starts a throwaway instance with the cap
// set through SetNICEgressLimit before first boot (rate "" = control).
func startEgressInstance(t *testing.T, tag, rate string) string {
	t.Helper()
	name := egressName(t, tag)
	t.Cleanup(func() { _ = IncusExecQuiet("delete", "--force", name) })
	if err := IncusExec("init", egressTestImage, name); err != nil {
		t.Fatalf("init %s: %v", name, err)
	}
	if rate != "" {
		if err := SetNICEgressLimit(name, EgressCap{Rate: rate}); err != nil {
			t.Fatalf("SetNICEgressLimit(%s, EgressCap{Rate: %s}): %v", name, rate, err)
		}
	}
	if err := IncusExec("start", name); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if _, err := IncusOutputContext(ctx, "exec", name, "--", "sh", "-c",
		"until ip -4 -o addr show eth0 | grep -q inet; do sleep 0.5; done"); err != nil {
		t.Fatalf("%s never got an IPv4 address: %v", name, err)
	}
	return name
}

// send runs an unthrottled sender in the guest for secs seconds. proto is
// "tcp" or "udp"; flows is the number of parallel dd writers.
func send(t *testing.T, name, gw string, port int, proto string, flows, secs int) {
	t.Helper()
	bs := "64k"
	if proto == "udp" {
		bs = "1400"
	}
	script := fmt.Sprintf(
		`for i in $(seq %d); do (timeout %d dd if=/dev/zero bs=%s 2>/dev/null > /dev/%s/%s/%d) & done; wait; true`,
		flows, secs, bs, proto, gw, port)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(secs+60)*time.Second)
	defer cancel()
	if _, err := IncusOutputContext(ctx, "exec", name, "--", "bash", "-c", script); err != nil {
		t.Fatalf("sender in %s: %v", name, err)
	}
}

func mbit(bps float64) float64 { return bps / 1e6 }

// --- T4: TCP cap holds, with an unlimited control -----------------------------

func TestNICEgressLimitTCP(t *testing.T) {
	requireEgressHost(t)
	gw := egressGateway(t)
	capped := startEgressInstance(t, "cap", "10Mbit")
	control := startEgressInstance(t, "ctl", "")
	if got, _ := NICEgressLimit(capped); got != "10Mbit" {
		t.Fatalf("expanded eth0 limits.egress = %q, want 10Mbit", got)
	}
	capSink := newEgressSink(t, gw, false)
	ctlSink := newEgressSink(t, gw, false)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); send(t, capped, gw, capSink.port, "tcp", 1, 15) }()
	go func() { defer wg.Done(); send(t, control, gw, ctlSink.port, "tcp", 1, 15) }()
	wg.Wait()

	ctl := mbit(ctlSink.bitsPerSec(t, 2, 12))
	cp := mbit(capSink.bitsPerSec(t, 2, 12))
	t.Logf("control %.1f Mbit/s, capped %.2f Mbit/s (cap 10)", ctl, cp)
	if ctl < 100 {
		t.Errorf("control %.1f Mbit/s < 100: the path or sink is not fast, the measurement proves nothing", ctl)
	}
	if cp > 10.5 || cp < 5.0 {
		t.Errorf("capped %.2f Mbit/s outside [5.0, 10.5]", cp)
	}
	whole := float64(capSink.total.Load())
	if bound := (10e6*15/8 + 250000) * 1.05; whole > bound {
		t.Errorf("capped sink received %.0f bytes over 15 s, bound %.0f", whole, bound)
	}
}

// --- T5: UDP flood and 16 flows cannot exceed the cap --------------------------

func TestNICEgressLimitUDP(t *testing.T) {
	requireEgressHost(t)
	gw := egressGateway(t)
	name := startEgressInstance(t, "udp", "10Mbit")
	sink := newEgressSink(t, gw, true)
	send(t, name, gw, sink.port, "udp", 1, 10)
	got := float64(sink.total.Load())
	bound := 10e6*10/8*1.05 + 250000
	t.Logf("udp received %.0f bytes in 10 s (bound %.0f)", got, bound)
	if got == 0 {
		t.Fatal("no UDP byte arrived")
	}
	if got > bound {
		t.Errorf("udp received %.0f bytes > bound %.0f", got, bound)
	}
}

func TestNICEgressLimitManyFlows(t *testing.T) {
	requireEgressHost(t)
	gw := egressGateway(t)
	name := startEgressInstance(t, "flows", "10Mbit")
	sink := newEgressSink(t, gw, false)
	send(t, name, gw, sink.port, "tcp", 16, 15)
	r := mbit(sink.bitsPerSec(t, 2, 12))
	t.Logf("16 flows summed %.2f Mbit/s (cap 10)", r)
	if r > 10.5 {
		t.Errorf("16 flows summed %.2f Mbit/s > 10.5: the cap is per flow, not per session", r)
	}
}

// --- T6: low-rate behaviour, T7 live update ----------------------------------

func TestNICEgressLimitLowRate(t *testing.T) {
	requireEgressHost(t)
	gw := egressGateway(t)
	name := startEgressInstance(t, "low", "1Mbit")
	sink := newEgressSink(t, gw, false)
	send(t, name, gw, sink.port, "tcp", 1, 30)
	r := mbit(sink.bitsPerSec(t, 2, 28))
	t.Logf("1Mbit cap: %.3f Mbit/s", r)
	if r < 0.3 || r > 1.05 {
		t.Errorf("1Mbit: measured %.3f Mbit/s outside [0.3, 1.05]", r)
	}

	// Live update to the validator floor, no restart.
	if err := SetNICEgressLimit(name, EgressCap{Rate: "64kbit"}); err != nil {
		t.Fatal(err)
	}
	sink2 := newEgressSink(t, gw, false)
	send(t, name, gw, sink2.port, "tcp", 1, 30)
	k := sink2.bitsPerSec(t, 2, 28) / 1e3
	t.Logf("64kbit cap (live): %.1f kbit/s", k)
	if k < 16 || k > 67.2 {
		t.Errorf("64kbit: measured %.1f kbit/s outside [16, 67.2]", k)
	}
}

// --- T7/T8: host-side object, restart survival, no leftover ----------------------

func hostNIC(t *testing.T, name string) string {
	t.Helper()
	out, err := IncusOutput("config", "get", name, "volatile.eth0.host_name")
	if err != nil || strings.TrimSpace(out) == "" {
		t.Fatalf("no volatile.eth0.host_name on %s: %v", name, err)
	}
	return strings.TrimSpace(out)
}

var policeDropped = regexp.MustCompile(`dropped (\d+),`)

func tcIngress(t *testing.T, dev string) string {
	t.Helper()
	out, err := exec.Command("tc", "-s", "filter", "show", "dev", dev, "ingress").CombinedOutput()
	if err != nil {
		t.Fatalf("tc filter show dev %s: %v\n%s", dev, err, out)
	}
	return string(out)
}

func ingressQdiscCount(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("tc", "qdisc", "show").CombinedOutput()
	if err != nil {
		t.Fatalf("tc qdisc show: %v\n%s", err, out)
	}
	return strings.Count(string(out), "ingress ffff:")
}

func TestNICEgressLimitHostSide(t *testing.T) {
	requireEgressHost(t)
	gw := egressGateway(t)
	before := ingressQdiscCount(t)
	name := startEgressInstance(t, "host", "10Mbit")
	nic1 := hostNIC(t, name)
	f1 := tcIngress(t, nic1)
	t.Logf("tc filter on %s:\n%s", nic1, f1)
	if !strings.Contains(f1, "police") || !strings.Contains(f1, "rate 10Mbit") {
		t.Errorf("no police rate 10Mbit on %s:\n%s", nic1, f1)
	}
	sink := newEgressSink(t, gw, false)
	send(t, name, gw, sink.port, "tcp", 1, 8)
	f1b := tcIngress(t, nic1)
	if m := policeDropped.FindStringSubmatch(f1b); m == nil || m[1] == "0" {
		t.Errorf("police dropped counter is not > 0 after a flood:\n%s", f1b)
	}

	// Restart: new host NIC, same police.
	if err := IncusExec("restart", name); err != nil {
		t.Fatalf("restart: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if _, err := IncusOutputContext(ctx, "exec", name, "--", "sh", "-c",
		"until ip -4 -o addr show eth0 | grep -q inet; do sleep 0.5; done"); err != nil {
		t.Fatal(err)
	}
	nic2 := hostNIC(t, name)
	f2 := tcIngress(t, nic2)
	t.Logf("after restart: %s -> %s\n%s", nic1, nic2, f2)
	if !strings.Contains(f2, "police") || !strings.Contains(f2, "rate 10Mbit") {
		t.Errorf("no police rate 10Mbit on the new NIC %s:\n%s", nic2, f2)
	}
	sink2 := newEgressSink(t, gw, false)
	send(t, name, gw, sink2.port, "tcp", 1, 15)
	if r := mbit(sink2.bitsPerSec(t, 2, 12)); r > 10.5 {
		t.Errorf("after restart %.2f Mbit/s > 10.5", r)
	}

	// Live update without restart.
	if err := IncusExec("config", "device", "set", name, "eth0", "limits.egress=2Mbit"); err != nil {
		t.Fatal(err)
	}
	if f := tcIngress(t, nic2); !strings.Contains(f, "rate 2Mbit") {
		t.Errorf("no police rate 2Mbit after the live set:\n%s", f)
	}
	sink3 := newEgressSink(t, gw, false)
	send(t, name, gw, sink3.port, "tcp", 1, 15)
	if r := mbit(sink3.bitsPerSec(t, 2, 12)); r > 2.1 {
		t.Errorf("after live update %.2f Mbit/s > 2.1", r)
	}

	// T8: delete leaves nothing.
	if err := IncusExec("delete", "--force", name); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("ip", "link", "show", nic2).Run(); err == nil {
		t.Errorf("host NIC %s still exists after delete", nic2)
	}
	if after := ingressQdiscCount(t); after != before {
		t.Errorf("ingress qdisc count %d after delete, %d before the instance existed", after, before)
	}
}

// --- T8: the cap is a tc object, not an nft rule ------------------------------

var (
	nftCounters = regexp.MustCompile(`packets \d+ bytes \d+`)
	nftExpires  = regexp.MustCompile(`(expires|last used) \S+`)
	nftHandles  = regexp.MustCompile(`# handle \d+`)
)

// nftInstanceRules is the part of the host's nft ruleset that belongs to the
// instance: every chain whose name carries the instance name (Incus's per-NIC
// in./fwd./srcmac. filter chains) and every rule line that names it (coi's
// comment-tagged rules), with the values traffic and time change (counters,
// element expiry, handles) normalised away. The rest of the ruleset is other
// instances' and other software's, which change on a shared host at any time
// and say nothing about this instance's cap.
func nftInstanceRules(t *testing.T, name string) string {
	t.Helper()
	args := []string{"nft", "list", "ruleset"}
	if out, err := exec.Command("id", "-u").Output(); err != nil || strings.TrimSpace(string(out)) != "0" {
		args = append([]string{"sudo", "-n"}, args...)
	}
	out, err := exec.Command(args[0], args[1:]...).Output()
	if err != nil {
		t.Fatalf("%s: %v", strings.Join(args, " "), err)
	}
	var keep []string
	table, inChain := "", false
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "table "):
			table = trimmed
		case strings.HasPrefix(trimmed, "chain "):
			inChain = strings.Contains(trimmed, name)
			if inChain {
				keep = append(keep, table, line)
			}
			continue
		case trimmed == "}":
			inChain = false
		}
		if inChain || (strings.Contains(line, name) && !strings.HasPrefix(trimmed, "chain ")) {
			keep = append(keep, table+" | "+line)
		}
	}
	s := nftCounters.ReplaceAllString(strings.Join(keep, "\n"), "packets 0 bytes 0")
	s = nftExpires.ReplaceAllString(s, "$1 0")
	return nftHandles.ReplaceAllString(s, "")
}

// Setting, changing and clearing limits.egress must not touch the nft rules of
// the instance: the cap lives in tc, apart from coi's nft isolation. The NIC is
// given the anti-spoofing keys coi sets, so Incus installs per-instance nft
// chains for it and the comparison has something to compare.
func TestNICEgressLimitLeavesNftUnchanged(t *testing.T) {
	requireEgressHost(t)
	name := egressName(t, "nft")
	t.Cleanup(func() { _ = IncusExecQuiet("delete", "--force", name) })
	if err := IncusExec("init", egressTestImage, name); err != nil {
		t.Fatalf("init %s: %v", name, err)
	}
	if err := IncusExec("config", "device", "override", name, "eth0",
		"security.ipv4_filtering=true", "security.mac_filtering=true", "security.port_isolation=true"); err != nil {
		t.Fatal(err)
	}
	before := nftInstanceRules(t, name)
	if before != "" {
		t.Fatalf("a stopped instance already owns nft rules:\n%s", before)
	}
	if err := SetNICEgressLimit(name, EgressCap{Rate: "10Mbit"}); err != nil {
		t.Fatal(err)
	}
	if after := nftInstanceRules(t, name); after != before {
		t.Errorf("setting the cap on a stopped instance added nft rules:\n%s", after)
	}
	if err := IncusExec("start", name); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if _, err := IncusOutputContext(ctx, "exec", name, "--", "sh", "-c",
		"until ip -4 -o addr show eth0 | grep -q inet; do sleep 0.5; done"); err != nil {
		t.Fatal(err)
	}
	// The instance's own nft chains exist once it is up; they are the
	// reference for the live changes.
	running := nftInstanceRules(t, name)
	if strings.TrimSpace(running) == "" {
		t.Fatalf("the running instance owns no nft rules: nothing to compare")
	}
	for _, rate := range []string{"2Mbit", ""} {
		if err := SetNICEgressLimit(name, EgressCap{Rate: rate}); err != nil {
			t.Fatal(err)
		}
		if after := nftInstanceRules(t, name); after != running {
			t.Errorf("live change to %q changed the instance's nft rules:\n--- before\n%s\n--- after\n%s", rate, running, after)
		}
	}
}
