package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
)

// Address-wait tests. The fake incus answers the instance query with no
// IPv4 address until something fixes it (a networkctl reconfigure or a
// restart, per fix), so each test drives exactly the path its name says.

// fastAddressTimings shrinks the wait windows so tests do not sleep seconds.
// Nothing asserts elapsed time; the windows only order the fake's answers.
func fastAddressTimings(t *testing.T) {
	t.Helper()
	prev := [5]time.Duration{addressRenewAfter, addressWaitTotal, addressLockWait, addressLockPoll, addressExecWait}
	addressRenewAfter, addressWaitTotal = 30*time.Millisecond, 60*time.Millisecond
	addressLockWait, addressLockPoll, addressExecWait = 60*time.Millisecond, 5*time.Millisecond, 2*time.Second
	t.Cleanup(func() {
		addressRenewAfter, addressWaitTotal, addressLockWait, addressLockPoll, addressExecWait = prev[0], prev[1], prev[2], prev[3], prev[4]
	})
}

// addressFakeIncus puts a fake incus, sudo and iptables on PATH. The
// container has no IPv4 address until fix brings one back: "up" (it has one
// from the start), "renew" (a networkctl reconfigure), "restart" (an incus
// restart), "restart-slow" (a restart that sleeps, writing a marker first),
// "restart-fails" (the restart fails on the network device) or "" (nothing).
// "fail" makes the instance query itself fail. Every incus call and every
// renew/restart marker is appended to the returned log.
func addressFakeIncus(t *testing.T, name, fix string) string {
	t.Helper()
	return addressFakeIncusVeth(t, name, fix, "veth"+name)
}

// addressFakeIncusVeth is addressFakeIncus with a chosen host veth name -
// "lo" exists on the host, which is what makes the nft boot-block path run
// for real in a test.
func addressFakeIncusVeth(t *testing.T, name, fix, veth string) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "incus.log")
	statePath := filepath.Join(dir, "state")
	if fix == "up" {
		if err := os.WriteFile(statePath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := fmt.Sprintf(`#!/bin/sh
echo "$*" >> %[1]q
case "$*" in
  *"query /1.0/instances/%[2]s?"*)
    if [ "%[4]s" = fail ]; then exit 1; fi
    if [ -f %[3]q ]; then
      echo '{"name":"%[2]s","expanded_devices":{"eth0":{"type":"nic","network":"incusbr0"}},"state":{"network":{"eth0":{"host_name":"%[5]s","addresses":[{"family":"inet","address":"10.99.0.5"}]}}}}'
    else
      echo '{"name":"%[2]s","expanded_devices":{"eth0":{"type":"nic","network":"incusbr0"}},"state":{"network":{"eth0":{"host_name":"%[5]s","addresses":[]}}}}'
    fi ;;
  *"exec %[2]s -- networkctl reconfigure"*)
    echo renew >> %[1]q
    [ "%[4]s" = renew ] && touch %[3]q ;;
  *"exec %[2]s -- networkctl status"*) echo "State: routable (DHCP none)" ;;
  *"exec %[2]s -- ip addr show"*) echo "2: eth0: <BROADCAST> state DOWN" ;;
  *"restart %[2]s --force"*)
    echo restart >> %[1]q
    if [ "%[4]s" = restart-slow ]; then touch %[1]q.restarting; sleep 0.4; fi
    if [ "%[4]s" = restart-fails ]; then echo 'Error: Failed to start device "eth0": boom' >&2; exit 1; fi
    if [ "%[4]s" = restart ] || [ "%[4]s" = restart-slow ]; then touch %[3]q; fi ;;
  *"stop %[2]s --force"*) echo stop >> %[1]q ;;
  *"list-leases"*) echo "10.99.0.5 dhcp coi" ;;
  *"--columns=ns"*) echo '%[2]s,RUNNING' ;;
  *"exec %[2]s -- bash"*) exit 0 ;;
esac
exit 0
`, logPath, name, statePath, fix, veth)
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	// sudo logs its call; an iptables -C answers "rule missing" so the
	// FORWARD rule insertion the slow path performs is visible in the log.
	sudo := "#!/bin/sh\necho \"sudo $*\" >> " + logPath +
		"\ncase \"$*\" in *\"iptables -C\"*) exit 1 ;; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(sudo), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	iptables := "#!/bin/sh\necho 'iptables v1.8.10 (nf_tables)'\n"
	if err := os.WriteFile(filepath.Join(dir, "iptables"), []byte(iptables), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	prev := network.SudoEnabled()
	network.SetSudoAllowed(true)
	network.ResetBridgeForwardMemo()
	t.Cleanup(func() {
		network.SetSudoAllowed(prev)
		network.ResetBridgeForwardMemo()
	})
	return logPath
}

func addressLog(t *testing.T, logPath string) string {
	t.Helper()
	b, _ := os.ReadFile(logPath)
	return string(b)
}

// restrictedNet is a network config that always needs the container address.
func restrictedNet() *config.NetworkConfig {
	return &config.NetworkConfig{Mode: config.NetworkModeRestricted}
}

// A container that already has its lease pays exactly one instance query and
// no in-container command.
func TestEnsureContainerAddress_FastPath(t *testing.T) {
	logPath := addressFakeIncus(t, "coi-aaaa0001-1", "up")
	err := EnsureContainerAddress(context.Background(), "coi-aaaa0001-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	log := addressLog(t, logPath)
	if n := strings.Count(log, "query /1.0/instances/"); n != 1 {
		t.Errorf("instance queries = %d, want 1:\n%s", n, log)
	}
	if strings.Contains(log, "networkctl") {
		t.Errorf("no in-container command expected:\n%s", log)
	}
}

// Open mode without the metadata block needs no address: the wait must not
// touch Incus at all. Same for no network config.
func TestEnsureContainerAddress_NotRequired(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *config.NetworkConfig
	}{
		{"open", &config.NetworkConfig{Mode: config.NetworkModeOpen}},
		{"nil", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := addressFakeIncus(t, "coi-aaaa0002-1", "")
			err := EnsureContainerAddress(context.Background(), "coi-aaaa0002-1", AddressWaitOptions{
				Network: tc.cfg, MayRestart: true, Isolate: func() error { return nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			if log := addressLog(t, logPath); log != "" {
				t.Errorf("no incus call expected, got:\n%s", log)
			}
		})
	}
}

// Without usable nft the network setup that follows fails (or warns in open
// mode) at once anyway: the wait must not delay that verdict with a renewal
// or a restart.
func TestEnsureContainerAddress_NftUnusableReturnsEarly(t *testing.T) {
	logPath := addressFakeIncus(t, "coi-aaaa0003-1", "")
	noSudo := false
	cfg := &config.NetworkConfig{Mode: config.NetworkModeRestricted, UseSudo: &noSudo}
	err := EnsureContainerAddress(context.Background(), "coi-aaaa0003-1", AddressWaitOptions{
		Network: cfg, MayRestart: true, Isolate: func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	log := addressLog(t, logPath)
	if n := strings.Count(log, "query /1.0/instances/"); n != 1 {
		t.Errorf("instance queries = %d, want 1:\n%s", n, log)
	}
	if strings.Contains(log, "renew") || strings.Contains(log, "restart") {
		t.Errorf("no renewal or restart expected:\n%s", log)
	}
}

// A lost DHCP exchange is renewed once per boot: the lease arriving after
// the renewal is a success with no restart.
func TestEnsureContainerAddress_RenewalFixes(t *testing.T) {
	fastAddressTimings(t)
	logPath := addressFakeIncus(t, "coi-aaaa0004-1", "renew")
	var lines []string
	err := EnsureContainerAddress(context.Background(), "coi-aaaa0004-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: func() error { return nil },
		Logger: func(m string) { lines = append(lines, m) },
	})
	if err != nil {
		t.Fatal(err)
	}
	log := addressLog(t, logPath)
	if n := strings.Count(log, "\nrenew\n"); n != 1 {
		t.Errorf("renewals = %d, want 1:\n%s", n, log)
	}
	if strings.Contains(log, "restart") {
		t.Errorf("no restart expected:\n%s", log)
	}
	// The slow path must ensure FORWARD rules for the container's bridge:
	// without them the bridge itself blocks the DHCP exchange being waited
	// on. The fake sudo answers iptables -C with "missing", so the insert
	// lands in the log.
	for _, want := range []string{"iptables -I FORWARD -i incusbr0", "iptables -I FORWARD -o incusbr0"} {
		if !strings.Contains(log, want) {
			t.Errorf("no %q in log:\n%s", want, log)
		}
	}
	if !strings.Contains(strings.Join(lines, "\n"), "asking eth0 for a new DHCP lease") {
		t.Errorf("no renewal log line: %v", lines)
	}
}

// The renewal failing ends in exactly one restart, and the restart must run
// in order: restart, then Isolate on the new veth, then the ready probe,
// then the second wait. The restart's locks are released afterwards.
func TestEnsureContainerAddress_RestartFixes(t *testing.T) {
	fastAddressTimings(t)
	useTempLaunchLocks(t)
	logPath := addressFakeIncus(t, "coi-aaaa0005-1", "restart")
	isolate := func() error {
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.WriteString("isolate\n")
		return err
	}
	err := EnsureContainerAddress(context.Background(), "coi-aaaa0005-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: isolate,
		Logger: func(string) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	log := addressLog(t, logPath)
	if n := strings.Count(log, "\nrestart\n"); n != 1 {
		t.Errorf("restarts = %d, want 1:\n%s", n, log)
	}
	ri, ii, bi := strings.Index(log, "\nrestart\n"), strings.Index(log, "\nisolate\n"), strings.Index(log, "exec coi-aaaa0005-1 -- bash")
	if ri < 0 || ri >= ii || ii >= bi {
		t.Errorf("want restart before isolate before ready probe:\n%s", log)
	}
	if release, err := TryLockForDelete("coi-aaaa0005-1"); err != nil {
		t.Errorf("restart locks not released: %v", err)
	} else {
		release()
	}
}

// Nothing fixes the address: the wait fails with the sentinel after one
// renewal per boot and one restart, and logs the guest's eth0 state and the
// network's leases so the cause is in the log.
func TestEnsureContainerAddress_NeverGetsAddress(t *testing.T) {
	fastAddressTimings(t)
	useTempLaunchLocks(t)
	logPath := addressFakeIncus(t, "coi-aaaa0006-1", "")
	var lines []string
	err := EnsureContainerAddress(context.Background(), "coi-aaaa0006-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: func() error { return nil },
		Logger: func(m string) { lines = append(lines, m) },
	})
	if !errors.Is(err, container.ErrNoIPv4Address) {
		t.Fatalf("err = %v, want the no-address sentinel", err)
	}
	if !strings.Contains(err.Error(), "renewal and one restart") {
		t.Errorf("message = %v", err)
	}
	log := addressLog(t, logPath)
	if n := strings.Count(log, "\nrenew\n"); n != 2 {
		t.Errorf("renewals = %d, want 2 (one per boot):\n%s", n, log)
	}
	if n := strings.Count(log, "\nrestart\n"); n != 1 {
		t.Errorf("restarts = %d, want 1:\n%s", n, log)
	}
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"eth0 state:", "State: routable", "leases:", "10.99.0.5 dhcp coi"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %q in log lines:\n%s", want, joined)
		}
	}
}

// A container this command did not start is never restarted: the failure
// says renewal only.
func TestEnsureContainerAddress_NoRestartWithoutMayRestart(t *testing.T) {
	fastAddressTimings(t)
	logPath := addressFakeIncus(t, "coi-aaaa0007-1", "")
	err := EnsureContainerAddress(context.Background(), "coi-aaaa0007-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: false, Isolate: func() error { return nil },
	})
	if !errors.Is(err, container.ErrNoIPv4Address) {
		t.Fatalf("err = %v, want the no-address sentinel", err)
	}
	if !strings.Contains(err.Error(), "lease renewal") || strings.Contains(err.Error(), "restart") {
		t.Errorf("message = %v", err)
	}
	if log := addressLog(t, logPath); strings.Contains(log, "restart") {
		t.Errorf("no restart expected:\n%s", log)
	}
}

// An Incus failure is not a lost lease: it is returned unchanged, with no
// renewal and no restart.
func TestEnsureContainerAddress_IncusFailurePassthrough(t *testing.T) {
	fastAddressTimings(t)
	logPath := addressFakeIncus(t, "coi-aaaa0008-1", "fail")
	err := EnsureContainerAddress(context.Background(), "coi-aaaa0008-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: func() error { return nil },
	})
	if err == nil {
		t.Fatal("want the Incus error")
	}
	if errors.Is(err, container.ErrNoIPv4Address) {
		t.Errorf("want the Incus failure, not the sentinel: %v", err)
	}
	log := addressLog(t, logPath)
	if n := strings.Count(log, "query /1.0/instances/"); n != 1 {
		t.Errorf("instance queries = %d, want 1:\n%s", n, log)
	}
	if strings.Contains(log, "renew") || strings.Contains(log, "restart") {
		t.Errorf("no renewal or restart expected:\n%s", log)
	}
}

// Ctrl+C during the wait stops it at once with ctx.Err().
func TestEnsureContainerAddress_CancelStopsWait(t *testing.T) {
	fastAddressTimings(t)
	addressFakeIncus(t, "coi-aaaa000a-1", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := EnsureContainerAddress(ctx, "coi-aaaa000a-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: func() error { return nil },
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

// Ctrl+C while the restart is running must not leave the container running
// with no boot block on its new veth: the wait stops it before unwinding.
func TestEnsureContainerAddress_CancelDuringRestartStopsContainer(t *testing.T) {
	fastAddressTimings(t)
	useTempLaunchLocks(t)
	logPath := addressFakeIncus(t, "coi-aaaa000b-1", "restart-slow")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		marker := logPath + ".restarting"
		for i := 0; i < 400; i++ {
			if _, err := os.Stat(marker); err == nil {
				cancel()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	err := EnsureContainerAddress(ctx, "coi-aaaa000b-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: func() error { return nil },
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if log := addressLog(t, logPath); !strings.Contains(log, "stop coi-aaaa000b-1 --force") {
		t.Errorf("container not stopped after cancel:\n%s", log)
	}
}

// Another coi operation holding the container's locks wins: the restart is
// given up on (with the sentinel, so the exit code still says no address)
// and the container is never restarted under someone else's lock.
func TestEnsureContainerAddress_BusyLockGivesUpRestart(t *testing.T) {
	fastAddressTimings(t)
	useTempLaunchLocks(t)
	logPath := addressFakeIncus(t, "coi-aaaa000c-1", "restart")
	release, err := TryLockForDelete("coi-aaaa000c-1")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var lines []string
	err = EnsureContainerAddress(context.Background(), "coi-aaaa000c-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: func() error { return nil },
		Logger: func(m string) { lines = append(lines, m) },
	})
	if !errors.Is(err, container.ErrNoIPv4Address) {
		t.Fatalf("err = %v, want the no-address sentinel", err)
	}
	if !strings.Contains(err.Error(), "cannot be restarted:") {
		t.Errorf("message = %v", err)
	}
	if log := addressLog(t, logPath); strings.Contains(log, "restart") {
		t.Errorf("no restart under a busy lock:\n%s", log)
	}
	// The container keeps running without an address: the exit code alone
	// would not say why, so the cause must be in the log - and no restart
	// may be announced before the lock is actually held.
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"eth0 state:", "leases:"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %q in log lines:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "restarting it once") {
		t.Errorf("a restart was announced although the lock stayed busy:\n%s", joined)
	}
}

// A restart whose isolation cannot be re-applied fails with the isolation
// error (fail closed) and releases the locks.
func TestEnsureContainerAddress_IsolateError(t *testing.T) {
	fastAddressTimings(t)
	useTempLaunchLocks(t)
	addressFakeIncus(t, "coi-aaaa000d-1", "restart")
	isolateErr := errors.New("boot block failed")
	err := EnsureContainerAddress(context.Background(), "coi-aaaa000d-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: func() error { return isolateErr },
	})
	if !errors.Is(err, isolateErr) {
		t.Fatalf("err = %v, want the isolation error", err)
	}
	if release, err := TryLockForDelete("coi-aaaa000d-1"); err != nil {
		t.Errorf("restart locks not released: %v", err)
	} else {
		release()
	}
}

// A restarted container that never becomes ready fails with the ready error,
// not a bare no-address timeout.
func TestEnsureContainerAddress_ReadyFailsAfterRestart(t *testing.T) {
	fastAddressTimings(t)
	useTempLaunchLocks(t)
	logPath := addressFakeIncus(t, "coi-aaaa000e-1", "restart")
	// Make the ready probe fail: patch the fake's bash case to exit 1.
	fake := filepath.Join(filepath.Dir(logPath), "incus")
	b, err := os.ReadFile(fake)
	if err != nil {
		t.Fatal(err)
	}
	broken := strings.Replace(string(b), `*"exec coi-aaaa000e-1 -- bash"*) exit 0 ;;`,
		`*"exec coi-aaaa000e-1 -- bash"*) exit 1 ;;`, 1)
	if broken == string(b) {
		t.Fatal("fake not patched")
	}
	if err := os.WriteFile(fake, []byte(broken), 0o700); err != nil {
		t.Fatal(err)
	}
	err = EnsureContainerAddress(context.Background(), "coi-aaaa000e-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, ReadyTimeout: 1,
		Isolate: func() error { return nil },
	})
	if err == nil {
		t.Fatal("want the ready error")
	}
	if errors.Is(err, container.ErrNoIPv4Address) {
		t.Errorf("want the ready error, not the sentinel: %v", err)
	}
}

// A restart that fails on the network device fails with the sentinel and the
// restart's own error, releases the locks it took, and logs the cause: the
// container is still up without an address and exit 7 alone would not say why.
func TestEnsureContainerAddress_RestartFails(t *testing.T) {
	fastAddressTimings(t)
	useTempLaunchLocks(t)
	logPath := addressFakeIncus(t, "coi-aaaa000f-1", "restart-fails")
	var lines []string
	err := EnsureContainerAddress(context.Background(), "coi-aaaa000f-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: func() error { return nil },
		Logger: func(m string) { lines = append(lines, m) },
	})
	if !errors.Is(err, container.ErrNoIPv4Address) {
		t.Fatalf("err = %v, want the no-address sentinel", err)
	}
	if !strings.Contains(err.Error(), "restarting container") || !strings.Contains(err.Error(), "boom") {
		t.Errorf("message = %v", err)
	}
	if n := strings.Count(addressLog(t, logPath), "\nrestart\n"); n != 1 {
		t.Errorf("restarts = %d, want 1", n)
	}
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"eth0 state:", "leases:"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %q in log lines:\n%s", want, joined)
		}
	}
	if release, err := TryLockForDelete("coi-aaaa000f-1"); err != nil {
		t.Errorf("restart locks not released: %v", err)
	} else {
		release()
	}
}

// A lock that cannot be taken at all (an unwritable lock dir) ends the same
// way as a busy one past the deadline: cause logged, sentinel, no restart.
func TestEnsureContainerAddress_LockErrorGivesUpRestart(t *testing.T) {
	fastAddressTimings(t)
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	prev := launchLocksDir
	launchLocksDir = func() (string, error) { return filepath.Join(blocker, "locks"), nil }
	t.Cleanup(func() { launchLocksDir = prev })
	logPath := addressFakeIncus(t, "coi-aaaa0012-1", "restart")
	var lines []string
	err := EnsureContainerAddress(context.Background(), "coi-aaaa0012-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: func() error { return nil },
		Logger: func(m string) { lines = append(lines, m) },
	})
	if !errors.Is(err, container.ErrNoIPv4Address) {
		t.Fatalf("err = %v, want the no-address sentinel", err)
	}
	if !strings.Contains(err.Error(), "cannot be restarted:") {
		t.Errorf("message = %v", err)
	}
	if log := addressLog(t, logPath); strings.Contains(log, "restart") {
		t.Errorf("no restart expected:\n%s", log)
	}
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"eth0 state:", "leases:"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %q in log lines:\n%s", want, joined)
		}
	}
}

// Ctrl+C while waiting for the restart locks stops the wait at once: the poll
// checks ctx between attempts, so the deadline never has to expire first.
func TestEnsureContainerAddress_CancelDuringLockWait(t *testing.T) {
	fastAddressTimings(t)
	useTempLaunchLocks(t)
	addressLockWait = 30 * time.Second // only the cancellation can end the wait
	logPath := addressFakeIncus(t, "coi-aaaa0013-1", "restart")
	release, err := TryLockForDelete("coi-aaaa0013-1")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	prev := launchLocksDir
	launchLocksDir = func() (string, error) {
		cancel()
		return prev()
	}
	t.Cleanup(func() { launchLocksDir = prev })
	err = EnsureContainerAddress(ctx, "coi-aaaa0013-1", AddressWaitOptions{
		Network: restrictedNet(), MayRestart: true, Isolate: func() error { return nil },
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if log := addressLog(t, logPath); strings.Contains(log, "restart") {
		t.Errorf("no restart expected:\n%s", log)
	}
}

// The wait may restart only a container this launch started: the restart of
// a stopped persistent container qualifies, a running reuse does not.
func TestReconcileExisting_SetsContainerStarted(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		want         bool
	}{
		{"stopped_restart", "STOPPED", true},
		{"running_reuse", "RUNNING", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctr := "aw-rec-" + strings.ToLower(tc.status)
			ws := t.TempDir()
			fakeLimitsIncusStatus(t, ctr, limitsWorkspaceYAML(ws, ""), tc.status)
			st := &setupState{
				opts:   SetupOptions{Persistent: true, WorkspacePath: ws, LimitsConfig: &config.LimitsConfig{}, Logger: func(string) {}},
				result: &SetupResult{Manager: container.NewManager(ctr), ContainerName: ctr},
			}
			if _, err := st.phaseReconcileExisting(context.Background()); err != nil {
				t.Fatal(err)
			}
			if st.containerStarted != tc.want {
				t.Errorf("containerStarted = %v, want %v", st.containerStarted, tc.want)
			}
		})
	}
}

// Guest output is not trusted: control characters (except newline) never
// reach the log.
func TestSanitizeGuestOutput(t *testing.T) {
	if got := sanitizeGuestOutput("a\x00b\x1bc\nd"); got != "abc\nd" {
		t.Errorf("got %q", got)
	}
}

// The address wait runs after the setup steps that survive a restart (they
// write to disk or the Incus config, so a slow-but-healthy DHCP overlaps
// with them) and before every step a restart would undo: the forwarded
// sockets and the files resume-restore and setup-credentials push in (a
// restart clears the guest's /tmp and /run), the published ports, the
// timeout monitor and the network setup that keys its rules by the address.
func TestSetupPhases_AddressWaitOrder(t *testing.T) {
	st := &setupState{}
	pos := map[string]int{}
	for i, p := range st.phases() {
		pos[p.Name()] = i
	}
	aw, ok := pos["wait-address"]
	if !ok {
		t.Fatal("Setup must run the wait-address phase")
	}
	for _, before := range []string{"configure-docker-bridge", "size-tmpfs", "remap-uid", "sudo-policy", "configure-git", "configure-timezone"} {
		if aw <= pos[before] {
			t.Errorf("wait-address must run after %s (survives a restart, overlaps DHCP)", before)
		}
	}
	for _, after := range []string{"forward-sockets", "publish-ports", "start-timeout-monitor", "setup-network", "resume-restore", "setup-credentials"} {
		if aw >= pos[after] {
			t.Errorf("wait-address must run before %s (a restart would undo it)", after)
		}
	}
}

// The phase passes the launch's state to the wait: only a container this
// launch started may be restarted, and the sentinel survives the pipeline's
// phase-name wrap so the CLI can map it to its exit code.
func TestPhaseWaitAddress_OptionsAndError(t *testing.T) {
	orig := ensureContainerAddress
	t.Cleanup(func() { ensureContainerAddress = orig })
	for _, tc := range []struct {
		name    string
		started bool
		want    bool
	}{
		{"created", true, true},
		{"reused running", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got AddressWaitOptions
			var calls int
			ensureContainerAddress = func(_ context.Context, name string, opts AddressWaitOptions) error {
				calls++
				got = opts
				if name != "coi-aaaa0010-1" {
					t.Errorf("name = %q", name)
				}
				return nil
			}
			st := &setupState{
				opts: SetupOptions{
					Logger:  func(string) {},
					Network: NetworkOptions{Config: restrictedNet()},
				},
				result:           &SetupResult{ContainerName: "coi-aaaa0010-1"},
				containerStarted: tc.started,
			}
			if _, err := st.phaseWaitAddress(context.Background()); err != nil {
				t.Fatal(err)
			}
			if calls != 1 || got.MayRestart != tc.want || got.Network.Mode != config.NetworkModeRestricted {
				t.Errorf("calls=%d MayRestart=%v mode=%v, want 1/%v/restricted", calls, got.MayRestart, got.Network.Mode, tc.want)
			}
		})
	}
	sentinel := container.SentinelError(container.ErrNoIPv4Address, "no address")
	ensureContainerAddress = func(context.Context, string, AddressWaitOptions) error { return sentinel }
	st := &setupState{
		opts:   SetupOptions{Logger: func(string) {}},
		result: &SetupResult{ContainerName: "coi-aaaa0010-1"},
	}
	err := (&Pipeline{}).Run(context.Background(), phase("wait-address", st.phaseWaitAddress))
	if !errors.Is(err, container.ErrNoIPv4Address) {
		t.Errorf("sentinel lost through the pipeline: %v", err)
	}
}

// addressRequired decides whether a launch waits for an address at all:
// every non-open mode keys its rules by it, open mode needs it only under
// block_metadata_endpoint, and an unset mode counts as open.
func TestAddressRequired(t *testing.T) {
	on, off := true, false
	for _, tc := range []struct {
		name string
		cfg  *config.NetworkConfig
		want bool
	}{
		{"nil config", nil, false},
		{"unset mode", &config.NetworkConfig{}, false},
		{"unset mode metadata block", &config.NetworkConfig{BlockMetadataEndpoint: &on}, true},
		{"open", &config.NetworkConfig{Mode: config.NetworkModeOpen}, false},
		{"open metadata block", &config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: &on}, true},
		{"open no metadata block", &config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: &off}, false},
		{"restricted", &config.NetworkConfig{Mode: config.NetworkModeRestricted}, true},
		{"restricted no metadata block", &config.NetworkConfig{Mode: config.NetworkModeRestricted, BlockMetadataEndpoint: &off}, true},
		{"allowlist", &config.NetworkConfig{Mode: config.NetworkModeAllowlist}, true},
		{"learn", &config.NetworkConfig{Mode: config.NetworkModeLearn}, false},
		{"learn metadata block", &config.NetworkConfig{Mode: config.NetworkModeLearn, BlockMetadataEndpoint: &on}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := addressRequired(tc.cfg); got != tc.want {
				t.Errorf("addressRequired = %v, want %v", got, tc.want)
			}
		})
	}
}

// The shell launch phase must hand the wait a real Isolate: after the one
// restart the container sits on a new veth and the boot block has to be back
// on it before the second wait window. A no-op Isolate would leave the
// restarted container running unfiltered. The fake answers the veth lookup
// with "lo", which exists on the host, so the nft boot-block path runs.
func TestPhaseWaitAddress_IsolateRebindsBootBlock(t *testing.T) {
	fastAddressTimings(t)
	useTempLaunchLocks(t)
	logPath := addressFakeIncusVeth(t, "coi-aaaa0011-1", "restart", "lo")
	st := &setupState{
		opts: SetupOptions{
			Logger:  func(string) {},
			Network: NetworkOptions{Config: restrictedNet()},
		},
		result:           &SetupResult{ContainerName: "coi-aaaa0011-1", Manager: container.NewManager("coi-aaaa0011-1")},
		containerStarted: true,
	}
	if _, err := st.phaseWaitAddress(context.Background()); err != nil {
		t.Fatal(err)
	}
	log := addressLog(t, logPath)
	ri, bi := strings.Index(log, "\nrestart\n"), strings.Index(log, "coi-boot-coi-aaaa0011-1")
	if ri < 0 || bi < 0 || ri > bi {
		t.Errorf("the boot block must be applied after the restart:\n%s", log)
	}
}

// unwindFakeIncus is the fake for the failed-wait unwind: it logs every incus
// call and every sudo (nft) call to one file, reports the given Incus status
// for the container, and runs the extra shell case lines first (they can fail
// the status query or the stop).
func unwindFakeIncus(t *testing.T, name, status, cases string) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	incus := fmt.Sprintf(`#!/bin/sh
echo "$*" >> %[1]q
case "$*" in
%[4]s  *"--columns=ns"*) echo '%[2]s,%[3]s' ;;
esac
exit 0
`, logPath, name, status, cases)
	sudo := "#!/bin/sh\necho \"sudo $*\" >> " + logPath + "\nexit 0\n"
	for f, body := range map[string]string{"incus": incus, "sudo": sudo} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	prev := network.SudoEnabled()
	network.SetSudoAllowed(true)
	t.Cleanup(func() { network.SetSudoAllowed(prev) })
	return logPath
}

// A failed or interrupted wait must not touch a container this launch did
// not start: an attach to a running container that lost its address leaves
// it running with its boot isolation on — lifting the chains would expose
// it. A container this launch started is cleaned by the launch teardown the
// pipeline holds, not by the wait.
func TestPhaseWaitAddress_FailureKeepsRunningContainer(t *testing.T) {
	sentinel := container.SentinelError(container.ErrNoIPv4Address, "no address")
	for _, tc := range []struct {
		name    string
		cfg     *config.NetworkConfig
		waitErr error
	}{
		{"restricted", restrictedNet(), sentinel},
		{"allowlist", &config.NetworkConfig{Mode: config.NetworkModeAllowlist}, sentinel},
		{"interrupted", restrictedNet(), context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := unwindFakeIncus(t, "coi-keep-1", "RUNNING", "")
			orig := ensureContainerAddress
			ensureContainerAddress = func(context.Context, string, AddressWaitOptions) error { return tc.waitErr }
			t.Cleanup(func() { ensureContainerAddress = orig })
			st := &setupState{
				opts:   SetupOptions{Logger: func(string) {}, Network: NetworkOptions{Config: tc.cfg}},
				result: &SetupResult{ContainerName: "coi-keep-1", Manager: container.NewManager("coi-keep-1")},
			}
			if _, err := st.phaseWaitAddress(context.Background()); !errors.Is(err, tc.waitErr) {
				t.Fatalf("err = %v, want %v", err, tc.waitErr)
			}
			log := addressLog(t, logPath)
			if strings.Contains(log, "nft delete chain") || strings.Contains(log, "stop coi-keep-1") {
				t.Errorf("the wait failure touched a running container it did not start; calls:\n%s", log)
			}
		})
	}
}

// Open mode installs no isolation chain, so a failed wait stops the
// container (like stopOpenUnisolated for a failed setup-network) and says
// so in the error, keeping the exit-7 sentinel. An unknown status still
// tries the stop; a failed stop keeps the boot block and is reported.
func TestPhaseWaitAddress_OpenModeStopsTheContainer(t *testing.T) {
	on := true
	openNet := &config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: &on}
	sentinel := container.SentinelError(container.ErrNoIPv4Address, "no address")
	// wantStopTry is whether a stop is attempted; the stop-fails case is
	// attempted but reported, and keeps the boot block.
	for _, tc := range []struct {
		name        string
		status      string
		cases       string
		wantStopTry bool
		wantBlock   bool
		wantErr     string
	}{
		{"running", "RUNNING", "", true, true, "container stopped"},
		{"restart already stopped it", "STOPPED", "", false, true, "container stopped"},
		{"status check fails", "RUNNING", "  *\"--columns=ns\"*) exit 1 ;;\n", true, true, "container stopped"},
		{"stop fails", "RUNNING", "  *\" stop \"*) exit 1 ;;\n", true, false, "stopping the container failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := unwindFakeIncus(t, "coi-uw-opn", tc.status, tc.cases)
			orig := ensureContainerAddress
			ensureContainerAddress = func(context.Context, string, AddressWaitOptions) error { return sentinel }
			t.Cleanup(func() { ensureContainerAddress = orig })
			st := &setupState{
				opts:   SetupOptions{Logger: func(string) {}, Network: NetworkOptions{Config: openNet}},
				result: &SetupResult{ContainerName: "coi-uw-opn", Manager: container.NewManager("coi-uw-opn")},
			}
			_, err := st.phaseWaitAddress(context.Background())
			if !errors.Is(err, sentinel) {
				t.Fatalf("err = %v, want the sentinel", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("err = %v, want it to contain %q", err, tc.wantErr)
			}
			log := addressLog(t, logPath)
			if stop := strings.Contains(log, "stop coi-uw-opn --force"); stop != tc.wantStopTry {
				t.Errorf("stop attempted = %v, want %v; calls:\n%s", stop, tc.wantStopTry, log)
			}
			block := strings.Contains(log, "nft delete chain netdev coi coi-boot-coi-uw-opn")
			if block != tc.wantBlock {
				t.Errorf("boot block removed = %v, want %v; calls:\n%s", block, tc.wantBlock, log)
			}
		})
	}
}
