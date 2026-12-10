//go:build integration

package network

import (
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The hairpin chain on a real kernel. A bridge with a gateway address and two
// port-isolated namespaces (as Incus sets security.port_isolation). The
// attacker routes the victim's address via the gateway: without the chain the
// host routes its packets back onto the bridge and they arrive in the victim
// (one way: the victim's replies go back directly and port isolation drops
// them); with the chain none arrive. The gateway, a routed peer on another
// link, a container on ANOTHER bridge (LAN, decided by the forward chain) and
// the victim's own traffic keep working.
func TestHairpinBlock_DropsRoutedHairpin_Integration(t *testing.T) {
	if !NftAvailable() {
		t.Skip("nft not available")
	}
	run := func(args ...string) error {
		out, err := exec.Command("sudo", append([]string{"-n"}, args...)...).CombinedOutput()
		if err != nil {
			t.Logf("%s: %v (%s)", strings.Join(args, " "), err, out)
		}
		return err
	}
	const (
		bridge  = "coihpbr0"
		bridge2 = "coihpbr1"
		attNS   = "coihpA"
		vicNS   = "coihpB"
		peerNS  = "coihpC"
		otherNS = "coihpD"
		name    = "coi-hp-integration-1"
		attIP   = "10.253.11.10"
		vicIP   = "10.253.11.20"
		peerIP  = "10.253.12.5"
		otherIP = "10.253.13.30"
	)
	cleanup := func() {
		_ = RemoveHairpinBlock(name)
		for _, ns := range []string{attNS, vicNS, peerNS, otherNS} {
			_ = exec.Command("sudo", "-n", "ip", "netns", "del", ns).Run()
		}
		_ = exec.Command("sudo", "-n", "ip", "link", "del", bridge).Run()
		_ = exec.Command("sudo", "-n", "ip", "link", "del", bridge2).Run()
		_ = exec.Command("sudo", "-n", "ip", "link", "del", "coihpC0").Run()
	}
	cleanup()
	t.Cleanup(cleanup)
	if run("ip", "link", "add", bridge, "type", "bridge") != nil {
		t.Skip("cannot create a bridge here")
	}
	steps := [][]string{
		{"sysctl", "-qw", "net.ipv4.ip_forward=1"},
		{"ip", "addr", "add", "10.253.11.1/24", "dev", bridge},
		{"ip", "link", "set", bridge, "up"},
		// A second bridge, as another Incus network.
		{"ip", "link", "add", bridge2, "type", "bridge"},
		{"ip", "addr", "add", "10.253.13.1/24", "dev", bridge2},
		{"ip", "link", "set", bridge2, "up"},
	}
	for _, p := range []struct{ ns, dev, ip, br, gw string }{
		{attNS, "coihpA0", attIP, bridge, "10.253.11.1"},
		{vicNS, "coihpB0", vicIP, bridge, "10.253.11.1"},
		{otherNS, "coihpD0", otherIP, bridge2, "10.253.13.1"},
	} {
		steps = append(steps,
			[]string{"ip", "netns", "add", p.ns},
			[]string{"ip", "link", "add", p.dev, "type", "veth", "peer", "name", "eth0", "netns", p.ns},
			[]string{"ip", "link", "set", p.dev, "master", p.br, "up"},
			[]string{"bridge", "link", "set", "dev", p.dev, "isolated", "on"},
			[]string{"ip", "netns", "exec", p.ns, "ip", "addr", "add", p.ip + "/24", "dev", "eth0"},
			[]string{"ip", "netns", "exec", p.ns, "ip", "link", "set", "eth0", "up"},
			[]string{"ip", "netns", "exec", p.ns, "ip", "route", "add", "default", "via", p.gw},
		)
	}
	steps = append(steps,
		// A routed peer on another link stands in for the internet.
		[]string{"ip", "netns", "add", peerNS},
		[]string{"ip", "link", "add", "coihpC0", "type", "veth", "peer", "name", "eth0", "netns", peerNS},
		[]string{"ip", "addr", "add", "10.253.12.1/24", "dev", "coihpC0"},
		[]string{"ip", "link", "set", "coihpC0", "up"},
		[]string{"ip", "netns", "exec", peerNS, "ip", "addr", "add", peerIP + "/24", "dev", "eth0"},
		[]string{"ip", "netns", "exec", peerNS, "ip", "link", "set", "eth0", "up"},
		[]string{"ip", "netns", "exec", peerNS, "ip", "route", "add", "default", "via", "10.253.12.1"},
		// Count what arrives in the victim from the attacker.
		[]string{"ip", "netns", "exec", vicNS, "nft", "add", "table", "ip", "t"},
		[]string{"ip", "netns", "exec", vicNS, "nft", "add", "chain", "ip", "t", "in", "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"},
		[]string{"ip", "netns", "exec", vicNS, "nft", "add", "rule", "ip", "t", "in", "ip", "saddr", attIP, "counter"},
		// The attacker's route via the gateway.
		[]string{"ip", "netns", "exec", attNS, "ip", "route", "add", vicIP + "/32", "via", "10.253.11.1"},
	)
	for _, s := range steps {
		if err := run(s...); err != nil {
			t.Skipf("cannot build the test network: %v", err)
		}
	}
	arrived := func() int {
		out, _ := exec.Command("sudo", "-n", "ip", "netns", "exec", vicNS, "nft", "list", "chain", "ip", "t", "in").Output()
		m := regexp.MustCompile(`packets (\d+)`).FindSubmatch(out)
		if m == nil {
			return -1
		}
		n, _ := strconv.Atoi(string(m[1]))
		return n
	}
	ping := func(ns, ip string) bool {
		return exec.Command("sudo", "-n", "ip", "netns", "exec", ns, "ping", "-c", "2", "-W", "1", ip).Run() == nil
	}

	_ = ping(attNS, vicIP)
	before := arrived()
	if before <= 0 {
		t.Skipf("the routed path did not deliver even without the chain (arrived %d)", before)
	}

	if err := runNFTScript(hairpinCmds(hairpinChain(name), attIP, bridge)); err != nil {
		t.Fatal(err)
	}
	_ = ping(attNS, vicIP)
	if got := arrived(); got != before {
		t.Errorf("%d packets arrived in the victim through the gateway with the chain in place", got-before)
	}
	for _, c := range []struct{ ns, ip, what string }{
		{attNS, "10.253.11.1", "attacker -> gateway"},
		{attNS, peerIP, "attacker -> routed peer"},
		{peerNS, attIP, "routed peer -> attacker"},
		{vicNS, peerIP, "victim -> routed peer"},
		{attNS, otherIP, "attacker -> container on another bridge"},
		{otherNS, attIP, "container on another bridge -> attacker"},
	} {
		if !ping(c.ns, c.ip) {
			t.Errorf("%s lost with the chain in place", c.what)
		}
	}

	names, _ := ListDropChainContainers()
	found := false
	for _, n := range names {
		found = found || n == name
	}
	if !found {
		t.Errorf("ListDropChainContainers() = %v, want it to hold %s", names, name)
	}
	if err := RemoveHairpinBlock(name); err != nil {
		t.Fatal(err)
	}
	_ = ping(attNS, vicIP)
	if arrived() == before {
		t.Error("removing the chain did not restore the routed path")
	}
}
