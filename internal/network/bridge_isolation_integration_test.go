//go:build integration

package network

import (
	"os/exec"
	"strings"
	"testing"
)

// The bridge isolation chain on a real kernel: a bridge with a gateway
// address and two namespaces on it, one standing in for a coi container and
// one for a container coi did not create (no port isolation). Once the chain
// is in place they cannot reach each other in either direction, and both
// still reach the gateway. Removing the chain restores the path.
func TestBridgeIsolation_DropsSwitchedFrames_Integration(t *testing.T) {
	if !NftAvailable() {
		t.Skip("nft not available")
	}
	sh := func(args ...string) error {
		out, err := exec.Command("sudo", append([]string{"-n"}, args...)...).CombinedOutput()
		if err != nil {
			t.Logf("%s: %v (%s)", strings.Join(args, " "), err, out)
		}
		return err
	}
	const (
		bridge = "coiisobr0"
		coiNS  = "coiisoA"
		forNS  = "coiisoB"
		coiDev = "coiisoA0"
		forDev = "coiisoB0"
		name   = "coi-iso-integration-1"
	)
	cleanup := func() {
		_ = RemoveBridgeIsolation(name)
		_ = exec.Command("sudo", "-n", "ip", "netns", "del", coiNS).Run()
		_ = exec.Command("sudo", "-n", "ip", "netns", "del", forNS).Run()
		_ = exec.Command("sudo", "-n", "ip", "link", "del", bridge).Run()
	}
	cleanup()
	t.Cleanup(cleanup)
	if sh("ip", "link", "add", bridge, "type", "bridge") != nil {
		t.Skip("cannot create a bridge here")
	}
	for _, step := range [][]string{
		{"ip", "addr", "add", "10.253.9.1/24", "dev", bridge},
		{"ip", "link", "set", bridge, "up"},
	} {
		if err := sh(step...); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []struct{ ns, dev, ip string }{
		{coiNS, coiDev, "10.253.9.10"},
		{forNS, forDev, "10.253.9.20"},
	} {
		for _, step := range [][]string{
			{"ip", "netns", "add", p.ns},
			{"ip", "link", "add", p.dev, "type", "veth", "peer", "name", "eth0", "netns", p.ns},
			{"ip", "link", "set", p.dev, "master", bridge, "up"},
			{"ip", "netns", "exec", p.ns, "ip", "addr", "add", p.ip + "/24", "dev", "eth0"},
			{"ip", "netns", "exec", p.ns, "ip", "link", "set", "eth0", "up"},
		} {
			if err := sh(step...); err != nil {
				t.Skipf("cannot build the test network: %v", err)
			}
		}
	}
	ping := func(ns, ip string) bool {
		_ = exec.Command("sudo", "-n", "ip", "netns", "exec", ns, "ip", "neigh", "flush", "all").Run()
		return exec.Command("sudo", "-n", "ip", "netns", "exec", ns, "ping", "-c", "2", "-W", "1", ip).Run() == nil
	}
	if !ping(coiNS, "10.253.9.20") {
		t.Skip("the two namespaces cannot reach each other even without the chain")
	}

	if err := runNFTScript(bridgeIsolationCmds(bridgeIsolationChain(name), coiDev)); err != nil {
		t.Fatal(err)
	}
	if ping(coiNS, "10.253.9.20") {
		t.Error("the coi side reached the other container through the bridge")
	}
	if ping(forNS, "10.253.9.10") {
		t.Error("the other container reached the coi side through the bridge")
	}
	if !ping(coiNS, "10.253.9.1") {
		t.Error("the coi side lost the gateway")
	}
	if !ping(forNS, "10.253.9.1") {
		t.Error("the other container lost the gateway")
	}

	names, _ := ListDropChainContainers()
	found := false
	for _, n := range names {
		found = found || n == name
	}
	if !found {
		t.Errorf("ListDropChainContainers() = %v, want it to hold %s", names, name)
	}

	if err := RemoveBridgeIsolation(name); err != nil {
		t.Fatal(err)
	}
	if !ping(coiNS, "10.253.9.20") {
		t.Error("removing the chain did not restore the path")
	}
	if err := RemoveBridgeIsolation(name); err != nil {
		t.Errorf("removing a missing chain: %v", err)
	}
}
