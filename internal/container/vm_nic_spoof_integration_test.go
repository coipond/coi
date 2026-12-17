//go:build integration

package container

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/instance"
)

// launchSpoofVM launches a VM named name (any left over is deleted first, and
// the instance is deleted at the end of the test) and returns its manager.
func launchSpoofVM(t *testing.T, name string) *Manager {
	t.Helper()
	if _, err := exec.LookPath("incus"); err != nil {
		t.Skip("incus not found")
	}
	if !Available() {
		t.Skip("incus daemon not running")
	}
	alias := instance.VM().ImageAlias("coi-default")
	if exists, err := ImageExists(alias); err != nil || !exists {
		t.Skip("VM image " + alias + " not found")
	}
	mgr := NewManager(name)
	mgr.Instance = instance.VM()
	t.Cleanup(func() { _ = mgr.Delete(true) })
	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Delete(true)
	}
	if err := launchContainer(instance.VM(), alias, mgr.ContainerName, "", false, nil, DefaultHardeningPolicy(), initOptions{}); err != nil {
		t.Fatalf("launch: %v", err)
	}
	devs, _ := IncusOutput("config", "show", "--expanded", mgr.ContainerName)
	t.Logf("expanded eth0 keys:\n%s", grepLines(devs, "security.ipv4_filtering", "security.mac_filtering", "security.port_isolation"))
	return mgr
}

// spoofAttempts waits for the guest, checks the control (a ping to the gateway
// from the leased address works), then as guest root tries a second source IP
// and a changed MAC and reports whether each reached the gateway. It restores
// the MAC and checks the control again.
func spoofAttempts(t *testing.T, mgr *Manager) (secondOK, macOK bool) {
	t.Helper()
	root := func(script string) (string, error) {
		return incusExecIn(mgr.ContainerName, 0, "sh", "-c", script)
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		if _, err := root("true"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("incus-agent not ready after 3m")
		}
		time.Sleep(2 * time.Second)
	}

	// The default route names the NIC and the gateway (the host's bridge).
	routeJSON, err := root("ip -j route show default")
	if err != nil {
		t.Fatalf("route: %v: %s", err, routeJSON)
	}
	var routes []struct{ Dev, Gateway, Prefsrc string }
	deadline = time.Now().Add(90 * time.Second)
	for json.Unmarshal([]byte(routeJSON), &routes) != nil || len(routes) == 0 || routes[0].Gateway == "" {
		if time.Now().After(deadline) {
			t.Fatalf("no default route in the guest: %q", routeJSON)
		}
		time.Sleep(2 * time.Second)
		routeJSON, _ = root("ip -j route show default")
	}
	dev, gw, leased := routes[0].Dev, routes[0].Gateway, routes[0].Prefsrc
	mac, _ := root("cat /sys/class/net/" + dev + "/address")
	cidr, _ := root("ip -4 -o addr show dev " + dev + " | awk '{print $4}' | head -1")
	prefix := cidr[strings.Index(cidr, "/"):]
	t.Logf("guest NIC %s mac %s leased %s gateway %s", dev, mac, leased, gw)

	ping := func(from string) bool {
		_, err := root("ping -c 2 -W 2 -I " + from + " " + gw)
		return err == nil
	}
	if !ping(leased) {
		t.Fatalf("control failed: ping %s from the leased address %s does not work", gw, leased)
	}
	t.Logf("control: ping from the leased address %s: ok", leased)

	// A second source IP on the same NIC.
	octets := strings.Split(leased, ".")
	second := strings.Join(append(octets[:3:3], "250"), ".")
	if out, err := root("ip addr add " + second + prefix + " dev " + dev); err != nil {
		t.Fatalf("add second IP: %v: %s", err, out)
	}
	secondOK = ping(second)
	t.Logf("second source IP %s -> gateway: reachable=%v", second, secondOK)
	_, _ = root("ip addr del " + second + prefix + " dev " + dev)

	// A changed MAC.
	spoof := "02:00:00:aa:bb:cc"
	if out, err := root("ip link set dev " + dev + " address " + spoof); err != nil {
		t.Fatalf("change MAC: %v: %s", err, out)
	}
	macOK = ping(leased)
	t.Logf("changed MAC %s -> gateway: reachable=%v", spoof, macOK)
	_, _ = root("ip link set dev " + dev + " address " + mac)
	if !ping(leased) {
		t.Errorf("control after restoring the MAC: ping from the leased address fails")
	}
	return secondOK, macOK
}

// A VM's bridge port drops frames from a second source IP or a changed MAC, in
// every network mode (the eth0 anti-spoofing keys are set at init and verified
// before start). Observed as guest root, with a control that the same ping
// works from the leased address and the original MAC.
func TestLaunchVM_NICSpoofingFiltered(t *testing.T) {
	mgr := launchSpoofVM(t, "coi-test-vm-spoof")
	secondOK, macOK := spoofAttempts(t, mgr)
	if secondOK {
		t.Errorf("a second source IP reached the gateway: ipv4_filtering is not in effect")
	}
	if macOK {
		t.Errorf("a changed MAC reached the gateway: mac_filtering is not in effect")
	}
}

// Red control for the test above: the same attempts on a VM whose eth0 has
// security.ipv4_filtering and security.mac_filtering explicitly false (a
// test-only device override, not coi's launch path, then a restart) DO reach
// the gateway. That proves the refusals above come from the filters, not from
// the guest, the gateway or the network.
func TestLaunchVM_NICSpoofingReachesGatewayWithFiltersOff(t *testing.T) {
	mgr := launchSpoofVM(t, "coi-test-vm-spoof-off")
	if out, err := exec.Command("incus", "config", "device", "set", mgr.ContainerName, nicSecurityDevice,
		"security.ipv4_filtering=false", "security.mac_filtering=false").CombinedOutput(); err != nil {
		t.Fatalf("filters off: %v: %s", err, out)
	}
	if out, err := exec.Command("incus", "restart", mgr.ContainerName, "--timeout", "30", "--force").CombinedOutput(); err != nil {
		t.Fatalf("restart: %v: %s", err, out)
	}
	devs, _ := IncusOutput("config", "show", "--expanded", mgr.ContainerName)
	t.Logf("expanded eth0 keys after the override:\n%s", grepLines(devs, "security.ipv4_filtering", "security.mac_filtering"))
	if !strings.Contains(devs, "security.ipv4_filtering: \"false\"") || !strings.Contains(devs, "security.mac_filtering: \"false\"") {
		t.Fatalf("the filters are not off on the expanded device:\n%s", devs)
	}
	secondOK, macOK := spoofAttempts(t, mgr)
	if !secondOK {
		t.Errorf("a second source IP did not reach the gateway with ipv4_filtering off: the test above proves nothing about the filter")
	}
	if !macOK {
		t.Errorf("a changed MAC did not reach the gateway with mac_filtering off: the test above proves nothing about the filter")
	}
}

// grepLines returns the lines of s containing any of the needles.
func grepLines(s string, needles ...string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		for _, n := range needles {
			if strings.Contains(l, n) {
				out = append(out, l)
				break
			}
		}
	}
	return strings.Join(out, "\n")
}
