//go:build integration

package network

import (
	"context"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/instance"
	"github.com/coipond/coi/internal/logger"
)

// hostPrivateListener listens on every address and returns the port and a host
// RFC1918 address that is not on the VM's own subnet: the destination restricted
// mode must refuse.
func hostPrivateListener(t *testing.T, vmIP string) (string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	vm := net.ParseIP(vmIP)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.To4() == nil || !ipn.IP.IsPrivate() || ipn.Contains(vm) {
			continue
		}
		return ipn.IP.String(), port
	}
	t.Skip("the host has no private IPv4 address outside the VM's subnet")
	return "", 0
}

// A VM in restricted mode, driven as a session does: boot block right after
// start, SetupForContainer waits for the guest's lease, then the policy is
// observed from the guest as the code user, and every host rule is gone after
// teardown and delete.
func TestVMRestrictedMode_Integration(t *testing.T) {
	if _, err := exec.LookPath("incus"); err != nil {
		t.Skip("incus not found")
	}
	if !container.Available() {
		t.Skip("incus daemon not running")
	}
	if !NftAvailable() {
		t.Skip("nft not available")
	}
	alias := instance.VM().ImageAlias("coi-default")
	if exists, err := container.ImageExists(alias); err != nil || !exists {
		t.Skip("VM image " + alias + " not found")
	}

	const name = "coi-test-vm-net"
	mgr := container.NewManager(name)
	mgr.Instance = instance.VM()
	cleanup := func() {
		_ = RemoveBootBlockRule(name)
		if exists, _ := mgr.Exists(); exists {
			_ = mgr.Delete(true)
		}
	}
	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Delete(true)
	}
	t.Cleanup(cleanup)

	if err := mgr.Launch(alias, false, ""); err != nil {
		t.Fatalf("launch VM: %v", err)
	}
	started := time.Now()
	if err := ApplyBootIsolation(name, config.NetworkModeRestricted); err != nil {
		t.Fatalf("ApplyBootIsolation: %v", err)
	}
	tap, err := GetContainerVethName(name)
	if err != nil || !strings.HasPrefix(tap, "tap") {
		t.Fatalf("host NIC = %q, %v; want a tap", tap, err)
	}
	t.Logf("boot block applied %s after launch returned, keyed on %s", time.Since(started).Round(time.Millisecond), tap)
	if chain := netdevChain(bootBlockComment(name)); !strings.Contains(chain, `hook ingress device "`+tap+`"`) {
		t.Fatalf("boot block not on the tap %s:\n%s", tap, chain)
	}

	cfg := config.GetDefaultConfig().Network
	cfg.Mode = config.NetworkModeRestricted
	netMgr := NewManager(&cfg, logger.NewDiscard())
	t0 := time.Now()
	if err := netMgr.SetupForContainer(context.Background(), name); err != nil {
		diag, _ := exec.Command("incus", "list", name, "-c", "n4s", "-f", "csv").CombinedOutput()
		guest, _ := exec.Command("incus", "exec", name, "--", "ip", "-br", "a").CombinedOutput()
		rules, _ := runNFTCommand("list", "ruleset")
		t.Logf("incus list: %s\nguest ip: %s\nnft ruleset:\n%s", diag, guest, rules)
		t.Fatalf("SetupForContainer: %v", err)
	}
	t.Logf("SetupForContainer returned %s after the boot block (waited for the guest lease)", time.Since(t0).Round(time.Millisecond))
	if chain := netdevChain(bootBlockComment(name)); chain != "" {
		t.Errorf("boot block still in place after setup:\n%s", chain)
	}
	vmIP, err := GetContainerIP(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("VM address %s (from the guest NIC with MAC volatile.eth0.hwaddr)", vmIP)

	uid := container.CodeUID
	connect := func(host string, port int) bool {
		cmd := "timeout 6 bash -c 'exec 3<>/dev/tcp/" + host + "/" + strconv.Itoa(port) + "'"
		_, err := mgr.ExecCommand(cmd, container.ExecCommandOptions{Capture: true, User: &uid})
		return err == nil
	}
	privHost, privPort := hostPrivateListener(t, vmIP)
	t.Logf("%-34s %s", "destination", "result as the code user")
	allowed := connect("1.1.1.1", 443)
	t.Logf("%-34s %v", "1.1.1.1:443 (public, allowed)", allowed)
	blocked := connect(privHost, privPort)
	t.Logf("%-34s %v", privHost+":"+strconv.Itoa(privPort)+" (private, blocked)", blocked)
	if !allowed {
		t.Errorf("a public destination must be reachable in restricted mode")
	}
	if blocked {
		t.Errorf("a private destination (%s:%d) must be blocked in restricted mode", privHost, privPort)
	}

	if err := netMgr.Teardown(context.Background(), name); err != nil {
		t.Errorf("Teardown: %v", err)
	}
	// Control: with the rules gone the same destination answers, so the block
	// above was the policy and not an unreachable target.
	control := connect(privHost, privPort)
	t.Logf("%-34s %v", privHost+":"+strconv.Itoa(privPort)+" (after teardown)", control)
	if !control {
		t.Errorf("%s:%d is unreachable even without the rules: the blocked result above proves nothing", privHost, privPort)
	}
	if err := mgr.Delete(true); err != nil {
		t.Fatalf("delete VM: %v", err)
	}
	_ = RemoveBootBlockRule(name)
	if _, err := exec.Command("ip", "link", "show", tap).CombinedOutput(); err == nil {
		t.Errorf("tap %s still exists after the VM was deleted", tap)
	}
	rules, err := runNFTCommand("list", "ruleset")
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{name, tap, vmIP} {
		if rulesetMentions(string(rules), needle) {
			t.Errorf("nft ruleset still mentions %q after delete", needle)
		}
	}
	t.Logf("nft ruleset mentions of {%s, %s, %s}: none", name, tap, vmIP)
}

// A VM in OPEN mode still gets the boot block, keyed on its tap right after
// start: the open-mode metadata block is IP-keyed and lands only once the guest
// has a lease. Setup then lifts the boot block, and nothing is left after
// teardown and delete.
func TestVMOpenMode_BootBlock_Integration(t *testing.T) {
	if _, err := exec.LookPath("incus"); err != nil {
		t.Skip("incus not found")
	}
	if !container.Available() {
		t.Skip("incus daemon not running")
	}
	if !NftAvailable() {
		t.Skip("nft not available")
	}
	alias := instance.VM().ImageAlias("coi-default")
	if exists, err := container.ImageExists(alias); err != nil || !exists {
		t.Skip("VM image " + alias + " not found")
	}

	const name = "coi-test-vm-open"
	mgr := container.NewManager(name)
	mgr.Instance = instance.VM()
	cleanup := func() {
		_ = RemoveBootBlockRule(name)
		if exists, _ := mgr.Exists(); exists {
			_ = mgr.Delete(true)
		}
	}
	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Delete(true)
	}
	t.Cleanup(cleanup)

	if err := mgr.Launch(alias, false, ""); err != nil {
		t.Fatalf("launch VM: %v", err)
	}
	started := time.Now()
	if !BootBlockRequired(config.NetworkModeOpen, true) {
		t.Fatal("a VM in open mode must get the boot block")
	}
	if err := ApplyBootIsolation(name, config.NetworkModeOpen); err != nil {
		t.Fatalf("ApplyBootIsolation(open): %v", err)
	}
	tap, err := GetContainerVethName(name)
	if err != nil || !strings.HasPrefix(tap, "tap") {
		t.Fatalf("host NIC = %q, %v; want a tap", tap, err)
	}
	chain := netdevChain(bootBlockComment(name))
	t.Logf("open mode: boot block applied %s after launch returned, on %s:\n%s", time.Since(started).Round(time.Millisecond), tap, chain)
	if !strings.Contains(chain, `hook ingress device "`+tap+`"`) {
		t.Fatalf("boot block not on the tap %s:\n%s", tap, chain)
	}
	if !strings.Contains(chain, "drop") {
		t.Errorf("boot block drops nothing:\n%s", chain)
	}

	cfg := config.GetDefaultConfig().Network
	cfg.Mode = config.NetworkModeOpen
	netMgr := NewManager(&cfg, logger.NewDiscard())
	if err := netMgr.SetupForContainer(context.Background(), name); err != nil {
		t.Fatalf("SetupForContainer(open): %v", err)
	}
	if chain := netdevChain(bootBlockComment(name)); chain != "" {
		t.Errorf("boot block still in place after open-mode setup:\n%s", chain)
	}
	if err := netMgr.Teardown(context.Background(), name); err != nil {
		t.Errorf("Teardown: %v", err)
	}
}
