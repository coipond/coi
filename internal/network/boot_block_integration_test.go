//go:build integration

package network

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/instance"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/logger"
)

// skipUnlessBootBlockReady skips the test if Incus, nft, or the coi image are absent.
func skipUnlessBootBlockReady(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("incus"); err != nil {
		t.Skip("incus not found, skipping integration test")
	}
	if !container.Available() {
		t.Skip("incus daemon not running, skipping integration test")
	}
	if !NftInstalled() {
		t.Skip("nft not installed, skipping integration test")
	}
	exists, err := container.ImageExists("coi-default")
	if err != nil || !exists {
		t.Skip("coi image not found, skipping integration test (run 'coi build' first)")
	}
}

// netdevChain returns the `nft list chain netdev coi <chain>` listing, or ""
// when the chain does not exist.
func netdevChain(chain string) string {
	output, err := runNFTCommand("list", "chain", "netdev", "coi", chain)
	if err != nil {
		return ""
	}
	return string(output)
}

// TestApplyBootBlockRule_Integration verifies that ApplyBootBlockRule adds a
// netdev coi chain on the veth's ingress that drops IPv4 and IPv6 and that
// RemoveBootBlockRule removes it cleanly.
func TestApplyBootBlockRule_Integration(t *testing.T) {
	skipUnlessBootBlockReady(t)

	containerName := "coi-boot-block-test"
	mgr := container.NewManager(containerName)
	mgr.Instance = instance.Container()

	t.Cleanup(func() {
		cleanupTestContainer(t, containerName)
	})

	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Stop(true)
		_ = mgr.Delete(true)
	}

	if err := mgr.Launch("coi-default", false, ""); err != nil {
		t.Fatalf("launch container: %v", err)
	}

	// Apply boot block
	if err := ApplyBootBlockRule(containerName); err != nil {
		t.Fatalf("ApplyBootBlockRule: %v", err)
	}

	comment := bootBlockComment(containerName)

	// The chain must exist, hooked on the veth's ingress
	chainStr := netdevChain(comment)
	if chainStr == "" {
		t.Fatalf("boot block chain %q not found in netdev coi", comment)
	}
	veth, _ := GetContainerVethName(containerName)
	if !strings.Contains(chainStr, "hook ingress device \""+veth+"\"") {
		t.Errorf("expected ingress hook on veth %q; chain:\n%s", veth, chainStr)
	}
	if !strings.Contains(chainStr, "meta protocol ip counter") || !strings.Contains(chainStr, "meta protocol ip6 counter") {
		t.Errorf("expected an IPv4 and an IPv6 drop; chain:\n%s", chainStr)
	}

	// Calling Apply again must be idempotent (no duplicate rules)
	if err := ApplyBootBlockRule(containerName); err != nil {
		t.Errorf("second ApplyBootBlockRule: %v", err)
	}
	if got := netdevChain(comment); strings.Count(got, " drop ") != 2 {
		t.Errorf("expected exactly 2 boot block drop rules (IPv4, IPv6):\n%s", got)
	}

	// Remove and verify it is gone
	if err := RemoveBootBlockRule(containerName); err != nil {
		t.Errorf("RemoveBootBlockRule: %v", err)
	}
	if got := netdevChain(comment); got != "" {
		t.Errorf("boot block chain still present after RemoveBootBlockRule:\n%s", got)
	}
}

// TestBootBlockBlocksTraffic_Integration verifies that a container cannot reach
// the gateway while the boot block is in place, and can reach it once lifted.
func TestBootBlockBlocksTraffic_Integration(t *testing.T) {
	skipUnlessBootBlockReady(t)

	containerName := "coi-boot-block-traffic-test"
	mgr := container.NewManager(containerName)
	mgr.Instance = instance.Container()

	t.Cleanup(func() {
		cleanupTestContainer(t, containerName)
	})

	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Stop(true)
		_ = mgr.Delete(true)
	}

	if err := mgr.Launch("coi-default", false, ""); err != nil {
		t.Fatalf("launch container: %v", err)
	}

	// Wait for container to be ready and have an IP
	var gatewayIP string
	for i := 0; i < 30; i++ {
		ip, err := getContainerGatewayIP(containerName)
		if err == nil && ip != "" {
			gatewayIP = ip
			break
		}
		time.Sleep(time.Second)
	}
	if gatewayIP == "" {
		t.Skip("could not determine gateway IP, skipping traffic test")
	}

	// Apply boot block
	if err := ApplyBootBlockRule(containerName); err != nil {
		t.Fatalf("ApplyBootBlockRule: %v", err)
	}

	// Traffic to gateway must be blocked while boot block is in place.
	// We use a single-packet ping with a short timeout to avoid slowing the test.
	_, pingErr := mgr.ExecCommand(
		"ping -c1 -W1 "+gatewayIP,
		container.ExecCommandOptions{Capture: true},
	)
	if pingErr == nil {
		// A nil error means ping exited 0 (ping succeeded) — the drop rule is not
		// taking effect. This is a failure.
		t.Errorf("ping to gateway %s succeeded while boot block was in place; rule not effective", gatewayIP)
	}

	// Lift boot block
	if err := RemoveBootBlockRule(containerName); err != nil {
		t.Fatalf("RemoveBootBlockRule: %v", err)
	}

	// After removal the container must be able to reach the gateway again.
	if _, err := mgr.ExecCommand(
		"ping -c1 -W2 "+gatewayIP,
		container.ExecCommandOptions{Capture: true},
	); err != nil {
		t.Errorf("ping to gateway %s failed after boot block was lifted: %v", gatewayIP, err)
	}
}

// TestBootBlockRemovedBySetupForContainer_Integration verifies the end-to-end
// lifecycle: boot block applied before isolation setup, removed once rules are
// in place, and the container has proper connectivity afterwards.
func TestBootBlockRemovedBySetupForContainer_Integration(t *testing.T) {
	skipUnlessBootBlockReady(t)

	containerName := "coi-boot-block-e2e-test"
	mgr := container.NewManager(containerName)
	mgr.Instance = instance.Container()

	t.Cleanup(func() {
		cleanupTestContainer(t, containerName)
	})

	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Stop(true)
		_ = mgr.Delete(true)
	}

	if err := mgr.Launch("coi-default", false, ""); err != nil {
		t.Fatalf("launch container: %v", err)
	}

	// Simulate what setup.go does: apply boot block right after start
	if err := ApplyBootBlockRule(containerName); err != nil {
		t.Fatalf("ApplyBootBlockRule: %v", err)
	}

	// Boot block must be in chain before SetupForContainer
	if netdevChain(bootBlockComment(containerName)) == "" {
		t.Errorf("boot block not present before SetupForContainer")
	}

	// SetupForContainer in open mode (simplest — just needs the boot block gone)
	netCfg := &config.NetworkConfig{Mode: config.NetworkModeOpen}
	networkMgr := NewManager(netCfg, logger.NewDiscard())
	if err := networkMgr.SetupForContainer(t.Context(), containerName); err != nil {
		t.Fatalf("SetupForContainer: %v", err)
	}

	// Boot block must be gone after SetupForContainer
	if got := netdevChain(bootBlockComment(containerName)); got != "" {
		t.Errorf("boot block still present after SetupForContainer:\n%s", got)
	}

	// Tear down open mode rules
	if err := networkMgr.Teardown(t.Context(), containerName); err != nil { //nolint:contextcheck
		t.Logf("Teardown: %v", err)
	}
}

// TestSetupForContainer_SetupError_KeepsBootBlock_Integration verifies the
// fail-closed invariant: when network isolation setup ERRORS, SetupForContainer
// must NOT lift the boot block, so a failed session stays at zero egress rather
// than being silently opened. The happy-path tests above only prove the block is
// removed on SUCCESS; a refactor that lifted the block before an early-return
// error would open every failed session with those tests still green.
//
// The failure is induced with an allowlist config that does not set
// allowed_domains — setupAllowlist rejects it ("allowlist mode requires
// network.allowed_domains") and returns through the exact `return err // boot block stays`
// path that setupRestricted shares.
func TestSetupForContainer_SetupError_KeepsBootBlock_Integration(t *testing.T) {
	skipUnlessBootBlockReady(t)

	containerName := "coi-boot-block-failclosed-test"
	mgr := container.NewManager(containerName)
	mgr.Instance = instance.Container()

	t.Cleanup(func() {
		cleanupTestContainer(t, containerName)
	})

	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Stop(true)
		_ = mgr.Delete(true)
	}

	if err := mgr.Launch("coi-default", false, ""); err != nil {
		t.Fatalf("launch container: %v", err)
	}

	// Discover the gateway so we can confirm egress stays blocked after the failure.
	var gatewayIP string
	for i := 0; i < 30; i++ {
		if ip, err := getContainerGatewayIP(containerName); err == nil && ip != "" {
			gatewayIP = ip
			break
		}
		time.Sleep(time.Second)
	}

	// Apply the boot block, exactly as session setup does right after container start.
	if err := ApplyBootBlockRule(containerName); err != nil {
		t.Fatalf("ApplyBootBlockRule: %v", err)
	}

	// Induce a setup failure: allowlist mode with allowed_domains unset. setupAllowlist
	// rejects it, and SetupForContainer must return the error WITHOUT lifting the block.
	netCfg := &config.NetworkConfig{
		Mode: config.NetworkModeAllowlist,
	}
	networkMgr := NewManager(netCfg, logger.NewDiscard())
	if err := networkMgr.SetupForContainer(t.Context(), containerName); err == nil {
		t.Fatal("SetupForContainer should have errored on an allowlist config without allowed_domains")
	}

	// INVARIANT: the boot block must still be present after the failed setup.
	if netdevChain(bootBlockComment(containerName)) == "" {
		t.Errorf("boot block was removed after a FAILED setup — the failed session was silently opened")
	}

	// ...and it must still be effective: the container cannot reach the gateway.
	if gatewayIP != "" {
		if _, err := mgr.ExecCommand(
			"ping -c1 -W1 "+gatewayIP,
			container.ExecCommandOptions{Capture: true},
		); err == nil {
			t.Errorf("container reached gateway %s after a failed setup — network is not fail-closed", gatewayIP)
		}
	}
}
