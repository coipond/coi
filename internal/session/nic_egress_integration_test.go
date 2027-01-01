//go:build integration

package session

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// The `coi shell` / `coi run` path (session.Setup) applies the configured
// [limits.network] egress before first boot on a real Incus host, and a later
// attach to the running container with a different configured cap is refused
// without changing it.
func TestSetup_AppliesAndGuardsEgressCap_Integration(t *testing.T) {
	skipUnlessContextFileTestable(t)
	setupAppliesAndGuardsEgressCap(t, "coi-default")
}

func setupAppliesAndGuardsEgressCap(t *testing.T, image string) {
	t.Helper()

	limitsCfg := func(rate string) *config.LimitsConfig {
		l := &config.LimitsConfig{}
		l.Network.Egress = rate
		return l
	}
	opts := SetupOptions{
		WorkspacePath: t.TempDir(),
		Image:         image,
		Slot:          1,
		Persistent:    true,
		LimitsConfig:  limitsCfg("10Mbit"),
		Logger:        func(msg string) { t.Logf("[setup] %s", msg) },
	}
	// The instance name is a function of the workspace and slot, so the
	// cleanup is registered before Setup: a Setup that fails after creating
	// the instance must not leak it.
	name := ContainerName(opts.WorkspacePath, opts.SessionName, opts.Slot)
	t.Cleanup(func() { _ = container.IncusExecQuiet("delete", "--force", name) })
	result, err := Setup(context.Background(), opts)
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	if result.ContainerName != name {
		t.Fatalf("Setup created %s, the cleanup watches %s", result.ContainerName, name)
	}

	if got, err := container.NICEgressLimit(name); err != nil || got != "10Mbit" {
		t.Fatalf("eth0 limits.egress = %q (%v), want 10Mbit", got, err)
	}
	host, err := container.IncusOutput("config", "get", name, "volatile.eth0.host_name")
	if err != nil || strings.TrimSpace(host) == "" {
		t.Fatalf("no host NIC for %s: %v", name, err)
	}
	out, err := exec.Command("tc", "filter", "show", "dev", strings.TrimSpace(host), "ingress").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "police") || !strings.Contains(string(out), "rate 10Mbit") {
		t.Fatalf("no police rate 10Mbit on %s (%v):\n%s", host, err, out)
	}

	// Attaching to the running container with a different cap is refused,
	// and the live cap is left alone.
	opts.LimitsConfig = limitsCfg("20Mbit")
	if _, err := Setup(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
		t.Fatalf("attach with a different cap: err = %v, want a limits.network.egress refusal", err)
	}
	if got, _ := container.NICEgressLimit(name); got != "10Mbit" {
		t.Errorf("the refused attach changed the live cap to %q", got)
	}
}
