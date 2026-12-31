//go:build integration

package image

import (
	"crypto/rand"
	"encoding/hex"
	"os/exec"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// The build container is capped on a real Incus host: eth0 carries
// limits.egress and the host side of the NIC a tc police at that rate.
func TestBuildContainerEgressCap_Integration(t *testing.T) {
	if !container.Available() {
		t.Skip("incus daemon not running")
	}
	if ok, err := container.ImageExists("coi-default"); err != nil || !ok {
		t.Skip("image coi-default not found")
	}
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	name := "egresstest-build-" + hex.EncodeToString(b)
	t.Cleanup(func() { _ = container.IncusExecQuiet("delete", "--force", name) })

	bld := NewBuilder(BuildOptions{BaseImage: "coi-default", EgressRate: container.EgressCap{Rate: "10Mbit"}, Logger: func(string) {}})
	bld.mgr = container.NewManager(name)
	if err := bld.launchCapped("coi-default"); err != nil {
		t.Fatal(err)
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
}
