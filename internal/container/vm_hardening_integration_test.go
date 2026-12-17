//go:build integration

package container

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/instance"
)

// A VM launched through the coi code path carries the VM hardening keys in its
// expanded config and none of the LXC-only keys.
func TestLaunchVM_ExpandedConfigIsHardened(t *testing.T) {
	if _, err := exec.LookPath("incus"); err != nil {
		t.Skip("incus not found")
	}
	if !Available() {
		t.Skip("incus daemon not running")
	}
	alias := instance.VM().ImageAlias("coi-default")
	if exists, err := ImageExists(alias); err != nil || !exists {
		t.Skip("VM image " + alias + " not found (run 'coi build' with [container] backend = \"vm\")")
	}

	mgr := NewManager("coi-test-vm-hardening")
	mgr.Instance = instance.VM()
	t.Cleanup(func() { _ = mgr.Delete(true) })
	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Delete(true)
	}
	if err := launchContainer(instance.VM(), alias, mgr.ContainerName, "", false, nil, DefaultHardeningPolicy(), initOptions{}); err != nil {
		t.Fatalf("launch: %v", err)
	}
	out, err := IncusOutput("config", "show", mgr.ContainerName, "--expanded")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("expanded config:\n%s", out)
	for _, want := range []string{`security.nesting: "false"`, `security.guestapi: "false"`, `security.agent.metrics: "false"`} {
		if !strings.Contains(out, want) {
			t.Errorf("expanded config lacks %s", want)
		}
	}
	for _, banned := range []string{"security.privileged", "security.idmap", "security.syscalls", "linux.sysctl", "raw.lxc", "raw.seccomp"} {
		if strings.Contains(out, banned) {
			t.Errorf("container-only key %s in a VM's config", banned)
		}
	}
}
