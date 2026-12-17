//go:build integration

package container

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coipond/coi/internal/instance"
)

// incusExecIn runs argv in the VM as uid and returns the combined output.
func incusExecIn(name string, uid int, argv ...string) (string, error) {
	args := append([]string{"exec", name, "--user", itoa(uid), "--group", itoa(uid), "--"}, argv...)
	out, err := exec.Command("incus", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func itoa(n int) string { return strconv.Itoa(n) }

// A VM's workspace is a virtiofs share mapped by the explicit raw.idmap: the
// code user writes it as the host user, and the guest's root cannot write it.
func TestLaunchVM_WorkspaceVirtiofsWithRawIdmap(t *testing.T) {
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

	ws := t.TempDir()
	mgr := NewManager("coi-test-vm-workspace")
	mgr.Instance = instance.VM()
	t.Cleanup(func() { _ = mgr.Delete(true) })
	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Delete(true)
	}
	// The share is attached before the first start (virtiofs cannot hotplug);
	// shift=true is asked for and must be dropped for a VM.
	preStart := func() error { return mgr.MountDisk("workspace", ws, "/workspace", true, false) }
	if err := launchContainer(instance.VM(), alias, mgr.ContainerName, "", false, preStart, DefaultHardeningPolicy(), initOptions{}); err != nil {
		t.Fatalf("launch: %v", err)
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		if _, err := incusExecIn(mgr.ContainerName, 0, "true"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("incus-agent not ready after 3m")
		}
		time.Sleep(2 * time.Second)
	}

	dev, _ := IncusOutput("config", "device", "show", mgr.ContainerName)
	t.Logf("devices:\n%s", dev)
	if !strings.Contains(dev, "io.bus: virtiofs") {
		t.Errorf("the VM's workspace device is not pinned to virtiofs:\n%s", dev)
	}
	if strings.Contains(dev, "shift") {
		t.Errorf("the VM's workspace device carries shift:\n%s", dev)
	}
	fstype, err := incusExecIn(mgr.ContainerName, 1000, "findmnt", "-no", "FSTYPE", "/workspace")
	t.Logf("findmnt FSTYPE /workspace = %q (%v)", fstype, err)
	if fstype != "virtiofs" {
		t.Errorf("FSTYPE = %q, want virtiofs", fstype)
	}
	if out, err := incusExecIn(mgr.ContainerName, 1000, "sh", "-c", "echo hello > /workspace/from-code && id -u"); err != nil {
		t.Fatalf("code user write: %v: %s", err, out)
	}
	st, err := os.Stat(ws + "/from-code")
	if err != nil {
		t.Fatal(err)
	}
	if uid := int(st.Sys().(*syscall.Stat_t).Uid); uid != os.Getuid() {
		t.Errorf("file owner on the host = %d, want the host user %d", uid, os.Getuid())
	}
	out, err := incusExecIn(mgr.ContainerName, 0, "sh", "-c", "touch /workspace/from-root")
	t.Logf("guest root touch: err=%v out=%q", err, out)
	if err == nil {
		t.Errorf("guest root could write the workspace")
	}
	if _, statErr := os.Stat(ws + "/from-root"); statErr == nil {
		t.Errorf("a root-written file reached the host")
	}
}
