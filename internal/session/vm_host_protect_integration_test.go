//go:build integration

package session

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/instance"
)

// dockerChattr runs chattr in a throwaway root container that holds
// CAP_LINUX_IMMUTABLE (the host user running the tests does not), on the same
// host files: the bit lands on the host inodes the VM's virtiofs share exposes.
func dockerChattr(mode, path string) error {
	out, err := exec.Command("docker", "run", "--rm", "--cap-add", "LINUX_IMMUTABLE", "-v", path+":"+path,
		"--entrypoint", "chattr", "coi829-go:latest", mode, "-R", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker chattr %s %s: %w: %s", mode, path, err, out)
	}
	return nil
}

func digestTree(t *testing.T, root string, rels []string) string {
	t.Helper()
	h := sha256.New()
	for _, rel := range rels {
		_ = filepath.Walk(filepath.Join(root, rel), func(p string, info os.FileInfo, err error) error {
			if err != nil {
				fmt.Fprintf(h, "%s:missing\n", p)
				return nil
			}
			if info.IsDir() {
				fmt.Fprintf(h, "dir %s\n", p)
				return nil
			}
			b, _ := os.ReadFile(p)
			fmt.Fprintf(h, "%s:%x\n", p, sha256.Sum256(b))
			return nil
		})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// immutableSetterFor makes the immutable setters work for ws: the real ioctl
// when this process may set the bit, else the same bit via a root container
// holding the capability (undone, with the bit cleared, at the end of the test).
func immutableSetterFor(t *testing.T, ws string) {
	t.Helper()
	probe := filepath.Join(ws, "src", "probe")
	_ = os.WriteFile(probe, nil, 0o644)
	if err := setImmutable(probe); err == nil {
		_ = clearImmutable(probe)
		t.Log("immutable bit: set by coi's own ioctl")
	} else {
		t.Logf("immutable bit: coi's ioctl is refused here (%v); setting it through a root container with CAP_LINUX_IMMUTABLE", err)
		origF, origT := setImmutableFile, setImmutableTree
		setImmutableFile = func(p string) error { return dockerChattr("+i", p) }
		setImmutableTree = func(p string) error { return dockerChattr("+i", p) }
		t.Cleanup(func() { setImmutableFile, setImmutableTree = origF, origT })
	}
	_ = os.Remove(probe)
	t.Cleanup(func() { _ = dockerChattr("-i", ws) })
}

// A VM's protected paths are enforced by the host immutable bit alone: guest
// root (and the code user) can neither write, unlink nor rename an immutable
// protected file, nor create, unlink or rename entries in an immutable protected
// directory (.git/hooks), through virtiofs; the host bytes do not change; and a
// control path outside the list stays writable.
func TestVMHostProtection_ImmutableThroughVirtiofs(t *testing.T) {
	if _, err := exec.LookPath("incus"); err != nil {
		t.Skip("incus not found")
	}
	if !container.Available() {
		t.Skip("incus daemon not running")
	}
	alias := instance.VM().ImageAlias("coi-default")
	if exists, err := container.ImageExists(alias); err != nil || !exists {
		t.Skip("VM image " + alias + " not found")
	}

	ws := t.TempDir()
	for _, d := range []string{".git/hooks", "src"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for f, body := range map[string]string{
		".git/config": "[core]\n", ".git/hooks/pre-commit.sample": "#!/bin/sh\n", ".mcp.json": "{}\n", "src/free.txt": "free\n",
	} {
		if err := os.WriteFile(filepath.Join(ws, f), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	immutableSetterFor(t, ws)

	const name = "coi-test-vm-immutable"
	mgr := container.NewManager(name)
	mgr.Instance = instance.VM()
	t.Cleanup(func() { _ = mgr.Delete(true) })
	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Delete(true)
	}
	sec := config.GetDefaultConfig().Security
	var effective, applied []string
	preStart := func() error {
		if err := mgr.MountDisk("workspace", ws, "/workspace", true, false); err != nil {
			return err
		}
		var err error
		effective, applied, err = VMHostProtection(ws, sec.GetEffectiveProtectedPaths(), &sec, NestedGitScan{}, false, true, name, func(s string) { t.Log(s) })
		return err
	}
	if err := mgr.LaunchWithPreStartPolicy(alias, false, "", preStart, container.DefaultHardeningPolicy()); err != nil {
		t.Fatalf("launch: %v", err)
	}
	t.Logf("effective protected paths %v; bit set on %v", effective, applied)
	if len(applied) < 3 {
		t.Fatalf("bit set on %v, want .git/hooks, .git/config and .mcp.json at least", applied)
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		if _, err := mgr.ExecCommand("true", container.ExecCommandOptions{Capture: true}); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("incus-agent not ready after 3m")
		}
		time.Sleep(2 * time.Second)
	}

	protected := []string{".git", ".mcp.json"}
	before := digestTree(t, ws, protected)
	run := func(uid int, script string) error {
		_, err := mgr.ExecCommand(script, container.ExecCommandOptions{Capture: true, User: &uid})
		return err
	}
	attempts := []struct{ what, script string }{
		{"write a protected file", "echo evil >> /workspace/.git/config"},
		{"truncate a protected file", ": > /workspace/.mcp.json"},
		{"unlink a protected file", "rm -f /workspace/.git/config"},
		{"rename a protected file", "mv /workspace/.mcp.json /workspace/.mcp.json.old"},
		{"create a file in the protected dir .git/hooks", "touch /workspace/.git/hooks/post-checkout"},
		{"unlink an entry of .git/hooks", "rm -f /workspace/.git/hooks/pre-commit.sample"},
		{"rename the protected dir .git/hooks", "mv /workspace/.git/hooks /workspace/.git/hooks.old"},
	}
	for _, uid := range []int{0, container.CodeUID} {
		for _, a := range attempts {
			err := run(uid, a.script)
			t.Logf("uid %-4d %-48s blocked=%v", uid, a.what, err != nil)
			if err == nil {
				t.Errorf("uid %d could %s", uid, a.what)
			}
		}
	}
	if err := run(container.CodeUID, "echo ok >> /workspace/src/free.txt"); err != nil {
		t.Errorf("control: the code user cannot write an unprotected file: %v", err)
	} else {
		t.Log("control: the code user wrote /workspace/src/free.txt")
	}
	if after := digestTree(t, ws, protected); after != before {
		t.Errorf("host bytes of the protected paths changed (sha256 %s -> %s)", before, after)
	} else {
		t.Logf("host sha256 of the protected tree unchanged: %s", before)
	}
}

// Absent built-in protected paths are materialized on the host before the bit
// is set, so the guest (root and the code user) can neither plant nor write
// them: .claude/settings.json, .git/config.worktree and .git/info/attributes do
// not exist before the launch and are empty immutable placeholders after it.
func TestVMHostProtection_AbsentPathsMaterializedAndImmutable(t *testing.T) {
	if _, err := exec.LookPath("incus"); err != nil {
		t.Skip("incus not found")
	}
	if !container.Available() {
		t.Skip("incus daemon not running")
	}
	alias := instance.VM().ImageAlias("coi-default")
	if exists, err := container.ImageExists(alias); err != nil || !exists {
		t.Skip("VM image " + alias + " not found")
	}

	ws := t.TempDir()
	for _, d := range []string{".git/hooks", ".git/info", "src"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ws, "src", "free.txt"), []byte("free\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	absent := []string{".claude/settings.json", ".git/config.worktree", ".git/info/attributes"}
	for _, rel := range absent {
		if _, err := os.Lstat(filepath.Join(ws, rel)); err == nil {
			t.Fatalf("%s exists before the launch", rel)
		}
	}
	immutableSetterFor(t, ws)

	const name = "coi-test-vm-absent"
	mgr := container.NewManager(name)
	mgr.Instance = instance.VM()
	t.Cleanup(func() { _ = mgr.Delete(true) })
	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Delete(true)
	}
	sec := config.GetDefaultConfig().Security
	var applied []string
	preStart := func() error {
		if err := mgr.MountDisk("workspace", ws, "/workspace", true, false); err != nil {
			return err
		}
		var err error
		_, applied, err = VMHostProtection(ws, sec.GetEffectiveProtectedPaths(), &sec, NestedGitScan{}, false, true, name, func(s string) { t.Log(s) })
		return err
	}
	if err := mgr.LaunchWithPreStartPolicy(alias, false, "", preStart, container.DefaultHardeningPolicy()); err != nil {
		t.Fatalf("launch: %v", err)
	}
	for _, rel := range absent {
		fi, err := os.Lstat(filepath.Join(ws, rel))
		if err != nil || fi.Size() != 0 {
			t.Errorf("%s: not materialized as an empty placeholder: %v", rel, err)
		}
		if !slices.Contains(applied, rel) {
			t.Errorf("the bit was not set on %s (applied %v)", rel, applied)
		}
		out, _ := exec.Command("lsattr", "-d", filepath.Join(ws, rel)).CombinedOutput()
		t.Logf("host lsattr: %s", strings.TrimSpace(string(out)))
		if !strings.Contains(strings.Fields(string(out) + " -")[0], "i") {
			t.Errorf("%s is not immutable on the host: %s", rel, out)
		}
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		if _, err := mgr.ExecCommand("true", container.ExecCommandOptions{Capture: true}); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("incus-agent not ready after 3m")
		}
		time.Sleep(2 * time.Second)
	}
	run := func(uid int, script string) error {
		_, err := mgr.ExecCommand(script, container.ExecCommandOptions{Capture: true, User: &uid})
		return err
	}
	for _, uid := range []int{0, container.CodeUID} {
		for _, rel := range absent {
			for _, a := range []struct{ what, script string }{
				{"write", "echo evil >> /workspace/" + rel},
				{"truncate", ": > /workspace/" + rel},
				{"unlink", "rm -f /workspace/" + rel},
				{"rename", "mv /workspace/" + rel + " /workspace/" + rel + ".old"},
			} {
				err := run(uid, a.script)
				t.Logf("uid %-4d %-8s %-24s blocked=%v", uid, a.what, rel, err != nil)
				if err == nil {
					t.Errorf("uid %d could %s %s", uid, a.what, rel)
				}
			}
		}
	}
	if err := run(container.CodeUID, "echo ok >> /workspace/src/free.txt"); err != nil {
		t.Errorf("control: the code user cannot write an unprotected file: %v", err)
	}
	for _, rel := range absent {
		if b, _ := os.ReadFile(filepath.Join(ws, rel)); len(b) != 0 {
			t.Errorf("host %s changed: %q", rel, b)
		}
	}
}
