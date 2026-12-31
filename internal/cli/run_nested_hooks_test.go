package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
)

// mountRecorder records the disk mounts coi run makes, single and batched.
type mountRecorder struct {
	container.ContainerManager
	paths   []string
	devices []container.DiskMount
}

func (m *mountRecorder) MountDisk(name, source, path string, shift, readonly bool) error {
	m.paths = append(m.paths, path)
	m.devices = append(m.devices, container.DiskMount{Name: name, Source: source, Path: path, Shift: shift, Readonly: readonly})
	return nil
}

func (m *mountRecorder) MountDisks(mounts []container.DiskMount) error {
	for _, d := range mounts {
		m.paths = append(m.paths, d.Path)
		m.devices = append(m.devices, d)
	}
	return nil
}

// failingMountRecorder is a mountRecorder that refuses mounts at fail.
type failingMountRecorder struct {
	mountRecorder
	fail string
}

func (m *failingMountRecorder) MountDisk(name, source, path string, shift, readonly bool) error {
	if path == m.fail {
		return errors.New("Failed to add device")
	}
	return m.mountRecorder.MountDisk(name, source, path, shift, readonly)
}

func (m *failingMountRecorder) MountDisks(mounts []container.DiskMount) error {
	for _, d := range mounts {
		if d.Path == m.fail {
			return errors.New("Failed to add device")
		}
	}
	return m.mountRecorder.MountDisks(mounts)
}

// coi run aborts when a protected path cannot be mounted read-only, after
// trying the later paths.
func TestApplySecurityMounts_MountFailureAborts(t *testing.T) {
	ws := t.TempDir()
	for _, d := range []string{filepath.Join(ws, ".git", "hooks"), filepath.Join(ws, ".vscode")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.GetDefaultConfig()
	off := false
	cfg.Security.HostImmutable = &off
	cfg.Security.ProtectedPaths = []string{".git/hooks", ".vscode"}
	mgr := &failingMountRecorder{fail: "/workspace/.git/hooks"}

	err := (&App{cfg: cfg}).applySecurityMounts(mgr, ws, "/workspace", "c1", false, nil, session.NestedGitScan{})
	if !errors.Is(err, session.ErrProtectFailed) || !strings.Contains(err.Error(), ".git/hooks") {
		t.Fatalf("want ErrProtectFailed naming .git/hooks, got %v", err)
	}
	if !slices.Contains(mgr.paths, "/workspace/.vscode") {
		t.Errorf(".vscode skipped after the .git/hooks failure, mounted %v", mgr.paths)
	}
}

// coi run leaves a protected path a secret mask covers to the mask: the
// hardened profile masks .npmrc, and Incus refuses two devices on one path.
func TestApplySecurityMounts_SecretMaskCoversProtectedPath(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, ".npmrc"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.GetDefaultConfig()
	off := false
	cfg.Security.HostImmutable = &off
	cfg.Security.SecretPaths = config.HardenedProfileSecretPaths
	mgr := &mountRecorder{}

	if err := (&App{cfg: cfg}).applySecurityMounts(mgr, ws, "/workspace", "c1", false, nil, session.NestedGitScan{}); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, p := range mgr.paths {
		if p == "/workspace/.npmrc" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want one device on /workspace/.npmrc (the mask), got %d in %v", n, mgr.paths)
	}
}

// coi run aborts when a worktree's common-dir sink cannot be mounted.
func TestApplySecurityMounts_CommonDirMountFailureAborts(t *testing.T) {
	common := t.TempDir()
	if err := os.MkdirAll(filepath.Join(common, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := config.GetDefaultConfig()
	off := false
	cfg.Security.HostImmutable = &off
	bad := filepath.Join(common, "hooks")
	mgr := &failingMountRecorder{fail: bad}

	err := (&App{cfg: cfg}).applySecurityMounts(mgr, t.TempDir(), "/workspace", "c1", false, &session.GitWorktreeLayout{CommonDir: common}, session.NestedGitScan{})
	if !errors.Is(err, session.ErrProtectFailed) || !strings.Contains(err.Error(), bad) {
		t.Fatalf("want ErrProtectFailed naming %s, got %v", bad, err)
	}
}

// [git] writable_hooks reaches the nested git expansion: a submodule's hooks
// dir is mounted read-only only when hooks are not writable.
func TestApplySecurityMounts_WritableHooksLeavesNestedHooks(t *testing.T) {
	ws := t.TempDir()
	lib := filepath.Join(ws, ".git", "modules", "lib")
	for _, d := range []string{filepath.Join(ws, ".git", "hooks"), filepath.Join(lib, "hooks"), filepath.Join(lib, "info")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(lib, "HEAD"), filepath.Join(lib, "config")} {
		if err := os.WriteFile(f, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	nestedHooks := filepath.Join("/workspace", ".git", "modules", "lib", "hooks")
	nestedConfig := filepath.Join("/workspace", ".git", "modules", "lib", "config")

	for _, writable := range []bool{true, false} {
		cfg := config.GetDefaultConfig()
		cfg.Git.WritableHooks = &writable
		off := false
		cfg.Security.HostImmutable = &off
		mgr := &mountRecorder{}
		if err := (&App{cfg: cfg}).applySecurityMounts(mgr, ws, "/workspace", "c1", false, nil, session.NestedGitScan{}); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(mgr.paths, "\n")
		if strings.Contains(got, nestedHooks) == writable {
			t.Errorf("writable_hooks=%v: nested hooks mounted=%v, mounts:\n%s", writable, !writable, got)
		}
		if !strings.Contains(got, nestedConfig) {
			t.Errorf("writable_hooks=%v: nested config must stay protected, mounts:\n%s", writable, got)
		}
	}
}

// coi run warns about a protected commondir that names another dir, and not
// about the placeholder it creates for an absent one.
func TestApplySecurityMounts_UnexpectedCommonDir(t *testing.T) {
	for _, planted := range []bool{false, true} {
		ws := t.TempDir()
		if err := os.MkdirAll(filepath.Join(ws, ".git", "hooks"), 0o755); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(ws, "planted")
		if planted {
			if err := os.Mkdir(target, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ws, ".git", "commondir"), []byte(target+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		cfg := config.GetDefaultConfig()
		off := false
		cfg.Security.HostImmutable = &off
		var runErr error
		stderr := captureOutput(t, &os.Stderr, func() {
			runErr = (&App{cfg: cfg}).applySecurityMounts(&mountRecorder{}, ws, "/workspace", "c1", false, nil, session.NestedGitScan{})
		})
		if runErr != nil {
			t.Fatal(runErr)
		}
		want := "unexpected git commondir, kept as it is; check it: .git/commondir -> " + target
		if strings.Contains(stderr, want) != planted {
			t.Errorf("planted=%v: stderr has warning=%v, want %v:\n%s", planted, !planted, planted, stderr)
		}
	}
}

// coi run mounts a linked worktree checkout's sibling admin dirs read-only as
// whole dirs, through the same applySecurityMounts path, and the host-immutable
// pass never reaches them: the host must still be able to write a real
// sibling's admin dir while the session runs.
func TestApplySecurityMounts_SiblingAdminDirMounted(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	t.Setenv("HOME", t.TempDir())
	t.Cleanup(func() { session.RemoveImmutable("test-sibling", func(string) {}) })
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.email=t@t.dev", "-c", "user.name=t"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	main := filepath.Join(dir, "main")
	git("init", "-q", main)
	git("-C", main, "commit", "-q", "--allow-empty", "-m", "init")
	ws := filepath.Join(dir, "wt")
	git("-C", main, "worktree", "add", "-q", ws, "-b", "br")
	sibWS := filepath.Join(dir, "sib")
	git("-C", main, "worktree", "add", "-q", sibWS, "-b", "sib")
	worktree, err := session.ResolveGitWorktree(ws)
	if err != nil || worktree == nil {
		t.Fatalf("ResolveGitWorktree = %v, %v", worktree, err)
	}
	sib := filepath.Join(worktree.CommonDir, "worktrees", "sib")
	if err := os.MkdirAll(filepath.Join(ws, ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}

	mgr := &mountRecorder{}
	cfg := &config.Config{}
	cfg.Security.ProtectedPaths = []string{".vscode"}
	app := &App{cfg: cfg}
	var runErr error
	stderr := captureOutput(t, &os.Stderr, func() {
		runErr = app.applySecurityMounts(mgr, ws, "/workspace", "test-sibling", false, worktree, session.NestedGitScan{})
	})
	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if !slices.Contains(mgr.paths, sib) {
		t.Errorf("sibling admin dir %s not mounted read-only; got %v", sib, mgr.paths)
	}
	// The rw parent pin of the per-file layout also mounts the dir path: only a
	// single mount there, read-only, is the whole-dir protection.
	var at, ro int
	for _, d := range mgr.devices {
		if d.Path == sib {
			at++
			if d.Readonly {
				ro++
			}
		}
	}
	if at != 1 || ro != 1 {
		t.Errorf("sibling admin dir %s: %d mounts, %d read-only; want one read-only mount", sib, at, ro)
	}
	if !strings.Contains(stderr, "Host-side immutable protection applied: 1") {
		t.Skip("CAP_LINUX_IMMUTABLE not available: the immutable flags were never set")
	}
	git("-C", sibWS, "commit", "-q", "--allow-empty", "-m", "host-commit")
}
