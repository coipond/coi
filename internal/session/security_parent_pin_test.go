package session

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

func pinPaths(mounts []mountedDevice) []string {
	var out []string
	for _, m := range mounts {
		if strings.HasPrefix(m.name, pinDevicePrefix) {
			out = append(out, m.path)
		}
	}
	slices.Sort(out)
	return out
}

// Every parent dir of a default protected path is pinned read-write, once, so
// it cannot be renamed aside; top-level protected dirs need no pin.
func TestSetupSecurityMounts_PinsParentDirs(t *testing.T) {
	tmp := t.TempDir()
	mkGitDir(t, tmp, ".git")
	defaults := []string{".git/hooks", ".git/config", ".git/info/attributes", ".husky", ".vscode", ".claude/settings.json", ".claude/settings.local.json", ".codex/config.toml"}

	rec := &recordingDevices{}
	if _, err := SetupSecurityMounts(rec, tmp, "/workspace", defaults, true, nil, NestedGitScan{}, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := []string{"/workspace/.claude", "/workspace/.codex", "/workspace/.git", "/workspace/.git/info"}
	if got := pinPaths(rec.mounts); !slices.Equal(got, want) {
		t.Errorf("pins = %v, want %v", got, want)
	}
	for _, m := range rec.mounts {
		if !strings.HasPrefix(m.name, pinDevicePrefix) {
			continue
		}
		if m.readonly || !m.shift {
			t.Errorf("pin %s: want read-write with shift, got readonly=%v shift=%v", m.path, m.readonly, m.shift)
		}
		if m.source != filepath.Join(tmp, strings.TrimPrefix(m.path, "/workspace/")) {
			t.Errorf("pin %s: source %s", m.path, m.source)
		}
	}
}

// The pin walk stops at a symlink and skips a parent that is protected itself.
func TestParentPinMounts_SymlinkAndProtectedParent(t *testing.T) {
	tmp := t.TempDir()
	for _, d := range []string{"x/real/y", "d/e"} {
		if err := os.MkdirAll(filepath.Join(tmp, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(tmp, "x", "real"), filepath.Join(tmp, "x", "link")); err != nil {
		t.Fatal(err)
	}

	pins := parentPinMounts(tmp, "/w", []string{"x/link/y/z", "d", "d/e/f"}, nil, false)
	var got []string
	for _, p := range pins {
		got = append(got, p.Path)
	}
	slices.Sort(got)
	if want := []string{"/w/d/e", "/w/x"}; !slices.Equal(got, want) {
		t.Errorf("pins = %v, want %v", got, want)
	}
}

// The git common dir of a worktree checkout gets the same pins, at its host
// path.
func TestSetupCommonDirProtection_PinsParentDirs(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	if err := os.MkdirAll(filepath.Join(common, "worktrees", "wt1"), 0o755); err != nil {
		t.Fatal(err)
	}

	rec := &recordingDevices{}
	layout := &GitWorktreeLayout{GitDir: filepath.Join(common, "worktrees", "wt1"), CommonDir: common}
	if _, err := SetupCommonDirProtection(rec, layout, t.TempDir(), false, false, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := []string{filepath.Join(common, "info"), filepath.Join(common, "worktrees"), filepath.Join(common, "worktrees", "wt1")}
	if got := pinPaths(rec.mounts); !slices.Equal(got, want) {
		t.Errorf("pins = %v, want %v", got, want)
	}
}

// Pin names come from the container path, so equal relative paths under the
// workspace and a common dir do not collide.
func TestPinDeviceName_ByContainerPath(t *testing.T) {
	a, b := pinDeviceName("/workspace/info"), pinDeviceName("/repo/.git/info")
	if a == b || !strings.HasPrefix(a, pinDevicePrefix) || len(a) != len(pinDevicePrefix)+16 {
		t.Errorf("unexpected pin names %q, %q", a, b)
	}
}

// A dir that a secret mask mounts over is not pinned, nor is anything below
// it: Incus refuses two disk devices at one path.
func TestSetupSecurityMounts_NoPinAtOrBelowMask(t *testing.T) {
	tmp := t.TempDir()
	mkGitDir(t, tmp, ".git")
	mkGitDir(t, tmp, "secrets/sub/.git")
	if err := os.MkdirAll(filepath.Join(tmp, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	sec := &config.SecurityConfig{SecretPaths: []string{"secrets/**", ".claude/**"}}

	rec := &recordingDevices{}
	if _, err := SetupSecurityMounts(rec, tmp, "/workspace", []string{".git/hooks", ".claude/settings.json"}, false, sec, NestedGitScan{}, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, p := range pinPaths(rec.mounts) {
		if strings.HasPrefix(p, "/workspace/secrets") || strings.HasPrefix(p, "/workspace/.claude") {
			t.Errorf("pinned %s at or below a mask", p)
		}
	}
	if got := pinPaths(rec.mounts); !slices.Contains(got, "/workspace/.git") {
		t.Errorf("expected /workspace/.git pinned, got %v", got)
	}
}

// takenDevices fails, like Incus, any mount at a path in taken, in a batch
// or alone.
type takenDevices struct {
	batchDevices
	taken map[string]bool
}

func (d *takenDevices) MountDisk(name, source, path string, shift, readonly bool) error {
	if d.taken[path] {
		return errors.New("More than one disk device uses the same path")
	}
	return d.batchDevices.MountDisk(name, source, path, shift, readonly)
}

func (d *takenDevices) MountDisks(mounts []container.DiskMount) error {
	for _, m := range mounts {
		if d.taken[m.Path] {
			return errors.New("More than one disk device uses the same path")
		}
	}
	return d.batchDevices.MountDisks(mounts)
}

// mounted returns the container paths mounted alone or in a batch.
func (d *takenDevices) mounted() []string {
	var out []string
	for _, m := range d.mounts {
		out = append(out, m.path)
	}
	for _, b := range d.batches {
		for _, m := range b {
			out = append(out, m.Path)
		}
	}
	return out
}

// takenManager is takenDevices as the ContainerManager applySessionSecurity
// takes.
type takenManager struct {
	container.ContainerManager
	d *takenDevices
}

func (m takenManager) MountDisk(name, source, path string, shift, readonly bool) error {
	return m.d.MountDisk(name, source, path, shift, readonly)
}

func (m takenManager) MountDisks(mounts []container.DiskMount) error {
	return m.d.MountDisks(mounts)
}

// unbatchedDevices hides the MountDisks batch method of the devices it wraps.
type unbatchedDevices struct {
	container.ContainerDevices
}

// newTakenDevices returns takenDevices failing every path in taken, without
// the MountDisks batch method unless batch is set, and their record.
func newTakenDevices(batch bool, taken ...string) (container.ContainerDevices, *takenDevices) {
	d := &takenDevices{taken: map[string]bool{}}
	for _, p := range taken {
		d.taken[p] = true
	}
	if !batch {
		return unbatchedDevices{d}, d
	}
	return d, d
}

// A pin whose path another device already uses loses only that pin: the
// nested git entries and the other pins are still mounted.
func TestSetupSecurityMounts_PinCollisionKeepsNestedGit(t *testing.T) {
	tmp := t.TempDir()
	mkGitDir(t, tmp, ".git")
	mkGitDir(t, tmp, ".git/modules/lib")
	if err := os.MkdirAll(filepath.Join(tmp, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	dev := &takenDevices{taken: map[string]bool{"/workspace/.claude": true}}

	_, err := SetupSecurityMounts(dev, tmp, "/workspace", []string{".git/hooks", ".claude/settings.json"}, false, nil, NestedGitScan{}, false)
	if err == nil || !strings.Contains(err.Error(), "/workspace/.claude not pinned") {
		t.Fatalf("want a warning for the /workspace/.claude pin, got %v", err)
	}

	if len(dev.batches) == 0 || len(dev.batches[0]) != 5 {
		t.Fatalf("want the 5 nested git entries in one batch, got %v", dev.batches)
	}
	var got []string
	for _, b := range dev.batches[1:] {
		if len(b) != 1 || !strings.HasPrefix(b[0].Name, pinDevicePrefix) {
			t.Fatalf("want one pin per retried batch, got %v", b)
		}
		got = append(got, b[0].Path)
	}
	slices.Sort(got)
	want := []string{"/workspace/.git", "/workspace/.git/modules", "/workspace/.git/modules/lib", "/workspace/.git/modules/lib/info"}
	if !slices.Equal(got, want) {
		t.Errorf("pins = %v, want %v", got, want)
	}
}

// incusLikeManager refuses, like Incus, a device whose name or path is taken.
type incusLikeManager struct {
	container.ContainerManager
	paths    map[string]string // device name -> path
	readonly map[string]bool   // device name -> readonly, recorded when non-nil
}

func (m *incusLikeManager) MountDisk(name, _, path string, _, readonly bool) error {
	if _, ok := m.paths[name]; ok {
		return errors.New("The device already exists")
	}
	for _, p := range m.paths {
		if p == path {
			return errors.New("More than one disk device uses the same path")
		}
	}
	m.paths[name] = path
	if m.readonly != nil {
		m.readonly[name] = readonly
	}
	return nil
}

func (m *incusLikeManager) ListDevices() ([]string, error) {
	var names []string
	for n := range m.paths {
		names = append(names, n)
	}
	return names, nil
}

func (m *incusLikeManager) RemoveDevice(name string) error {
	delete(m.paths, name)
	return nil
}

// On reuse (the reconciler adds devices one by one) a colliding pin is the
// only device lost: the nested git entries and the later pins are added.
func TestSetupSecurityMounts_PinCollisionOnReuse(t *testing.T) {
	tmp := t.TempDir()
	mkGitDir(t, tmp, ".git")
	mkGitDir(t, tmp, ".git/modules/lib")
	for _, d := range []string{".claude", ".codex"} {
		if err := os.MkdirAll(filepath.Join(tmp, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mgr := &incusLikeManager{paths: map[string]string{"user-claude": "/workspace/.claude"}}
	rec := NewSecurityDeviceReconciler(mgr, func(string) {})

	_, err := SetupSecurityMounts(rec, tmp, "/workspace", []string{".git/hooks", ".claude/settings.json", ".codex/config.toml"}, false, nil, NestedGitScan{}, false)
	if err == nil || err.Error() != "parent dir /workspace/.claude not pinned: More than one disk device uses the same path" {
		t.Fatalf("want only the /workspace/.claude pin warning, got %v", err)
	}

	mounted := map[string]bool{}
	for _, p := range mgr.paths {
		mounted[p] = true
	}
	for _, p := range []string{"/workspace/.git", "/workspace/.codex", "/workspace/.git/modules", "/workspace/.git/modules/lib", "/workspace/.git/modules/lib/info", "/workspace/.git/modules/lib/hooks", "/workspace/.git/modules/lib/config"} {
		if !mounted[p] {
			t.Errorf("%s not mounted; devices %v", p, mgr.paths)
		}
	}
}
