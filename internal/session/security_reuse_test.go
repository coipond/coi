package session

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// fakeDiskDevices is a container whose disk devices live in a map.
type fakeDiskDevices struct {
	container.ContainerManager
	devices map[string]container.DiskDevice
	listErr error
	adds    []string
	removes []string
	names   []string // for the ListDevices fallback
}

func (f *fakeDiskDevices) DiskDevices() (map[string]container.DiskDevice, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := map[string]container.DiskDevice{}
	for k, v := range f.devices {
		out[k] = v
	}
	return out, nil
}

func (f *fakeDiskDevices) ListDevices() ([]string, error) { return f.names, nil }

func (f *fakeDiskDevices) MountDisk(name, source, path string, shift, readonly bool) error {
	f.adds = append(f.adds, name)
	f.devices[name] = container.DiskDevice{Source: source, Path: path, Shift: shift, Readonly: readonly}
	return nil
}

func (f *fakeDiskDevices) RemoveDevice(name string) error {
	f.removes = append(f.removes, name)
	delete(f.devices, name)
	return nil
}

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

// A reused container whose security devices already match is left alone:
// no remove + re-add round trips. A changed device is replaced, a new one is
// added, an unrequested one is removed, and a device whose host source is gone
// is removed up front (#610).
func TestSecurityDeviceReconciler_Converges(t *testing.T) {
	dir := t.TempDir()
	same := filepath.Join(dir, ".git", "hooks")
	changed := filepath.Join(dir, ".vscode")
	dropped := filepath.Join(dir, ".husky")
	gone := filepath.Join(dir, "missing")
	for _, p := range []string{same, changed, dropped} {
		mkdirAll(t, p)
	}

	f := &fakeDiskDevices{devices: map[string]container.DiskDevice{
		"workspace":           {Source: dir, Path: "/workspace"},
		"protect-git-hooks":   {Source: same, Path: "/workspace/.git/hooks", Readonly: true},
		"protect-vscode":      {Source: changed, Path: "/workspace/.vscode", Readonly: true, Shift: true},
		"protect-husky":       {Source: dropped, Path: "/workspace/.husky", Readonly: true},
		"mask-secret-missing": {Source: gone, Path: "/workspace/missing", Readonly: true},
	}}
	r := NewSecurityDeviceReconciler(f, func(string) {})
	if got := sorted(f.removes); len(got) != 1 || got[0] != "mask-secret-missing" {
		t.Fatalf("a device with a missing source must be removed up front, got removes=%v", got)
	}

	must(t, r.MountDisk("protect-git-hooks", same, "/workspace/.git/hooks", false, true)) // identical: kept
	must(t, r.MountDisk("protect-vscode", changed, "/workspace/.vscode", false, true))    // shift differs: replaced
	must(t, r.MountDisk("protect-new", same, "/workspace/new", false, true))              // new: added
	must(t, r.MountDisk("workspace", dir, "/workspace", false, false))                    // not a security device: passes through
	r.Finish()

	if got := sorted(f.adds); len(got) != 3 || got[0] != "protect-new" || got[1] != "protect-vscode" || got[2] != "workspace" {
		t.Errorf("adds = %v, want [protect-new protect-vscode workspace]", got)
	}
	if got := sorted(f.removes); len(got) != 3 || got[0] != "mask-secret-missing" || got[1] != "protect-husky" || got[2] != "protect-vscode" {
		t.Errorf("removes = %v, want [mask-secret-missing protect-husky protect-vscode]", got)
	}
	if d := f.devices["protect-vscode"]; d.Shift {
		t.Error("replaced device must carry the new config")
	}
	if _, ok := f.devices["protect-git-hooks"]; !ok {
		t.Error("identical device must be kept")
	}
}

// reusedIncusLike is a stopped container whose devices Incus checks: a name
// or path already taken is refused.
type reusedIncusLike struct {
	incusLikeManager
	sources map[string]string // device name -> host source
}

func (m *reusedIncusLike) DiskDevices() (map[string]container.DiskDevice, error) {
	disks := map[string]container.DiskDevice{}
	for name, p := range m.paths {
		disks[name] = container.DiskDevice{Source: m.sources[name], Path: p, Readonly: true}
	}
	return disks, nil
}

func (m *reusedIncusLike) MountDisk(name, source, path string, shift, readonly bool) error {
	if err := m.incusLikeManager.MountDisk(name, source, path, shift, readonly); err != nil {
		return err
	}
	m.sources[name] = source
	return nil
}

// A container an older coi set up holds a user path with a dot (".idea") or
// a dash ("a-b") under its plain device name; coi run reuse now names it by
// hash, and the old device must go before the new one is added on the same
// path.
func TestSecurityDeviceReconciler_RenamedDeviceOnSamePath(t *testing.T) {
	cases := []struct{ path, oldName string }{
		{".idea", "protect-idea"},
		{"a-b", "protect-a-b"},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			ws := t.TempDir()
			dir := filepath.Join(ws, tc.path)
			mkdirAll(t, dir)
			containerPath := filepath.Join("/workspace", tc.path)
			m := &reusedIncusLike{
				incusLikeManager: incusLikeManager{paths: map[string]string{tc.oldName: containerPath}},
				sources:          map[string]string{tc.oldName: dir},
			}
			r := NewSecurityDeviceReconciler(m, func(string) {})

			if _, err := SetupSecurityMounts(r, ws, "/workspace", []string{tc.path}, false, nil, NestedGitScan{}, false); err != nil {
				t.Fatalf("SetupSecurityMounts on reuse: %v", err)
			}
			r.Finish()

			want := pathToDeviceName(tc.path)
			if want == tc.oldName || m.paths[want] != containerPath {
				t.Errorf("want hashed %s on %s, devices %v", want, containerPath, m.paths)
			}
			if _, ok := m.paths[tc.oldName]; ok {
				t.Errorf("old %s device kept, devices %v", tc.oldName, m.paths)
			}
		})
	}
}

// The git-identity device's source is a file under ~/.coi. If it is gone, the
// next start aborts on the mount, so it is removed before start like a stale
// security device; while present it is left for the post-start git-identity step
// (never kept, replaced or finished by the reconciler).
func TestSecurityDeviceReconciler_GitIdentity(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "present.gitconfig")
	if err := os.WriteFile(present, []byte("[user]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("missing source is removed before start", func(t *testing.T) {
		f := &fakeDiskDevices{devices: map[string]container.DiskDevice{
			gitReadonlyDeviceName: {Source: filepath.Join(dir, "gone.gitconfig"), Path: "/home/code/.gitconfig", Readonly: true},
		}}
		r := NewSecurityDeviceReconciler(f, func(string) {})
		r.Finish()
		if got := f.removes; len(got) != 1 || got[0] != gitReadonlyDeviceName {
			t.Fatalf("removes = %v, want [%s]", got, gitReadonlyDeviceName)
		}
	})

	t.Run("present source is left alone", func(t *testing.T) {
		f := &fakeDiskDevices{devices: map[string]container.DiskDevice{
			gitReadonlyDeviceName: {Source: present, Path: "/home/code/.gitconfig", Readonly: true},
		}}
		r := NewSecurityDeviceReconciler(f, func(string) {})
		r.Finish()
		if len(f.removes) != 0 {
			t.Fatalf("a git-identity device with its source present must be kept, removes=%v", f.removes)
		}
	})
}

// When the device config can't be read, fall back to the old strip-all and
// re-add everything.
func TestSecurityDeviceReconciler_FallsBackToStrip(t *testing.T) {
	f := &fakeDiskDevices{
		devices: map[string]container.DiskDevice{},
		listErr: errors.New("incus down"),
		names:   []string{"workspace", "protect-a", "mask-b", "gitc-c"},
	}
	r := NewSecurityDeviceReconciler(f, func(string) {})
	if got := sorted(f.removes); len(got) != 3 {
		t.Fatalf("fallback must strip all security devices, got %v", got)
	}
	must(t, r.MountDisk("protect-a", "/src", "/dst", false, true))
	r.Finish()
	if len(f.adds) != 1 {
		t.Errorf("fallback must re-add, got adds=%v", f.adds)
	}
}

func TestParseDiskDevices(t *testing.T) {
	got, err := container.ParseDiskDevices(`architecture: x86_64
config:
  image.os: Ubuntu
devices:
  protect-git-hooks:
    path: /workspace/.git/hooks
    readonly: "true"
    source: /home/u/p/.git/hooks
    type: disk
  workspace:
    path: /workspace
    shift: "true"
    source: /home/u/p
    type: disk
  ssh-agent:
    connect: unix:/tmp/a
    type: proxy
ephemeral: false
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 disk devices, got %v", got)
	}
	if d := got["protect-git-hooks"]; !d.Readonly || d.Shift || d.Source != "/home/u/p/.git/hooks" || d.Path != "/workspace/.git/hooks" {
		t.Errorf("protect device parsed wrong: %+v", d)
	}
	if d := got["workspace"]; !d.Shift || d.Readonly {
		t.Errorf("workspace device parsed wrong: %+v", d)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mkdirAll(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

// A container an older coi set up holds a sibling admin dir's per-file gitc-
// devices and a rw pin on the dir itself; the whole-dir device now takes that
// path, so the old devices must go before it is added.
func TestSecurityDeviceReconciler_SiblingDirReplacesOldFileDevices(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	sib := filepath.Join(common, "worktrees", "sib")
	mkdirAll(t, sib)
	cfgWt := filepath.Join(sib, "config.worktree")
	cd := filepath.Join(sib, "commondir")
	if err := os.WriteFile(cfgWt, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cd, []byte("../..\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldCfg := commonDirDeviceName(filepath.Join("worktrees", "sib", "config.worktree"))
	oldCd := commonDirDeviceName(filepath.Join("worktrees", "sib", "commondir"))
	oldPin := pinDeviceName(sib)
	m := &reusedIncusLike{
		incusLikeManager: incusLikeManager{paths: map[string]string{oldCfg: cfgWt, oldCd: cd, oldPin: sib}},
		sources:          map[string]string{oldCfg: cfgWt, oldCd: cd, oldPin: sib},
	}
	r := NewSecurityDeviceReconciler(m, func(string) {})

	if _, err := SetupCommonDirProtection(r, &GitWorktreeLayout{CommonDir: common}, t.TempDir(), false, false, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	r.Finish()

	newDir := commonDirDeviceName(filepath.Join("worktrees", "sib"))
	if m.paths[newDir] != sib {
		t.Errorf("whole-dir device %s not on %s, devices %v", newDir, sib, m.paths)
	}
	n := 0
	for _, p := range m.paths {
		if p == sib {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want exactly one device on %s, got %v", sib, m.paths)
	}
	for _, old := range []string{oldCfg, oldCd, oldPin} {
		if _, ok := m.paths[old]; ok {
			t.Errorf("old device %s kept, devices %v", old, m.paths)
		}
	}
}

// The reverse move: a container set up with the whole-dir device on an admin
// dir that is now the workspace's own; the per-file devices and the rw pin
// take over, and the old dir device must go before the pin is added there.
func TestSecurityDeviceReconciler_OwnAdminDirReplacesOldDirDevice(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	sib := filepath.Join(common, "worktrees", "sib")
	mkdirAll(t, sib)
	oldDir := commonDirDeviceName(filepath.Join("worktrees", "sib"))
	m := &reusedIncusLike{
		incusLikeManager: incusLikeManager{paths: map[string]string{oldDir: sib}},
		sources:          map[string]string{oldDir: sib},
	}
	r := NewSecurityDeviceReconciler(m, func(string) {})

	if _, err := SetupCommonDirProtection(r, &GitWorktreeLayout{GitDir: sib, CommonDir: common}, t.TempDir(), false, false, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	r.Finish()

	if _, ok := m.paths[oldDir]; ok {
		t.Errorf("old whole-dir device kept, devices %v", m.paths)
	}
	if m.paths[pinDeviceName(sib)] != sib {
		t.Errorf("pin on %s missing, devices %v", sib, m.paths)
	}
	cfg := commonDirDeviceName(filepath.Join("worktrees", "sib", "config.worktree"))
	if m.paths[cfg] != filepath.Join(sib, "config.worktree") {
		t.Errorf("per-file device %s missing, devices %v", cfg, m.paths)
	}
}

// The same migration through the shell's device batch: the removals reach
// Incus before the added device, so the PATCH never meets a taken path.
func TestSecurityDeviceReconciler_SiblingDirThroughBatch(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	sib := filepath.Join(common, "worktrees", "sib")
	mkdirAll(t, sib)
	oldPin := pinDeviceName(sib)
	f := newBatchFake()
	f.devices[oldPin] = container.DiskDevice{Source: sib, Path: sib}
	f.names = append(f.names, oldPin)
	r := &SecurityDeviceReconciler{ContainerManager: f, existing: map[string]container.DiskDevice{
		oldPin: f.devices[oldPin],
	}, wanted: map[string]bool{}, logger: func(string) {}}
	b := newDeviceBatch(f, func(string) {})
	r.ContainerManager = b

	if _, err := SetupCommonDirProtection(r, &GitWorktreeLayout{CommonDir: common}, t.TempDir(), false, false, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	r.Finish()
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}

	if _, ok := f.devices[oldPin]; ok {
		t.Errorf("old pin device kept, devices %v", f.devices)
	}
	newDir := commonDirDeviceName(filepath.Join("worktrees", "sib"))
	if d := f.devices[newDir]; d.Path != sib || !d.Readonly {
		t.Errorf("whole-dir device %s = %+v, want read-only on %s", newDir, d, sib)
	}
}
