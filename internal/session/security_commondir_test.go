package session

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// An absent .git/commondir is materialized with a placeholder git accepts as
// "the git dir itself", and is mounted read-only; an existing linked
// worktree's commondir is protected as it is.
func TestSetupSecurityMounts_CommonDir(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	gitCmd(t, dir, "init", "-q", ws)
	gitCmd(t, ws, "commit", "-q", "--allow-empty", "-m", "init")
	wt := filepath.Join(dir, "wt")
	gitCmd(t, ws, "worktree", "add", "-q", wt)
	wtCommonDir := filepath.Join(ws, ".git", "worktrees", "wt", "commondir")
	before, err := os.ReadFile(wtCommonDir)
	if err != nil {
		t.Fatal(err)
	}

	rec := &recordingDevices{}
	effective, err := SetupSecurityMounts(rec, ws, "/workspace", []string{".git/config", ".git/commondir"}, false, nil, NestedGitScan{}, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if data, err := os.ReadFile(filepath.Join(ws, ".git", "commondir")); err != nil || string(data) != commonDirPlaceholder {
		t.Fatalf(".git/commondir = %q, %v; want %q", data, err, commonDirPlaceholder)
	}
	if after, err := os.ReadFile(wtCommonDir); err != nil || string(after) != string(before) {
		t.Errorf("worktree commondir changed: %q -> %q (%v)", before, after, err)
	}
	wtRel := filepath.Join(".git", "worktrees", "wt", "commondir")
	if !slices.Contains(effective, wtRel) {
		t.Errorf("expected %s in effective paths, got %v", wtRel, effective)
	}
	for _, rel := range []string{".git/commondir", wtRel} {
		path := filepath.Join("/workspace", rel)
		if !slices.ContainsFunc(rec.mounts, func(m mountedDevice) bool { return m.path == path && m.readonly }) {
			t.Errorf("expected a read-only mount at %s, got %v", path, rec.mounts)
		}
	}

	gitDir, err := filepath.EvalSymlinks(filepath.Join(ws, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	if got := gitCmd(t, ws, "rev-parse", "--path-format=absolute", "--git-common-dir"); got != gitDir {
		t.Errorf("git common dir with the placeholder = %q, want %q", got, gitDir)
	}
	gitCmd(t, ws, "status")
	gitCmd(t, ws, "worktree", "add", "-q", filepath.Join(dir, "wt2"))
	gitCmd(t, ws, "worktree", "remove", filepath.Join(dir, "wt2"))
	if got := gitCmd(t, wt, "rev-parse", "--path-format=absolute", "--git-common-dir"); got != gitDir {
		t.Errorf("worktree common dir = %q, want %q", got, gitDir)
	}
	gitCmd(t, wt, "commit", "-q", "--allow-empty", "-m", "wt")
}

// The common dir of a worktree checkout gets a commondir placeholder; a
// linked worktree's commondir is protected only when it exists, since a
// placeholder would point that worktree at its own admin dir.
func TestSetupCommonDirProtection_CommonDir(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	for _, wt := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(common, "worktrees", wt), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(common, "worktrees", "a", "commondir"), []byte("../..\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rec := &recordingDevices{}
	layout := &GitWorktreeLayout{GitDir: filepath.Join(common, "worktrees", "a"), CommonDir: common}
	protected, err := SetupCommonDirProtection(rec, layout, t.TempDir(), false, false, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	aRel := filepath.Join("worktrees", "a", "commondir")
	bRel := filepath.Join("worktrees", "b", "commondir")
	if !slices.Contains(protected, "commondir") || !slices.Contains(protected, aRel) || slices.Contains(protected, bRel) {
		t.Errorf("protected = %v, want commondir and %s, not %s", protected, aRel, bRel)
	}
	if data, err := os.ReadFile(filepath.Join(common, "commondir")); err != nil || string(data) != commonDirPlaceholder {
		t.Errorf("commondir = %q, %v; want %q", data, err, commonDirPlaceholder)
	}
	if data, err := os.ReadFile(filepath.Join(common, aRel)); err != nil || string(data) != "../..\n" {
		t.Errorf("%s = %q, %v; want it unchanged", aRel, data, err)
	}
	if _, err := os.Lstat(filepath.Join(common, bRel)); !os.IsNotExist(err) {
		t.Errorf("%s must not be created: %v", bRel, err)
	}
	for _, rel := range []string{"commondir", aRel, filepath.Join("worktrees", "b")} {
		path := filepath.Join(common, rel)
		if !slices.ContainsFunc(rec.mounts, func(m mountedDevice) bool { return m.path == path && m.readonly }) {
			t.Errorf("expected a read-only mount at %s, got %v", path, rec.mounts)
		}
	}
}

// The Incus call count must not grow with the number of linked worktrees:
// their entries go in one MountDisks batch, in a normal repo and in the
// common dir of a worktree checkout.
func TestCommonDir_WorktreeEntriesInOneBatch(t *testing.T) {
	for _, n := range []int{1, 10, 100} {
		ws := t.TempDir()
		mkGitDir(t, ws, ".git")
		for i := range n {
			wt := filepath.Join(ws, ".git", "worktrees", "w"+strconv.Itoa(i))
			if err := os.MkdirAll(wt, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(wt, "commondir"), []byte("../..\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		dev := &batchDevices{}
		if _, err := SetupSecurityMounts(dev, ws, "/workspace", []string{".git/hooks", ".git/config", ".git/commondir"}, false, nil, NestedGitScan{}, false); err != nil {
			t.Fatal(err)
		}
		if len(dev.mounts) != 2 || len(dev.batches) != 1 {
			t.Errorf("workspace n=%d: want 2 single mounts and 1 batch, got %d mounts, %d batches", n, len(dev.mounts), len(dev.batches))
		}

		dev = &batchDevices{}
		layout := &GitWorktreeLayout{CommonDir: filepath.Join(ws, ".git")}
		if _, err := SetupCommonDirProtection(dev, layout, ws, false, false, nil); err != nil {
			t.Fatal(err)
		}
		if len(dev.mounts) != 0 || len(dev.batches) != 1 {
			t.Errorf("common dir n=%d: want 1 batch, got %d mounts, %d batches", n, len(dev.mounts), len(dev.batches))
		}
	}
}

// incusNameDevices applies the Incus device name rule (at most 64 chars of
// [A-Za-z0-9._-]) and keys devices by name, as one PATCH does.
type incusNameDevices struct {
	recordingDevices
	byName map[string]string
}

var incusDeviceName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func (d *incusNameDevices) add(name, path string) error {
	if !incusDeviceName.MatchString(name) {
		return fmt.Errorf("invalid device name %q", name)
	}
	d.byName[name] = path
	return nil
}

func (d *incusNameDevices) MountDisk(name, _, path string, _, _ bool) error {
	return d.add(name, path)
}

func (d *incusNameDevices) MountDisks(mounts []container.DiskMount) error {
	for _, m := range mounts {
		if !incusDeviceName.MatchString(m.Name) {
			return fmt.Errorf("invalid device name %q", m.Name)
		}
	}
	for _, m := range mounts {
		_ = d.add(m.Name, m.Path)
	}
	return nil
}

// Linked worktree names are repo-controlled: a long name, a name with "+"
// and names that differ only in dots must each get a valid, distinct device,
// and must not cost the other entries of the batch.
func TestSetupSecurityMounts_WorktreeNamesGiveValidDistinctDevices(t *testing.T) {
	ws := t.TempDir()
	mkGitDir(t, ws, ".git")
	mkGitDir(t, ws, ".git/modules/lib")
	names := []string{"feature-branch-with-a-very-long-descriptive-name", "a+b", "v1.2", "v12"}
	for _, n := range names {
		wt := filepath.Join(ws, ".git", "worktrees", n)
		if err := os.MkdirAll(wt, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wt, "commondir"), []byte("../..\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	dev := &incusNameDevices{byName: map[string]string{}}
	if _, err := SetupSecurityMounts(dev, ws, "/workspace", []string{".git/config", ".git/commondir"}, false, nil, NestedGitScan{}, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mounted := map[string]bool{}
	for _, p := range dev.byName {
		mounted[p] = true
	}
	want := []string{"/workspace/.git/commondir", "/workspace/.git/modules/lib/config"}
	for _, n := range names {
		want = append(want, filepath.Join("/workspace/.git/worktrees", n, "commondir"))
	}
	for _, w := range want {
		if !mounted[w] {
			t.Errorf("%s not mounted; devices: %v", w, dev.byName)
		}
	}
}

// The linked worktree entries of a submodule git dir and of a nested repo are
// mounted read-only in the batch, and git still works in those worktrees.
func TestSetupSecurityMounts_NestedLinkedWorktrees(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	lib := filepath.Join(dir, "lib")
	ws := filepath.Join(dir, "ws")
	for _, d := range []string{lib, ws} {
		gitCmd(t, dir, "init", "-q", d)
		gitCmd(t, d, "commit", "-q", "--allow-empty", "-m", "init")
	}
	gitCmd(t, ws, "submodule", "add", "-q", lib, "lib")
	nested := filepath.Join(ws, "nested")
	gitCmd(t, ws, "init", "-q", nested)
	gitCmd(t, nested, "commit", "-q", "--allow-empty", "-m", "init")
	subWt := filepath.Join(dir, "sub-wt")
	nestedWt := filepath.Join(dir, "nested-wt")
	gitCmd(t, filepath.Join(ws, "lib"), "worktree", "add", "-q", subWt)
	gitCmd(t, nested, "worktree", "add", "-q", nestedWt)
	for _, d := range []string{filepath.Join(ws, ".git", "modules", "lib"), filepath.Join(nested, ".git")} {
		gitCmd(t, d, "config", "extensions.worktreeConfig", "true")
	}
	gitCmd(t, subWt, "config", "--worktree", "core.bare", "false")
	nestedConfigWt := filepath.Join(nested, ".git", "worktrees", "nested-wt", "config.worktree")
	if _, err := os.Lstat(nestedConfigWt); !os.IsNotExist(err) {
		t.Fatalf("git created %s (%v); the test needs it absent", nestedConfigWt, err)
	}

	var want []string
	for _, gitDir := range []string{".git/modules/lib/worktrees/sub-wt", "nested/.git/worktrees/nested-wt"} {
		want = append(want, filepath.Join(gitDir, "commondir"), filepath.Join(gitDir, "config.worktree"))
	}
	dev := &batchDevices{}
	effective, err := SetupSecurityMounts(dev, ws, "/workspace", []string{".git/config"}, false, nil, NestedGitScan{}, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertContainsAll(t, effective, want)
	if len(dev.batches) != 1 {
		t.Fatalf("want 1 batch, got %d", len(dev.batches))
	}
	for _, rel := range want {
		path := filepath.Join("/workspace", rel)
		if !slices.ContainsFunc(dev.batches[0], func(m container.DiskMount) bool { return m.Path == path && m.Readonly }) {
			t.Errorf("expected a read-only batched mount at %s", path)
		}
	}
	if !isRegularFile(nestedConfigWt) {
		t.Errorf("absent %s not materialized", nestedConfigWt)
	}
	for _, wt := range []string{subWt, nestedWt} {
		gitCmd(t, wt, "status")
		gitCmd(t, wt, "commit", "-q", "--allow-empty", "-m", "wt")
	}
}

// An absent config.worktree of a root linked worktree is created and mounted
// read-only in the batch, with and without extensions.worktreeConfig, and git
// still works in the worktree.
func TestSetupSecurityMounts_RootLinkedWorktreeConfig(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	for _, worktreeConfig := range []bool{false, true} {
		t.Run(fmt.Sprintf("worktreeConfig=%v", worktreeConfig), func(t *testing.T) {
			dir := t.TempDir()
			ws := filepath.Join(dir, "ws")
			gitCmd(t, dir, "init", "-q", ws)
			gitCmd(t, ws, "commit", "-q", "--allow-empty", "-m", "init")
			if worktreeConfig {
				gitCmd(t, ws, "config", "extensions.worktreeConfig", "true")
			}
			wt := filepath.Join(dir, "wt")
			gitCmd(t, ws, "worktree", "add", "-q", wt)
			rel := filepath.Join(".git", "worktrees", "wt", "config.worktree")
			if _, err := os.Lstat(filepath.Join(ws, rel)); !os.IsNotExist(err) {
				t.Fatalf("git created %s (%v); the test needs it absent", rel, err)
			}

			dev := &batchDevices{}
			effective, err := SetupSecurityMounts(dev, ws, "/workspace", []string{".git/config"}, false, nil, NestedGitScan{}, false)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			assertContainsAll(t, effective, []string{rel})
			if len(dev.batches) != 1 {
				t.Fatalf("want 1 batch, got %d", len(dev.batches))
			}
			path := filepath.Join("/workspace", rel)
			if !slices.ContainsFunc(dev.batches[0], func(m container.DiskMount) bool { return m.Path == path && m.Readonly }) {
				t.Errorf("expected a read-only batched mount at %s", path)
			}
			if data, err := os.ReadFile(filepath.Join(ws, rel)); err != nil || len(data) != 0 {
				t.Errorf("%s = %q, %v; want an empty placeholder", rel, data, err)
			}
			gitCmd(t, wt, "status")
			gitCmd(t, wt, "commit", "-q", "--allow-empty", "-m", "wt")
		})
	}
}

// A symlinked worktrees dir of a nested git dir is not followed out of the
// workspace, and nothing is created through it.
func TestExpandNestedGit_SymlinkedWorktreesDir(t *testing.T) {
	ws := t.TempDir()
	outside := t.TempDir()
	mkGitDir(t, ws, ".git")
	mkGitDir(t, ws, "nested/.git")
	if err := os.MkdirAll(filepath.Join(outside, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "x", "commondir"), []byte("../..\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(ws, "nested", ".git", "worktrees")); err != nil {
		t.Fatal(err)
	}

	for _, p := range expandNestedGit(ws, nil, nil, NestedGitScan{}, false, nil) {
		if strings.Contains(filepath.ToSlash(p), "/worktrees/") {
			t.Errorf("entry through a symlinked worktrees dir: %s", p)
		}
	}
	if _, err := os.Lstat(filepath.Join(outside, "x", "config.worktree")); !os.IsNotExist(err) {
		t.Errorf("config.worktree created outside the workspace: %v", err)
	}
}

// A writable_paths opt-out and a symlinked entry are honored for nested
// linked worktrees as for the root ones.
func TestExpandNestedGit_LinkedWorktreeOptOutsAndSymlinks(t *testing.T) {
	ws := t.TempDir()
	mkGitDir(t, ws, ".git")
	mkGitDir(t, ws, ".git/modules/lib")
	wt := filepath.Join(ws, ".git", "modules", "lib", "worktrees", "a")
	if err := os.MkdirAll(wt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wt, "commondir"), []byte("../..\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(ws, "elsewhere"), filepath.Join(wt, "config.worktree")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ws, ".git", "modules", "lib", "worktrees", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	commonDir := filepath.Join(".git", "modules", "lib", "worktrees", "a", "commondir")
	configWt := filepath.Join(".git", "modules", "lib", "worktrees", "a", "config.worktree")
	bCommonDir := filepath.Join(".git", "modules", "lib", "worktrees", "b", "commondir")
	bConfigWt := filepath.Join(".git", "modules", "lib", "worktrees", "b", "config.worktree")

	got := expandNestedGit(ws, nil, nil, NestedGitScan{}, false, nil)
	if !slices.Contains(got, commonDir) || slices.Contains(got, configWt) {
		t.Errorf("got %v, want %s and not the symlinked %s", got, commonDir, configWt)
	}
	if !slices.Contains(got, bConfigWt) || slices.Contains(got, bCommonDir) {
		t.Errorf("got %v, want the materialized %s and not the absent %s", got, bConfigWt, bCommonDir)
	}
	if data, err := os.ReadFile(filepath.Join(ws, bConfigWt)); err != nil || len(data) != 0 {
		t.Errorf("%s = %q, %v; want an empty placeholder", bConfigWt, data, err)
	}
	if _, err := os.Lstat(filepath.Join(ws, bCommonDir)); !os.IsNotExist(err) {
		t.Errorf("%s must not be created: %v", bCommonDir, err)
	}
	sec := &config.SecurityConfig{WritablePaths: []string{commonDir}}
	if got := expandNestedGit(ws, nil, sec, NestedGitScan{}, false, nil); slices.Contains(got, commonDir) {
		t.Errorf("writable_paths opt-out ignored: %v", got)
	}
	again := expandNestedGit(ws, got, nil, NestedGitScan{}, false, nil)
	if len(again) != len(got) {
		t.Errorf("re-expanding must be a no-op, got %v then %v", got, again)
	}
}

// commonDirWarnings runs the coi shell security setup and returns its
// unexpected commondir warnings.
func commonDirWarnings(t *testing.T, ws string, layout *GitWorktreeLayout) []string {
	t.Helper()
	var warnings []string
	opts := SetupOptions{WorkspacePath: ws, Logger: func(msg string) {
		if strings.Contains(msg, "unexpected git commondir") {
			warnings = append(warnings, msg)
		}
	}}
	opts.Security.ProtectedPaths = []string{".git/hooks", ".git/config", ".git/commondir"}
	if _, _, err := applySessionSecurity(&sessionMountRecorder{}, opts, "/workspace", false, layout, false, "c1", NestedGitScan{}); err != nil {
		t.Fatal(err)
	}
	return warnings
}

// commonDirRepo builds a workspace repo with a submodule, a nested repo and a
// linked worktree of each, as git makes them.
func commonDirRepo(t *testing.T) (dir, ws string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir = t.TempDir()
	lib := filepath.Join(dir, "lib")
	ws = filepath.Join(dir, "ws")
	for _, d := range []string{lib, ws} {
		gitCmd(t, dir, "init", "-q", d)
		gitCmd(t, d, "commit", "-q", "--allow-empty", "-m", "init")
	}
	gitCmd(t, ws, "submodule", "add", "-q", lib, "lib")
	nested := filepath.Join(ws, "nested")
	gitCmd(t, ws, "init", "-q", nested)
	gitCmd(t, nested, "commit", "-q", "--allow-empty", "-m", "init")
	gitCmd(t, ws, "worktree", "add", "-q", filepath.Join(dir, "wt"))
	gitCmd(t, filepath.Join(ws, "lib"), "worktree", "add", "-q", filepath.Join(dir, "sub-wt"))
	gitCmd(t, nested, "worktree", "add", "-q", filepath.Join(dir, "nested-wt"))
	return dir, ws
}

// A commondir of the root, a submodule or a nested git dir that names another
// dir is reported with the dir it names; the file is kept as it is.
func TestApplySessionSecurity_UnexpectedCommonDir(t *testing.T) {
	for _, gitDir := range []string{".git", ".git/modules/lib", "nested/.git"} {
		t.Run(gitDir, func(t *testing.T) {
			_, ws := commonDirRepo(t)
			target := filepath.Join(ws, "planted")
			if err := os.Mkdir(target, 0o755); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(ws, gitDir, "commondir")
			planted := target + "\n"
			if err := os.WriteFile(file, []byte(planted), 0o644); err != nil {
				t.Fatal(err)
			}

			warnings := commonDirWarnings(t, ws, nil)
			want := filepath.Join(gitDir, "commondir") + " -> " + target
			if len(warnings) != 1 || !strings.Contains(warnings[0], want) {
				t.Errorf("warnings = %q, want one naming %q", warnings, want)
			}
			if data, err := os.ReadFile(file); err != nil || string(data) != planted {
				t.Errorf("%s = %q, %v; want it kept as %q", file, data, err, planted)
			}
		})
	}
}

// git-made layouts and a commondir naming its own git dir (also through a
// symlink) give no warning:
// coi's placeholder, linked worktrees of the root, a submodule and a nested
// repo, and a workspace that is a linked worktree.
func TestApplySessionSecurity_NoUnexpectedCommonDir(t *testing.T) {
	dir, ws := commonDirRepo(t)
	if w := commonDirWarnings(t, ws, nil); len(w) != 0 {
		t.Errorf("git-made layout: unexpected warnings %q", w)
	}
	if data, err := os.ReadFile(filepath.Join(ws, ".git", "commondir")); err != nil || string(data) != commonDirPlaceholder {
		t.Fatalf(".git/commondir = %q, %v; want the placeholder", data, err)
	}
	if w := commonDirWarnings(t, ws, nil); len(w) != 0 {
		t.Errorf("second launch: unexpected warnings %q", w)
	}

	sub := filepath.Join(ws, ".git", "modules", "lib")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(ws, link); err != nil {
		t.Fatal(err)
	}
	viaLink := filepath.Join(link, ".git", "modules", "lib")
	for _, self := range []string{".", "./\n", "./\r\n", sub + "\n", viaLink + "\n", "\n"} {
		if err := os.WriteFile(filepath.Join(sub, "commondir"), []byte(self), 0o644); err != nil {
			t.Fatal(err)
		}
		if w := commonDirWarnings(t, ws, nil); len(w) != 0 {
			t.Errorf("commondir %q: unexpected warnings %q", self, w)
		}
	}

	wt := filepath.Join(dir, "wt")
	layout, err := ResolveGitWorktree(wt)
	if err != nil || layout == nil {
		t.Fatalf("ResolveGitWorktree = %v, %v", layout, err)
	}
	if w := commonDirWarnings(t, wt, layout); len(w) != 0 {
		t.Errorf("linked worktree workspace: unexpected warnings %q", w)
	}
}

// The common dir of a worktree checkout is checked too.
func TestApplySessionSecurity_UnexpectedCommonDirInCommonDir(t *testing.T) {
	dir, ws := commonDirRepo(t)
	wt := filepath.Join(dir, "wt")
	layout, err := ResolveGitWorktree(wt)
	if err != nil || layout == nil {
		t.Fatalf("ResolveGitWorktree = %v, %v", layout, err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".git", "commondir"), []byte("../nested/.git\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	warnings := commonDirWarnings(t, wt, layout)
	want := filepath.Join(layout.CommonDir, "commondir") + " -> " + filepath.Join(layout.CommonDir, "..", "nested", ".git")
	if len(warnings) != 1 || !strings.Contains(warnings[0], filepath.Clean(want)) {
		t.Errorf("warnings = %q, want one naming %q", warnings, filepath.Clean(want))
	}
}

// A commondir of a submodule git dir in the common dir of a worktree
// checkout is checked too, nested ones and those of a linked worktree
// included.
func TestApplySessionSecurity_UnexpectedCommonDirInCommonDirSubmodule(t *testing.T) {
	for _, gitDir := range []string{"modules/lib", "modules/lib/modules/b", "worktrees/wt/modules/c"} {
		t.Run(gitDir, func(t *testing.T) {
			dir, ws := commonDirRepo(t)
			wt := filepath.Join(dir, "wt")
			layout, err := ResolveGitWorktree(wt)
			if err != nil || layout == nil {
				t.Fatalf("ResolveGitWorktree = %v, %v", layout, err)
			}
			if gitDir != "modules/lib" {
				mkGitDir(t, layout.CommonDir, gitDir)
			}
			target := filepath.Join(ws, "planted")
			if err := os.Mkdir(target, 0o755); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(layout.CommonDir, gitDir, "commondir")
			planted := target + "\n"
			if err := os.WriteFile(file, []byte(planted), 0o644); err != nil {
				t.Fatal(err)
			}

			warnings := commonDirWarnings(t, wt, layout)
			want := file + " -> " + target
			if len(warnings) != 1 || !strings.Contains(warnings[0], want) {
				t.Errorf("warnings = %q, want one naming %q", warnings, want)
			}
			if data, err := os.ReadFile(file); err != nil || string(data) != planted {
				t.Errorf("%s = %q, %v; want it kept as %q", file, data, err, planted)
			}
		})
	}
}

// A commondir that reaches another dir through a symlink and ".." warns with
// the dir git uses: git resolves the symlink before "..".
func TestApplySessionSecurity_UnexpectedCommonDirThroughSymlink(t *testing.T) {
	_, ws := commonDirRepo(t)
	realGit := filepath.Join(ws, "d", "real.git")
	gitCmd(t, ws, "init", "-q", "--bare", realGit)
	if err := os.Mkdir(filepath.Join(realGit, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "d", "real.git", "x"), filepath.Join(ws, ".git", "lnk")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".git", "commondir"), []byte("lnk/..\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(realGit)
	if err != nil {
		t.Fatal(err)
	}
	if got := gitCmd(t, ws, "rev-parse", "--path-format=absolute", "--git-common-dir"); got != want {
		t.Fatalf("git common dir = %q, want %q", got, want)
	}

	warnings := commonDirWarnings(t, ws, nil)
	if len(warnings) != 1 || !strings.Contains(warnings[0], ".git/commondir -> "+want) {
		t.Errorf("warnings = %q, want one naming %q", warnings, want)
	}
}

// A commondir that names a dir that does not exist yet warns with the path as
// written: git uses it once the dir is created.
func TestApplySessionSecurity_UnexpectedCommonDirMissingTarget(t *testing.T) {
	_, ws := commonDirRepo(t)
	if err := os.WriteFile(filepath.Join(ws, ".git", "commondir"), []byte("../planted-later\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	warnings := commonDirWarnings(t, ws, nil)
	want := ".git/commondir -> " + filepath.Join(ws, ".git") + "/../planted-later"
	if len(warnings) != 1 || !strings.Contains(warnings[0], want) {
		t.Errorf("warnings = %q, want one naming %q", warnings, want)
	}
}

// A linked worktree config.worktree placeholder is not created through a
// symlinked .git.
func TestExpandGitWorktreeProtectedPaths_SymlinkedGitDir(t *testing.T) {
	ws := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "worktrees", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(ws, ".git")); err != nil {
		t.Fatal(err)
	}

	if got := ExpandGitWorktreeProtectedPaths(ws, nil, nil); len(got) != 0 {
		t.Errorf("entries through a symlinked .git: %v", got)
	}
	if _, err := os.Lstat(filepath.Join(outside, "worktrees", "x", "config.worktree")); !os.IsNotExist(err) {
		t.Errorf("config.worktree created outside the workspace: %v", err)
	}
}

// The submodule git dirs of a worktree checkout's common dir (modules/**,
// nested modules included) get the entries the workspace's own .git/modules
// git dirs get, in the one batch.
func TestSetupCommonDirProtection_SubmoduleGitDirs(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	mkGitDir(t, common, "modules/sub")
	mkGitDir(t, common, "modules/a")
	mkGitDir(t, common, "modules/a/modules/b")
	wt := filepath.Join(common, "modules", "sub", "worktrees", "w")
	if err := os.MkdirAll(wt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wt, "commondir"), []byte("../..\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dev := &batchDevices{}
	protected, err := SetupCommonDirProtection(dev, &GitWorktreeLayout{CommonDir: common}, t.TempDir(), false, false, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var want []string
	for _, gitDir := range []string{"modules/sub", "modules/a", "modules/a/modules/b"} {
		for _, entry := range nestedGitDirEntries {
			want = append(want, filepath.Join(gitDir, entry))
		}
	}
	want = append(want, "modules/sub/worktrees/w/config.worktree", "modules/sub/worktrees/w/commondir")
	for _, rel := range want {
		if !slices.Contains(protected, rel) {
			t.Errorf("%s not protected; got %v", rel, protected)
		}
		path := filepath.Join(common, rel)
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("%s not materialized: %v", rel, err)
		}
	}
	if len(dev.mounts) != 0 || len(dev.batches) != 1 {
		t.Fatalf("want 1 batch, got %d mounts, %d batches", len(dev.mounts), len(dev.batches))
	}
	for _, rel := range want {
		path := filepath.Join(common, rel)
		if !slices.ContainsFunc(dev.batches[0], func(m container.DiskMount) bool { return m.Path == path && m.Readonly }) {
			t.Errorf("expected a read-only mount at %s", path)
		}
	}
	if data, err := os.ReadFile(filepath.Join(common, "modules", "sub", "commondir")); err != nil || string(data) != commonDirPlaceholder {
		t.Errorf("modules/sub/commondir = %q, %v; want %q", data, err, commonDirPlaceholder)
	}
}

// writable_hooks, writable_paths and disable_protection apply to the
// submodule git dirs of a common dir; a symlinked modules dir or submodule
// git dir is skipped and nothing is created through it.
func TestSetupCommonDirProtection_SubmoduleGitDirOptOutsAndSymlinks(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	mkGitDir(t, common, "modules/sub")
	outside := t.TempDir()
	mkGitDir(t, outside, "linked")
	if err := os.Symlink(filepath.Join(outside, "linked"), filepath.Join(common, "modules", "linked")); err != nil {
		t.Fatal(err)
	}
	mkGitDir(t, outside, "mods/x")
	mkGitDir(t, common, "modules/sub2")
	if err := os.Symlink(filepath.Join(outside, "mods"), filepath.Join(common, "modules", "sub2", "modules")); err != nil {
		t.Fatal(err)
	}

	sec := &config.SecurityConfig{WritablePaths: []string{"modules/sub/config"}}
	protected, err := SetupCommonDirProtection(&batchDevices{}, &GitWorktreeLayout{CommonDir: common}, t.TempDir(), false, true, sec)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, rel := range []string{"modules/sub/hooks", "modules/sub/config"} {
		if slices.Contains(protected, rel) {
			t.Errorf("%s must stay writable; got %v", rel, protected)
		}
	}
	if !slices.Contains(protected, "modules/sub/info/attributes") {
		t.Errorf("modules/sub/info/attributes not protected; got %v", protected)
	}
	for _, p := range protected {
		if strings.HasPrefix(p, "modules/linked/") || strings.HasPrefix(p, "modules/sub2/modules/") {
			t.Errorf("%s is below a symlink; got %v", p, protected)
		}
	}
	for _, rel := range []string{"linked/config.worktree", "linked/commondir", "mods/x/config.worktree", "mods/x/commondir"} {
		if _, err := os.Lstat(filepath.Join(outside, rel)); !os.IsNotExist(err) {
			t.Errorf("%s created through a symlink: %v", rel, err)
		}
	}

	disabled := &config.SecurityConfig{DisableProtection: true}
	if got, err := SetupCommonDirProtection(&batchDevices{}, &GitWorktreeLayout{CommonDir: common}, t.TempDir(), false, false, disabled); err != nil || len(got) != 0 {
		t.Errorf("disable_protection: got %v, %v; want nothing", got, err)
	}
}

// The submodule git dirs git creates for a linked worktree
// (<common>/worktrees/<wt>/modules/**) get the entries the common dir's own
// modules/** git dirs get, in the one batch.
func TestSetupCommonDirProtection_WorktreeSubmoduleGitDirs(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	gitCmd(t, dir, "init", "-q", sub)
	gitCmd(t, sub, "commit", "-q", "--allow-empty", "-m", "init")
	main := filepath.Join(dir, "main")
	gitCmd(t, dir, "init", "-q", main)
	gitCmd(t, main, "submodule", "add", "-q", sub, "a")
	gitCmd(t, main, "commit", "-q", "-m", "add a")
	wt := filepath.Join(dir, "wt")
	gitCmd(t, main, "worktree", "add", "-q", wt)
	gitCmd(t, wt, "submodule", "update", "-q", "--init")
	common, err := filepath.EvalSymlinks(filepath.Join(main, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	gitDir := filepath.Join("worktrees", "wt", "modules", "a")
	if !isRealDir(filepath.Join(common, gitDir)) {
		t.Skipf("git did not create %s", gitDir)
	}
	layout, err := ResolveGitWorktree(wt)
	if err != nil || layout == nil {
		t.Fatalf("ResolveGitWorktree = %v, %v", layout, err)
	}

	dev := &batchDevices{}
	protected, err := SetupCommonDirProtection(dev, layout, wt, false, false, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(dev.mounts) != 0 || len(dev.batches) != 1 {
		t.Fatalf("want 1 batch, got %d mounts, %d batches", len(dev.mounts), len(dev.batches))
	}
	for _, rel := range gitDirEntries(gitDir) {
		if !slices.Contains(protected, rel) {
			t.Errorf("%s not protected; got %v", rel, protected)
		}
		path := filepath.Join(common, rel)
		if !slices.ContainsFunc(dev.batches[0], func(m container.DiskMount) bool { return m.Path == path && m.Readonly }) {
			t.Errorf("expected a read-only mount at %s", path)
		}
	}
}

// The own worktree's submodule git dirs are covered per file, nested modules
// included; a sibling worktree's admin dir is mounted read-only as a whole
// dir instead, its submodule git dirs included. writable_hooks and
// writable_paths apply to the per-file entries, and a symlinked worktree
// modules dir is skipped with nothing created through it.
func TestSetupCommonDirProtection_WorktreeSubmoduleNestedAndSymlinks(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	mkGitDir(t, common, "worktrees/wt/modules/a")
	mkGitDir(t, common, "worktrees/wt/modules/a/modules/b")
	mkGitDir(t, common, "worktrees/other/modules/c")
	mkGitDir(t, common, "modules/s")
	mkGitDir(t, common, "modules/s/worktrees/w/modules/d")
	outside := t.TempDir()
	mkGitDir(t, outside, "mods/x")
	if err := os.MkdirAll(filepath.Join(common, "worktrees", "linked"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "mods"), filepath.Join(common, "worktrees", "linked", "modules")); err != nil {
		t.Fatal(err)
	}
	layout := &GitWorktreeLayout{GitDir: filepath.Join(common, "worktrees", "wt"), CommonDir: common}

	protected, err := SetupCommonDirProtection(&batchDevices{}, layout, t.TempDir(), false, false, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, gitDir := range []string{"worktrees/wt/modules/a", "worktrees/wt/modules/a/modules/b", "modules/s/worktrees/w/modules/d"} {
		for _, rel := range gitDirEntries(gitDir) {
			if !slices.Contains(protected, rel) {
				t.Errorf("%s not protected; got %v", rel, protected)
			}
		}
	}
	for _, rel := range []string{"worktrees/other", "worktrees/linked"} {
		if !slices.Contains(protected, rel) {
			t.Errorf("sibling admin dir %s not protected as a whole dir; got %v", rel, protected)
		}
	}
	for _, p := range protected {
		if strings.HasPrefix(p, "worktrees/other/") || strings.HasPrefix(p, "worktrees/linked/") {
			t.Errorf("%s is below a read-only sibling dir and must not be listed; got %v", p, protected)
		}
	}
	for _, p := range protected {
		if strings.HasPrefix(p, "worktrees/linked/modules/") {
			t.Errorf("%s is below a symlink; got %v", p, protected)
		}
	}
	for _, rel := range []string{"mods/x/config.worktree", "mods/x/commondir"} {
		if _, err := os.Lstat(filepath.Join(outside, rel)); !os.IsNotExist(err) {
			t.Errorf("%s created through a symlink: %v", rel, err)
		}
	}
	for _, rel := range []string{"worktrees/other/config.worktree", "worktrees/linked/config.worktree"} {
		if _, err := os.Lstat(filepath.Join(common, rel)); !os.IsNotExist(err) {
			t.Errorf("%s created in a read-only sibling dir: %v", rel, err)
		}
	}

	sec := &config.SecurityConfig{WritablePaths: []string{"worktrees/wt/modules/a/config"}}
	protected, err = SetupCommonDirProtection(&batchDevices{}, layout, t.TempDir(), false, true, sec)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, rel := range []string{"worktrees/wt/modules/a/hooks", "worktrees/wt/modules/a/config"} {
		if slices.Contains(protected, rel) {
			t.Errorf("%s must stay writable; got %v", rel, protected)
		}
	}
}

// In a workspace that is the main checkout, the submodule git dirs of its
// linked worktrees (.git/worktrees/<wt>/modules/**) are protected too.
func TestExpandNestedGit_WorktreeSubmoduleGitDirs(t *testing.T) {
	tmp := t.TempDir()
	mkGitDir(t, tmp, ".git")
	mkGitDir(t, tmp, ".git/worktrees/wt/modules/a")
	mkGitDir(t, tmp, ".git/worktrees/wt/modules/a/modules/b")

	out := expandNestedGit(tmp, []string{".git/config"}, nil, NestedGitScan{}, false, nil)

	want := append(gitDirEntries(".git/worktrees/wt/modules/a"), gitDirEntries(".git/worktrees/wt/modules/a/modules/b")...)
	assertContainsAll(t, out, want)
	for _, rel := range want {
		if !isBatchedGitPath(rel) {
			t.Errorf("%s must be mounted in the batch", rel)
		}
	}
}

// A common-dir sink that cannot be mounted fails closed with an error naming
// it; the other sinks are still mounted.
func TestSetupCommonDirProtection_MountFailureFailsClosed(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	bad := filepath.Join(common, "hooks")

	for _, batch := range []bool{true, false} {
		dev, f := newTakenDevices(batch, bad)
		_, err := SetupCommonDirProtection(dev, &GitWorktreeLayout{CommonDir: common}, t.TempDir(), false, false, nil)
		if !errors.Is(err, ErrProtectFailed) || !strings.Contains(err.Error(), bad+": More than one disk device uses the same path") {
			t.Errorf("batch=%v: want ErrProtectFailed naming %s, got %v", batch, bad, err)
		}
		if p := filepath.Join(common, "config"); !slices.Contains(f.mounted(), p) {
			t.Errorf("batch=%v: %s skipped after the hooks failure, mounted %v", batch, p, f.mounted())
		}
	}
}

// coi shell aborts the start when a worktree's common-dir sink cannot be
// mounted.
func TestApplySessionSecurity_CommonDirMountFailureAbortsStart(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	opts := SetupOptions{WorkspacePath: t.TempDir(), Logger: func(string) {}}
	opts.Security.ProtectedPaths = []string{".git/hooks", ".vscode"}
	_, f := newTakenDevices(true, filepath.Join(common, "hooks"))

	_, _, err := applySessionSecurity(takenManager{d: f}, opts, "/workspace", false, &GitWorktreeLayout{CommonDir: common}, false, "c1", NestedGitScan{})
	if !errors.Is(err, ErrProtectFailed) || !strings.Contains(err.Error(), filepath.Join(common, "hooks")) {
		t.Fatalf("want ErrProtectFailed naming the common-dir hooks, got %v", err)
	}
}

// A workspace reached through a symlink whose commondir names the git dir
// itself is one git dir: the commondir check must not report it foreign.
func TestForeignCommonDir_SymlinkedWorkspaceNamesItself(t *testing.T) {
	proj := t.TempDir()
	mkGitDir(t, proj, ".git")
	if err := os.WriteFile(filepath.Join(proj, ".git", "commondir"), []byte(".\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "ws")
	if err := os.Symlink(proj, link); err != nil {
		t.Fatal(err)
	}
	if target, foreign := foreignCommonDir(filepath.Join(link, ".git")); foreign {
		t.Errorf("commondir . through a symlinked workspace must not be foreign, got %q", target)
	}
}

// Each linked worktree admin dir under the common dir keeps the per-file sinks
// when it is the workspace's own, its checkout resolves at or below the
// workspace, or writable_paths opts it out; every other one is mounted
// read-only as a whole dir, because its checkout is not in the container and
// git would prune it.
func TestSetupCommonDirProtection_SiblingAdminDirs(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	main := filepath.Join(dir, "main")
	gitCmd(t, dir, "init", "-q", main)
	gitCmd(t, main, "commit", "-q", "--allow-empty", "-m", "init")
	ws := filepath.Join(dir, "wt")
	gitCmd(t, main, "worktree", "add", "-q", ws, "-b", "br")
	layout, err := ResolveGitWorktree(ws)
	if err != nil || layout == nil {
		t.Fatalf("ResolveGitWorktree = %v, %v", layout, err)
	}
	common := layout.CommonDir
	if err := os.MkdirAll(filepath.Join(ws, "subwt"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "elsewhere", "checkout"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(ws, "outlink")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(ws, link); err != nil {
		t.Fatal(err)
	}
	sibRel := filepath.Join("worktrees", "sib")
	relGitdir, err := filepath.Rel(filepath.Join(common, sibRel), filepath.Join(ws, "subwt", ".git"))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		gitdir    string // content of the sib gitdir file; "" = no file
		workspace string
		writable  []string
		perFile   bool
		cfgWt     bool // config.worktree protected per file
	}{
		{"checkout below workspace", filepath.Join(ws, "subwt", ".git"), ws, nil, true, true},
		{"checkout below workspace, gone", filepath.Join(ws, "gone", ".git"), ws, nil, true, true},
		{"relative gitdir below workspace", relGitdir, ws, nil, true, true},
		{"symlinked workspace", filepath.Join(ws, "subwt", ".git"), link, nil, true, true},
		{"symlink out of the workspace", filepath.Join(ws, "outlink", ".git"), ws, nil, false, false},
		{"lookalike prefix", filepath.Join(dir, "wt-b", "sub", ".git"), ws, nil, false, false},
		{"checkout elsewhere", filepath.Join(dir, "elsewhere", "checkout", ".git"), ws, nil, false, false},
		{"checkout gone", filepath.Join(dir, "deleted", ".git"), ws, nil, false, false},
		{"container path", "/workspace/subwt/.git", ws, nil, false, false},
		{"no gitdir file", "", ws, nil, false, false},
		{"empty gitdir file", "\n", ws, nil, false, false},
		{"writable_paths names the dir", filepath.Join(dir, "elsewhere", "checkout", ".git"), ws, []string{"worktrees/sib"}, true, true},
		{"writable_paths names a file below", filepath.Join(dir, "elsewhere", "checkout", ".git"), ws, []string{filepath.Join("worktrees", "sib", "config.worktree")}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sib := filepath.Join(common, sibRel)
			if err := os.MkdirAll(sib, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sib, "commondir"), []byte("../..\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.gitdir != "" {
				if err := os.WriteFile(filepath.Join(sib, "gitdir"), []byte(tc.gitdir+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { os.RemoveAll(sib) })

			var sec *config.SecurityConfig
			if tc.writable != nil {
				sec = &config.SecurityConfig{WritablePaths: tc.writable}
			}
			dev := &recordingDevices{}
			protected, err := SetupCommonDirProtection(dev, layout, tc.workspace, false, false, sec)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			cfgWtRel := filepath.Join(sibRel, "config.worktree")
			cdRel := filepath.Join(sibRel, "commondir")
			if tc.perFile {
				if slices.Contains(protected, sibRel) {
					t.Errorf("sibling mounted as a whole dir; want per-file sinks; got %v", protected)
				}
				if !slices.Contains(protected, cdRel) {
					t.Errorf("%s not protected; got %v", cdRel, protected)
				}
				if got := slices.Contains(protected, cfgWtRel); got != tc.cfgWt {
					t.Errorf("%s protected = %v, want %v; got %v", cfgWtRel, got, tc.cfgWt, protected)
				}
				return
			}
			if !slices.Contains(protected, sibRel) {
				t.Errorf("sibling admin dir not mounted read-only as a whole; got %v", protected)
			}
			path := filepath.Join(common, sibRel)
			if !slices.ContainsFunc(dev.mounts, func(m mountedDevice) bool { return m.path == path && m.readonly }) {
				t.Errorf("expected a read-only mount at %s, got %v", path, dev.mounts)
			}
			for _, rel := range []string{cfgWtRel, cdRel} {
				if slices.Contains(protected, rel) {
					t.Errorf("%s must not be listed below a read-only sibling dir; got %v", rel, protected)
				}
			}
			if _, err := os.Lstat(filepath.Join(common, cfgWtRel)); !os.IsNotExist(err) {
				t.Errorf("%s created inside the read-only sibling: %v", cfgWtRel, err)
			}
		})
	}

	// The workspace's own admin dir keeps the per-file sinks.
	ownRel, err := filepath.Rel(common, layout.GitDir)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := SetupCommonDirProtection(&recordingDevices{}, layout, ws, false, false, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if slices.Contains(protected, ownRel) || !slices.Contains(protected, filepath.Join(ownRel, "config.worktree")) {
		t.Errorf("own admin dir = %v, want per-file sinks", protected)
	}
}

// A sibling admin dir whose gitdir file cannot be read is mounted read-only.
func TestSetupCommonDirProtection_SiblingUnreadableGitdir(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	main := filepath.Join(dir, "main")
	gitCmd(t, dir, "init", "-q", main)
	gitCmd(t, main, "commit", "-q", "--allow-empty", "-m", "init")
	ws := filepath.Join(dir, "wt")
	gitCmd(t, main, "worktree", "add", "-q", ws, "-b", "br")
	layout, err := ResolveGitWorktree(ws)
	if err != nil || layout == nil {
		t.Fatalf("ResolveGitWorktree = %v, %v", layout, err)
	}
	sib := filepath.Join(layout.CommonDir, "worktrees", "sib")
	if err := os.MkdirAll(sib, 0o755); err != nil {
		t.Fatal(err)
	}
	gitdir := filepath.Join(sib, "gitdir")
	if err := os.WriteFile(gitdir, []byte(filepath.Join(ws, "subwt", ".git")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gitdir, 0); err != nil {
		t.Fatal(err)
	}

	protected, err := SetupCommonDirProtection(&recordingDevices{}, layout, ws, false, false, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !slices.Contains(protected, filepath.Join("worktrees", "sib")) {
		t.Errorf("unreadable gitdir must give a read-only dir mount; got %v", protected)
	}
}

// A symlinked worktrees dir keeps the per-file handling: no whole-dir mount
// follows the link out of the common dir, and nothing is mounted or created
// below the link.
func TestSetupCommonDirProtection_SymlinkedWorktreesDir(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "sib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(common, "worktrees")); err != nil {
		t.Fatal(err)
	}

	protected, err := SetupCommonDirProtection(&recordingDevices{}, &GitWorktreeLayout{CommonDir: common}, t.TempDir(), false, false, nil)
	if err == nil {
		t.Fatalf("want the per-file sink refused below the symlink, got %v", protected)
	}
	if errors.Is(err, ErrProtectFailed) {
		t.Fatalf("a refused sink must not fail closed: %v", err)
	}
	for _, p := range protected {
		if strings.HasPrefix(p, "worktrees"+string(filepath.Separator)) {
			t.Errorf("%s mounted through a symlinked worktrees dir; got %v", p, protected)
		}
	}
	if _, err := os.Lstat(filepath.Join(outside, "sib", "config.worktree")); !os.IsNotExist(err) {
		t.Errorf("config.worktree created through the symlink: %v", err)
	}
}

// A submodule git dir inside a read-only sibling admin dir is covered by the
// dir mount: one device, nothing materialized below it. A foreign commondir
// there is still reported.
func TestSetupCommonDirProtection_SiblingSubmoduleDirs(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	main := filepath.Join(dir, "main")
	gitCmd(t, dir, "init", "-q", main)
	gitCmd(t, main, "commit", "-q", "--allow-empty", "-m", "init")
	ws := filepath.Join(dir, "wt")
	gitCmd(t, main, "worktree", "add", "-q", ws, "-b", "br")
	layout, err := ResolveGitWorktree(ws)
	if err != nil || layout == nil {
		t.Fatalf("ResolveGitWorktree = %v, %v", layout, err)
	}
	sib := filepath.Join(layout.CommonDir, "worktrees", "sib")
	if err := os.MkdirAll(sib, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sib, "gitdir"), []byte(filepath.Join(dir, "elsewhere", ".git")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mkGitDir(t, sib, "modules/c")
	planted := filepath.Join(dir, "planted")
	if err := os.Mkdir(planted, 0o755); err != nil {
		t.Fatal(err)
	}
	cdRel := filepath.Join("worktrees", "sib", "modules", "c", "commondir")
	if err := os.WriteFile(filepath.Join(layout.CommonDir, cdRel), []byte(planted+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dev := &batchDevices{}
	protected, err := SetupCommonDirProtection(dev, layout, ws, false, false, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !slices.Contains(protected, filepath.Join("worktrees", "sib")) {
		t.Errorf("sibling not mounted as a whole dir; got %v", protected)
	}
	for _, p := range protected {
		if strings.HasPrefix(p, filepath.Join("worktrees", "sib")+string(filepath.Separator)) {
			t.Errorf("%s listed below a read-only sibling dir; got %v", p, protected)
		}
	}
	for _, rel := range []string{"config.worktree", filepath.Join("info", "attributes")} {
		if _, err := os.Lstat(filepath.Join(sib, "modules", "c", rel)); !os.IsNotExist(err) {
			t.Errorf("modules/c/%s materialized below a read-only sibling dir: %v", rel, err)
		}
	}

	if w := commonDirWarnings(t, ws, layout); len(w) != 1 || !strings.Contains(w[0], filepath.Join(layout.CommonDir, cdRel)+" -> "+planted) {
		t.Errorf("warnings = %q, want one naming %s -> %s", w, cdRel, planted)
	}
}

// A sibling admin dir that cannot be mounted fails closed with an error
// naming it.
func TestSetupCommonDirProtection_SiblingMountFailureFailsClosed(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	sib := filepath.Join(common, "worktrees", "sib")
	if err := os.MkdirAll(sib, 0o755); err != nil {
		t.Fatal(err)
	}

	dev, _ := newTakenDevices(true, sib)
	_, err := SetupCommonDirProtection(dev, &GitWorktreeLayout{CommonDir: common}, t.TempDir(), false, false, nil)
	if !errors.Is(err, ErrProtectFailed) || !strings.Contains(err.Error(), sib+": More than one disk device uses the same path") {
		t.Errorf("want ErrProtectFailed naming %s, got %v", sib, err)
	}
}

// A sibling admin dir that vanished after the scan is refused, not recreated
// on the host.
func TestPrepareCommonDirSink_VanishedSiblingNotRecreated(t *testing.T) {
	common := t.TempDir()
	s := commonDirSink{rel: filepath.Join("worktrees", "gone"), isDir: true, mustExist: true}
	if _, err := prepareCommonDirSink(common, s, false); err == nil || !strings.Contains(err.Error(), "gone") {
		t.Errorf("want a refusal naming the vanished dir, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(common, "worktrees", "gone")); !os.IsNotExist(err) {
		t.Errorf("vanished sibling was recreated: %v", err)
	}
}

// coi shell mounts a sibling admin dir read-only through the full security
// setup, and the common-dir paths never join the workspace-relative effective
// list that drives the host-immutable pass: the host must still be able to
// write a real sibling's admin dir while the session runs.
func TestApplySessionSecurity_SiblingAdminDirMounted(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	t.Setenv("HOME", t.TempDir())
	t.Cleanup(func() { RemoveImmutable("c1", func(string) {}) })
	dir := t.TempDir()
	main := filepath.Join(dir, "main")
	gitCmd(t, dir, "init", "-q", main)
	gitCmd(t, main, "commit", "-q", "--allow-empty", "-m", "init")
	ws := filepath.Join(dir, "wt")
	gitCmd(t, main, "worktree", "add", "-q", ws, "-b", "br")
	sibWS := filepath.Join(dir, "sib")
	gitCmd(t, main, "worktree", "add", "-q", sibWS, "-b", "sib")
	layout, err := ResolveGitWorktree(ws)
	if err != nil || layout == nil {
		t.Fatalf("ResolveGitWorktree = %v, %v", layout, err)
	}
	sib := filepath.Join(layout.CommonDir, "worktrees", "sib")
	if err := os.MkdirAll(filepath.Join(ws, ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}

	var logs []string
	rec := &sessionMountRecorder{}
	opts := SetupOptions{WorkspacePath: ws, Logger: func(s string) { logs = append(logs, s) }}
	opts.Security.ProtectedPaths = []string{".vscode"}
	opts.Security.HostImmutable = true
	effective, _, err := applySessionSecurity(rec, opts, "/workspace", false, layout, false, "c1", NestedGitScan{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !slices.Contains(rec.paths, sib) {
		t.Errorf("sibling admin dir %s not mounted; got %v", sib, rec.paths)
	}
	// The rw parent pin of the per-file layout also mounts the dir path: only a
	// single mount there, read-only, is the whole-dir protection.
	var at, ro int
	for _, d := range rec.devices {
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
	if !slices.Equal(effective, []string{".vscode"}) {
		t.Errorf("effective = %v, want [.vscode]", effective)
	}
	if !slices.Contains(logs, "Host-side immutable protection applied: 1") {
		t.Skip("CAP_LINUX_IMMUTABLE not available: the immutable flags were never set")
	}
	gitCmd(t, sibWS, "commit", "-q", "--allow-empty", "-m", "host-commit")
}

// The whole-dir sink of a sibling admin dir is marked mustExist: a dir that
// vanishes before the mount is refused, never synthesized on the host.
func TestCommonDirSinks_SiblingDirSinkMustExist(t *testing.T) {
	common := t.TempDir()
	mkGitDir(t, common, ".")
	sibRel := filepath.Join("worktrees", "sib")
	if err := os.MkdirAll(filepath.Join(common, sibRel), 0o755); err != nil {
		t.Fatal(err)
	}
	sinks := commonDirSinks(&GitWorktreeLayout{CommonDir: common}, t.TempDir(), false, nil)
	i := slices.IndexFunc(sinks, func(s commonDirSink) bool { return s.rel == sibRel })
	if i < 0 {
		t.Fatalf("no sink for %s; got %v", sibRel, sinks)
	}
	if s := sinks[i]; !s.isDir || !s.mustExist {
		t.Errorf("sibling sink = %+v; want a mustExist dir sink", s)
	}
}
