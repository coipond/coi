package session

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

func TestPathToDeviceName(t *testing.T) {
	tests := []struct {
		path     string
		expected string
	}{
		{".git/hooks", "protect-git-hooks"},
		{".git/config", "protect-git-config"},
		{".husky", "protect-husky"},
		{".vscode", "protect-vscode"},
		{"some/deep/path", "protect-some-deep-path"},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			result := pathToDeviceName(tt.path)
			if result != tt.expected {
				t.Errorf("pathToDeviceName(%q) = %q, expected %q", tt.path, result, tt.expected)
			}
		})
	}
}

// Every default path gets its own device name, also paths that differ only
// in dots (".irbrc" and "irbrc") and a dotless path named like a default.
func TestPathToDeviceName_DefaultsUnique(t *testing.T) {
	paths := append(config.GetDefaultConfig().Security.ProtectedPaths, "husky", "git-hooks")
	seen := map[string]string{}
	for _, p := range paths {
		name := pathToDeviceName(p)
		if prev, ok := seen[name]; ok {
			t.Errorf("pathToDeviceName(%q) and (%q) collide: %q", p, prev, name)
		}
		seen[name] = p
	}
}

// Paths that differ only in a dot or in "-" against "/" get different device
// names, and a path shaped like a hashed name does not take that name.
func TestPathToDeviceName_CollisionPairs(t *testing.T) {
	hashOfDotted := strings.TrimPrefix(hashedDeviceName("x.y"), protectDevicePrefix)
	pairs := [][2]string{
		{"ab", "a.b"},
		{"a-b", "a/b"},
		{"a-b/c", "a/b-c"},
		{"a/b/c", "a-b/c"},
		{"x.y", hashOfDotted},
	}
	for _, p := range pairs {
		a, b := pathToDeviceName(p[0]), pathToDeviceName(p[1])
		if a == b {
			t.Errorf("pathToDeviceName(%q) and (%q) collide: %q", p[0], p[1], a)
		}
	}
}

func TestPathToDeviceName_IncusValidity(t *testing.T) {
	// Incus 7.6 IsDeviceName (IsAPIName plus the charset), capped at the 6.x
	// limit of 63 characters.
	valid := regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$`)
	unchanged := map[string]string{
		"Src_Dir2/Build9":       "protect-Src_Dir2-Build9",
		strings.Repeat("x", 55): "protect-" + strings.Repeat("x", 55),
	}
	for p, want := range unchanged {
		if got := pathToDeviceName(p); got != want {
			t.Errorf("pathToDeviceName(%q) = %q, expected %q", p, got, want)
		}
	}

	hashed := []string{
		"node_modules/@scope/pkg",
		"a:b",
		"my dir",
		"żółw",
		"a+b",
		"a~b",
		"a[b",
		"__pycache__",
		"build-",
		"Src_Dir2/Build-9",
		strings.Repeat("x", 56),
	}
	seen := map[string]string{}
	for _, p := range hashed {
		name := pathToDeviceName(p)
		if !valid.MatchString(name) {
			t.Errorf("pathToDeviceName(%q) = %q, not a valid Incus device name", p, name)
		}
		if !strings.HasPrefix(name, protectDevicePrefix) || len(name) != len(protectDevicePrefix)+16 {
			t.Errorf("pathToDeviceName(%q) = %q, expected a hashed %q name", p, name, protectDevicePrefix)
		}
		if prev, ok := seen[name]; ok {
			t.Errorf("pathToDeviceName(%q) and (%q) collide: %q", p, prev, name)
		}
		seen[name] = p
	}
}

func TestIsFileTypeProtected(t *testing.T) {
	tests := []struct {
		path     string
		expected bool
	}{
		{".git/config", true},
		{".git/hooks", false},
		{".husky", false},
		{".vscode", false},
		{".idea", false},
		{"Makefile", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			result := isFileTypeProtected(tt.path)
			if result != tt.expected {
				t.Errorf("isFileTypeProtected(%q) = %v, expected %v", tt.path, result, tt.expected)
			}
		})
	}
}

func TestIsDirTypeProtected(t *testing.T) {
	tests := []struct {
		path     string
		expected bool
	}{
		{".git/hooks", true},
		{".husky", true},
		{".vscode", true},
		{".git/config", false},
		{".idea", false},
		{"Makefile", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			result := isDirTypeProtected(tt.path)
			if result != tt.expected {
				t.Errorf("isDirTypeProtected(%q) = %v, expected %v", tt.path, result, tt.expected)
			}
		})
	}
}

func TestSetupSecurityMounts_EmptyPaths(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "security-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Empty paths should return nil
	_, err = SetupSecurityMounts(nil, tmpDir, "/workspace", []string{}, false, nil, NestedGitScan{}, false)
	if err != nil {
		t.Errorf("Expected nil error for empty paths, got: %v", err)
	}

	_, err = SetupSecurityMounts(nil, tmpDir, "/workspace", nil, false, nil, NestedGitScan{}, false)
	if err != nil {
		t.Errorf("Expected nil error for nil paths, got: %v", err)
	}
}

func TestSetupSecurityMounts_NonExistentPaths(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "security-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// In a non-git workspace, .git/hooks and .git/config are silently
	// skipped by the .git guard, so SetupSecurityMounts returns nil
	// even with a nil manager (MountDisk is never reached).
	_, err = SetupSecurityMounts(nil, tmpDir, "/workspace",
		[]string{".git/hooks", ".git/config"}, false, nil, NestedGitScan{}, false)
	if err != nil {
		t.Errorf("Expected nil error when .git is missing, got: %v", err)
	}

	// Confirm the .git guard did NOT synthesize a .git/ directory.
	if _, statErr := os.Lstat(filepath.Join(tmpDir, ".git")); !os.IsNotExist(statErr) {
		t.Errorf(".git/ should not have been created in a non-git workspace, stat err=%v", statErr)
	}
}

func TestSetupSecurityMounts_SymlinkRejection(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "security-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create a target directory
	targetDir := filepath.Join(tmpDir, "target")
	if err := os.Mkdir(targetDir, 0o755); err != nil {
		t.Fatalf("Failed to create target dir: %v", err)
	}

	// Create .vscode as a symlink
	vscodeDir := filepath.Join(tmpDir, ".vscode")
	if err := os.Symlink(targetDir, vscodeDir); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	// Should return error for symlinked paths
	_, err = SetupSecurityMounts(nil, tmpDir, "/workspace", []string{".vscode"}, false, nil, NestedGitScan{}, false)
	if err == nil {
		t.Error("Expected error for symlinked path, got nil")
	}
}

// A root protected path below a symlinked dir is refused.
func TestPrepareProtectedPath_SymlinkedParentDir(t *testing.T) {
	ws := t.TempDir()
	outside := t.TempDir()
	mkGitDir(t, ws, ".git")
	if err := os.WriteFile(filepath.Join(outside, "attributes"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	info := filepath.Join(ws, ".git", "info")
	if err := os.RemoveAll(info); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, info); err != nil {
		t.Fatal(err)
	}

	_, err := prepareProtectedPath(ws, "/workspace", ".git/info/attributes", false, nil)
	if err == nil || !strings.Contains(err.Error(), "is a symlink") {
		t.Errorf("err = %v; want a symlinked parent error", err)
	}
}

// A shared realDirs still finds a symlinked dir next to a checked one.
func TestRealDirs_SymlinkedParentNextToChecked(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(ws, "a", "c")); err != nil {
		t.Fatal(err)
	}

	dirs := realDirs{}
	if got := dirs.symlinkedParent(ws, "a/b/x"); got != "" {
		t.Errorf("a/b/x: %q; want none", got)
	}
	if got := dirs.symlinkedParent(ws, "a/c/d/x"); got != filepath.Join("a", "c") {
		t.Errorf("a/c/d/x: %q; want a/c", got)
	}
	if dirs[filepath.Join("a", "c")] {
		t.Error("symlinked a/c cached as a real dir")
	}
}

// A protected path that is, or lies below, a symlink is refused with a
// warning; the later paths, the nested batch and the pins are still mounted.
func TestSetupSecurityMounts_SymlinkRefusalKeepsLaterPaths(t *testing.T) {
	ws := t.TempDir()
	mkGitDir(t, ws, ".git")
	mkGitDir(t, ws, ".git/modules/lib")
	for _, d := range []string{"shared", "docs/claude"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"shared/attributes", "docs/claude/settings.json"} {
		if err := os.WriteFile(filepath.Join(ws, f), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(filepath.Join(ws, ".git", "info")); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{".git/info": "../shared", ".claude": "docs/claude", ".vscode": "docs"} {
		if err := os.Symlink(target, filepath.Join(ws, link)); err != nil {
			t.Fatal(err)
		}
	}

	dev := &batchDevices{}
	refused := []string{".git/info/attributes", ".claude/settings.json", ".vscode"}
	paths := append(append([]string(nil), refused...), ".git/hooks", ".git/config", ".codex/config.toml")
	_, err := SetupSecurityMounts(dev, ws, "/workspace", paths, false, nil, NestedGitScan{}, false)
	if err == nil {
		t.Fatal("want warnings for the symlinked paths")
	}
	for _, rel := range refused {
		if !strings.Contains(err.Error(), rel+": refusing to mount through a symlink") {
			t.Errorf("no warning for %s in %v", rel, err)
		}
	}
	var mounted []string
	for _, m := range dev.mounts {
		mounted = append(mounted, strings.TrimPrefix(m.path, "/workspace/"))
	}
	assertContainsAll(t, mounted, []string{".git/hooks", ".git/config", ".codex/config.toml"})
	for _, rel := range refused {
		if slices.Contains(mounted, rel) {
			t.Errorf("symlinked %s mounted", rel)
		}
	}
	if len(dev.batches) != 1 || !slices.ContainsFunc(dev.batches[0], func(m container.DiskMount) bool {
		return m.Path == "/workspace/.git/modules/lib/config"
	}) {
		t.Errorf("nested batch not mounted: %v", dev.batches)
	}
}

func TestSetupSecurityMounts_GitSymlinkWarns(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "security-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create a target directory
	targetDir := filepath.Join(tmpDir, "target")
	if err := os.Mkdir(targetDir, 0o755); err != nil {
		t.Fatalf("Failed to create target dir: %v", err)
	}

	// Create .git as a symlink (simulating a worktree)
	gitDir := filepath.Join(tmpDir, ".git")
	if err := os.Symlink(targetDir, gitDir); err != nil {
		t.Fatalf("Failed to create .git symlink: %v", err)
	}

	_, err = SetupSecurityMounts(nil, tmpDir, "/workspace", []string{".git/hooks"}, false, nil, NestedGitScan{}, false)
	if err == nil {
		t.Fatal("Expected warning error when .git is symlink, got nil")
	}
	if !strings.Contains(err.Error(), ".git is a symlink") {
		t.Errorf("Expected .git symlink warning, got: %v", err)
	}
}

func TestSetupSecurityMounts_GitFileWarns(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "security-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create .git as a file (simulating a worktree/submodule)
	gitFile := filepath.Join(tmpDir, ".git")
	if err := os.WriteFile(gitFile, []byte("gitdir: /some/path"), 0o644); err != nil {
		t.Fatalf("Failed to create .git file: %v", err)
	}

	_, err = SetupSecurityMounts(nil, tmpDir, "/workspace", []string{".git/hooks"}, false, nil, NestedGitScan{}, false)
	if err == nil {
		t.Fatal("Expected warning error when .git is file, got nil")
	}
	if !strings.Contains(err.Error(), ".git is a file") {
		t.Errorf("Expected .git file warning, got: %v", err)
	}
}

func TestSetupSecurityMounts_GitFileWarningDoesNotSkipOtherPaths(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "security-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	if err := os.WriteFile(filepath.Join(tmpDir, ".git"), []byte("gitdir: /some/path"), 0o644); err != nil {
		t.Fatalf("Failed to create .git file: %v", err)
	}
	vscodeDir := filepath.Join(tmpDir, ".vscode")
	if err := os.Mkdir(vscodeDir, 0o755); err != nil {
		t.Fatalf("Failed to create .vscode: %v", err)
	}

	rec := &recordingDevices{}
	_, err = SetupSecurityMounts(rec, tmpDir, "/workspace", []string{".git/hooks", ".vscode"}, false, nil, NestedGitScan{}, false)
	if err == nil {
		t.Fatal("Expected warning error when .git is file, got nil")
	}
	if len(rec.mounts) != 1 {
		t.Fatalf("Expected one non-git protected mount, got %d", len(rec.mounts))
	}
	if rec.mounts[0].path != "/workspace/.vscode" {
		t.Errorf("Expected .vscode to remain protected, got mount path %q", rec.mounts[0].path)
	}
}

func TestGetProtectedPathsForLogging(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "security-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create some paths
	os.MkdirAll(filepath.Join(tmpDir, ".git", "hooks"), 0o755)
	os.MkdirAll(filepath.Join(tmpDir, ".vscode"), 0o755)

	// Create a symlink (should be excluded)
	os.Mkdir(filepath.Join(tmpDir, "target"), 0o755)
	os.Symlink(filepath.Join(tmpDir, "target"), filepath.Join(tmpDir, ".husky"))

	paths := GetProtectedPathsForLogging(tmpDir, []string{".git/hooks", ".vscode", ".husky", ".idea"})

	// Should include .git/hooks and .vscode, but not .husky (symlink) or .idea (non-existent)
	if len(paths) != 2 {
		t.Errorf("Expected 2 paths, got %d: %v", len(paths), paths)
	}

	found := make(map[string]bool)
	for _, p := range paths {
		found[p] = true
	}

	if !found[".git/hooks"] {
		t.Error("Expected .git/hooks in paths")
	}
	if !found[".vscode"] {
		t.Error("Expected .vscode in paths")
	}
	if found[".husky"] {
		t.Error("Should not include .husky (symlink)")
	}
	if found[".idea"] {
		t.Error("Should not include .idea (non-existent)")
	}
}

func TestDefaultProtectedPaths(t *testing.T) {
	cfg := config.GetDefaultConfig()
	paths := cfg.Security.ProtectedPaths

	expected := []string{
		".git/hooks", ".git/config", ".git/config.worktree", ".git/info/attributes",
		".git/commondir", ".husky", ".vscode", ".coi", ".claude/settings.json", ".claude/settings.local.json",
		".codex/config.toml",
	}
	expected = append(expected, hostAutoRunProtectedPaths...)

	if len(paths) != len(expected) {
		t.Errorf("Expected %d default paths, got %d", len(expected), len(paths))
	}

	pathMap := make(map[string]bool)
	for _, p := range paths {
		pathMap[p] = true
	}

	for _, exp := range expected {
		if !pathMap[exp] {
			t.Errorf("Expected %q in default protected paths", exp)
		}
	}
}

// hostAutoRunProtectedPaths are the default protected paths that host tools
// run or load without a prompt. They are protected only when present.
var hostAutoRunProtectedPaths = []string{
	".claude/hooks", ".pre-commit-config.yaml", "lefthook.yml", ".lefthook.yml", "lefthook-local.yml",
	".lefthook-local.yml", ".lefthook", ".lefthook-local", ".mcp.json", ".gemini/settings.json",
	".cursor/hooks.json", ".idea", ".devcontainer", ".devcontainer.json", ".npmrc", ".yarnrc.yml",
	".pnpmfile.cjs", ".pnpmfile.mjs", ".irbrc", "irbrc", "_irbrc", ".pryrc", "mise.toml",
	".mise.toml", "mise.local.toml", ".mise.local.toml", ".tool-versions",
}

// The host auto-run defaults are protect-when-present: an absent one is
// skipped without a warning and never created, a present one is mounted
// read-only.
func TestSetupSecurityMounts_HostAutoRunPathsProtectedWhenPresent(t *testing.T) {
	paths := config.GetDefaultConfig().Security.ProtectedPaths

	empty := t.TempDir()
	rec := &recordingDevices{}
	if _, err := SetupSecurityMounts(rec, empty, "/workspace", paths, false, nil, NestedGitScan{}, false); err != nil {
		t.Fatalf("SetupSecurityMounts on an empty workspace: %v", err)
	}
	mounted := make(map[string]bool, len(rec.mounts))
	for _, m := range rec.mounts {
		mounted[m.path] = true
	}
	for _, p := range hostAutoRunProtectedPaths {
		if _, err := os.Lstat(filepath.Join(empty, p)); !os.IsNotExist(err) {
			t.Errorf("absent %s must not be created, Lstat err: %v", p, err)
		}
		if mounted[filepath.Join("/workspace", p)] {
			t.Errorf("absent %s must not be mounted", p)
		}
	}

	present := t.TempDir()
	mkHostAutoRunPaths(t, present)
	rec = &recordingDevices{}
	if _, err := SetupSecurityMounts(rec, present, "/workspace", paths, false, nil, NestedGitScan{}, false); err != nil {
		t.Fatalf("SetupSecurityMounts on a populated workspace: %v", err)
	}
	readonly := make(map[string]bool, len(rec.mounts))
	for _, m := range rec.mounts {
		readonly[m.path] = m.readonly
	}
	for _, p := range hostAutoRunProtectedPaths {
		if !readonly[filepath.Join("/workspace", p)] {
			t.Errorf("present %s must be mounted read-only", p)
		}
	}
}

// mkHostAutoRunPaths creates every host auto-run default path under dir.
func mkHostAutoRunPaths(t *testing.T, dir string) {
	t.Helper()
	for _, p := range hostAutoRunProtectedPaths {
		host := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(host), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		switch p {
		case ".claude/hooks", ".lefthook", ".lefthook-local", ".idea", ".devcontainer":
			err = os.Mkdir(host, 0o755)
		default:
			err = os.WriteFile(host, []byte("x"), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// With .claude present, .claude/hooks and the settings files are mounted
// read-only while .claude itself stays writable: only the listed paths are
// read-only, the parent is pinned read-write.
func TestSetupSecurityMounts_ClaudeDirStaysWritableAroundProtectedEntries(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".claude", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".claude", "hooks", "x.sh"), []byte("x\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".claude", "notes.txt"), []byte("n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := &recordingDevices{}
	if _, err := SetupSecurityMounts(rec, ws, "/workspace", config.GetDefaultConfig().Security.ProtectedPaths, false, nil, NestedGitScan{}, false); err != nil {
		t.Fatalf("SetupSecurityMounts: %v", err)
	}
	readonly := map[string]bool{}
	for _, m := range rec.mounts {
		readonly[m.path] = readonly[m.path] || m.readonly
	}
	for _, p := range []string{
		"/workspace/.claude/hooks",
		"/workspace/.claude/settings.json",
		"/workspace/.claude/settings.local.json",
	} {
		if !readonly[p] {
			t.Errorf("%s must be mounted read-only", p)
		}
	}
	if readonly["/workspace/.claude"] {
		t.Error("/workspace/.claude must stay writable (not mounted read-only)")
	}
}

// Defaults that differ only in dots (".irbrc" and "irbrc") get distinct
// device names, so a fresh container mounts every one.
func TestSetupSecurityMounts_DefaultPathsGetUniqueDeviceNames(t *testing.T) {
	ws := t.TempDir()
	mkHostAutoRunPaths(t, ws)
	dev := &incusLikeManager{paths: map[string]string{}}
	if _, err := SetupSecurityMounts(dev, ws, "/workspace", config.GetDefaultConfig().Security.ProtectedPaths, false, nil, NestedGitScan{}, false); err != nil {
		t.Fatalf("SetupSecurityMounts: %v", err)
	}
	mounted := map[string]bool{}
	for _, p := range dev.paths {
		mounted[p] = true
	}
	for _, p := range hostAutoRunProtectedPaths {
		if !mounted[filepath.Join("/workspace", p)] {
			t.Errorf("%s not mounted, devices %v", p, dev.paths)
		}
	}
}

// A reused stopped container (one PATCH, keyed by device name) keeps every
// default path too: a shared name would silently drop one.
func TestSetupSecurityMounts_DefaultPathsUniqueOnReuse(t *testing.T) {
	ws := t.TempDir()
	mkHostAutoRunPaths(t, ws)
	f := &batchFake{fakeDiskDevices: fakeDiskDevices{devices: map[string]container.DiskDevice{}}}
	b := newDeviceBatch(f, func(string) {})
	if _, err := SetupSecurityMounts(b, ws, "/workspace", config.GetDefaultConfig().Security.ProtectedPaths, false, nil, NestedGitScan{}, false); err != nil {
		t.Fatalf("SetupSecurityMounts: %v", err)
	}
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	mounted := map[string]bool{}
	for _, d := range f.devices {
		mounted[d.Path] = d.Readonly
	}
	for _, p := range hostAutoRunProtectedPaths {
		if !mounted[filepath.Join("/workspace", p)] {
			t.Errorf("%s not mounted read-only, devices %v", p, f.devices)
		}
	}
}

// A protected path a secret mask covers (the hardened profile masks .npmrc)
// is left to the mask: Incus refuses two disk devices on one path.
func TestApplySessionSecurity_SecretMaskCoversProtectedPath(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, ".npmrc"), []byte("//r/:_authToken=x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.GetDefaultConfig()
	cfg.Security.SecretPaths = config.HardenedProfileSecretPaths
	opts := SetupOptions{WorkspacePath: ws, Logger: func(string) {}}
	opts.Security.ProtectedPaths = cfg.Security.ProtectedPaths
	opts.Security.Config = &cfg.Security
	opts.Security.SecretPaths = cfg.Security.SecretPaths
	dev := &incusLikeManager{paths: map[string]string{}}

	if _, _, err := applySessionSecurity(dev, opts, "/workspace", false, nil, false, "c1", NestedGitScan{}); err != nil {
		t.Fatalf("applySessionSecurity: %v", err)
	}
	for name, p := range dev.paths {
		if p == "/workspace/.npmrc" && !strings.HasPrefix(name, maskDevicePrefix) {
			t.Errorf(".npmrc mounted by %s, want only the mask", name)
		}
	}
	if !slices.Contains(slices.Collect(maps.Values(dev.paths)), "/workspace/.npmrc") {
		t.Errorf(".npmrc not masked, devices %v", dev.paths)
	}
}

// The default protected paths are mounted through applySessionSecurity, not
// only through SetupSecurityMounts: `coi shell` runs the security layer here
// with the really loaded config, so a path proven only on the direct call is
// not yet covered on the path a session takes.
func TestApplySessionSecurity_DefaultPathsMountedReadOnly(t *testing.T) {
	ws := t.TempDir()
	mkHostAutoRunPaths(t, ws)
	if err := os.MkdirAll(filepath.Join(ws, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := config.GetDefaultConfig()
	opts := SetupOptions{WorkspacePath: ws, Logger: func(string) {}}
	opts.Security.ProtectedPaths = cfg.Security.ProtectedPaths
	opts.Security.Config = &cfg.Security
	dev := &incusLikeManager{paths: map[string]string{}, readonly: map[string]bool{}}

	if _, _, err := applySessionSecurity(dev, opts, "/workspace", false, nil, false, "c1", NestedGitScan{}); err != nil {
		t.Fatalf("applySessionSecurity: %v", err)
	}
	for _, p := range append([]string{".git/hooks"}, hostAutoRunProtectedPaths...) {
		want := filepath.Join("/workspace", p)
		var found bool
		for name, path := range dev.paths {
			if path != want {
				continue
			}
			found = true
			if !dev.readonly[name] {
				t.Errorf("%s mounted read-write, want read-only", p)
			}
		}
		if !found {
			t.Errorf("%s not mounted, devices %v", p, dev.paths)
		}
	}
}

func TestSecurityConfig_GetEffectiveProtectedPaths(t *testing.T) {
	t.Run("default paths", func(t *testing.T) {
		cfg := &config.SecurityConfig{
			ProtectedPaths:           []string{".git/hooks", ".git/config", ".husky", ".vscode"},
			AdditionalProtectedPaths: []string{},
			DisableProtection:        false,
		}

		paths := cfg.GetEffectiveProtectedPaths()
		if len(paths) != 4 {
			t.Errorf("Expected 4 paths, got %d", len(paths))
		}
	})

	t.Run("with additional paths", func(t *testing.T) {
		cfg := &config.SecurityConfig{
			ProtectedPaths:           []string{".git/hooks", ".git/config", ".husky", ".vscode"},
			AdditionalProtectedPaths: []string{".idea", "Makefile"},
			DisableProtection:        false,
		}

		paths := cfg.GetEffectiveProtectedPaths()
		if len(paths) != 6 {
			t.Errorf("Expected 6 paths, got %d", len(paths))
		}
	})

	t.Run("disabled protection", func(t *testing.T) {
		cfg := &config.SecurityConfig{
			ProtectedPaths:           []string{".git/hooks", ".git/config", ".husky", ".vscode"},
			AdditionalProtectedPaths: []string{".idea"},
			DisableProtection:        true,
		}

		paths := cfg.GetEffectiveProtectedPaths()
		if paths != nil {
			t.Errorf("Expected nil paths when disabled, got %v", paths)
		}
	})

	t.Run("custom paths replace defaults", func(t *testing.T) {
		cfg := &config.SecurityConfig{
			ProtectedPaths:           []string{".git/hooks"},
			AdditionalProtectedPaths: []string{},
			DisableProtection:        false,
		}

		paths := cfg.GetEffectiveProtectedPaths()
		if len(paths) != 1 {
			t.Errorf("Expected 1 path, got %d", len(paths))
		}
		if paths[0] != ".git/hooks" {
			t.Errorf("Expected .git/hooks, got %s", paths[0])
		}
	})
}

func TestSetupGitHooksMount_HooksDirCreation(t *testing.T) {
	// Test that SetupGitHooksMount creates the hooks dir if missing
	tmpDir, err := os.MkdirTemp("", "security-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create .git directory (simulating a git repo)
	gitDir := filepath.Join(tmpDir, ".git")
	if err := os.Mkdir(gitDir, 0o755); err != nil {
		t.Fatalf("Failed to create .git dir: %v", err)
	}

	hooksDir := filepath.Join(gitDir, "hooks")

	// Verify hooks dir doesn't exist yet
	if _, err := os.Stat(hooksDir); !os.IsNotExist(err) {
		t.Fatal("Hooks dir should not exist yet")
	}

	// Simulate what SetupSecurityMounts does
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatalf("Failed to create hooks dir: %v", err)
	}

	// Verify hooks dir was created
	info, err := os.Stat(hooksDir)
	if err != nil {
		t.Fatalf("Failed to stat hooks dir: %v", err)
	}
	if !info.IsDir() {
		t.Error("Hooks path should be a directory")
	}
}

func TestSetupGitHooksMount_PreservesExistingHooks(t *testing.T) {
	// Test that existing hooks are not deleted during setup
	tmpDir, err := os.MkdirTemp("", "security-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create .git/hooks directory with a sample hook
	hooksDir := filepath.Join(tmpDir, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatalf("Failed to create hooks dir: %v", err)
	}

	hookContent := "#!/bin/sh\necho 'pre-commit hook'\n"
	hookFile := filepath.Join(hooksDir, "pre-commit")
	if err := os.WriteFile(hookFile, []byte(hookContent), 0o755); err != nil {
		t.Fatalf("Failed to create hook file: %v", err)
	}

	// Simulate MkdirAll (what SetupSecurityMounts does)
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}

	// Verify hook file still exists
	content, err := os.ReadFile(hookFile)
	if err != nil {
		t.Fatalf("Failed to read hook file: %v", err)
	}

	if string(content) != hookContent {
		t.Errorf("Hook content was modified. Expected %q, got %q", hookContent, string(content))
	}
}

func TestEnsureProtectedExists_CreatesMissingDir(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	vscodePath := filepath.Join(tmpDir, ".vscode")
	if err := ensureProtectedExists(tmpDir, vscodePath, ".vscode"); err != nil {
		t.Fatalf("ensureProtectedExists returned error: %v", err)
	}

	info, err := os.Stat(vscodePath)
	if err != nil {
		t.Fatalf("Expected .vscode to exist, got err: %v", err)
	}
	if !info.IsDir() {
		t.Errorf("Expected .vscode to be a directory")
	}
	if info.Mode().Perm() != 0o755 {
		t.Errorf("Expected mode 0755, got %o", info.Mode().Perm())
	}
}

func TestEnsureProtectedExists_CreatesMissingHuskyDir(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	huskyPath := filepath.Join(tmpDir, ".husky")
	if err := ensureProtectedExists(tmpDir, huskyPath, ".husky"); err != nil {
		t.Fatalf("ensureProtectedExists returned error: %v", err)
	}

	info, err := os.Stat(huskyPath)
	if err != nil {
		t.Fatalf("Expected .husky to exist, got err: %v", err)
	}
	if !info.IsDir() {
		t.Errorf("Expected .husky to be a directory")
	}
	if info.Mode().Perm() != 0o755 {
		t.Errorf("Expected mode 0755, got %o", info.Mode().Perm())
	}
}

func TestEnsureProtectedExists_PreservesExistingDir(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	vscodePath := filepath.Join(tmpDir, ".vscode")
	if err := os.MkdirAll(vscodePath, 0o755); err != nil {
		t.Fatalf("Failed to pre-create .vscode: %v", err)
	}

	tasksPath := filepath.Join(vscodePath, "tasks.json")
	original := []byte(`{"version": "2.0.0", "tasks": []}` + "\n")
	if err := os.WriteFile(tasksPath, original, 0o644); err != nil {
		t.Fatalf("Failed to write tasks.json: %v", err)
	}

	if err := ensureProtectedExists(tmpDir, vscodePath, ".vscode"); err != nil {
		t.Fatalf("ensureProtectedExists returned error: %v", err)
	}

	after, err := os.ReadFile(tasksPath)
	if err != nil {
		t.Fatalf("Failed to read tasks.json after call: %v", err)
	}
	if string(after) != string(original) {
		t.Errorf("tasks.json content changed: got %q, want %q", after, original)
	}
}

func TestEnsureProtectedExists_PreservesExistingFile(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	gitDir := filepath.Join(tmpDir, ".git")
	if err := os.Mkdir(gitDir, 0o755); err != nil {
		t.Fatalf("Failed to create .git: %v", err)
	}

	configPath := filepath.Join(gitDir, "config")
	original := []byte("[core]\n\trepositoryformatversion = 0\n")
	if err := os.WriteFile(configPath, original, 0o644); err != nil {
		t.Fatalf("Failed to write .git/config: %v", err)
	}

	if err := ensureProtectedExists(tmpDir, configPath, ".git/config"); err != nil {
		t.Fatalf("ensureProtectedExists returned error: %v", err)
	}

	after, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("Failed to read .git/config after call: %v", err)
	}
	if string(after) != string(original) {
		t.Errorf(".git/config content changed: got %q, want %q", after, original)
	}
}

func TestEnsureProtectedExists_CreatesFilePlaceholderWhenParentExists(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	gitDir := filepath.Join(tmpDir, ".git")
	if err := os.Mkdir(gitDir, 0o755); err != nil {
		t.Fatalf("Failed to create .git: %v", err)
	}

	configPath := filepath.Join(gitDir, "config")
	if err := ensureProtectedExists(tmpDir, configPath, ".git/config"); err != nil {
		t.Fatalf("ensureProtectedExists returned error: %v", err)
	}

	info, err := os.Lstat(configPath)
	if err != nil {
		t.Fatalf("Expected .git/config placeholder to exist, got err: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Errorf("Expected regular file, got mode %v", info.Mode())
	}
	if info.Size() != 0 {
		t.Errorf("Expected empty placeholder, got size %d", info.Size())
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("Expected mode 0644, got %o", info.Mode().Perm())
	}
}

func TestEnsureProtectedExists_FilePlaceholderParentMissing(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// .git/ does NOT exist
	configPath := filepath.Join(tmpDir, ".git", "config")
	err = ensureProtectedExists(tmpDir, configPath, ".git/config")
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Expected os.ErrNotExist, got %v", err)
	}

	// .git/ must not have been created.
	if _, statErr := os.Lstat(filepath.Join(tmpDir, ".git")); !os.IsNotExist(statErr) {
		t.Errorf(".git/ should not be created when parent is missing, stat err=%v", statErr)
	}
}

// .claude/settings.json must be materialized even when the .claude dir is
// absent (the planting case): the parent dir is auto-created (writable) and the
// settings file gets an empty read-only placeholder. Regression for #504 — an
// agent must not be able to plant an absent settings file.
func TestEnsureProtectedExists_ClaudeSettingsCreatesParentAndPlaceholder(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// .claude/ does NOT exist yet.
	settingsPath := filepath.Join(tmpDir, ".claude", "settings.json")
	if err := ensureProtectedExists(tmpDir, settingsPath, ".claude/settings.json"); err != nil {
		t.Fatalf("ensureProtectedExists returned error: %v", err)
	}

	// .claude/ was auto-created as a real directory.
	dirInfo, err := os.Lstat(filepath.Join(tmpDir, ".claude"))
	if err != nil || !dirInfo.IsDir() {
		t.Fatalf("expected .claude/ to be auto-created as a dir, info=%v err=%v", dirInfo, err)
	}
	// The settings file is an empty regular placeholder ready for the RO mount.
	info, err := os.Lstat(settingsPath)
	if err != nil {
		t.Fatalf("expected .claude/settings.json placeholder, got err: %v", err)
	}
	if !info.Mode().IsRegular() || info.Size() != 0 {
		t.Errorf("expected empty regular placeholder, got mode=%v size=%d", info.Mode(), info.Size())
	}
}

// When .claude already exists but the settings file is absent, the placeholder
// is still materialized (parent already present).
func TestEnsureProtectedExists_ClaudeSettingsPlaceholderWhenDirExists(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	if err := os.Mkdir(filepath.Join(tmpDir, ".claude"), 0o755); err != nil {
		t.Fatalf("Failed to create .claude: %v", err)
	}

	localPath := filepath.Join(tmpDir, ".claude", "settings.local.json")
	if err := ensureProtectedExists(tmpDir, localPath, ".claude/settings.local.json"); err != nil {
		t.Fatalf("ensureProtectedExists returned error: %v", err)
	}
	info, err := os.Lstat(localPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
		t.Errorf("expected empty regular placeholder, info=%v err=%v", info, err)
	}
}

// .codex/config.toml gets the same planting protection as the Claude settings
// files (#698): parent auto-created, empty read-only placeholder materialized —
// a contained agent must not be able to plant project-scoped codex config that
// a host codex session could auto-execute (notify commands, MCP launchers).
func TestEnsureProtectedExists_CodexConfigCreatesParentAndPlaceholder(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// .codex/ does NOT exist yet.
	configPath := filepath.Join(tmpDir, ".codex", "config.toml")
	if err := ensureProtectedExists(tmpDir, configPath, ".codex/config.toml"); err != nil {
		t.Fatalf("ensureProtectedExists returned error: %v", err)
	}

	dirInfo, err := os.Lstat(filepath.Join(tmpDir, ".codex"))
	if err != nil || !dirInfo.IsDir() {
		t.Fatalf("expected .codex/ to be auto-created as a dir, info=%v err=%v", dirInfo, err)
	}
	info, err := os.Lstat(configPath)
	if err != nil {
		t.Fatalf("expected .codex/config.toml placeholder, got err: %v", err)
	}
	if !info.Mode().IsRegular() || info.Size() != 0 {
		t.Errorf("expected empty regular placeholder, got mode=%v size=%d", info.Mode(), info.Size())
	}
}

func TestEnsureProtectedExists_SymlinkNotFollowed(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create a real sibling target directory
	targetDir := filepath.Join(tmpDir, "target")
	if err := os.Mkdir(targetDir, 0o755); err != nil {
		t.Fatalf("Failed to create target dir: %v", err)
	}

	// Create .vscode as a symlink to the target
	vscodePath := filepath.Join(tmpDir, ".vscode")
	if err := os.Symlink(targetDir, vscodePath); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	if err := ensureProtectedExists(tmpDir, vscodePath, ".vscode"); err != nil {
		t.Errorf("ensureProtectedExists returned error for existing symlink: %v", err)
	}

	// Verify the symlink itself is unchanged (still a symlink).
	info, err := os.Lstat(vscodePath)
	if err != nil {
		t.Fatalf("Failed to Lstat .vscode: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("Expected .vscode to remain a symlink, got mode %v", info.Mode())
	}
}

func TestEnsureProtectedExists_UserAddedMissingDirNotCreated(t *testing.T) {
	// A user-added missing directory-type path (e.g. ".idea") must NOT be
	// auto-materialized. Returns os.ErrNotExist so the caller skips silently.
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	ideaPath := filepath.Join(tmpDir, ".idea")
	err = ensureProtectedExists(tmpDir, ideaPath, ".idea")
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Expected os.ErrNotExist for user-added missing path, got %v", err)
	}
	if _, statErr := os.Lstat(ideaPath); !os.IsNotExist(statErr) {
		t.Errorf(".idea must not be created for user-added missing path, stat err=%v", statErr)
	}
}

func TestEnsureProtectedExists_UserAddedMissingMakefileNotCreatedAsDir(t *testing.T) {
	// The copilot-flagged regression: a user-added "Makefile" must NOT be
	// created as a directory (which would break the user's build).
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	makefilePath := filepath.Join(tmpDir, "Makefile")
	err = ensureProtectedExists(tmpDir, makefilePath, "Makefile")
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Expected os.ErrNotExist for missing Makefile, got %v", err)
	}
	if _, statErr := os.Lstat(makefilePath); !os.IsNotExist(statErr) {
		t.Errorf("Makefile must not be created, stat err=%v", statErr)
	}
}

func TestEnsureProtectedExists_PreservesExistingUserAddedDir(t *testing.T) {
	// A user-added directory that DOES already exist must be left alone
	// (returns nil, doesn't clobber) so the caller can mount it RO.
	tmpDir, err := os.MkdirTemp("", "ensure-exists-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	ideaPath := filepath.Join(tmpDir, ".idea")
	if err := os.Mkdir(ideaPath, 0o755); err != nil {
		t.Fatalf("Failed to pre-create .idea: %v", err)
	}
	marker := filepath.Join(ideaPath, "workspace.xml")
	if err := os.WriteFile(marker, []byte("<project/>"), 0o644); err != nil {
		t.Fatalf("Failed to write marker: %v", err)
	}

	if err := ensureProtectedExists(tmpDir, ideaPath, ".idea"); err != nil {
		t.Errorf("Expected nil for existing user-added path, got %v", err)
	}

	content, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("marker file disappeared: %v", err)
	}
	if string(content) != "<project/>" {
		t.Errorf("marker content changed: got %q", string(content))
	}
}

func TestValidateRelPath(t *testing.T) {
	tests := []struct {
		name    string
		relPath string
		wantErr bool
	}{
		{"valid simple", ".vscode", false},
		{"valid nested", ".git/hooks", false},
		{"empty", "", true},
		{"absolute", "/etc/passwd", true},
		{"dotdot", "..", true},
		{"dot", ".", true},
		{"leading dotdot", "../etc", true},
		{"inner dotdot", "foo/../bar", true},
		{"trailing dotdot", "foo/..", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRelPath(tt.relPath)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateRelPath(%q) err=%v, wantErr=%v", tt.relPath, err, tt.wantErr)
			}
		})
	}
}

func TestSafeMkdirAll_RejectsSymlinkedParent(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "safe-mkdir-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create a sibling target directory outside the "workspace".
	outsideDir, err := os.MkdirTemp("", "outside-*")
	if err != nil {
		t.Fatalf("Failed to create outside dir: %v", err)
	}
	defer os.RemoveAll(outsideDir)

	// Create a symlink inside the workspace pointing outside.
	linkPath := filepath.Join(tmpDir, "evil")
	if err := os.Symlink(outsideDir, linkPath); err != nil {
		t.Fatalf("Failed to create symlink: %v", err)
	}

	// Attempting to create a child under the symlinked parent must be rejected.
	target := filepath.Join(tmpDir, "evil", "child")
	err = safeMkdirAll(tmpDir, target, "evil/child")
	if err == nil {
		t.Fatal("safeMkdirAll should have rejected symlinked parent, got nil")
	}
	if !strings.Contains(err.Error(), "symlink") {
		t.Errorf("Expected symlink-related error, got: %v", err)
	}

	// The target must not exist under the symlink target either.
	if _, statErr := os.Lstat(filepath.Join(outsideDir, "child")); !os.IsNotExist(statErr) {
		t.Errorf("target must not be created outside workspace, stat err=%v", statErr)
	}
}

func TestSetupProtectedPath_RejectsAbsolutePath(t *testing.T) {
	// Absolute path in protected_paths must be rejected (non-ErrNotExist,
	// so the caller surfaces the error rather than skipping silently).
	tmpDir, err := os.MkdirTemp("", "setup-protected-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	_, err = SetupSecurityMounts(nil, tmpDir, "/workspace", []string{"/etc/passwd"}, false, nil, NestedGitScan{}, false)
	if err == nil {
		t.Fatal("Expected error for absolute protected path, got nil")
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Errorf("Expected validation error, got ErrNotExist: %v", err)
	}
	// Sanity: nothing was created on the host.
	if _, statErr := os.Lstat("/etc/passwd.coi"); !os.IsNotExist(statErr) {
		t.Errorf("unexpected state: %v", statErr)
	}
}

func TestSetupProtectedPath_RejectsTraversal(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "setup-protected-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	_, err = SetupSecurityMounts(nil, tmpDir, "/workspace", []string{"../outside"}, false, nil, NestedGitScan{}, false)
	if err == nil {
		t.Fatal("Expected error for traversal protected path, got nil")
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Errorf("Expected validation error, got ErrNotExist: %v", err)
	}
}

// ExpandGitWorktreeProtectedPaths must add an entry for each per-worktree
// config.worktree file, creating an absent one, and leave inputs unchanged
// when there are no worktrees.
func TestExpandGitWorktreeProtectedPaths(t *testing.T) {
	tmp := t.TempDir()
	in := []string{".git/config"}

	// No .git/worktrees → unchanged.
	if out := ExpandGitWorktreeProtectedPaths(tmp, in, nil); len(out) != len(in) {
		t.Fatalf("expected no expansion without .git/worktrees, got %v", out)
	}

	// A real worktree with a config.worktree file.
	wtDir := filepath.Join(tmp, ".git", "worktrees", "wt")
	if err := os.MkdirAll(wtDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, "config.worktree"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	// A non-dir entry is ignored; a worktree without config.worktree gets an
	// empty one.
	if err := os.WriteFile(filepath.Join(tmp, ".git", "worktrees", "stray"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, ".git", "worktrees", "noconfig"), 0o755); err != nil {
		t.Fatal(err)
	}

	out := ExpandGitWorktreeProtectedPaths(tmp, in, nil)
	want := filepath.Join(".git", "worktrees", "wt", "config.worktree")
	created := filepath.Join(".git", "worktrees", "noconfig", "config.worktree")
	assertContainsAll(t, out, []string{want, created})
	if len(out) != len(in)+2 {
		t.Errorf("expected exactly two added paths, got %v", out)
	}
	if data, err := os.ReadFile(filepath.Join(tmp, created)); err != nil || len(data) != 0 {
		t.Errorf("%s = %q, %v; want an empty placeholder", created, data, err)
	}
	if _, err := os.Lstat(filepath.Join(tmp, ".git", "worktrees", "noconfig", "commondir")); !os.IsNotExist(err) {
		t.Errorf("absent commondir must not be created: %v", err)
	}

	// disable_protection must suppress expansion — the discovered worktree config
	// is not resurrected when the user turned all protection off.
	sec := &config.SecurityConfig{DisableProtection: true}
	if out := ExpandGitWorktreeProtectedPaths(tmp, in, sec); len(out) != len(in) {
		t.Errorf("disable_protection should suppress worktree expansion, got %v", out)
	}

	// writable_paths must opt a specific discovered worktree config out of protection.
	sec = &config.SecurityConfig{WritablePaths: []string{want}}
	out = ExpandGitWorktreeProtectedPaths(tmp, in, sec)
	for _, p := range out {
		if p == want {
			t.Errorf("writable_paths entry %q should be excluded from expansion, got %v", want, out)
		}
	}

	// Idempotent: expanding an already-expanded list must not duplicate the entry
	// (a duplicate would collide on the derived device name and fail the 2nd mount).
	expanded := ExpandGitWorktreeProtectedPaths(tmp, in, nil)
	again := ExpandGitWorktreeProtectedPaths(tmp, expanded, nil)
	if len(again) != len(expanded) {
		t.Errorf("re-expanding an expanded list must be a no-op, got %v then %v", expanded, again)
	}
	count := 0
	for _, p := range again {
		if p == want {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected %q exactly once after double expansion, got %d (%v)", want, count, again)
	}
}

// recordingDevices is a container.ContainerDevices that records MountDisk calls,
// so a test can assert what SetupSecurityMounts actually mounted.
type recordingDevices struct {
	mounts []mountedDevice
}

type mountedDevice struct {
	name, source, path string
	shift, readonly    bool
}

func (r *recordingDevices) MountDisk(name, source, path string, shift, readonly bool) error {
	r.mounts = append(r.mounts, mountedDevice{name, source, path, shift, readonly})
	return nil
}
func (r *recordingDevices) AddProxyDevice(_, _, _ string, _, _ int) error { return nil }

func (r *recordingDevices) AddHostPortDevice(name, listenAddr string, hostPort, containerPort int) error {
	return nil
}
func (r *recordingDevices) RemoveDevice(_ string) error    { return nil }
func (r *recordingDevices) ListDevices() ([]string, error) { return nil, nil }
func (r *recordingDevices) SetTmpfsSize(_ string) error    { return nil }

// SetupSecurityMounts must expand the dynamic per-worktree git configs itself —
// the single chokepoint every caller passes through (issue #545). Passing an EMPTY
// static list plus an on-disk .git/worktrees/<name>/config.worktree must still
// result in that file being mounted read-only, proving no caller has to remember
// to expand.
func TestSetupSecurityMounts_ExpandsWorktreeConfigsAtChokepoint(t *testing.T) {
	tmp := t.TempDir()
	wtDir := filepath.Join(tmp, ".git", "worktrees", "wt")
	if err := os.MkdirAll(wtDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, "config.worktree"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rec := &recordingDevices{}
	effective, err := SetupSecurityMounts(rec, tmp, "/workspace", nil, false, nil, NestedGitScan{}, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := filepath.Join(".git", "worktrees", "wt", "config.worktree")
	inList := false
	for _, p := range effective {
		if p == want {
			inList = true
		}
	}
	if !inList {
		t.Errorf("expected %q in returned effective paths, got %v", want, effective)
	}

	wantContainerPath := filepath.Join("/workspace", want)
	mounted := false
	for _, m := range rec.mounts {
		if m.path == wantContainerPath {
			mounted = true
			if !m.readonly {
				t.Errorf("worktree config mounted but not read-only: %+v", m)
			}
		}
	}
	if !mounted {
		t.Errorf("SetupSecurityMounts did not mount %q through the chokepoint; mounts=%+v", wantContainerPath, rec.mounts)
	}

	// disable_protection at the chokepoint: nothing is expanded or mounted.
	rec2 := &recordingDevices{}
	eff2, err := SetupSecurityMounts(rec2, tmp, "/workspace", nil, false, &config.SecurityConfig{DisableProtection: true}, NestedGitScan{}, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(eff2) != 0 || len(rec2.mounts) != 0 {
		t.Errorf("disable_protection must mount nothing at the chokepoint, got paths=%v mounts=%+v", eff2, rec2.mounts)
	}
}

// A protected path that cannot be mounted fails the setup with an error
// naming it, after every later path, the nested git entries and the parent
// pins were tried: one failure skips nothing.
func TestSetupSecurityMounts_MountFailureTriesEveryPath(t *testing.T) {
	tmp := t.TempDir()
	mkGitDir(t, tmp, ".git")
	mkGitDir(t, tmp, ".git/modules/lib")
	if err := os.MkdirAll(filepath.Join(tmp, ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}
	later := []string{"/workspace/.git/config", "/workspace/.vscode", "/workspace/.git/modules/lib/hooks", "/workspace/.git/modules/lib/config", "/workspace/.git/modules"}

	for _, batch := range []bool{true, false} {
		dev, f := newTakenDevices(batch, "/workspace/.git/hooks")
		_, err := SetupSecurityMounts(dev, tmp, "/workspace", []string{".git/hooks", ".git/config", ".vscode"}, false, nil, NestedGitScan{}, false)
		if want := ".git/hooks: More than one disk device uses the same path"; !errors.Is(err, ErrProtectFailed) || !strings.Contains(err.Error(), want) {
			t.Errorf("batch=%v: want ErrProtectFailed naming %q, got %v", batch, want, err)
		}
		for _, p := range later {
			if !slices.Contains(f.mounted(), p) {
				t.Errorf("batch=%v: %s skipped after the .git/hooks failure, mounted %v", batch, p, f.mounted())
			}
		}
	}
}

// A nested git entry that cannot be mounted fails the setup with an error
// naming it; the other nested entries and the parent pins are still mounted.
func TestSetupSecurityMounts_NestedMountFailureNamesEntry(t *testing.T) {
	tmp := t.TempDir()
	mkGitDir(t, tmp, ".git")
	mkGitDir(t, tmp, ".git/modules/lib")
	bad := "/workspace/.git/modules/lib/config"

	for _, batch := range []bool{true, false} {
		dev, f := newTakenDevices(batch, bad)
		_, err := SetupSecurityMounts(dev, tmp, "/workspace", []string{".git/hooks"}, false, nil, NestedGitScan{}, false)
		if !errors.Is(err, ErrProtectFailed) || !strings.Contains(err.Error(), bad+": More than one disk device uses the same path") {
			t.Errorf("batch=%v: want ErrProtectFailed naming %s, got %v", batch, bad, err)
		}
		for _, p := range []string{"/workspace/.git/hooks", "/workspace/.git/modules/lib/hooks", "/workspace/.git/modules/lib/commondir", "/workspace/.git/modules", "/workspace/.git/modules/lib/info"} {
			if !slices.Contains(f.mounted(), p) {
				t.Errorf("batch=%v: %s skipped after the %s failure, mounted %v", batch, p, bad, f.mounted())
			}
		}
	}
}

// A missing protected path is still skipped silently: nothing to protect.
func TestSetupSecurityMounts_MissingPathIsNotAFailure(t *testing.T) {
	tmp := t.TempDir()
	dev, f := newTakenDevices(true)
	if _, err := SetupSecurityMounts(dev, tmp, "/workspace", []string{".git/hooks", "missing/dir"}, false, nil, NestedGitScan{}, false); err != nil {
		t.Fatalf("want no error for missing paths, got %v", err)
	}
	if len(f.mounted()) != 0 {
		t.Errorf("want no mounts, got %v", f.mounted())
	}
}

// A protected path that cannot be mounted aborts the session start: the
// error reaches the caller instead of a warning.
func TestApplySessionSecurity_MountFailureAbortsStart(t *testing.T) {
	ws := t.TempDir()
	mkGitDir(t, ws, ".git")
	var logged []string
	opts := SetupOptions{WorkspacePath: ws, Logger: func(s string) { logged = append(logged, s) }}
	opts.Security.ProtectedPaths = []string{".git/hooks", ".git/config"}
	_, f := newTakenDevices(true, "/workspace/.git/hooks")

	_, _, err := applySessionSecurity(takenManager{d: f}, opts, "/workspace", false, nil, false, "c1", NestedGitScan{})
	if !errors.Is(err, ErrProtectFailed) || !strings.Contains(err.Error(), ".git/hooks") {
		t.Fatalf("want ErrProtectFailed naming .git/hooks, got %v (logged %q)", err, logged)
	}
	if !slices.Contains(f.mounted(), "/workspace/.git/config") {
		t.Errorf(".git/config skipped after the .git/hooks failure, mounted %v", f.mounted())
	}
}

// The startup log counts the protected paths instead of listing them.
func TestApplySessionSecurity_LogsProtectedPathCounts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	for _, d := range []string{".vscode", ".husky"} {
		if err := os.Mkdir(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	common := t.TempDir()
	if err := os.Mkdir(filepath.Join(common, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	var logged []string
	opts := SetupOptions{WorkspacePath: ws, Logger: func(s string) { logged = append(logged, s) }}
	opts.Security.ProtectedPaths = []string{".vscode", ".husky"}

	if _, _, err := applySessionSecurity(&sessionMountRecorder{}, opts, "/workspace", false, &GitWorktreeLayout{CommonDir: common}, false, "c1", NestedGitScan{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(logged, "Protected paths (mounted read-only): 2") {
		t.Errorf("no protected path count in %q", logged)
	}
	commonLine := regexp.MustCompile(`^Protected git common-dir paths \(read-only\): \d+$`)
	if !slices.ContainsFunc(logged, commonLine.MatchString) {
		t.Errorf("no common-dir path count in %q", logged)
	}
	for _, l := range logged {
		if strings.Contains(l, ".vscode") || strings.Contains(l, common) {
			t.Errorf("startup log lists a path: %q", l)
		}
	}
}

// The host-immutable startup line counts the paths instead of listing them.
func TestApplySessionSecurity_LogsImmutablePathCount(t *testing.T) {
	skipUnlessImmutableCapable(t)
	t.Setenv("HOME", t.TempDir())
	origDir := immutableManifestDir
	t.Cleanup(func() { immutableManifestDir = origDir })
	manifestTmp := t.TempDir()
	immutableManifestDir = func() (string, error) { return manifestTmp, nil }
	ws := t.TempDir()
	for _, d := range []string{".vscode", ".husky"} {
		if err := os.Mkdir(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var logged []string
	opts := SetupOptions{WorkspacePath: ws, Logger: func(s string) { logged = append(logged, s) }}
	opts.Security.ProtectedPaths = []string{".vscode", ".husky"}
	opts.Security.HostImmutable = true

	_, hasImmutable, err := applySessionSecurity(&sessionMountRecorder{}, opts, "/workspace", false, nil, false, "immutable-count", NestedGitScan{})
	t.Cleanup(func() { RemoveImmutable("immutable-count", func(string) {}) })
	if err != nil || !hasImmutable {
		t.Fatalf("applySessionSecurity: immutable %v, err %v", hasImmutable, err)
	}
	if !slices.Contains(logged, "Host-side immutable protection applied: 2") {
		t.Errorf("no immutable path count in %q", logged)
	}
	for _, l := range logged {
		if strings.Contains(l, ".vscode") {
			t.Errorf("startup log lists a path: %q", l)
		}
	}
}

// Entries that clean to the same path are mounted once: Incus refuses a
// second device with the same name, which must not abort the start.
func TestSetupSecurityMounts_DuplicateEntriesMountOnce(t *testing.T) {
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}
	dev := &incusLikeManager{paths: map[string]string{}}
	if err := os.MkdirAll(filepath.Join(tmp, ".husky"), 0o755); err != nil {
		t.Fatal(err)
	}
	eff, err := SetupSecurityMounts(dev, tmp, "/workspace", []string{".vscode", "./.vscode", ".vscode/", ".husky", "../x"}, false, nil, NestedGitScan{}, false)
	if errors.Is(err, ErrProtectFailed) {
		t.Fatalf("want no ErrProtectFailed for duplicate entries, got %v", err)
	}
	if want := []string{".vscode", ".husky", "../x"}; !slices.Equal(eff, want) {
		t.Errorf("want paths %v, got %v", want, eff)
	}
	if len(dev.paths) != 2 {
		t.Errorf("want one .vscode and one .husky mount, got %v", dev.paths)
	}
}

// A missing default path whose placeholder cannot be created (an unwritable
// workspace) has nothing to protect: a warning, not ErrProtectFailed.
func TestSetupSecurityMounts_UnwritableWorkspaceWarns(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	claude := filepath.Join(tmp, ".claude")
	if err := os.Mkdir(claude, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tmp, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(tmp, 0o755); _ = os.Chmod(claude, 0o755) })
	dev, f := newTakenDevices(true)
	_, err := SetupSecurityMounts(dev, tmp, "/workspace", []string{".vscode", ".husky", ".claude/settings.json", ".git"}, false, nil, NestedGitScan{}, false)
	if err == nil || errors.Is(err, ErrProtectFailed) {
		t.Fatalf("want a warning, not ErrProtectFailed, got %v", err)
	}
	for _, want := range []string{".vscode", ".husky", "placeholder .claude/settings.json"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("warning %q does not name %s", err, want)
		}
	}
	if !slices.Contains(f.mounted(), "/workspace/.git") {
		t.Errorf(".git skipped after the placeholder failures, mounted %v", f.mounted())
	}
}

// Entries that name no workspace path are warnings, not failures: there is
// nothing to protect. The valid entries after them are still mounted.
func TestSetupSecurityMounts_InvalidEntriesWarn(t *testing.T) {
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}
	dev, f := newTakenDevices(true)
	_, err := SetupSecurityMounts(dev, tmp, "/workspace", []string{"../x", "/etc/passwd", "", ".vscode"}, false, nil, NestedGitScan{}, false)
	if err == nil || errors.Is(err, ErrProtectFailed) {
		t.Fatalf("want a warning, not ErrProtectFailed, got %v", err)
	}
	for _, want := range []string{`"../x"`, `"/etc/passwd"`, "protected path is empty"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("warning %q does not name %s", err, want)
		}
	}
	if !slices.Contains(f.mounted(), "/workspace/.vscode") {
		t.Errorf(".vscode skipped after the invalid entries, mounted %v", f.mounted())
	}
}

// A protected path below a parent that is a file cannot exist: it is
// skipped like a missing path, not a failure.
func TestSetupSecurityMounts_ParentIsFileIsNotAFailure(t *testing.T) {
	tmp := t.TempDir()
	for _, f := range []string{".claude", ".idea"} {
		if err := os.WriteFile(filepath.Join(tmp, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dev, f := newTakenDevices(true)
	_, err := SetupSecurityMounts(dev, tmp, "/workspace", []string{".claude/settings.json", ".claude/settings.local.json", ".idea/x/y"}, false, nil, NestedGitScan{}, false)
	if err != nil {
		t.Fatalf("want no error, got %v", err)
	}
	if len(f.mounted()) != 0 {
		t.Errorf("want no mounts, got %v", f.mounted())
	}
}

// A dir created by another start between the Lstat and the Mkdir exists:
// it is mounted read-only, not skipped with a warning.
func TestSetupSecurityMounts_MkdirRaceStillMounts(t *testing.T) {
	tmp := t.TempDir()
	orig := mkdir
	t.Cleanup(func() { mkdir = orig })
	mkdir = func(path string, perm os.FileMode) error {
		if err := orig(path, perm); err != nil {
			return err
		}
		return orig(path, perm)
	}
	dev, f := newTakenDevices(false)
	_, err := SetupSecurityMounts(dev, tmp, "/workspace", []string{".husky"}, false, nil, NestedGitScan{}, false)
	if err != nil {
		t.Fatalf("want no error after a lost mkdir race, got %v", err)
	}
	if !slices.Contains(f.mounted(), "/workspace/.husky") {
		t.Errorf(".husky not mounted after a lost mkdir race, mounted %v", f.mounted())
	}
}

// A symlink or file that wins the mkdir race is not a dir coi can protect:
// the start fails closed and nothing is mounted at that path.
func TestSetupSecurityMounts_MkdirRaceNonDirFailsClosed(t *testing.T) {
	target := t.TempDir()
	plants := map[string]func(path string) error{
		"symlink": func(path string) error { return os.Symlink(target, path) },
		"file":    func(path string) error { return os.WriteFile(path, nil, 0o644) },
	}
	for name, plant := range plants {
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			orig := mkdir
			t.Cleanup(func() { mkdir = orig })
			mkdir = func(path string, _ os.FileMode) error {
				if err := plant(path); err != nil {
					return err
				}
				return os.ErrExist
			}
			dev, f := newTakenDevices(false)
			_, err := SetupSecurityMounts(dev, tmp, "/workspace", []string{".husky"}, false, nil, NestedGitScan{}, false)
			if !errors.Is(err, ErrProtectFailed) || !strings.Contains(err.Error(), ".husky") {
				t.Fatalf("want ErrProtectFailed naming .husky, got %v", err)
			}
			if slices.Contains(f.mounted(), "/workspace/.husky") {
				t.Errorf(".husky mounted after a %s won the race", name)
			}
		})
	}
}
