package session

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/instance"
)

// vmWorkspace is a workspace with a repo's default protected entries present.
func vmWorkspace(t *testing.T) string {
	t.Helper()
	ws := t.TempDir()
	for _, d := range []string{".git/hooks", ".vscode"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{".git/config", ".mcp.json"} {
		if err := os.WriteFile(filepath.Join(ws, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return ws
}

// recordImmutable replaces the immutable setters: it records every path and
// fails the ones failOn names.
func recordImmutable(t *testing.T, failOn string) *[]string {
	t.Helper()
	origF, origT, origDir := setImmutableFile, setImmutableTree, immutableManifestDir
	t.Cleanup(func() { setImmutableFile, setImmutableTree, immutableManifestDir = origF, origT, origDir })
	manifests := t.TempDir()
	immutableManifestDir = func() (string, error) { return manifests, nil }
	var got []string
	rec := func(p string) error {
		got = append(got, p)
		if failOn != "" && strings.HasSuffix(p, failOn) {
			return errors.New("operation not permitted")
		}
		return nil
	}
	setImmutableFile, setImmutableTree = rec, rec
	return &got
}

// A VM + the default protected paths: no protect device at all, and the host
// immutable bit is set on every effective path that exists.
func TestApplySessionSecurity_VMUsesTheImmutableBitAlone(t *testing.T) {
	ws := vmWorkspace(t)
	set := recordImmutable(t, "")
	defCfg := config.GetDefaultConfig()
	var logs []string
	opts := SetupOptions{Instance: instance.VM(), WorkspacePath: ws, Logger: func(s string) { logs = append(logs, s) }}
	opts.Security.ProtectedPaths = defCfg.Security.GetEffectiveProtectedPaths()
	opts.Security.HostImmutable = true
	opts.Security.Config = &defCfg.Security

	mgr := &sessionMountRecorder{}
	effective, hasImmutable, err := applySessionSecurity(mgr, opts, "/workspace", false, nil, false, "vm-prot-1", NestedGitScan{})
	if err != nil || !hasImmutable {
		t.Fatalf("err=%v hasImmutable=%v", err, hasImmutable)
	}
	if len(mgr.paths) != 0 {
		t.Errorf("a VM got protect devices: %v", mgr.paths)
	}
	for _, rel := range []string{".git/hooks", ".git/config", ".vscode", ".mcp.json"} {
		if !slices.Contains(effective, rel) {
			t.Errorf("effective paths lack %s: %v", rel, effective)
		}
		if !slices.Contains(*set, filepath.Join(ws, rel)) {
			t.Errorf("the immutable bit was not set on %s; set on %v", rel, *set)
		}
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "enforced by the host immutable bit") || strings.Contains(joined, "read-only bind mounts") {
		t.Errorf("logs:\n%s", joined)
	}
}

// A VM + a path the bit cannot be set on: a session error naming the path (the
// pipeline then removes the VM), and the manifest keeps what was applied.
func TestApplySessionSecurity_VMImmutableFailureIsAnError(t *testing.T) {
	ws := vmWorkspace(t)
	set := recordImmutable(t, ".vscode")
	defCfg := config.GetDefaultConfig()
	opts := SetupOptions{Instance: instance.VM(), WorkspacePath: ws, Logger: func(string) {}}
	opts.Security.ProtectedPaths = defCfg.Security.GetEffectiveProtectedPaths()
	opts.Security.HostImmutable = true
	opts.Security.Config = &defCfg.Security

	_, hasImmutable, err := applySessionSecurity(&sessionMountRecorder{}, opts, "/workspace", false, nil, false, "vm-prot-2", NestedGitScan{})
	if err == nil || !strings.Contains(err.Error(), `".vscode"`) || !strings.Contains(err.Error(), "operation not permitted") {
		t.Fatalf("err = %v, want one naming .vscode", err)
	}
	if !hasImmutable {
		t.Error("hasImmutable = false although earlier paths were set: the caller must still be able to clear them")
	}
	if len(*set) == 0 {
		t.Error("nothing was attempted")
	}
	if m := loadImmutableManifest("vm-prot-2"); m == nil || len(m.Paths) == 0 {
		t.Error("no manifest of the paths already set: `coi clean` could not clear them")
	}
}

// A VM whose immutable lock manifest cannot be saved sets no bit at all: the
// manifest is saved first, so there is never a bit nobody can clear.
func TestVMHostProtection_ManifestSaveFailureSetsNoBit(t *testing.T) {
	ws := vmWorkspace(t)
	set := recordImmutable(t, "")
	immutableManifestDir = func() (string, error) { return "", errors.New("no manifest dir") }
	_, applied, err := VMHostProtection(ws, []string{".vscode", ".mcp.json"}, nil, NestedGitScan{}, false, true, "vm-prot-4", func(string) {})
	if err == nil || !strings.Contains(err.Error(), "cannot save the immutable lock manifest") {
		t.Fatalf("err = %v", err)
	}
	if len(*set) != 0 || len(applied) != 0 {
		t.Errorf("bits set despite the failed manifest save: set=%v applied=%v", *set, applied)
	}
}

// A set that fails halfway leaves a manifest naming every path, the failing one
// included, so `coi clean` clears a partly marked tree.
func TestVMHostProtection_FailedSetLeavesManifestNamingEverything(t *testing.T) {
	ws := vmWorkspace(t)
	recordImmutable(t, ".mcp.json")
	_, _, err := VMHostProtection(ws, []string{".vscode", ".mcp.json"}, nil, NestedGitScan{}, false, true, "vm-prot-5", func(string) {})
	if err == nil || !strings.Contains(err.Error(), ".mcp.json") {
		t.Fatalf("err = %v", err)
	}
	m := loadImmutableManifest("vm-prot-5")
	if m == nil || !slices.Contains(m.Paths, ".vscode") || !slices.Contains(m.Paths, ".mcp.json") {
		t.Errorf("manifest = %+v, want both paths named", m)
	}
}

// host_immutable off with protected paths present is an error for a VM.
func TestVMHostProtection_RequiresHostImmutable(t *testing.T) {
	ws := vmWorkspace(t)
	recordImmutable(t, "")
	_, _, err := VMHostProtection(ws, []string{".vscode"}, nil, NestedGitScan{}, false, false, "vm-prot-3", func(string) {})
	if err == nil || !strings.Contains(err.Error(), "host_immutable = true") {
		t.Fatalf("err = %v", err)
	}
}

// No protected path present: nothing to protect, no error even without the bit.
func TestVMHostProtection_NothingPresentIsFine(t *testing.T) {
	recordImmutable(t, "")
	eff, applied, err := VMHostProtection(t.TempDir(), []string{"custom-dir"}, nil, NestedGitScan{}, false, false, "vm-prot-4", func(string) {})
	if err != nil || len(eff) != 0 || len(applied) != 0 {
		t.Errorf("eff=%v applied=%v err=%v", eff, applied, err)
	}
}

// The gate: protected paths + a bit coi cannot set => refused before launch.
func TestCheckVMSupported_RefusesWhenTheImmutableBitCannotBeSet(t *testing.T) {
	cfg := vmBase(t)
	old := immutableProbe
	t.Cleanup(func() { immutableProbe = old })
	immutableProbe = func(string) error { return errors.New("operation not permitted") }
	err := CheckVMSupported(cfg, t.TempDir(), "")
	if err == nil || !strings.Contains(err.Error(), "cannot set it") || !strings.Contains(err.Error(), "operation not permitted") || !strings.Contains(err.Error(), "cap_linux_immutable") {
		t.Fatalf("err = %v", err)
	}
	immutableProbe = func(string) error { return nil }
	if err := CheckVMSupported(cfg, t.TempDir(), ""); err != nil {
		t.Errorf("probe ok: %v", err)
	}
	// No effective protected paths: no probe needed.
	cfg.Security.DisableProtection = true
	immutableProbe = func(string) error { return errors.New("must not be called") }
	if err := CheckVMSupported(cfg, t.TempDir(), ""); err != nil {
		t.Errorf("no protected paths: %v", err)
	}
}

func absentWorkspace(t *testing.T) string {
	t.Helper()
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".git", "info"), 0o755); err != nil {
		t.Fatal(err)
	}
	return ws
}

// R1: absent built-in protected paths get a placeholder and the bit.
func TestVMHostProtection_MaterializesAbsentProtectedPaths(t *testing.T) {
	ws := absentWorkspace(t)
	set := recordImmutable(t, "")
	paths := []string{".claude/settings.json", ".git/config.worktree", ".git/info/attributes"}
	eff, _, err := VMHostProtection(ws, paths, nil, NestedGitScan{}, false, true, "vm-prot-5", func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range paths {
		if _, statErr := os.Lstat(filepath.Join(ws, rel)); statErr != nil {
			t.Errorf("%s was not materialized: %v", rel, statErr)
		}
		if !slices.Contains(eff, rel) || !slices.Contains(*set, filepath.Join(ws, rel)) {
			t.Errorf("%s: not effective / the bit was not set (effective %v, set %v)", rel, eff, *set)
		}
	}
}

// R1: a placeholder that cannot be created is an error naming the path.
func TestVMHostProtection_MaterializationFailureNamesThePath(t *testing.T) {
	ws := absentWorkspace(t)
	recordImmutable(t, "")
	// .git/info is a symlink: the placeholder is refused, never written through it.
	if err := os.RemoveAll(filepath.Join(ws, ".git", "info")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(ws, ".git", "info")); err != nil {
		t.Fatal(err)
	}
	_, _, err := VMHostProtection(ws, []string{".git/info/attributes"}, nil, NestedGitScan{}, false, true, "vm-prot-6", func(string) {})
	if err == nil || !strings.Contains(err.Error(), `".git/info/attributes"`) {
		t.Fatalf("err = %v", err)
	}
}

// R2: a protected path that is a symlink is an error, never followed or skipped.
func TestVMHostProtection_SymlinkedProtectedPathIsAnError(t *testing.T) {
	ws := t.TempDir()
	set := recordImmutable(t, "")
	if err := os.MkdirAll(filepath.Join(ws, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(ws, ".claude", "settings.json")); err != nil {
		t.Fatal(err)
	}
	_, _, err := VMHostProtection(ws, []string{".claude/settings.json"}, nil, NestedGitScan{}, false, true, "vm-prot-7", func(string) {})
	if err == nil || !strings.Contains(err.Error(), `".claude/settings.json"`) || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err = %v", err)
	}
	if len(*set) != 0 {
		t.Errorf("the bit was set on %v", *set)
	}
}

func probeFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, ".coi-immutable-probe-*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// R3: the probe leaves no file behind when setting the bit fails.
func TestImmutableProbe_SetFailureLeavesNoFile(t *testing.T) {
	ws := t.TempDir()
	orig := setImmutableFile
	t.Cleanup(func() { setImmutableFile = orig })
	setImmutableFile = func(string) error { return errors.New("operation not permitted") }
	if err := immutableProbe(ws); err == nil || !strings.Contains(err.Error(), "operation not permitted") {
		t.Fatalf("err = %v", err)
	}
	if left := probeFiles(t, ws); len(left) != 0 {
		t.Errorf("probe files left: %v", left)
	}
}

// R3: the bit is cleared before the removal, and the file is gone on success.
func TestImmutableProbe_ClearsBeforeRemoval(t *testing.T) {
	ws := t.TempDir()
	origS, origC := setImmutableFile, clearImmutableFile
	t.Cleanup(func() { setImmutableFile, clearImmutableFile = origS, origC })
	var order []string
	setImmutableFile = func(string) error { order = append(order, "set"); return nil }
	clearImmutableFile = func(p string) error {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("cleared after removal: %v", err)
		}
		order = append(order, "clear")
		return nil
	}
	if err := immutableProbe(ws); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "set,clear" || len(probeFiles(t, ws)) != 0 {
		t.Errorf("order %v, left %v", order, probeFiles(t, ws))
	}
}

// R3: when clearing fails the error names the file and says it is immutable.
func TestImmutableProbe_ClearFailureNamesTheFile(t *testing.T) {
	ws := t.TempDir()
	origS, origC := setImmutableFile, clearImmutableFile
	t.Cleanup(func() { setImmutableFile, clearImmutableFile = origS, origC })
	setImmutableFile = func(string) error { return nil }
	clearImmutableFile = func(string) error { return errors.New("operation not permitted") }
	err := immutableProbe(ws)
	left := probeFiles(t, ws)
	if err == nil || !strings.Contains(err.Error(), "still immutable") {
		t.Fatalf("err = %v", err)
	}
	// The plain file here is removable (no real bit); on a real one it would stay,
	// and the error must carry the path.
	for _, f := range left {
		if !strings.Contains(err.Error(), f) {
			t.Errorf("left file %s not named in %v", f, err)
		}
	}
	if !strings.Contains(err.Error(), filepath.Join(ws, ".coi-immutable-probe-")) {
		t.Errorf("error does not name the file: %v", err)
	}
}
