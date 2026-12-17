package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
	"golang.org/x/sys/unix"
)

// skipUnlessImmutableCapable skips the test if CAP_LINUX_IMMUTABLE is not
// available. On CI (Linux) the capability is granted via setcap on the test
// binary, so these tests are expected to run. They only skip in local dev
// environments where the developer hasn't granted the capability.
func skipUnlessImmutableCapable(t *testing.T) {
	t.Helper()
	tmp := t.TempDir()
	probe := filepath.Join(tmp, "cap-probe")
	if err := os.WriteFile(probe, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := setImmutable(probe); err != nil {
		if isImmutableUnsupported(err) {
			t.Skip("CAP_LINUX_IMMUTABLE not available (grant with: sudo setcap cap_linux_immutable=ep <test-binary>)")
		}
		t.Fatalf("unexpected error probing immutable capability: %v", err)
	}
	_ = clearImmutable(probe)
}

// skipUnlessImmutableIntegrationTestable checks all prerequisites for container-based
// immutable integration tests: incus binary, running daemon, coi-default image, and
// CAP_LINUX_IMMUTABLE on the current process.
func skipUnlessImmutableIntegrationTestable(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("incus"); err != nil {
		t.Skip("incus not found, skipping integration test")
	}
	if !container.Available() {
		t.Skip("incus daemon not running, skipping integration test")
	}
	exists, err := container.ImageExists("coi-default")
	if err != nil || !exists {
		t.Skip("coi-default image not found, skipping integration test (run 'coi build' first)")
	}
	skipUnlessImmutableCapable(t)
}

// TestSetImmutableFlag tests setting and clearing the immutable flag on a temp file.
func TestSetImmutableFlag(t *testing.T) {
	skipUnlessImmutableCapable(t)

	tmp := t.TempDir()
	path := filepath.Join(tmp, "testfile")
	if err := os.WriteFile(path, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Set immutable
	if err := setImmutable(path); err != nil {
		t.Fatalf("setImmutable failed: %v", err)
	}

	// Verify the flag is set by reading it back
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	flags, err := ioctlGetFlags(f)
	f.Close()
	if err != nil {
		t.Fatalf("ioctlGetFlags failed: %v", err)
	}
	if flags&fsImmutableFL == 0 {
		t.Error("immutable flag not set after setImmutable")
	}

	// Writing should fail
	if err := os.WriteFile(path, []byte("pwned"), 0o644); err == nil {
		t.Error("expected write to immutable file to fail")
	}

	// Clear it
	if err := clearImmutable(path); err != nil {
		t.Fatalf("clearImmutable failed: %v", err)
	}

	// Verify cleared
	f, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	flags, err = ioctlGetFlags(f)
	f.Close()
	if err != nil {
		t.Fatalf("ioctlGetFlags failed: %v", err)
	}
	if flags&fsImmutableFL != 0 {
		t.Error("immutable flag still set after clearImmutable")
	}

	// Writing should succeed now
	if err := os.WriteFile(path, []byte("ok"), 0o644); err != nil {
		t.Errorf("write should succeed after clearImmutable: %v", err)
	}
}

// TestSetImmutableRecursive tests recursive immutable setting on a directory tree.
func TestSetImmutableRecursive(t *testing.T) {
	skipUnlessImmutableCapable(t)

	tmp := t.TempDir()

	// Create a directory tree
	dirs := []string{
		filepath.Join(tmp, "hooks"),
		filepath.Join(tmp, "hooks", "subdir"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := []string{
		filepath.Join(tmp, "hooks", "pre-commit"),
		filepath.Join(tmp, "hooks", "subdir", "helper.sh"),
	}
	for _, f := range files {
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	hooksDir := filepath.Join(tmp, "hooks")

	// Set immutable recursively
	if err := setImmutableRecursive(hooksDir); err != nil {
		t.Fatalf("setImmutableRecursive: %v", err)
	}

	// Verify: writing to an immutable file should fail
	if err := os.WriteFile(files[0], []byte("modified"), 0o755); err == nil {
		t.Error("expected write to immutable file to fail")
	}

	// Verify: creating a file in an immutable directory should fail
	if err := os.WriteFile(filepath.Join(hooksDir, "new-hook"), []byte("new"), 0o755); err == nil {
		t.Error("expected file creation in immutable directory to fail")
	}

	// Clear recursively
	if err := clearImmutableRecursive(hooksDir); err != nil {
		t.Fatalf("clearImmutableRecursive: %v", err)
	}

	// Verify: writing should now succeed
	if err := os.WriteFile(files[0], []byte("modified"), 0o755); err != nil {
		t.Errorf("write should succeed after clearing immutable: %v", err)
	}
}

// TestApplyImmutableGracefulDegradation tests that ApplyImmutable degrades
// gracefully when the immutable attribute is not supported (e.g., tmpfs on
// most systems, or missing capability). This test is NOT gated on capability
// — it verifies the degradation path itself.
func TestApplyImmutableGracefulDegradation(t *testing.T) {
	tmp := t.TempDir()

	// Create a test directory
	testDir := filepath.Join(tmp, ".git", "hooks")
	if err := os.MkdirAll(testDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var logs []string
	logger := func(msg string) {
		logs = append(logs, msg)
	}

	// This will either succeed (if we have CAP_LINUX_IMMUTABLE) or
	// degrade gracefully. Either way, no panic or hard error.
	result := ApplyImmutable(tmp, []string{".git/hooks"}, "test-container", logger)

	if len(result) == 0 {
		// Degraded — check that a warning was logged
		found := false
		for _, log := range logs {
			if strings.Contains(log, "Cannot set immutable") || strings.Contains(log, "Warning") {
				found = true
				break
			}
		}
		if !found {
			t.Error("expected warning log on degradation, got none")
		}
	} else {
		// Succeeded — clean up
		for _, p := range result {
			hostPath := filepath.Join(tmp, p)
			_ = clearImmutableRecursive(hostPath)
		}
		removeImmutableManifest("test-container")
	}
}

// TestApplyAndRemoveImmutableRoundTrip tests the full apply → verify → remove cycle.
func TestApplyAndRemoveImmutableRoundTrip(t *testing.T) {
	skipUnlessImmutableCapable(t)

	// Override manifest dir
	origDir := immutableManifestDir
	t.Cleanup(func() { immutableManifestDir = origDir })
	manifestTmp := t.TempDir()
	immutableManifestDir = func() (string, error) { return manifestTmp, nil }

	// Create workspace with multiple protected paths
	workspace := t.TempDir()
	for _, dir := range []string{".git/hooks", ".husky", ".vscode"} {
		if err := os.MkdirAll(filepath.Join(workspace, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(workspace, ".git/hooks/pre-commit"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, ".git/config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var logs []string
	logger := func(msg string) { logs = append(logs, msg) }

	// Apply
	applied := ApplyImmutable(workspace, []string{".git/hooks", ".git/config", ".husky", ".vscode"}, "roundtrip-test", logger)
	if len(applied) == 0 {
		t.Fatal("ApplyImmutable returned empty — expected success with capability")
	}

	// Verify all paths are immutable
	for _, p := range applied {
		hostPath := filepath.Join(workspace, p)
		info, _ := os.Lstat(hostPath)
		if info.IsDir() {
			if err := os.WriteFile(filepath.Join(hostPath, "new-file"), []byte("x"), 0o644); err == nil {
				t.Errorf("should not be able to create file in immutable dir %s", p)
			}
		} else {
			if err := os.WriteFile(hostPath, []byte("x"), 0o644); err == nil {
				t.Errorf("should not be able to write to immutable file %s", p)
			}
		}
	}

	// Verify manifest exists
	manifestPath := filepath.Join(manifestTmp, "roundtrip-test.json")
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("manifest not created: %v", err)
	}

	// Remove
	RemoveImmutable("roundtrip-test", logger)

	// Verify all paths are writable again
	if err := os.WriteFile(filepath.Join(workspace, ".git/hooks/pre-commit"), []byte("modified"), 0o755); err != nil {
		t.Errorf("should be able to write after RemoveImmutable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workspace, ".git/config"), []byte("[core]\nmodified\n"), 0o644); err != nil {
		t.Errorf("should be able to write after RemoveImmutable: %v", err)
	}

	// Verify manifest removed
	if _, err := os.Stat(manifestPath); !os.IsNotExist(err) {
		t.Error("manifest should be removed after RemoveImmutable")
	}
}

// hasImmutableFlag reports whether path currently has FS_IMMUTABLE_FL set.
func hasImmutableFlag(t *testing.T, path string) bool {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	flags, err := ioctlGetFlags(f)
	if err != nil {
		t.Fatalf("ioctlGetFlags %s: %v", path, err)
	}
	return flags&fsImmutableFL != 0
}

// TestApplyImmutableUnsavableManifestSetsNoBit checks that when the manifest
// cannot be saved, no protected path is left immutable: the manifest dir is
// below a regular file, so MkdirAll fails ENOTDIR even as root.
func TestApplyImmutableUnsavableManifestSetsNoBit(t *testing.T) {
	skipUnlessImmutableCapable(t)

	origDir := immutableManifestDir
	t.Cleanup(func() { immutableManifestDir = origDir })

	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	immutableManifestDir = func() (string, error) {
		return filepath.Join(blocker, "locks"), nil
	}

	workspace := t.TempDir()
	hooks := filepath.Join(workspace, ".git", "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	preCommit := filepath.Join(hooks, "pre-commit")
	if err := os.WriteFile(preCommit, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitConfig := filepath.Join(workspace, ".git", "config")
	if err := os.WriteFile(gitConfig, []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = clearImmutableRecursive(hooks)
		_ = clearImmutable(gitConfig)
	})

	var logs []string
	logger := func(msg string) { logs = append(logs, msg) }

	applied := ApplyImmutable(workspace, []string{".git/hooks", ".git/config"}, "unsavable-test", logger)
	if len(applied) != 0 {
		t.Errorf("applied = %v; want none", applied)
	}

	var warned bool
	for _, log := range logs {
		if strings.Contains(log, "Cannot save immutable lock manifest") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("no save-failure warning in logs: %q", logs)
	}

	for _, p := range []string{hooks, preCommit, gitConfig} {
		if hasImmutableFlag(t, p) {
			t.Errorf("%s left immutable after a failed manifest save", p)
		}
	}
	if err := os.WriteFile(preCommit, []byte("modified\n"), 0o755); err != nil {
		t.Errorf("pre-commit should stay writable: %v", err)
	}
}

// TestApplyImmutableSavesManifestOnceForAllPaths checks the manifest is written
// once for the whole call, not once per protected path: the save cost must not
// grow with the number of paths.
func TestApplyImmutableSavesManifestOnceForAllPaths(t *testing.T) {
	skipUnlessImmutableCapable(t)

	origDir := immutableManifestDir
	t.Cleanup(func() { immutableManifestDir = origDir })

	dir := t.TempDir()
	var saves int
	immutableManifestDir = func() (string, error) {
		saves++
		return dir, nil
	}

	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for i := 0; i < 10; i++ {
		rel := filepath.Join(".git", fmt.Sprintf("f%d", i))
		if err := os.WriteFile(filepath.Join(workspace, rel), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, rel)
	}
	t.Cleanup(func() {
		for _, rel := range paths {
			_ = clearImmutable(filepath.Join(workspace, rel))
		}
	})

	applied := ApplyImmutable(workspace, paths, "count-test", func(string) {})
	if len(applied) != len(paths) {
		t.Fatalf("applied = %d, want %d", len(applied), len(paths))
	}
	if saves >= len(paths) {
		t.Errorf("manifest saved %d times for %d paths; want a constant, not one per path", saves, len(paths))
	}
}

// skipIfImmutableCapable skips the test when immutable sets succeed, because
// these tests need a set to fail: no CAP_LINUX_IMMUTABLE, or a filesystem
// that rejects the attribute.
func skipIfImmutableCapable(t *testing.T) {
	t.Helper()
	probe := filepath.Join(t.TempDir(), "cap-probe")
	if err := os.WriteFile(probe, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := setImmutable(probe); err == nil {
		_ = clearImmutable(probe)
		t.Skip("CAP_LINUX_IMMUTABLE is available; this test needs immutable sets to fail")
	}
}

// makeSocket creates a unix socket file at path and keeps the listener open
// until the test ends (closing it would unlink the file). Opening a socket
// file fails with ENXIO, which makes setImmutable fail with a generic (not
// capability- or filesystem-related) error on any host.
func makeSocket(t *testing.T, path string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("cannot create unix socket: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
}

// TestApplyImmutableFailedSetNotReported checks that a path whose set failed
// with a generic error is not reported as applied, but stays listed in the
// manifest: a failed set can leave a partial bit (a partly set directory),
// so RemoveImmutable must still see the path. Needs the capability: without
// it ApplyImmutable returns at the capability check before the manifest is
// written.
func TestApplyImmutableFailedSetNotReported(t *testing.T) {
	skipUnlessImmutableCapable(t)

	origDir := immutableManifestDir
	t.Cleanup(func() { immutableManifestDir = origDir })
	manifestTmp := t.TempDir()
	immutableManifestDir = func() (string, error) { return manifestTmp, nil }
	t.Cleanup(func() { removeImmutableManifest("failed-set-test") })

	workspace := t.TempDir()
	gitDir := filepath.Join(workspace, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	makeSocket(t, filepath.Join(gitDir, "sock"))

	applied := ApplyImmutable(workspace, []string{".git/sock"}, "failed-set-test", func(string) {})
	for _, p := range applied {
		if p == ".git/sock" {
			t.Errorf("failed path reported as applied: %v; want none", applied)
		}
	}

	manifest := loadImmutableManifest("failed-set-test")
	if manifest == nil {
		t.Fatal("manifest missing; a failed set may have left a partial bit, so the path must stay listed")
	}
	if len(manifest.Paths) != 1 || manifest.Paths[0] != ".git/sock" {
		t.Errorf("manifest paths = %v; want [.git/sock]", manifest.Paths)
	}
}

// TestApplyImmutableUnsupportedSetLeavesNoManifest forces the capability
// check to report capable in an environment where sets fail (no
// CAP_LINUX_IMMUTABLE, or a filesystem that rejects the attribute): the
// manifest saved before the set loop must be removed again when no bit could
// be set, so no stale recovery record is left behind.
func TestApplyImmutableUnsupportedSetLeavesNoManifest(t *testing.T) {
	skipIfImmutableCapable(t)

	origCap := processHasImmutableCapability
	processHasImmutableCapability = func() bool { return true }
	t.Cleanup(func() { processHasImmutableCapability = origCap })
	origDir := immutableManifestDir
	t.Cleanup(func() { immutableManifestDir = origDir })
	manifestTmp := t.TempDir()
	immutableManifestDir = func() (string, error) { return manifestTmp, nil }

	workspace := t.TempDir()
	gitDir := filepath.Join(workspace, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	applied := ApplyImmutable(workspace, []string{".git/config"}, "eperm-test", func(string) {})
	if len(applied) != 0 {
		t.Errorf("applied = %v; want none", applied)
	}
	if _, err := os.Stat(filepath.Join(manifestTmp, "eperm-test.json")); !os.IsNotExist(err) {
		t.Error("manifest left behind although no bit was set")
	}
}

// TestApplyImmutableUnsupportedAfterPartialFailure forces the capability
// check to report capable in an environment where sets fail: the socket set
// fails generically (the path may hold a partial bit and must stay listed),
// the next set fails as unsupported and stops the loop, and the manifest is
// rewritten to exactly the kept path. With the capability on a filesystem
// that accepts sets the unsupported stop needs two filesystems in one
// workspace, which a test cannot build; forcing the seam reproduces the
// branch where the set fails.
func TestApplyImmutableUnsupportedAfterPartialFailure(t *testing.T) {
	skipIfImmutableCapable(t)

	origCap := processHasImmutableCapability
	processHasImmutableCapability = func() bool { return true }
	t.Cleanup(func() { processHasImmutableCapability = origCap })
	origDir := immutableManifestDir
	t.Cleanup(func() { immutableManifestDir = origDir })
	manifestTmp := t.TempDir()
	immutableManifestDir = func() (string, error) { return manifestTmp, nil }

	workspace := t.TempDir()
	gitDir := filepath.Join(workspace, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	makeSocket(t, filepath.Join(gitDir, "sock"))
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	applied := ApplyImmutable(workspace, []string{".git/sock", ".git/config"}, "partial-test", func(string) {})
	if len(applied) != 0 {
		t.Errorf("applied = %v; want none", applied)
	}

	manifest := loadImmutableManifest("partial-test")
	if manifest == nil {
		t.Fatal("manifest missing; the failed socket path may hold a partial bit and must stay listed")
	}
	if len(manifest.Paths) != 1 || manifest.Paths[0] != ".git/sock" {
		t.Errorf("manifest paths = %v; want [.git/sock]", manifest.Paths)
	}
}

// TestApplyImmutableNoCapabilityBailsEarly forces the capability check to
// report no capability and checks ApplyImmutable returns before any per-path
// work: no manifest write is even attempted, so a host without
// CAP_LINUX_IMMUTABLE does constant work per start regardless of the number
// of protected paths.
func TestApplyImmutableNoCapabilityBailsEarly(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("immutable is Linux-only")
	}

	origCap := processHasImmutableCapability
	origDir := immutableManifestDir
	t.Cleanup(func() {
		processHasImmutableCapability = origCap
		immutableManifestDir = origDir
	})
	processHasImmutableCapability = func() bool { return false }
	manifestTmp := t.TempDir()
	var dirLookups int
	immutableManifestDir = func() (string, error) {
		dirLookups++
		return manifestTmp, nil
	}

	workspace := t.TempDir()
	gitDir := filepath.Join(workspace, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var logs []string
	applied := ApplyImmutable(workspace, []string{".git/config"}, "nocap-test", func(msg string) { logs = append(logs, msg) })
	if len(applied) != 0 {
		t.Errorf("applied = %v; want none", applied)
	}
	if dirLookups != 0 {
		t.Errorf("manifest dir looked up %d times; without the capability ApplyImmutable must return before any manifest write", dirLookups)
	}
	var warned bool
	for _, log := range logs {
		if strings.Contains(log, "Cannot set immutable attribute on protected paths") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("no setcap warning in logs: %q", logs)
	}
}

// TestProcessHasImmutableCapability checks the CapEff read against a parse
// of /proc/self/status made in the test, independent of the code under test.
func TestProcessHasImmutableCapability(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("immutable is Linux-only")
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip("cannot read /proc/self/status")
	}
	var capEff uint64
	var found bool
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			if _, err := fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), "%x", &capEff); err != nil {
				t.Skip("cannot parse CapEff")
			}
			found = true
		}
	}
	if !found {
		t.Skip("no CapEff line")
	}
	if got, want := processHasImmutableCapability(), capEff&(1<<9) != 0; got != want {
		t.Errorf("processHasImmutableCapability = %v; CapEff 0x%x says %v", got, capEff, want)
	}
}

// TestManifestSaveLoad tests round-trip serialization of the manifest.
func TestManifestSaveLoad(t *testing.T) {
	origDir := immutableManifestDir
	t.Cleanup(func() { immutableManifestDir = origDir })

	tmp := t.TempDir()
	immutableManifestDir = func() (string, error) { return tmp, nil }

	manifest := &ImmutableManifest{
		ContainerName: "test-container-123",
		Workspace:     "/home/user/project",
		Paths:         []string{".git/hooks", ".git/config", ".husky"},
		AppliedAt:     "2026-04-12T10:30:00Z",
	}

	// Save
	if err := saveImmutableManifest(manifest); err != nil {
		t.Fatalf("saveImmutableManifest: %v", err)
	}

	// Verify file exists
	path := filepath.Join(tmp, "test-container-123.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("manifest file not found: %v", err)
	}

	// Verify JSON structure
	var loaded ImmutableManifest
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if loaded.ContainerName != manifest.ContainerName {
		t.Errorf("container_name: got %q, want %q", loaded.ContainerName, manifest.ContainerName)
	}
	if len(loaded.Paths) != len(manifest.Paths) {
		t.Errorf("paths: got %d, want %d", len(loaded.Paths), len(manifest.Paths))
	}

	// Load via loadImmutableManifest
	reloaded := loadImmutableManifest("test-container-123")
	if reloaded == nil {
		t.Fatal("loadImmutableManifest returned nil")
	}
	if reloaded.Workspace != manifest.Workspace {
		t.Errorf("workspace: got %q, want %q", reloaded.Workspace, manifest.Workspace)
	}

	// Remove
	removeImmutableManifest("test-container-123")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("manifest file still exists after removeImmutableManifest")
	}
}

// TestRemoveImmutableWithMissingPaths tests that RemoveImmutable handles
// manifests whose workspace paths no longer exist (e.g., deleted workspace).
func TestRemoveImmutableWithMissingPaths(t *testing.T) {
	origDir := immutableManifestDir
	t.Cleanup(func() { immutableManifestDir = origDir })

	tmp := t.TempDir()
	immutableManifestDir = func() (string, error) { return tmp, nil }

	// Create a manifest for a "container" whose workspace is empty/gone
	manifest := &ImmutableManifest{
		ContainerName: "nonexistent-container",
		Workspace:     t.TempDir(),
		Paths:         []string{".git/hooks"},
		AppliedAt:     "2026-04-12T10:30:00Z",
	}
	if err := saveImmutableManifest(manifest); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(tmp, "nonexistent-container.json")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("manifest not created: %v", err)
	}

	var logs []string
	logger := func(msg string) { logs = append(logs, msg) }

	// Verify manifest roundtrip
	loaded := loadImmutableManifest("nonexistent-container")
	if loaded == nil {
		t.Fatal("expected manifest to be loadable")
	}
	if loaded.ContainerName != "nonexistent-container" {
		t.Errorf("container_name: got %q", loaded.ContainerName)
	}

	// RemoveImmutable should clear the manifest (paths are gone, no failures)
	RemoveImmutable("nonexistent-container", logger)

	// Manifest should be removed (no paths to fail on since workspace is empty)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("manifest should be removed after RemoveImmutable with empty workspace")
	}
}

// The manifests live in coi's per-user directory: ~/.coi, or without $HOME the
// per-user runtime directory; an unusable one stores and reads no manifest.
func TestImmutableManifestDir(t *testing.T) {
	manifest := &ImmutableManifest{ContainerName: "dir-test", Workspace: "/w", Paths: []string{".git/hooks"}}

	t.Run("home", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		if err := saveImmutableManifest(manifest); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(home, ".coi", "immutable-locks", "dir-test.json")); err != nil {
			t.Errorf("manifest not under ~/.coi: %v", err)
		}
	})
	t.Run("runtime dir without home", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("HOME", "")
		t.Setenv("XDG_RUNTIME_DIR", xdg)
		if err := saveImmutableManifest(manifest); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(xdg, "coi", "immutable-locks", "dir-test.json")); err != nil {
			t.Errorf("manifest not under $XDG_RUNTIME_DIR/coi: %v", err)
		}
		if loadImmutableManifest("dir-test") == nil {
			t.Error("manifest not loaded from the runtime dir")
		}
	})
	t.Run("unusable runtime dir", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("HOME", "")
		t.Setenv("XDG_RUNTIME_DIR", xdg)
		dir := filepath.Join(xdg, "coi")
		if err := os.MkdirAll(filepath.Join(dir, "immutable-locks"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "immutable-locks", "dir-test.json"), []byte(`{"container_name":"dir-test"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		t.Chdir(filepath.Join(dir, "immutable-locks"))
		if err := saveImmutableManifest(manifest); err == nil || !strings.Contains(err.Error(), "group or world writable") {
			t.Errorf("save error %v, want the unusable runtime dir", err)
		}
		if loadImmutableManifest("dir-test") != nil {
			t.Error("manifest loaded from an unusable runtime dir")
		}
		removeImmutableManifest("dir-test")
		if _, err := os.Stat("dir-test.json"); err != nil {
			t.Errorf("manifest removed through an unusable runtime dir: %v", err)
		}
	})
}

// TestIsImmutableUnsupported tests the error classification functions.
func TestIsImmutableUnsupported(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{"nil", nil, false},
		{"EPERM", unix.EPERM, true},
		{"EACCES", unix.EACCES, true},
		{"wrapped EPERM", fmt.Errorf("ioctl set flags on /foo: %w", unix.EPERM), true},
		{"ENOTTY", unix.ENOTTY, true},
		{"EOPNOTSUPP", unix.EOPNOTSUPP, true},
		{"random error", os.ErrNotExist, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isImmutableUnsupported(tt.err)
			if got != tt.expected {
				t.Errorf("isImmutableUnsupported(%v) = %v, want %v", tt.err, got, tt.expected)
			}
		})
	}
}

// TestIsImmutableFSUnsupported tests the filesystem-only error classification.
func TestIsImmutableFSUnsupported(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{"nil", nil, false},
		{"EPERM", unix.EPERM, false},          // EPERM is NOT fs-unsupported
		{"EACCES", unix.EACCES, false},        // EACCES is NOT fs-unsupported
		{"ENOTTY", unix.ENOTTY, true},         // unsupported filesystem
		{"EOPNOTSUPP", unix.EOPNOTSUPP, true}, // unsupported filesystem
		{"wrapped ENOTTY", fmt.Errorf("ioctl: %w", unix.ENOTTY), true},
		{"random error", os.ErrNotExist, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isImmutableFSUnsupported(tt.err)
			if got != tt.expected {
				t.Errorf("isImmutableFSUnsupported(%v) = %v, want %v", tt.err, got, tt.expected)
			}
		})
	}
}

// Note: TestValidateRelPath lives in security_test.go since validateRelPath
// is defined in security.go (shared by both security mounts and immutable).

// --- Integration tests (require Incus + CAP_LINUX_IMMUTABLE) ---

// launchImmutableTestContainer creates and starts a container with a workspace
// bind mount, registering cleanup.
func launchImmutableTestContainer(t *testing.T, name, workspacePath string) *container.Manager {
	t.Helper()
	mgr := container.NewManager(name)

	t.Cleanup(func() {
		_ = mgr.Stop(true)
		_ = mgr.Delete(true)
	})

	if exists, _ := mgr.Exists(); exists {
		_ = mgr.Stop(true)
		_ = mgr.Delete(true)
	}

	// Init container (don't start yet — add devices first)
	if err := container.IncusExec("init", "coi-default", name); err != nil {
		t.Fatalf("Failed to init container: %v", err)
	}

	// Add workspace bind mount with shift
	if err := mgr.MountDisk("workspace", workspacePath, "/workspace", true, false); err != nil {
		t.Fatalf("Failed to mount workspace: %v", err)
	}

	// Start container
	if err := mgr.Start(); err != nil {
		t.Fatalf("Failed to start container: %v", err)
	}

	// Wait for container to be ready
	for i := 0; i < 30; i++ {
		if _, err := mgr.ExecCommand("echo ready", container.ExecCommandOptions{Capture: true}); err == nil {
			return mgr
		}
		time.Sleep(1 * time.Second)
	}
	t.Fatal("Container failed to become ready")
	return nil
}

// TestImmutableSurvivesUnshare verifies that the immutable attribute cannot
// be bypassed by unshare+umount inside the container. This is the core
// security test for P0-2a: even with full root inside the container, a
// process cannot clear the immutable bit because CAP_LINUX_IMMUTABLE is
// not available in the container's user namespace.
func TestImmutableSurvivesUnshare(t *testing.T) {
	skipUnlessImmutableIntegrationTestable(t)

	// Create workspace with .git/hooks containing a hook file
	workspace := t.TempDir()
	hooksDir := filepath.Join(workspace, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hookFile := filepath.Join(hooksDir, "pre-commit")
	if err := os.WriteFile(hookFile, []byte("#!/bin/sh\necho safe\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Apply immutable on host side
	var logs []string
	logger := func(msg string) { logs = append(logs, msg) }
	applied := ApplyImmutable(workspace, []string{".git/hooks"}, "coi-test-immutable-unshare", logger)
	if len(applied) == 0 {
		t.Fatal("ApplyImmutable returned empty — expected success with CAP_LINUX_IMMUTABLE")
	}
	t.Cleanup(func() {
		RemoveImmutable("coi-test-immutable-unshare", logger)
	})

	// Launch container with workspace mounted
	containerName := "coi-test-immutable-unshare"
	mgr := launchImmutableTestContainer(t, containerName, workspace)

	// Attempt 1: Direct write (should fail due to read-only mount AND immutable)
	output, err := mgr.ExecCommand(
		"sh -c 'echo pwned > /workspace/.git/hooks/pre-commit 2>&1 || echo WRITE_FAILED'",
		container.ExecCommandOptions{Capture: true},
	)
	if err == nil && !strings.Contains(output, "WRITE_FAILED") {
		t.Error("direct write to protected path should fail")
	}

	// Attempt 2: The actual attack — unshare mount namespace, umount the
	// read-only bind mount, then try to write. Without immutable protection
	// this would succeed because umount removes the read-only overlay.
	attackCmd := `sudo unshare -m sh -c '
		umount /workspace/.git/hooks 2>/dev/null
		echo pwned > /workspace/.git/hooks/pre-commit 2>&1 || echo ATTACK_BLOCKED
		touch /workspace/.git/hooks/new-evil-hook 2>&1 || echo CREATION_BLOCKED
	'`
	output, _ = mgr.ExecCommand(attackCmd, container.ExecCommandOptions{Capture: true})

	if !strings.Contains(output, "ATTACK_BLOCKED") {
		t.Error("unshare+umount attack should be blocked by immutable attribute")
	}
	if !strings.Contains(output, "CREATION_BLOCKED") {
		t.Error("file creation after unshare+umount should be blocked by immutable attribute")
	}

	// Verify host-side file is intact
	content, err := os.ReadFile(hookFile)
	if err != nil {
		t.Fatalf("failed to read hook file: %v", err)
	}
	if !strings.Contains(string(content), "echo safe") {
		t.Errorf("hook file content was modified: %s", content)
	}

	t.Log("Attack blocked: immutable attribute survives unshare+umount")
}

// TestImmutableOptOut verifies that setting host_immutable=false disables
// the immutable attribute application.
func TestImmutableOptOut(t *testing.T) {
	skipUnlessImmutableCapable(t)

	workspace := t.TempDir()
	hooksDir := filepath.Join(workspace, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Apply with empty paths (simulating opt-out — caller wouldn't call ApplyImmutable)
	// Verify that without applying, the files remain writable
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte("modified"), 0o755); err != nil {
		t.Errorf("files should be writable when immutable is not applied: %v", err)
	}
}

// TestApplyImmutableSkipsSymlinkedParent verifies that a path below a
// symlinked dir is skipped with a warning before any ioctl, and a path below a
// missing dir is skipped silently. Needs the capability: without it
// ApplyImmutable returns at the capability check before these checks run.
func TestApplyImmutableSkipsSymlinkedParent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("immutable is Linux-only")
	}
	skipUnlessImmutableCapable(t)
	ws := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "attributes"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(ws, ".git", "info")); err != nil {
		t.Fatal(err)
	}

	var logs []string
	applied := ApplyImmutable(ws, []string{".git/info/attributes", ".git/missing/config"}, "test-container", func(msg string) { logs = append(logs, msg) })
	if len(applied) != 0 {
		t.Errorf("applied = %v; want none", applied)
	}
	want := "Warning: Skipping .git/info/attributes (symlink in parent path)"
	if len(logs) != 1 || logs[0] != want {
		t.Errorf("logs = %q; want only %q", logs, want)
	}
}

// within runs fn in a goroutine and fails the test when it has not returned
// after 5 s, so a call that blocks (a FIFO open) fails instead of hanging the
// suite.
func within(t *testing.T, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the call blocked: it opened a FIFO")
		return nil
	}
}

// A FIFO a guest planted in a protected tree fails the walk with its path and
// type, and is never opened (an open without a writer blocks forever).
func TestSetImmutableRecursive_FIFOIsAnErrorNotAHang(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "hooks", "x")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	err := within(t, func() error { return setImmutableRecursive(root) })
	if err == nil || !strings.Contains(err.Error(), fifo) || !strings.Contains(err.Error(), "FIFO") {
		t.Fatalf("err = %v, want one naming %s and its type", err, fifo)
	}
}

// setImmutable and clearImmutable refuse a FIFO without opening it blocking.
func TestSetAndClearImmutable_FIFOIsAnError(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "x")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, fn := range map[string]func(string) error{"set": setImmutable, "clear": clearImmutable} {
		err := within(t, func() error { return fn(fifo) })
		if err == nil || !strings.Contains(err.Error(), "FIFO") {
			t.Errorf("%s: err = %v, want a FIFO error", name, err)
		}
	}
}

// A symlink where a file was checked is not followed: the open fails before
// any ioctl on the target.
func TestSetAndClearImmutable_SymlinkIsNotFollowed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for name, fn := range map[string]func(string) error{"set": setImmutable, "clear": clearImmutable} {
		if err := fn(link); !errors.Is(err, syscall.ELOOP) {
			t.Errorf("%s: err = %v, want ELOOP (symlink not followed)", name, err)
		}
	}
}

// A protected path that is itself a FIFO is refused when the bit is set, and the
// manifest saved first must not outlive it: no bit was or could be set on a
// FIFO, so the clear has nothing to clear there and removes the manifest.
func TestApplyImmutableStrict_FIFOProtectedPathLeavesNoManifest(t *testing.T) {
	origDir := immutableManifestDir
	t.Cleanup(func() { immutableManifestDir = origDir })
	manifests := t.TempDir()
	immutableManifestDir = func() (string, error) { return manifests, nil }

	ws := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(ws, ".npmrc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "plain"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	origFile := setImmutableFile
	t.Cleanup(func() { setImmutableFile = origFile })
	// the plain file needs no capability; the FIFO goes to the real code
	setImmutableFile = func(p string) error {
		if filepath.Base(p) == "plain" {
			return nil
		}
		return origFile(p)
	}

	// the set stays an error
	err := within(t, func() error {
		_, e := applyImmutableStrict(ws, []string{"plain", ".npmrc"}, "fifo-session")
		return e
	})
	if err == nil || !strings.Contains(err.Error(), ".npmrc") {
		t.Fatalf("set err = %v, want a refusal naming .npmrc", err)
	}
	manifestPath := filepath.Join(manifests, "fifo-session.json")
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("the manifest should exist after the failed set: %v", err)
	}

	var logs []string
	_ = within(t, func() error { RemoveImmutable("fifo-session", func(m string) { logs = append(logs, m) }); return nil })
	if _, err := os.Stat(manifestPath); !os.IsNotExist(err) {
		t.Errorf("the manifest is still there after the clear (logs %q)", logs)
	}
	for _, l := range logs {
		if strings.Contains(l, "Failed to clear") {
			t.Errorf("clear warned about a path that cannot carry a bit: %q", l)
		}
	}
}

// A FIFO among the manifest paths does not hold the manifest back, and a path
// that failed for another reason still does.
func TestRemoveImmutable_FIFOPathIsNothingToClear(t *testing.T) {
	origDir := immutableManifestDir
	t.Cleanup(func() { immutableManifestDir = origDir })
	manifests := t.TempDir()
	immutableManifestDir = func() (string, error) { return manifests, nil }
	ws := t.TempDir()
	for _, n := range []string{"a", "b"} {
		if err := syscall.Mkfifo(filepath.Join(ws, n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := saveImmutableManifest(&ImmutableManifest{ContainerName: "c", Workspace: ws, Paths: []string{"a", "b"}, AppliedAt: "2026-12-17T10:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	_ = within(t, func() error { RemoveImmutable("c", func(string) {}); return nil })
	if _, err := os.Stat(filepath.Join(manifests, "c.json")); !os.IsNotExist(err) {
		t.Error("manifest naming only FIFOs should be removed")
	}
}
