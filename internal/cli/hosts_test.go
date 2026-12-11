package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

// coi run's open-mode short-circuit reconciles the user-hosts block even when
// no [[network.hosts]] entries are configured. The dirty marker (written by
// `coi hosts add`; see internal/network/cache.go) is what tells the setup to
// clear.
func TestApplyNetworkIsolation_OpenModeClearsUserHosts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cacheDir := filepath.Join(home, ".coi", "network-cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "c1.hosts-dirty"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := fakeIncusLog(t)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	off := false
	cfg.Network.BlockMetadataEndpoint = &off

	td, err := (&App{cfg: cfg}).applyNetworkIsolation(t.Context(), "c1")
	if err != nil || td != nil {
		t.Fatalf("applyNetworkIsolation = (%v, %v), want (nil, nil)", td, err)
	}
	logged, _ := os.ReadFile(logPath)
	const emptyBlock = "# BEGIN coi hosts (managed by coi — edits will be overwritten)\n# END coi hosts"
	if !strings.Contains(string(logged), emptyBlock) {
		t.Errorf("open-mode setup with the marker set must clear the user-hosts block, got:\n%s", logged)
	}
}

// Without a state record to clear (the container is recorded clean) the
// open-mode short-circuit must not exec: it runs on every `coi run`.
func TestApplyNetworkIsolation_OpenModeKnownCleanNoExec(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cacheDir := filepath.Join(home, ".coi", "network-cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "c1.hosts-clean"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := fakeIncusLog(t)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	off := false
	cfg.Network.BlockMetadataEndpoint = &off

	td, err := (&App{cfg: cfg}).applyNetworkIsolation(t.Context(), "c1")
	if err != nil || td != nil {
		t.Fatalf("applyNetworkIsolation = (%v, %v), want (nil, nil)", td, err)
	}
	logged, _ := os.ReadFile(logPath)
	if strings.Contains(string(logged), "exec") {
		t.Errorf("open-mode setup on a known-clean container must not exec, got:\n%s", logged)
	}
}
