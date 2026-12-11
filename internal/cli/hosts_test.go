package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

// coi run's open-mode short-circuit reconciles the user-hosts block even when
// no [[network.hosts]] entries are configured: a `coi hosts add` entry from an
// earlier session of a persistent container must not survive into this one —
// the firewall reachability it came with was torn down when the container
// stopped.
func TestApplyNetworkIsolation_OpenModeClearsUserHosts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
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
		t.Errorf("open-mode setup must clear the user-hosts block, got:\n%s", logged)
	}
}
