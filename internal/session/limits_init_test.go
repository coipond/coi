package session

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/instance"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/limits"
)

// failInitCase is a fakeLimitsIncusCases line that fails `incus init`, so a
// create stops right after it.
const failInitCase = `  *" init "*) exit 1 ;;
`

// initLimits is a limits config with instance limits only.
func initLimits() *config.LimitsConfig {
	lc := &config.LimitsConfig{}
	lc.CPU.Allowance = "50%"
	lc.Memory.Limit = "80%"
	lc.Memory.Enforce = "soft"
	processes := 10000
	lc.Runtime.MaxProcesses = &processes
	return lc
}

// createWithLimits runs createAndStartContainer for a fresh container name
// with lc and returns the logged incus calls.
func createWithLimits(t *testing.T, name, cases string, lc *config.LimitsConfig) (string, error) {
	t.Helper()
	logPath := fakeLimitsIncusCases(t, name, "", "", cases)
	result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
	opts := &SetupOptions{Instance: instance.Container(), WorkspacePath: t.TempDir(), Logger: func(string) {}, LimitsConfig: lc}
	opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
	err := createAndStartContainer(context.Background(), result, opts, "img", name)
	b, _ := os.ReadFile(logPath)
	return string(b), err
}

// The instance limits ride on `incus init`, not a later `config set`.
func TestCreateAndStartContainer_LimitsAtInit(t *testing.T) {
	lc := initLimits()
	calls, err := createWithLimits(t, "limits-init", failInitCase, lc)
	if err == nil {
		t.Fatal("want the failed init to fail the create")
	}
	pairs, err := limits.InitConfigPairs(LimitsApplyOptions("limits-init", "default", lc))
	if err != nil || len(pairs) != 4 {
		t.Fatalf("pairs = %q, err %v", pairs, err)
	}
	want := " -c " + strings.Join(pairs, " -c ") + "\n"
	if !strings.Contains(calls, "init img limits-init ") || !strings.HasSuffix(calls, want) {
		t.Errorf("calls = %q, want one init ending in %q", calls, want)
	}
}

// Root disk limits are device config: set after init, before the start.
func TestCreateAndStartContainer_DiskLimitsAfterInit(t *testing.T) {
	lc := initLimits()
	lc.Disk.Read = "10MB"
	calls, err := createWithLimits(t, "disk-create", "", lc)
	if err != nil {
		t.Fatal(err)
	}
	set := strings.Index(calls, "config device set disk-create root limits.read=10MB")
	start := strings.Index(calls, "start disk-create")
	if set < 0 || start < 0 || set > start {
		t.Errorf("want the root disk limit set before the start; calls:\n%s", calls)
	}
	if strings.Contains(calls, "config set disk-create limits.") {
		t.Errorf("want no instance limits config set after init; calls:\n%s", calls)
	}
}

// Invalid limits fail before the container is created.
func TestCreateAndStartContainer_InvalidLimitsCreateNothing(t *testing.T) {
	lc := &config.LimitsConfig{}
	lc.Memory.Limit = "lots"
	calls, err := createWithLimits(t, "limits-invalid", "", lc)
	if err == nil {
		t.Fatal("want invalid limits to fail the create")
	}
	if calls != "" {
		t.Errorf("calls = %q, want none", calls)
	}
}
