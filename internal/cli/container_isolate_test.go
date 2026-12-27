package cli

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

// The unfreeze resume path never enters the address wait: that wait may
// restart the container, which would lose the processes the freeze kept.
// The unfreeze command tests stub applyStartedIsolation, so this calls it.
func TestApplyStartedIsolation_NoAddressWait(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, name, nicBareConfig, "RUNNING", "")
	called := false
	prev := ensureContainerAddress
	ensureContainerAddress = func(_ context.Context, _ string, _ session.AddressWaitOptions) error {
		called = true
		return nil
	}
	t.Cleanup(func() { ensureContainerAddress = prev })
	off := false
	cfg := &config.Config{Network: config.NetworkConfig{
		Mode: config.NetworkModeOpen, UseSudo: &off, BlockMetadataEndpoint: &off,
	}}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	if err := applyStartedIsolation(cmd, name, cfg); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Error("the resume path ran the address wait")
	}
}

// coi container start and launch stop an open-mode container when
// block_metadata_endpoint cannot be enforced (no usable nft): open mode puts
// no boot block on them, so only the stop keeps it from running unfiltered.
// The boot block is a resume-path step only: a start whose veth never
// appears must not fail on it (base started without one).
func TestContainerStartLaunch_OpenMetadataNotEnforcedStops(t *testing.T) {
	for _, args := range [][]string{
		{"container", "start", "coi-abc12345-1"},
		{"container", "launch", "coi-default", "coi-abc12345-1"},
	} {
		t.Run(args[1], func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\n")
			// The address wait asks the instance for its lease once before it
			// notices nft is unusable; the answer says "no lease".
			cases := `  *"query /1.0/instances/"*) echo '{"description":""}' ;;
`
			logPath := fakeIncusCases(t, "coi-abc12345-1", reasonConfig, "RUNNING", cases)
			prev := applyBootIsolation
			applyBootIsolation = func(string, config.NetworkMode) error {
				return errors.New("boot block must not run for open mode start or launch")
			}
			t.Cleanup(func() { applyBootIsolation = prev })

			err := executeArgs(t, args...)
			if err == nil || !strings.Contains(err.Error(), "container stopped") || !strings.Contains(err.Error(), "nft is not usable") {
				t.Fatalf("err = %v, want the metadata error and the stop", err)
			}
			b, _ := os.ReadFile(logPath)
			if !strings.Contains(string(b), "stop coi-abc12345-1") {
				t.Errorf("container not stopped; calls:\n%s", b)
			}
		})
	}
}
