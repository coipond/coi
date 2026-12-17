package cli

import (
	"os"
	"strings"
	"testing"
)

// coi container start and launch stop an open-mode container when
// block_metadata_endpoint cannot be enforced (no usable nft): open mode puts
// no boot block on them, so only the stop keeps it from running unfiltered.
func TestContainerStartLaunch_OpenMetadataNotEnforcedStops(t *testing.T) {
	for _, args := range [][]string{
		{"container", "start", "coi-abc12345-1"},
		{"container", "launch", "coi-default", "coi-abc12345-1"},
	} {
		t.Run(args[1], func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\n")
			logPath := fakeIncusCases(t, "coi-abc12345-1", reasonConfig, "RUNNING", containerImageCase)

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

// containerImageCase answers `incus image list` with a container image named
// coi-default: `coi container launch` checks the image's type before it
// launches.
const containerImageCase = `  *"image list"*) echo '[{"fingerprint":"f","type":"container","aliases":[{"name":"coi-default"}]}]' ;;
`
