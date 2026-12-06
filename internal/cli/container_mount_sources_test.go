package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// `coi container start` refuses a container whose mount source now resolves
// elsewhere than recorded, before it starts it.
func TestContainerStart_MovedMountSourceRefused(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\n")
	src := t.TempDir()
	cfg := "config:\n  " + container.MountSourcesConfigKey + `: '{"mount-0":"/recorded/elsewhere"}'` +
		"\ndevices:\n  mount-0:\n    type: disk\n    source: " + src + "\n    path: /data\n"
	logPath := fakeIncusCases(t, "coi-abc12345-7", cfg, "STOPPED", "")

	err := executeArgs(t, "container", "start", "coi-abc12345-7")
	if err == nil || !strings.Contains(err.Error(), "device mount-0") ||
		!strings.Contains(err.Error(), "incus config device remove coi-abc12345-7") {
		t.Fatalf("want a moved mount source refusal with the explicit remedy, got %v", err)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "start coi-abc12345-7") {
		t.Errorf("want no start; calls:\n%s", b)
	}
}
