package cli

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

func TestPrintProfileContainer_KeepOnFailedSave(t *testing.T) {
	for _, keep := range []bool{true, false} {
		p := &config.ProfileConfig{Container: config.ContainerConfig{KeepOnFailedSave: &keep}}
		out := captureOutput(t, &os.Stdout, func() { printProfileContainer(p) })
		want := fmt.Sprintf("[container]\nkeep_on_failed_save = %v\n", keep)
		if !strings.Contains(out, want) {
			t.Errorf("keep=%v: output %q does not contain %q", keep, out, want)
		}
	}
}

// A profile that sets only one of the keys HasContainerConfig counts must
// print that key under the header, never a bare [container] section.
func TestPrintProfileContainer_SingleKeyIsNotAnEmptyHeader(t *testing.T) {
	tests := []struct {
		name string
		c    config.ContainerConfig
		want string
	}{
		{"image", config.ContainerConfig{Image: "img"}, "[container]\nimage = \"img\"\n"},
		{"shutdown_timeout", config.ContainerConfig{ShutdownTimeout: 45}, "[container]\nshutdown_timeout = 45\n"},
		{"ready_timeout", config.ContainerConfig{ReadyTimeout: 30}, "[container]\nready_timeout = 30\n"},
		{"storage_pool", config.ContainerConfig{StoragePool: "fast"}, "[container]\nstorage_pool = \"fast\"\n"},
		{"alias", config.ContainerConfig{Alias: "proj"}, "[container]\nalias = \"proj\"\n"},
		{"stale_base_check", config.ContainerConfig{StaleBaseCheck: "warn"}, "[container]\nstale_base_check = \"warn\"\n"},
		{"session_name", config.ContainerConfig{SessionName: "work"}, "[container]\nsession_name = \"work\"\n"},
		{"build script", config.ContainerConfig{Build: config.BuildConfig{Script: "b.sh"}}, "[container]\n[container.build]\nscript = \"b.sh\"\n"},
		{"build commands", config.ContainerConfig{Build: config.BuildConfig{Commands: []string{"make", "make test"}}}, "[container]\n[container.build]\ncommands = [\"make\", \"make test\"]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &config.ProfileConfig{Container: tt.c}
			out := captureOutput(t, &os.Stdout, func() { printProfileContainer(p) })
			if !strings.Contains(out, tt.want) {
				t.Errorf("%s: output %q does not contain %q", tt.name, out, tt.want)
			}
		})
	}
}
