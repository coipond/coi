package cli

import (
	"os"
	"strings"
	"testing"
)

// coi container start reads the container's status once and skips the UID
// mapping heal of a running container. A coi container whose status it
// cannot read may be frozen, so the command refuses it: no heal, no start.
func TestContainerStart_UIDHealUsesStatusRead(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		listFails    bool
		wantHeal     bool
	}{
		{name: "stopped", status: "STOPPED", wantHeal: true},
		{name: "running", status: "RUNNING"},
		{name: "status unreadable", status: "STOPPED", listFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
			cfg := "config: {}\ndevices:\n  workspace:\n    type: disk\n    source: " + t.TempDir() + "\n    path: /workspace\n    shift: \"true\"\n"
			cases := ""
			if tc.listFails {
				cases = `  *"list "*"--columns=ns"*) exit 1 ;;
`
			}
			logPath := fakeIncusCases(t, "coi-abc12345-2", cfg, tc.status, cases)

			var cmdErr error
			_ = captureOutput(t, &os.Stderr, func() {
				cmdErr = executeArgs(t, "container", "start", "coi-abc12345-2")
			})
			b, _ := os.ReadFile(logPath)
			log := string(b)
			start := callIndex(log, "start coi-abc12345-2")
			if tc.listFails {
				if cmdErr == nil {
					t.Error("want the status-read refusal, got success")
				}
				if start >= 0 {
					t.Errorf("want no start; calls:\n%s", log)
				}
				if strings.Contains(log, "config device show coi-abc12345-2") {
					t.Errorf("want no heal; calls:\n%s", log)
				}
				return
			}
			if start < 0 {
				t.Fatalf("want a start; calls:\n%s", log)
			}
			if heal := strings.Contains(log[:start], "config device show coi-abc12345-2"); heal != tc.wantHeal {
				t.Errorf("heal = %v, want %v; calls:\n%s", heal, tc.wantHeal, log)
			}
			if lists := strings.Count(log[:start], "--columns=ns"); lists != 1 {
				t.Errorf("want one status read before the start, got %d; calls:\n%s", lists, log)
			}
		})
	}
}
