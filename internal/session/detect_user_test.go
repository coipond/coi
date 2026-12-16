package session

import (
	"context"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// phaseDetectUser runs the session as root only when `id` itself says the
// image has no code user. A probe that failed stops the setup with the probe
// error and leaves the user undecided.
func TestPhaseDetectUser(t *testing.T) {
	codeHome := "/home/" + container.CodeUser
	tests := []struct {
		name, idCase string
		wantErr      string
		wantRoot     bool
		wantHome     string
	}{
		{"incus error", "echo 'Error: The instance is not running' >&2; exit 1", "The instance is not running", false, ""},
		{"id missing", `echo "bash: id: command not found" >&2; exit 127`, "command not found", false, ""},
		{"unparseable output", "echo surprise", "surprise", false, ""},
		{"no such user", `echo "id: 'code': no such user" >&2; exit 1`, "", true, "/root"},
		{"user exists", "echo 1000", "", false, codeHome},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := "detect-" + strings.ReplaceAll(tt.name, " ", "-")
			fakeLimitsIncusCases(t, name, "config: {}\ndevices: {}\n", "RUNNING", "  *\" id -u \"*) "+tt.idCase+" ;;\n")
			st := &setupState{
				opts:   SetupOptions{Logger: func(string) {}},
				result: &SetupResult{Manager: container.NewManager(name)},
			}

			_, err := st.phaseDetectUser(context.Background())
			if tt.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), "probe container for "+container.CodeUser+" user") ||
				!strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err = %v, want the probe error %q", err, tt.wantErr)
			}
			if st.result.RunAsRoot != tt.wantRoot || st.result.HomeDir != tt.wantHome {
				t.Errorf("RunAsRoot = %v, HomeDir = %q; want %v, %q", st.result.RunAsRoot, st.result.HomeDir, tt.wantRoot, tt.wantHome)
			}
		})
	}
}
