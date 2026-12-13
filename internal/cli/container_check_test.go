package cli

import (
	"strings"
	"testing"
)

// incusRefused and incusDown make every `incus list` call fail: a refused
// query (an Incus failure no sentinel classifies) and an unreachable daemon.
// Both are failed checks, not answers, so they must not exit 1 ("no").
const (
	incusRefused = `  *"list "*) echo "Error: Project not found" >&2; exit 1 ;;
`
	incusDown = `  *"list "*) echo "Error: Failed to connect to Incus" >&2; exit 1 ;;
`
)

func TestContainerExists_ExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		status  string
		cases   string
		want    int
		wantErr string
	}{
		{"stopped answers yes", "STOPPED", "", 0, ""},
		{"unlisted answers no", "", "", 1, ""},
		{"refused query exits 3", "", incusRefused, 3, "Project not found"},
		{"daemon down exits 3", "", incusDown, 3, "Failed to connect to Incus"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := "exists-" + strings.ToLower(strings.ReplaceAll(tt.name, " ", "-"))
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, name, "", tt.status, tt.cases)
			err := executeArgs(t, "container", "exists", name)
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if tt.wantErr != "" && (!strings.Contains(err.Error(), "failed to check container") ||
				!strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %q, want the check failure and %q", err, tt.wantErr)
			}
		})
	}
}

func TestContainerRunning_ExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		status  string
		cases   string
		want    int
		wantErr string
	}{
		{"running answers yes", "RUNNING", "", 0, ""},
		{"stopped answers no", "STOPPED", "", 1, ""},
		{"unlisted answers no", "", "", 1, ""},
		{"refused query exits 3", "", incusRefused, 3, "Project not found"},
		{"daemon down exits 3", "", incusDown, 3, "Failed to connect to Incus"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := "running-" + strings.ToLower(strings.ReplaceAll(tt.name, " ", "-"))
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, name, "", tt.status, tt.cases)
			err := executeArgs(t, "container", "running", name)
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if tt.wantErr != "" && (!strings.Contains(err.Error(), "failed to check container") ||
				!strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %q, want the check failure and %q", err, tt.wantErr)
			}
		})
	}
}
