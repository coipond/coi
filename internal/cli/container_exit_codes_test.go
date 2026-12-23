package cli

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// daemonDown is the incus client's own text for a dead local socket
// (shared/cliconfig/remote.go).
const daemonDown = "The incus daemon doesn't appear to be started (socket path: /var/lib/incus/unix.socket)"

// runExitCase runs `coi <args>` against a fake incus and checks the exit code
// ExitCodeFor maps the error to, plus a substring of the error.
func runExitCase(t *testing.T, status, cases string, want int, wantErr string, args ...string) {
	t.Helper()
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "ex-c", "", status, cases)
	err := executeArgs(t, args...)
	if got := ExitCodeFor(err); got != want {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, want)
	}
	if wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)) {
		t.Errorf("err = %v, want it to contain %q", err, wantErr)
	}
}

func TestContainerStop_ExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		want  int
	}{
		{"stopped exits 0", "", 0},
		{"daemon down exits 3", incusFailCase("stop ", "Failed to connect to Incus"), 3},
		{"daemon not started exits 3", incusFailCase("stop ", daemonDown), 3},
		{"missing container exits 4", incusFailCase("stop ", "Instance not found"), 4},
		{"refused exits 1", incusFailCase("stop ", "Project not found"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantErr := ""
			if tt.want != 0 {
				wantErr = "failed to stop container"
			}
			runExitCase(t, "RUNNING", tt.cases, tt.want, wantErr, "container", "stop", "ex-c")
		})
	}
}

func TestContainerDelete_ExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		want  int
	}{
		{"deleted exits 0", "", 0},
		{"daemon down exits 3", incusFailCase("delete ", daemonDown), 3},
		{"missing container exits 4", incusFailCase("delete ", "Instance not found"), 4},
		{"refused exits 1", incusFailCase("delete ", "Project not found"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, noSudoConfig)
			fakeDeleteIncus(t, tt.cases, "coi-abc12345-1")
			err := executeArgs(t, "container", "delete", "coi-abc12345-1")
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if tt.want != 0 && !strings.Contains(err.Error(), "failed to delete container") {
				t.Errorf("err = %v, want the delete failure", err)
			}
		})
	}
}

func TestContainerMount_ExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		want  int
	}{
		{"mounted exits 0", "", 0},
		{"daemon down exits 3", incusFailCase("config device add ", daemonDown), 3},
		{"missing container exits 4", incusFailCase("config device add ", "Instance not found"), 4},
		{"refused exits 1", incusFailCase("config device add ", "Project not found"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantErr := ""
			if tt.want != 0 {
				wantErr = "failed to mount disk"
			}
			runExitCase(t, "RUNNING", tt.cases, tt.want, wantErr,
				"container", "mount", "ex-c", "dev", "/src", "/mnt/dev")
		})
	}
}

func TestContainerList_ExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		want  int
	}{
		{"listed exits 0", "", 0},
		{"daemon down exits 3", incusFailCase("list", "Failed to connect to Incus"), 3},
		{"daemon not started exits 3", incusFailCase("list", daemonDown), 3},
		{"refused exits 1", incusFailCase("list", "Project not found"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantErr := ""
			if tt.want != 0 {
				wantErr = "failed to list containers"
			}
			runExitCase(t, "", tt.cases, tt.want, wantErr, "container", "list")
		})
	}
}

func TestContainerInfo_ExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		want  int
	}{
		{"info exits 0", "", 0},
		{"daemon down exits 3", incusFailCase("info ", daemonDown), 3},
		{"missing container exits 4", incusFailCase("info ", "Instance not found"), 4},
		{"refused exits 1", incusFailCase("info ", "Project not found"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantErr := ""
			if tt.want != 0 {
				wantErr = "failed to get container info"
			}
			runExitCase(t, "RUNNING", tt.cases, tt.want, wantErr, "container", "info", "ex-c")
		})
	}
}

// execFailCase makes the fake incus fail `exec` with message and exit 1, the
// way a failing daemon does.
func execFailCase(message string) string {
	return `  *"exec "*) echo "Error: ` + message + `" >&2; exit 1 ;;
`
}

// exitCase makes the fake incus exit with code for `exec`, printing nothing:
// the in-container command's own exit, streamed like a real exec.
func exitCase(code int) string {
	return `  *"exec "*) exit ` + strconv.Itoa(code) + ` ;;
`
}

func TestContainerExec_ExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		status  string
		cases   string
		want    int
		wantErr string
	}{
		{"command exits 42", "RUNNING", exitCase(42), 42, "command failed: exit status 42"},
		{"command exits 3", "RUNNING", exitCase(3), 3, "command failed: exit status 3"},
		{"command exits 1 with container listed", "RUNNING", exitCase(1), 1, "command failed: exit status 1"},
		{"command exits 255 with empty stderr exits 255", "RUNNING", exitCase(255), 255, "command failed: exit status 255"},
		{
			"exec 255 with stderr and container gone exits 4", "",
			`  *"exec "*) echo "Error: Not found: Instance not found" >&2; exit 255 ;;
`, 4, "command failed: exit status 255",
		},
		{
			"exec 255 with stderr and container listed exits 255", "RUNNING",
			`  *"exec "*) echo "Error: Instance is not running" >&2; exit 255 ;;
`, 255, "command failed: exit status 255",
		},
		{
			"exec 255 with stderr and daemon down exits 3", "RUNNING",
			`  *"exec "*) echo "Error: ` + daemonDown + `" >&2; exit 255 ;;
` + incusFailCase("list ", daemonDown), 3, "command failed",
		},
		{"command exits 1 with container gone exits 1 (empty stderr)", "", exitCase(1), 1, "command failed: exit status 1"},
		{
			"command exiting 7 with stderr and container gone exits 7", "",
			`  *"exec "*) echo "boom" >&2; exit 7 ;;
`, 7, "command failed: exit status 7",
		},
		{
			"command exiting 1 with stderr and container gone exits 4", "",
			`  *"exec "*) echo "boom" >&2; exit 1 ;;
`, 4, "command failed: exit status 1",
		},
		{
			"command printing connection refused exits 1", "RUNNING",
			`  *"exec "*) echo "connection refused" >&2; exit 1 ;;
`, 1, "command failed: exit status 1",
		},
		{
			"command exiting 7 with connection refused stderr exits 7", "RUNNING",
			`  *"exec "*) echo "connection refused" >&2; exit 7 ;;
`, 7, "command failed: exit status 7",
		},
		{"daemon down exits 3", "RUNNING", execFailCase("Failed to connect to Incus") + incusFailCase("list", "Failed to connect to Incus"), 3, "command failed"},
		{"daemon not started exits 3", "RUNNING", execFailCase(daemonDown) + incusFailCase("list", daemonDown), 3, "command failed"},
		{
			"probe refused exits 1", "RUNNING",
			`  *"exec "*) echo "boom" >&2; exit 1 ;;
` + incusFailCase("list ", "Project not found"), 1, "command failed: exit status 1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runExitCase(t, tt.status, tt.cases, tt.want, tt.wantErr, "container", "exec", "ex-c", "--", "true")
		})
	}
}

func TestContainerExec_TtyExitCodes(t *testing.T) {
	tests := []struct {
		name   string
		status string
		cases  string
		want   int
	}{
		{"command exits 3", "RUNNING", exitCase(3), 3},
		{"daemon down exits 3", "RUNNING", execFailCase("Failed to connect to Incus") + incusFailCase("list", "Failed to connect to Incus"), 3},
		{
			"exec 255 with daemon down exits 3", "RUNNING",
			`  *"exec "*) echo "Error: ` + daemonDown + `" >&2; exit 255 ;;
` + incusFailCase("list ", daemonDown), 3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runExitCase(t, tt.status, tt.cases, tt.want, "command failed", "container", "exec", "-t", "ex-c", "--", "true")
		})
	}
}

// TestContainerExec_IncusNotOnPathExits3 runs the args with an incus-less
// PATH: the missing binary is an unavailable Incus, exit 3.
func TestContainerExec_IncusNotOnPathExits3(t *testing.T) {
	setupProfilesHome(t, nil, "")
	empty := t.TempDir()
	t.Setenv("PATH", empty)
	err := executeArgs(t, "container", "exec", "ex-c", "--", "true")
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
	}
}

func TestContainerExec_RawCaptureExitCodes(t *testing.T) {
	tests := []struct {
		name   string
		status string
		cases  string
		want   int
	}{
		{"command exits 42", "RUNNING", exitCase(42), 42},
		{"daemon down exits 3", "RUNNING", execFailCase("Failed to connect to Incus") + incusFailCase("list", "Failed to connect to Incus"), 3},
		{"command exits 1 with container gone exits 1 (empty stderr)", "", exitCase(1), 1},
		{
			"command exiting 7 with stderr and container gone exits 7", "",
			`  *"exec "*) echo "boom" >&2; exit 7 ;;
`, 7,
		},
		{
			"command exiting 1 with stderr and container gone exits 4", "",
			`  *"exec "*) echo "boom" >&2; exit 1 ;;
`, 4,
		},
		{
			"exec 255 with stderr and container gone exits 4", "",
			`  *"exec "*) echo "Error: Not found: Instance not found" >&2; exit 255 ;;
`, 4,
		},
		{
			"exec 255 with stderr and daemon down exits 3", "RUNNING",
			`  *"exec "*) echo "Error: ` + daemonDown + `" >&2; exit 255 ;;
` + incusFailCase("list ", daemonDown), 3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runExitCase(t, tt.status, tt.cases, tt.want, "",
				"container", "exec", "--capture", "--format=raw", "ex-c", "--", "true")
		})
	}
}

// The JSON contract is unchanged: the command's status is in the JSON and the
// process exits 0 even when Incus itself failed.
func TestContainerExec_JsonCaptureDaemonDownExits0(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "ex-c", "", "RUNNING",
		execFailCase("Failed to connect to Incus")+incusFailCase("list", "Failed to connect to Incus"))
	var err error
	out := captureOutput(t, &os.Stdout, func() {
		err = executeArgs(t, "container", "exec", "--capture", "ex-c", "--", "true")
	})
	if got := ExitCodeFor(err); got != 0 {
		t.Fatalf("exit code = %d (err %v), want 0", got, err)
	}
	if !strings.Contains(out, `"exit_code": 1`) {
		t.Errorf("json = %s, want exit_code 1", out)
	}
}

// stopUnisolated: a start whose isolation failed and whose stop then failed
// because the daemon died exits 3, not 1.
func TestContainerStart_StopUnisolatedDaemonDownExits3(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\n")
	fakeIncusCases(t, "coi-abc12345-1", reasonConfig, "RUNNING",
		incusFailCase("stop ", "Failed to connect to Incus"))
	err := executeArgs(t, "container", "start", "coi-abc12345-1")
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
	}
	if !strings.Contains(err.Error(), "failed to stop the container") {
		t.Errorf("err = %v, want the stop failure", err)
	}
}
