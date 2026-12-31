package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// snapshotListSnap1 answers `snapshot list` with one snapshot named snap1;
// snapshotListEmpty answers none.
const snapshotListSnap1 = `  *"snapshot list"*) echo '[{"name":"snap1","created_at":"2025-01-01T00:00:00Z","stateful":false}]' ;;
`

const snapshotListEmpty = `  *"snapshot list"*) echo "[]" ;;
`

// runSnapCase runs `coi snapshot <args>` against a fake incus listing
// coi-abc12345-1 with the given status. The snapshot commands resolve the
// name as a coi container, so a plain name would not reach the Incus calls.
func runSnapCase(t *testing.T, status, cases string, want int, wantErr string, args ...string) {
	t.Helper()
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "coi-abc12345-1", "", status, cases)
	err := executeArgs(t, args...)
	if got := ExitCodeFor(err); got != want {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, want)
	}
	if wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)) {
		t.Errorf("err = %v, want it to contain %q", err, wantErr)
	}
}

// snapshotFailCase makes the fake incus fail the `snapshot <verb>` call.
func snapshotFailCase(verb, message string) string {
	return `  *"snapshot ` + verb + ` "*) echo "Error: ` + message + `" >&2; exit 1 ;;
`
}

func TestSnapshotCreate_ExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		cases   string
		want    int
		wantErr string
	}{
		{"daemon down exits 3", snapshotListEmpty + snapshotFailCase("create", daemonDown), 3, "failed to create snapshot"},
		{"missing container exits 4", snapshotListEmpty + snapshotFailCase("create", "Instance not found"), 4, "failed to create snapshot"},
		{"refused exits 1", snapshotListEmpty + snapshotFailCase("create", "Project not found"), 1, "failed to create snapshot"},
		{"check daemon down exits 3", snapshotFailCase("list", daemonDown), 3, "failed to check snapshot"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runSnapCase(t, "RUNNING", tt.cases, tt.want, tt.wantErr,
				"snapshot", "create", "snap1", "-c", "coi-abc12345-1")
		})
	}
}

func TestSnapshotList_ExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		want  int
	}{
		{"daemon down exits 3", snapshotFailCase("list", daemonDown), 3},
		{"missing container exits 4", snapshotFailCase("list", "Instance not found"), 4},
		{"refused exits 1", snapshotFailCase("list", "Project not found"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runSnapCase(t, "RUNNING", tt.cases, tt.want, "failed to list snapshots",
				"snapshot", "list", "-c", "coi-abc12345-1")
		})
	}
}

func TestSnapshotRestore_ExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		cases   string
		want    int
		wantErr string
	}{
		{"daemon down exits 3", snapshotListSnap1 + snapshotFailCase("restore", daemonDown), 3, "failed to restore snapshot"},
		{"missing container exits 4", snapshotListSnap1 + snapshotFailCase("restore", "Instance not found"), 4, "failed to restore snapshot"},
		{"refused exits 1", snapshotListSnap1 + snapshotFailCase("restore", "Project not found"), 1, "failed to restore snapshot"},
		{"check daemon down exits 3", snapshotFailCase("list", daemonDown), 3, "failed to check snapshot"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runSnapCase(t, "STOPPED", tt.cases, tt.want, tt.wantErr,
				"snapshot", "restore", "snap1", "-f", "-c", "coi-abc12345-1")
		})
	}
}

func TestSnapshotDelete_ExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		cases   string
		want    int
		wantErr string
	}{
		{"daemon down exits 3", snapshotListSnap1 + snapshotFailCase("delete", daemonDown), 3, "failed to delete snapshot"},
		{"missing container exits 4", snapshotListSnap1 + snapshotFailCase("delete", "Instance not found"), 4, "failed to delete snapshot"},
		{"refused exits 1", snapshotListSnap1 + snapshotFailCase("delete", "Project not found"), 1, "failed to delete snapshot"},
		{"check daemon down exits 3", snapshotFailCase("list", daemonDown), 3, "failed to check snapshot"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runSnapCase(t, "RUNNING", tt.cases, tt.want, tt.wantErr,
				"snapshot", "delete", "snap1", "-c", "coi-abc12345-1")
		})
	}
}

// The snapshot commands resolve the container with `incus list` first; a
// daemon that fails that check already exited 3 and must keep doing so.
func TestSnapshotCreate_ResolveDaemonDownExits3(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "coi-abc12345-1", "", "", incusFailCase("list", daemonDown))
	err := executeArgs(t, "snapshot", "create", "snap1", "-c", "coi-abc12345-1")
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
	}
	if !strings.Contains(err.Error(), "failed to check container") {
		t.Errorf("err = %v, want the check failure", err)
	}
}

// resolveContainer refuses a container Incus does not list before any
// snapshot call; the refusal carries ErrContainerNotFound, so all four
// snapshot commands exit 4, not 1.
func TestSnapshotCommands_MissingContainerExits4(t *testing.T) {
	tests := []struct {
		id   string
		args []string
	}{
		{"create", []string{"snapshot", "create", "snap1", "-c", "coi-abc12345-1"}},
		{"list", []string{"snapshot", "list", "-c", "coi-abc12345-1"}},
		{"restore", []string{"snapshot", "restore", "snap1", "-f", "-c", "coi-abc12345-1"}},
		{"delete", []string{"snapshot", "delete", "snap1", "-f", "-c", "coi-abc12345-1"}},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			runSnapCase(t, "", "", ExitContainerNotFound, "not found", tt.args...)
		})
	}
}

// The COI_CONTAINER fallback carries the same refusal and code.
func TestSnapshot_COIContainerMissingExits4(t *testing.T) {
	setupProfilesHome(t, nil, "")
	t.Setenv("COI_CONTAINER", "coi-abc12345-1")
	fakeIncusCases(t, "coi-abc12345-1", "", "", "")
	err := executeArgs(t, "snapshot", "list")
	if got := ExitCodeFor(err); got != ExitContainerNotFound {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitContainerNotFound)
	}
	if !strings.Contains(err.Error(), "from COI_CONTAINER not found") {
		t.Errorf("err = %v, want the COI_CONTAINER refusal", err)
	}
}

// snapshot list --all fails on the container listing itself; the %w wrap maps
// a daemon-down failure to 3.
func TestSnapshotListAll_DaemonDownExits3(t *testing.T) {
	runSnapCase(t, "", incusFailCase("list", daemonDown), ExitIncusUnavailable,
		"failed to list containers", "snapshot", "list", "--all")
}

// snapshot delete --all fails on the snapshot listing; the %w wrap maps a
// daemon-down failure to 3.
func TestSnapshotDeleteAll_ListDaemonDownExits3(t *testing.T) {
	runSnapCase(t, "RUNNING", snapshotFailCase("list", daemonDown), ExitIncusUnavailable,
		"failed to list snapshots", "snapshot", "delete", "--all", "-f", "-c", "coi-abc12345-1")
}

// snapshotListSnap1Snap2 answers `snapshot list` with two snapshots.
const snapshotListSnap1Snap2 = `  *"snapshot list"*) echo '[{"name":"snap1","created_at":"2025-01-01T00:00:00Z","stateful":false},{"name":"snap2","created_at":"2025-01-02T00:00:00Z","stateful":false}]' ;;
`

// snapshotAllTwoContainers answers the Coi container listing with coi-a1 and
// coi-b2; each test adds the `snapshot list` answers of the two containers.
const snapshotAllTwoContainers = `  *"list "*"--columns=n"*) printf 'coi-a1\ncoi-b2\n' ;;
`

// The --all form tries every container: a container whose listing fails is
// named on stderr, the others are still listed, and the command exits 3.
func TestSnapshotListAll_FailedContainerExits3(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "coi-a1", "", "", snapshotAllTwoContainers+
		`  *"snapshot list coi-a1"*) echo "Error: Project not found" >&2; exit 1 ;;
  *"snapshot list coi-b2"*) echo '[{"name":"snap1","created_at":"2025-01-01T00:00:00Z","stateful":false}]' ;;
`)
	var err error
	var stderr string
	stdout := captureOutput(t, &os.Stdout, func() {
		stderr = captureOutput(t, &os.Stderr, func() {
			err = executeArgs(t, "snapshot", "list", "--all")
		})
	})
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
	}
	if err == nil || err.Error() != "failed to list snapshots for 1 of 2 container(s): coi-a1" {
		t.Errorf("err = %v, want the failed-of-total summary", err)
	}
	if !strings.Contains(stderr,
		"Container coi-a1: (error listing snapshots: exit status 1: Error: Project not found)") {
		t.Errorf("stderr = %q, want the failed container named with the Incus cause", stderr)
	}
	if !strings.Contains(stdout, "Snapshots for coi-b2") {
		t.Errorf("stdout = %q, want the healthy container still listed", stdout)
	}
	if strings.Contains(stdout, "coi-a1") {
		t.Errorf("stdout = %q, want no listing for the failed container", stdout)
	}
}

// A container that vanishes mid-loop fails its listing like any other Incus
// call: the --all form exits 3, not the not-found code 4.
func TestSnapshotListAll_ContainerGoneMidLoopExits3(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "coi-a1", "", "", snapshotAllTwoContainers+
		`  *"snapshot list coi-a1"*) echo "Error: Instance not found" >&2; exit 1 ;;
  *"snapshot list coi-b2"*) echo "[]" ;;
`)
	err := executeArgs(t, "snapshot", "list", "--all")
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
	}
}

// Every container failing still exits 3 after all were tried: the summary
// counts both, and a daemon that is down does not stop the loop.
func TestSnapshotListAll_AllContainersFailExit3(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "coi-a1", "", "", snapshotAllTwoContainers+incusFailCase("snapshot list ", daemonDown))
	err := executeArgs(t, "snapshot", "list", "--all")
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
	}
	if err == nil || err.Error() != "failed to list snapshots for 2 of 2 container(s): coi-a1, coi-b2" {
		t.Errorf("err = %v, want both containers counted as tried and failed", err)
	}
}

// With --format json every container failing still tries all of them, prints
// an empty object on stdout, and exits 3.
func TestSnapshotListAll_JSONAllContainersFailExit3(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "coi-a1", "", "", snapshotAllTwoContainers+incusFailCase("snapshot list ", daemonDown))
	var err error
	var stderr string
	stdout := captureOutput(t, &os.Stdout, func() {
		stderr = captureOutput(t, &os.Stderr, func() {
			err = executeArgs(t, "snapshot", "list", "--all", "--format", "json")
		})
	})
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
	}
	if strings.TrimSpace(stdout) != "{}" {
		t.Errorf("stdout = %q, want an empty JSON object", stdout)
	}
	if err == nil || err.Error() != "failed to list snapshots for 2 of 2 container(s): coi-a1, coi-b2" {
		t.Errorf("err = %v, want both containers counted as tried and failed", err)
	}
	if !strings.Contains(stderr, daemonDown) {
		t.Errorf("stderr = %q, want the Incus cause of each failure", stderr)
	}
}

// With --format json the failed container is named on stderr and stdout
// stays valid JSON holding only the containers that answered.
func TestSnapshotListAll_JSONPartialFailureExits3(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "coi-a1", "", "", snapshotAllTwoContainers+
		`  *"snapshot list coi-a1"*) echo "Error: Project not found" >&2; exit 1 ;;
  *"snapshot list coi-b2"*) echo '[{"name":"snap1","created_at":"2025-01-01T00:00:00Z","stateful":false}]' ;;
`)
	var err error
	var stderr string
	stdout := captureOutput(t, &os.Stdout, func() {
		stderr = captureOutput(t, &os.Stderr, func() {
			err = executeArgs(t, "snapshot", "list", "--all", "--format", "json")
		})
	})
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
	}
	var data map[string]json.RawMessage
	if jsonErr := json.Unmarshal([]byte(stdout), &data); jsonErr != nil {
		t.Fatalf("stdout is not valid JSON: %v\n%s", jsonErr, stdout)
	}
	if _, ok := data["coi-b2"]; !ok {
		t.Errorf("JSON = %s, want the healthy container", stdout)
	}
	if _, ok := data["coi-a1"]; ok {
		t.Errorf("JSON = %s, want no entry for the failed container", stdout)
	}
	if !strings.Contains(stderr,
		"Container coi-a1: (error listing snapshots: exit status 1: Error: Project not found)") {
		t.Errorf("stderr = %q, want the failed container named with the Incus cause", stderr)
	}
}

// No container failing exits 0 with every container listed.
func TestSnapshotListAll_NoFailureExits0(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "coi-a1", "", "", snapshotAllTwoContainers+`  *"snapshot list "*) echo "[]" ;;
`)
	var err error
	stdout := captureOutput(t, &os.Stdout, func() {
		err = executeArgs(t, "snapshot", "list", "--all")
	})
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !strings.Contains(stdout, "coi-a1") || !strings.Contains(stdout, "coi-b2") {
		t.Errorf("stdout = %q, want both containers listed", stdout)
	}
}

// The --all form tries every snapshot: a failed delete is named, the later
// ones are still deleted, and the command exits 3.
func TestSnapshotDeleteAll_FailedSnapshotExits3(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "coi-abc12345-1", "", "RUNNING", snapshotListSnap1Snap2+
		`  *"snapshot delete coi-abc12345-1 snap1"*) echo "Error: refused" >&2; exit 1 ;;
`)
	var err error
	stderr := captureOutput(t, &os.Stderr, func() {
		err = executeArgs(t, "snapshot", "delete", "--all", "-f", "-c", "coi-abc12345-1")
	})
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
	}
	if err == nil || err.Error() != "failed to delete 1 of 2 snapshot(s) for container 'coi-abc12345-1': snap1" {
		t.Errorf("err = %v, want the failed-of-total summary", err)
	}
	if !strings.Contains(stderr, "Failed to delete snapshot 'snap1': exit status 1") {
		t.Errorf("stderr = %q, want the failed snapshot named with its exit status", stderr)
	}
	if !strings.Contains(stderr, "Error: refused") {
		t.Errorf("stderr = %q, want the streamed Incus cause", stderr)
	}
	if !strings.Contains(stderr, "Deleted snapshot 'snap2'") {
		t.Errorf("stderr = %q, want the later snapshot still deleted", stderr)
	}
	if strings.Contains(stderr, "Deleted snapshot 'snap1'") {
		t.Errorf("stderr = %q, want no success line for the failed snapshot", stderr)
	}
}

// Every snapshot delete failing still exits 3 after all were tried: the
// summary counts both, and a daemon that is down does not stop the loop.
func TestSnapshotDeleteAll_AllSnapshotsFailExit3(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "coi-abc12345-1", "", "RUNNING",
		snapshotListSnap1Snap2+snapshotFailCase("delete", daemonDown))
	err := executeArgs(t, "snapshot", "delete", "--all", "-f", "-c", "coi-abc12345-1")
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
	}
	if err == nil || err.Error() !=
		"failed to delete 2 of 2 snapshot(s) for container 'coi-abc12345-1': snap1, snap2" {
		t.Errorf("err = %v, want both snapshots counted as tried and failed", err)
	}
}

// No snapshot delete failing exits 0 with every snapshot deleted.
func TestSnapshotDeleteAll_NoFailureExits0(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "coi-abc12345-1", "", "RUNNING", snapshotListSnap1Snap2)
	var err error
	stderr := captureOutput(t, &os.Stderr, func() {
		err = executeArgs(t, "snapshot", "delete", "--all", "-f", "-c", "coi-abc12345-1")
	})
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !strings.Contains(stderr, "Deleted snapshot 'snap1'") ||
		!strings.Contains(stderr, "Deleted snapshot 'snap2'") {
		t.Errorf("stderr = %q, want both snapshots deleted", stderr)
	}
}

// restore checks the container status after the snapshot check; a daemon
// that dies between the two fails the status check, and the %w wrap maps it
// to 3. The fake answers the resolve probe once (stopped, so restore goes
// on) and fails the status probe after that.
func TestSnapshotRestore_StatusCheckDaemonDownExits3(t *testing.T) {
	setupProfilesHome(t, nil, "")
	dir := t.TempDir()
	marker := filepath.Join(dir, "resolved")
	script := `#!/bin/sh
case "$*" in
  *"snapshot list"*) echo '[{"name":"snap1","created_at":"2025-01-01T00:00:00Z","stateful":false}]' ;;
  *"list "*"--columns=ns"*)
    if [ -f ` + marker + ` ]; then echo "Error: ` + daemonDown + `" >&2; exit 1; fi
    echo x > ` + marker + `; echo "coi-abc12345-1,STOPPED" ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	err := executeArgs(t, "snapshot", "restore", "snap1", "-f", "-c", "coi-abc12345-1")
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitIncusUnavailable)
	}
	if !strings.Contains(err.Error(), "failed to check container status") {
		t.Errorf("err = %v, want the status-check failure", err)
	}
}
