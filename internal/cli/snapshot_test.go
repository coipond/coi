package cli

import (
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
