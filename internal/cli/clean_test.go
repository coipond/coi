package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/monitor"
)

// cleanListJSON is an `incus list --format=json` fixture; cleanFixedNow is
// 2026-06-10T12:00:00Z, the clock the tests measure ages against. Incus
// reports last_used_at as the Unix epoch for a never-started container and
// for an `incus copy` target (coi's forensic copies).
const cleanListJSON = `[` +
	`{"name":"coi-old-1","status":"Stopped","created_at":"2026-05-01T00:00:00Z","last_used_at":"2026-06-01T12:00:00Z"},` +
	`{"name":"coi-recent-1","status":"Stopped","created_at":"2026-05-01T00:00:00Z","last_used_at":"2026-06-09T12:00:00Z"},` +
	`{"name":"coi-never-1","status":"Stopped","created_at":"2026-05-20T00:00:00Z","last_used_at":"1970-01-01T00:00:00Z"},` +
	`{"name":"coi-new-1-forensics-1781092800","status":"Stopped","created_at":"2026-06-10T11:00:00Z","last_used_at":"1970-01-01T00:00:00Z"},` +
	`{"name":"coi-running-1","status":"Running","created_at":"2026-01-01T00:00:00Z","last_used_at":"2026-01-01T00:00:00Z"},` +
	`{"name":"coi-frozen-1","status":"Frozen","created_at":"2026-01-01T00:00:00Z","last_used_at":"2026-01-01T00:00:00Z"}` +
	`]`

var cleanFixedNow = time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)

// cleanKeptStoppedJSON is a stopped-step fixture: one container the step
// deletes (coi-old-1), one it keeps as persistent (coi-pers-1) and one it
// keeps as used within [clean] stopped_older_than (coi-recent-1).
const cleanKeptStoppedJSON = `[` +
	`{"name":"coi-old-1","status":"Stopped","created_at":"2026-05-01T00:00:00Z","last_used_at":"2026-06-01T12:00:00Z"},` +
	`{"name":"coi-pers-1","status":"Stopped","created_at":"2026-05-01T00:00:00Z","last_used_at":"2026-06-01T12:00:00Z","config":{"user.coi.persistent":"true"}},` +
	`{"name":"coi-recent-1","status":"Stopped","created_at":"2026-05-01T00:00:00Z","last_used_at":"2026-06-09T12:00:00Z"}` +
	`]`

// fakeCleanIncus serves cleanListJSON, pins cleanNow and returns the call log.
// The --all-projects case answers the name-only listing the lock prune asks
// for: every listed container exists in some project.
func fakeCleanIncus(t *testing.T) string {
	t.Helper()
	orig := cleanNow
	cleanNow = func() time.Time { return cleanFixedNow }
	t.Cleanup(func() { cleanNow = orig })
	return fakeIncusCases(t, "none", "", "", `  *"list "*"--format=json"*) echo '`+cleanListJSON+`' ;;
`+cleanRecheckStopped+`  *"list "*"--all-projects"*) printf 'coi-old-1\ncoi-recent-1\ncoi-never-1\ncoi-new-1-forensics-1781092800\ncoi-running-1\ncoi-frozen-1\n' ;;
`)
}

// cleanRecheckStopped answers the re-check coi clean makes under the locks
// before each delete (lockStillStopped): the named container, still stopped,
// with no UUID.
const cleanRecheckStopped = `  *"list ^"*"--columns=ns,volatile.uuid"*) n=$(echo "$*" | sed -n 's/.*\^\([^$]*\)\$.*/\1/p'); echo "$n,STOPPED," ;;
`

// deletedContainers returns the containers an incus call log deletes, in
// order.
func deletedContainers(calls string) []string {
	var deleted []string
	for _, line := range strings.Split(calls, "\n") {
		f := strings.Fields(line)
		if i := slices.Index(f, "delete"); i >= 0 && i+1 < len(f) {
			deleted = append(deleted, f[i+1])
		}
	}
	return deleted
}

func TestStoppedContainerNames(t *testing.T) {
	fakeCleanIncus(t)
	containers, err := listActiveContainers()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		olderThan time.Duration
		want      []string
	}{
		{0, []string{"coi-old-1", "coi-recent-1", "coi-never-1", "coi-new-1-forensics-1781092800"}},
		{30 * time.Minute, []string{"coi-old-1", "coi-recent-1", "coi-never-1", "coi-new-1-forensics-1781092800"}},
		{7 * 24 * time.Hour, []string{"coi-old-1", "coi-never-1"}},
		{9*24*time.Hour - time.Second, []string{"coi-old-1", "coi-never-1"}},
		{9 * 24 * time.Hour, []string{"coi-never-1"}},
		{30 * 24 * time.Hour, nil},
	}
	for _, tt := range tests {
		got, _, _ := stoppedContainerNames(containers, nil, false, tt.olderThan, cleanFixedNow)
		if !slices.Equal(got, tt.want) {
			t.Errorf("olderThan %v: got %v, want %v", tt.olderThan, got, tt.want)
		}
	}
}

func TestStoppedContainerNames_UnknownLastUsedKept(t *testing.T) {
	containers := []ContainerInfo{{Name: "coi-x-1", Status: "Stopped"}}
	if got, _, _ := stoppedContainerNames(containers, nil, false, time.Hour, cleanFixedNow); len(got) != 0 {
		t.Errorf("container without a time: got %v, want it kept", got)
	}
	if got, _, _ := stoppedContainerNames(containers, nil, false, 0, cleanFixedNow); !slices.Equal(got, []string{"coi-x-1"}) {
		t.Errorf("no age limit: got %v, want it listed", got)
	}
}

func TestStoppedContainerNames_Persistent(t *testing.T) {
	old := cleanFixedNow.Add(-30 * 24 * time.Hour)
	recent := cleanFixedNow.Add(-time.Hour)
	containers := []ContainerInfo{
		{Name: "coi-eph-1", Status: "Stopped", LastUsed: old},
		{Name: "coi-pers-1", Status: "Stopped", LastUsed: old},
		{Name: "coi-pers-2", Status: "Stopped", LastUsed: recent},
		{Name: "coi-pers-3", Status: "Running", LastUsed: old},
	}
	persistent := map[string]bool{"coi-pers-1": true, "coi-pers-2": true, "coi-pers-3": true}
	tests := []struct {
		include   bool
		olderThan time.Duration
		want      []string
		kept      int
	}{
		{false, 0, []string{"coi-eph-1"}, 2},
		{true, 0, []string{"coi-eph-1", "coi-pers-1", "coi-pers-2"}, 0},
		{false, 7 * 24 * time.Hour, []string{"coi-eph-1"}, 1},
		{true, 7 * 24 * time.Hour, []string{"coi-eph-1", "coi-pers-1"}, 0},
	}
	for _, tt := range tests {
		got, kept, _ := stoppedContainerNames(containers, persistent, tt.include, tt.olderThan, cleanFixedNow)
		if !slices.Equal(got, tt.want) || kept != tt.kept {
			t.Errorf("include %v, olderThan %v: got %v kept %d, want %v kept %d", tt.include, tt.olderThan, got, kept, tt.want, tt.kept)
		}
	}
}

func TestStoppedContainerNames_Protected(t *testing.T) {
	old := cleanFixedNow.Add(-30 * 24 * time.Hour)
	containers := []ContainerInfo{
		{Name: "coi-eph-1", Status: "Stopped", LastUsed: old},
		{Name: "coi-prot-1", Status: "Stopped", LastUsed: old, Protected: true},
		{Name: "coi-prot-2", Status: "Stopped", LastUsed: old, Protected: true},
	}
	persistent := map[string]bool{"coi-prot-1": true}
	// Protection is never a flag away: --include-persistent does not override it,
	// and a protected container counts as protected, not as kept-persistent.
	got, keptPersistent, keptProtected := stoppedContainerNames(containers, persistent, true, 0, cleanFixedNow)
	if !slices.Equal(got, []string{"coi-eph-1"}) || keptPersistent != 0 || keptProtected != 2 {
		t.Errorf("got %v kept %d/%d, want [coi-eph-1] kept 0/2", got, keptPersistent, keptProtected)
	}
}

// cleanPersistentListJSON holds a stopped ephemeral container, a stopped one
// with user.coi.persistent "true" and a stopped one created before coi set
// that key, persistent by its saved session.
const cleanPersistentListJSON = `[` +
	`{"name":"coi-eph-1","status":"Stopped","config":{"user.coi.persistent":"false"}},` +
	`{"name":"coi-pers-1","status":"Stopped","config":{"user.coi.persistent":"true"}},` +
	`{"name":"coi-legacy-1","status":"Stopped"}` +
	`]`

func TestCleanCommand_KeepsPersistent(t *testing.T) {
	tests := []struct {
		args        []string
		wantDeleted []string
		wantLines   []string
		notLines    []string
	}{
		{
			args:        []string{"--force"},
			wantDeleted: []string{"coi-eph-1"},
			wantLines:   []string{"Found 1 stopped container(s):\n  - coi-eph-1\n", "Kept 2 stopped persistent container(s); add --include-persistent to delete them.\n"},
			notLines:    []string{"coi-pers-1", "coi-legacy-1"},
		},
		{
			args:        []string{"--force", "--all"},
			wantDeleted: []string{"coi-eph-1"},
			wantLines:   []string{"Kept 2 stopped persistent container(s)"},
		},
		{
			args:        []string{"--force", "--include-persistent"},
			wantDeleted: []string{"coi-eph-1", "coi-pers-1", "coi-legacy-1"},
			wantLines:   []string{"  - coi-eph-1\n", "  - coi-pers-1 (persistent)\n", "  - coi-legacy-1 (persistent)\n"},
			notLines:    []string{"Kept"},
		},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			logPath := fakeIncusCases(t, "none", "", "", `  *"list "*"--format=json"*) echo '`+cleanPersistentListJSON+`' ;;
`+cleanRecheckStopped)
			setupProfilesHome(t, nil, noSudoConfig)
			writeSavedSession(t, filepath.Join(os.Getenv("HOME"), ".coi", "sessions-claude"), "s1", "coi-legacy-1", "/home/u/proj", true)
			out := captureOutput(t, &os.Stdout, func() {
				if err := executeArgs(t, append([]string{"clean"}, tt.args...)...); err != nil {
					t.Error(err)
				}
			})
			calls, _ := os.ReadFile(logPath)
			deleted := deletedContainers(string(calls))
			if !slices.Equal(deleted, tt.wantDeleted) {
				t.Errorf("deleted %v, want %v; calls:\n%s", deleted, tt.wantDeleted, calls)
			}
			for _, want := range tt.wantLines {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
			for _, not := range tt.notLines {
				if strings.Contains(out, not) {
					t.Errorf("output has %q:\n%s", not, out)
				}
			}
		})
	}
}

// cleanForensicCopyListJSON holds a stopped persistent container and the
// stopped forensic copy of it: the copy carries the original's user.* keys
// with the persistence and protection ones cleared to false, as the
// monitor's copy call sets them.
const cleanForensicCopyListJSON = `[` +
	`{"name":"coi-pers-1","status":"Stopped","config":{"user.coi.persistent":"true","user.coi.workspace":"/home/u/proj"}},` +
	`{"name":"coi-pers-1-forensics-1781092800","status":"Stopped","config":{"user.coi.persistent":"false","user.coi.workspace":"/home/u/proj","user.coi.delete_protection":"false"},"expanded_config":{"security.protection.delete":"false"}}` +
	`]`

func TestCleanCommand_DeletesForensicCopyOfPersistent(t *testing.T) {
	// A forensic copy is not persistent even when its original is.
	logPath := fakeIncusCases(t, "none", "", "", `  *"list "*"--format=json"*) echo '`+cleanForensicCopyListJSON+`' ;;
`+cleanRecheckStopped)
	setupProfilesHome(t, nil, noSudoConfig)
	writeSavedSession(t, filepath.Join(os.Getenv("HOME"), ".coi", "sessions-claude"), "s1", "coi-pers-1", "/home/u/proj", true)
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--force"); err != nil {
			t.Error(err)
		}
	})
	calls, _ := os.ReadFile(logPath)
	deleted := deletedContainers(string(calls))
	if !slices.Equal(deleted, []string{"coi-pers-1-forensics-1781092800"}) {
		t.Errorf("deleted %v, want only the forensic copy; calls:\n%s", deleted, calls)
	}
	if !strings.Contains(out, "Kept 1 stopped persistent container(s)") {
		t.Errorf("output lacks the kept-persistent note:\n%s", out)
	}
}

// cleanProtectedListJSON holds a stopped ephemeral container and a stopped
// delete-protected one (expanded security.protection.delete).
const cleanProtectedListJSON = `[` +
	`{"name":"coi-eph-1","status":"Stopped"},` +
	`{"name":"coi-prot-1","status":"Stopped","expanded_config":{"security.protection.delete":"true","user.coi.persistent":"true"}}` +
	`]`

func TestCleanCommand_KeepsProtected(t *testing.T) {
	// --include-persistent does not override protection: only unprotect does.
	for _, args := range [][]string{{"--force"}, {"--force", "--include-persistent"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			logPath := fakeIncusCases(t, "none", "", "", `  *"list "*"--format=json"*) echo '`+cleanProtectedListJSON+`' ;;
`+cleanRecheckStopped)
			setupProfilesHome(t, nil, noSudoConfig)
			out := captureOutput(t, &os.Stdout, func() {
				if err := executeArgs(t, append([]string{"clean"}, args...)...); err != nil {
					t.Error(err)
				}
			})
			calls, _ := os.ReadFile(logPath)
			if deleted := deletedContainers(string(calls)); !slices.Equal(deleted, []string{"coi-eph-1"}) {
				t.Errorf("deleted %v, want only the ephemeral container; calls:\n%s", deleted, calls)
			}
			if !strings.Contains(out, "Found 1 stopped container(s):\n  - coi-eph-1\n") {
				t.Errorf("output lacks the ephemeral container:\n%s", out)
			}
			if !strings.Contains(out, "Kept 1 delete-protected container(s); to delete them: coi container unprotect <name>, then run coi clean again.") {
				t.Errorf("output lacks the kept-protected note:\n%s", out)
			}
		})
	}
}

func TestCleanCommand_SessionsKeepPersistentMark(t *testing.T) {
	for _, args := range [][]string{{"--all", "--force"}, {"--sessions", "--force"}, {"--force"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			// The listing reports the key once coi clean set it.
			marked := filepath.Join(t.TempDir(), "marked")
			legacy := strings.Replace(cleanPersistentListJSON, `{"name":"coi-legacy-1","status":"Stopped"}`,
				`{"name":"coi-legacy-1","status":"Stopped","config":{"user.coi.persistent":"true"}}`, 1)
			logPath := fakeIncusCases(t, "none", "", "", `  *"config set coi-legacy-1 user.coi.persistent=true"*) touch `+marked+` ;;
  *"list "*"--format=json"*) if [ -f `+marked+` ]; then echo '`+legacy+`'; else echo '`+cleanPersistentListJSON+`'; fi ;;
`)
			setupProfilesHome(t, nil, noSudoConfig)
			writeSavedSession(t, filepath.Join(os.Getenv("HOME"), ".coi", "sessions-claude"), "s1", "coi-legacy-1", "/home/u/proj", true)
			for _, run := range [][]string{append([]string{"clean"}, args...), {"clean", "--force"}} {
				// Flags keep their values between Execute calls.
				cleanAll, cleanSessions = false, false
				captureOutput(t, &os.Stdout, func() {
					if err := executeArgs(t, run...); err != nil {
						t.Error(err)
					}
				})
			}
			calls, _ := os.ReadFile(logPath)
			if strings.Contains(string(calls), "delete coi-legacy-1") || strings.Contains(string(calls), "delete coi-pers-1") {
				t.Errorf("a persistent container was deleted:\n%s", calls)
			}
			if n := strings.Count(string(calls), "config set"); n != 1 {
				t.Errorf("%d config set calls, want 1 for coi-legacy-1:\n%s", n, calls)
			}
			if strings.Contains(string(calls), "config show coi-legacy-1") {
				t.Errorf("marking the legacy container must be one write, no config read:\n%s", calls)
			}
		})
	}
}

func TestCleanCommand_SessionsListOnlyForPersistentSession(t *testing.T) {
	tests := []struct {
		name       string
		persistent bool
		args       []string
		wantList   bool
	}{
		{"no persistent session", false, []string{"--sessions", "--force"}, false},
		{"dry run", true, []string{"--sessions", "--dry-run"}, false},
		{"persistent session", true, []string{"--sessions", "--force"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logPath := fakeIncusCases(t, "none", "", "", `  *"list "*"--format=json"*) echo '`+cleanPersistentListJSON+`' ;;
`)
			setupProfilesHome(t, nil, noSudoConfig)
			writeSavedSession(t, filepath.Join(os.Getenv("HOME"), ".coi", "sessions-claude"), "s1", "coi-legacy-1", "/home/u/proj", tt.persistent)
			captureOutput(t, &os.Stdout, func() {
				if err := executeArgs(t, append([]string{"clean"}, tt.args...)...); err != nil {
					t.Error(err)
				}
			})
			calls, _ := os.ReadFile(logPath)
			if listed := strings.Contains(string(calls), " list "); listed != tt.wantList {
				t.Errorf("listed containers = %v, want %v; calls:\n%s", listed, tt.wantList, calls)
			}
		})
	}
}

func TestCleanCommand_DryRunMarksNothing(t *testing.T) {
	logPath := fakeIncusCases(t, "none", "", "", `  *"list "*"--format=json"*) echo '`+cleanPersistentListJSON+`' ;;
`)
	setupProfilesHome(t, nil, noSudoConfig)
	writeSavedSession(t, filepath.Join(os.Getenv("HOME"), ".coi", "sessions-claude"), "s1", "coi-legacy-1", "/home/u/proj", true)
	captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--all", "--dry-run"); err != nil {
			t.Error(err)
		}
	})
	if calls, _ := os.ReadFile(logPath); strings.Contains(string(calls), "config set") {
		t.Errorf("--dry-run set a key:\n%s", calls)
	}
}

func TestCleanCommand_SessionsWithoutIncus(t *testing.T) {
	fakeIncusCases(t, "none", "", "", `  *"list "*"--format=json"*) exit 1 ;;
`)
	setupProfilesHome(t, nil, noSudoConfig)
	sessionsDir := filepath.Join(os.Getenv("HOME"), ".coi", "sessions-claude")
	writeSavedSession(t, sessionsDir, "s1", "coi-legacy-1", "/home/u/proj", true)
	stderr := captureOutput(t, &os.Stderr, func() {
		captureOutput(t, &os.Stdout, func() {
			if err := executeArgs(t, "clean", "--sessions", "--force"); err != nil {
				t.Errorf("coi clean --sessions without a container listing: %v", err)
			}
		})
	})
	if !strings.Contains(stderr, "Warning: could not list containers to keep persistent ones marked") {
		t.Errorf("stderr lacks the warning:\n%s", stderr)
	}
	if _, err := os.Stat(filepath.Join(sessionsDir, "s1")); !os.IsNotExist(err) {
		t.Errorf("saved session not deleted: %v", err)
	}
}

func TestCleanCommand_PoolsFailWithoutListing(t *testing.T) {
	logPath := fakeIncusCases(t, "none", "", "", `  *"list ^coi-"*) exit 1 ;;
`+cleanPoolsIncusCases)
	var err error
	captureOutput(t, &os.Stdout, func() {
		err = executeWithProfiles(t, nil, noSudoConfig, "clean", "--pools", "--sessions", "--force")
	})
	if err == nil || !strings.Contains(err.Error(), "failed to list containers") {
		t.Errorf("coi clean --pools --sessions = %v, want the listing error", err)
	}
	if calls, _ := os.ReadFile(logPath); strings.Contains(string(calls), "delete") {
		t.Errorf("deleted without knowing which containers are persistent:\n%s", calls)
	}
}

func TestCleanCommand_OnlyPersistentStopped(t *testing.T) {
	for _, config := range []string{noSudoConfig, noSudoConfig + "[clean]\nstopped_older_than = \"7d\"\n"} {
		logPath := fakeIncusCases(t, "none", "", "", `  *"list "*"--format=json"*) echo '[{"name":"coi-pers-1","status":"Stopped","last_used_at":"2026-01-01T00:00:00Z","config":{"user.coi.persistent":"true"}}]' ;;
`)
		out := captureOutput(t, &os.Stdout, func() {
			if err := executeWithProfiles(t, nil, config, "clean", "--force"); err != nil {
				t.Error(err)
			}
		})
		if !strings.Contains(out, "  (no stopped containers to delete)\nKept 1 stopped persistent container(s); add --include-persistent to delete them.\n") {
			t.Errorf("output lacks the kept line:\n%s", out)
		}
		if calls, _ := os.ReadFile(logPath); strings.Contains(string(calls), "delete") {
			t.Errorf("a persistent container was deleted:\n%s", calls)
		}
	}
}

// cleanPoolsIncusCases answers with a stopped persistent, a stopped
// ephemeral container and one created before coi set the persistence key
// (persistent by its saved session), all with root disks in pool "old",
// which no profile references.
const cleanPoolsIncusCases = `  *"storage list"*) echo '[{"name":"default"},{"name":"old"}]' ;;
  *"profile show default"*) echo 'devices:
  root:
    pool: default' ;;
  *"list "*"--format=json"*) echo '[` +
	`{"name":"coi-pers-1","status":"Stopped","config":{"user.coi.persistent":"true"},"expanded_devices":{"root":{"pool":"old"}}},` +
	`{"name":"coi-eph-1","status":"Stopped","config":{"user.coi.persistent":"false"},"expanded_devices":{"root":{"pool":"old"}}},` +
	`{"name":"coi-legacy-1","status":"Stopped","expanded_devices":{"root":{"pool":"old"}}}` +
	`]' ;;
` + cleanRecheckStopped

func TestCleanCommand_PoolsKeepPersistent(t *testing.T) {
	tests := []struct {
		args        []string
		wantDeleted []string
		wantLines   []string
	}{
		{
			args:        []string{"--pools", "--force"},
			wantDeleted: []string{"coi-eph-1"},
			wantLines:   []string{"    - coi-eph-1\n", "Kept 2 persistent container(s) in unreferenced pools; add --include-persistent to delete them.\n"},
		},
		{
			args:        []string{"--all", "--force"},
			wantDeleted: []string{"coi-eph-1"},
			wantLines:   []string{"Kept 2 stopped persistent container(s)", "Kept 2 persistent container(s) in unreferenced pools"},
		},
		{
			args:        []string{"--pools", "--sessions", "--force"},
			wantDeleted: []string{"coi-eph-1"},
			wantLines:   []string{"Kept 2 persistent container(s) in unreferenced pools"},
		},
		{
			args:        []string{"--pools", "--force", "--include-persistent"},
			wantDeleted: []string{"coi-pers-1", "coi-eph-1", "coi-legacy-1"},
			wantLines:   []string{"    - coi-pers-1 (persistent)\n", "    - coi-eph-1\n", "    - coi-legacy-1 (persistent)\n"},
		},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			logPath := fakeIncusCases(t, "none", "", "", cleanPoolsIncusCases)
			setupProfilesHome(t, nil, noSudoConfig)
			writeSavedSession(t, filepath.Join(os.Getenv("HOME"), ".coi", "sessions-claude"), "s1", "coi-legacy-1", "/home/u/proj", true)
			out := captureOutput(t, &os.Stdout, func() {
				if err := executeArgs(t, append([]string{"clean"}, tt.args...)...); err != nil {
					t.Error(err)
				}
			})
			calls, _ := os.ReadFile(logPath)
			// The stopped-container step runs first: count the pools step only.
			_, poolCalls, _ := strings.Cut(string(calls), "storage list")
			deleted := deletedContainers(poolCalls)
			if !slices.Equal(deleted, tt.wantDeleted) {
				t.Errorf("deleted %v, want %v; calls:\n%s", deleted, tt.wantDeleted, calls)
			}
			before, _, _ := strings.Cut(string(calls), "storage list")
			if n := strings.Count(before, " list ^coi- --format=json"); n != 1 {
				t.Errorf("%d coi container listings before the pools step, want 1; calls:\n%s", n, calls)
			}
			for _, want := range tt.wantLines {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestCleanCommand_PoolsOnlyPersistent(t *testing.T) {
	logPath := fakeIncusCases(t, "none", "", "", `  *"storage list"*) echo '[{"name":"old"}]' ;;
  *"list "*"--format=json"*) echo '[{"name":"coi-pers-1","status":"Stopped","config":{"user.coi.persistent":"true"},"expanded_devices":{"root":{"pool":"old"}}}]' ;;
`)
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeWithProfiles(t, nil, noSudoConfig, "clean", "--pools", "--force"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "  (no Coi containers to delete in unreferenced pools)\nKept 1 persistent container(s) in unreferenced pools; add --include-persistent to delete them.\n") {
		t.Errorf("output lacks the kept line:\n%s", out)
	}
	if calls, _ := os.ReadFile(logPath); strings.Contains(string(calls), "delete") || strings.Contains(string(calls), "stop") {
		t.Errorf("a persistent container was stopped or deleted:\n%s", calls)
	}
}

func TestCleanCommand_StoppedOlderThan(t *testing.T) {
	profiles := map[string]string{
		"keep-week":  "[clean]\nstopped_older_than = \"7d\"\n",
		"keep-month": "inherits = \"keep-week\"\n[clean]\nstopped_older_than = \"30d\"\n",
		"child":      "inherits = \"keep-week\"\n",
		"plain":      "[container]\nimage = \"coi-plain\"\n",
	}
	tests := []struct {
		name   string
		config string
		args   []string
		want   []string
	}{
		{"unset", noSudoConfig, nil, []string{"coi-old-1", "coi-recent-1", "coi-never-1", "coi-new-1-forensics-1781092800"}},
		{"config", noSudoConfig + "[clean]\nstopped_older_than = \"7d\"\n", nil, []string{"coi-old-1", "coi-never-1"}},
		{"profile", noSudoConfig, []string{"--profile", "keep-week"}, []string{"coi-old-1", "coi-never-1"}},
		{"profile overrides config", noSudoConfig + "[clean]\nstopped_older_than = \"1h\"\n", []string{"--profile", "keep-month"}, nil},
		{"inherited", noSudoConfig, []string{"--profile", "child"}, []string{"coi-old-1", "coi-never-1"}},
		{"defaults profile", noSudoConfig + "[defaults]\nprofile = \"keep-week\"\n", nil, []string{"coi-old-1", "coi-never-1"}},
		{"defaults profile over config", noSudoConfig + "[defaults]\nprofile = \"keep-month\"\n[clean]\nstopped_older_than = \"1h\"\n", nil, nil},
		{"defaults profile without [clean]", noSudoConfig + "[defaults]\nprofile = \"plain\"\n[clean]\nstopped_older_than = \"7d\"\n", nil, []string{"coi-old-1", "coi-never-1"}},
		{"explicit profile beats defaults profile", noSudoConfig + "[defaults]\nprofile = \"keep-month\"\n", []string{"--profile", "keep-week"}, []string{"coi-old-1", "coi-never-1"}},
		{"unknown defaults profile", noSudoConfig + "[defaults]\nprofile = \"gone\"\n[clean]\nstopped_older_than = \"7d\"\n", nil, []string{"coi-old-1", "coi-never-1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logPath := fakeCleanIncus(t)
			args := append([]string{"clean", "--dry-run"}, tt.args...)
			out := captureOutput(t, &os.Stdout, func() {
				if err := executeWithProfiles(t, profiles, tt.config, args...); err != nil {
					t.Error(err)
				}
			})
			for _, name := range []string{"coi-old-1", "coi-recent-1", "coi-never-1", "coi-new-1-forensics-1781092800", "coi-running-1", "coi-frozen-1"} {
				listed := strings.Contains(out, "  - "+name+"\n")
				if listed != slices.Contains(tt.want, name) {
					t.Errorf("%s listed = %v, want %v:\n%s", name, listed, !listed, out)
				}
			}
			calls, _ := os.ReadFile(logPath)
			if strings.Contains(string(calls), "delete") {
				t.Errorf("--dry-run deleted:\n%s", calls)
			}
		})
	}
}

func TestCleanCommand_InvalidStoppedOlderThan(t *testing.T) {
	fakeCleanIncus(t)
	err := executeWithProfiles(t, nil, noSudoConfig+"[clean]\nstopped_older_than = \"soon\"\n", "clean", "--dry-run")
	var cfgErr *config.ConfigError
	if !errors.As(err, &cfgErr) || !strings.Contains(err.Error(), "stopped_older_than") {
		t.Fatalf("coi clean = %v, want a ConfigError naming stopped_older_than", err)
	}
}

func TestCleanCommand_ForceDeletesOnlyOldStopped(t *testing.T) {
	logPath := fakeCleanIncus(t)
	captureOutput(t, &os.Stdout, func() {
		if err := executeWithProfiles(t, nil, noSudoConfig+"[clean]\nstopped_older_than = \"7d\"\n", "clean", "--force"); err != nil {
			t.Error(err)
		}
	})
	calls, _ := os.ReadFile(logPath)
	deleted := deletedContainers(string(calls))
	if want := []string{"coi-old-1", "coi-never-1"}; !slices.Equal(deleted, want) {
		t.Errorf("deleted %v, want %v; calls:\n%s", deleted, want, calls)
	}
}

func TestCleanCommand_NothingOldEnough(t *testing.T) {
	fakeCleanIncus(t)
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeWithProfiles(t, nil, noSudoConfig+"[clean]\nstopped_older_than = \"60d\"\n", "clean", "--dry-run"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "(no stopped containers last used more than 60d ago)") {
		t.Errorf("output lacks the age-limit message:\n%s", out)
	}
}

func TestProfileInfo_PrintsClean(t *testing.T) {
	profiles := map[string]string{"keep-week": "[clean]\nstopped_older_than = \"7d\"\n"}
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeWithProfiles(t, profiles, noSudoConfig, "profile", "info", "keep-week"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "[clean]\nstopped_older_than = \"7d\"\n") {
		t.Errorf("coi profile info lacks [clean]:\n%s", out)
	}
}

// coi clean prunes aged audit-log entries of stopped and gone containers and
// leaves a live container's log alone: its monitor daemon holds the log's
// lock for its whole life and prunes the log itself.
func TestCleanCommand_PrunesAuditLogs(t *testing.T) {
	cleanAll, cleanSessions, cleanForce, cleanDryRun = false, false, false, false
	fakeCleanIncus(t)
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	old := cleanFixedNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	fresh := cleanFixedNow.Add(-time.Hour).Format(time.RFC3339)
	aged := `{"timestamp":"` + old + `","title":"old"}` + "\n" +
		`{"timestamp":"` + fresh + `","title":"fresh"}` + "\n"
	files := map[string]string{
		"coi-old-1.jsonl":     aged, // stopped container
		"coi-old-1-nft.jsonl": aged, // its nft monitor log
		"coi-gone-1.jsonl":    aged, // absent from the container list
		"coi-running-1.jsonl": aged,
		"coi-frozen-1.jsonl":  aged,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(audit, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The stopped containers' logs stop aging when their monitors exit;
	// the live ones age too, so only the lock can save them.
	for _, name := range []string{"coi-old-1.jsonl", "coi-gone-1.jsonl", "coi-running-1.jsonl", "coi-frozen-1.jsonl"} {
		when := cleanFixedNow.Add(-time.Hour)
		if err := os.Chtimes(filepath.Join(audit, name), when, when); err != nil {
			t.Fatal(err)
		}
	}
	// An nft log is written only on a threat: it counts as quiet after a
	// week (auditNFTLogFreshWindow), not after an hour.
	when := cleanFixedNow.Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(filepath.Join(audit, "coi-old-1-nft.jsonl"), when, when); err != nil {
		t.Fatal(err)
	}
	// The live containers' daemons: an open AuditLog holds the lock.
	for _, name := range []string{"coi-running-1.jsonl", "coi-frozen-1.jsonl"} {
		a, err := monitor.NewAuditLog(filepath.Join(audit, name))
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
	}

	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--force"); err != nil {
			t.Error(err)
		}
	})
	for _, name := range []string{"coi-old-1.jsonl", "coi-old-1-nft.jsonl", "coi-gone-1.jsonl"} {
		data, err := os.ReadFile(filepath.Join(audit, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), old) {
			t.Errorf("%s kept its aged entry:\n%s", name, data)
		}
		if !strings.Contains(string(data), "fresh") {
			t.Errorf("%s lost the recent entry:\n%s", name, data)
		}
	}
	for _, name := range []string{"coi-running-1.jsonl", "coi-frozen-1.jsonl"} {
		data, err := os.ReadFile(filepath.Join(audit, name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), old) {
			t.Errorf("%s was pruned; a live container's monitor owns its log:\n%s", name, data)
		}
	}
	if !strings.Contains(out, "Pruned 3 audit log entries older than 30 day(s)") {
		t.Errorf("output lacks the prune line:\n%s", out)
	}
}

// A running container in another Incus project or under another prefix is
// absent from coi clean's listing; its log must still be left alone, which
// the lock decides (the listing cannot).
func TestPruneAuditLogs_LockedLogSkipped(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	old := cleanFixedNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	content := `{"timestamp":"` + old + `","title":"old"}` + "\n"
	path := filepath.Join(audit, "other-project-abc-1.jsonl")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	when := cleanFixedNow.Add(-time.Hour)
	if err := os.Chtimes(path, when, when); err != nil { // old enough that only the lock saves it
		t.Fatal(err)
	}
	a, err := monitor.NewAuditLog(path) // stands in for the unlisted daemon
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	n, err := pruneAuditLogs(30, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("pruned %d entries from a locked log, want 0", n)
	}
	data, _ := os.ReadFile(path)
	if string(data) != content {
		t.Errorf("the locked log was rewritten:\n%s", data)
	}
	// A write the held-open log makes after clean's pass survives: the file
	// was never replaced under it.
	if err := a.WriteThreat(monitor.ThreatEvent{Timestamp: cleanFixedNow, Title: "after"}); err != nil {
		t.Fatal(err)
	}
	paths, err := auditfile.Files(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		data, _ := os.ReadFile(p)
		if strings.Contains(string(data), "after") {
			return
		}
	}
	t.Errorf("write to the held-open log did not land in %v", paths)
}

// coi clean deletes the day files whose whole day is older than the
// retention and counts their entries; the day that is not fully aged stays.
func TestPruneAuditLogs_DeletesAgedDayFiles(t *testing.T) {
	orig := cleanNow
	cleanNow = func() time.Time { return cleanFixedNow }
	t.Cleanup(func() { cleanNow = orig })
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	aged := cleanFixedNow.Add(-31 * 24 * time.Hour).Format("2006-01-02")
	agedDay := filepath.Join(audit, "coi-gone-1."+aged+".jsonl")
	todayDay := filepath.Join(audit, "coi-gone-1."+cleanFixedNow.Format("2006-01-02")+".jsonl")
	agedContent := `{"timestamp":"x","title":"a1"}` + "\n" + `{"timestamp":"x","title":"a2"}` + "\n"
	for _, p := range []string{agedDay, todayDay} {
		if err := os.WriteFile(p, []byte(agedContent), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	n, err := pruneAuditLogs(30, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("counted %d entries, want the 2 of the aged day file", n)
	}
	if _, err := os.Stat(agedDay); !os.IsNotExist(err) {
		t.Errorf("the aged day file survived: %v", err)
	}
	if _, err := os.Stat(todayDay); err != nil {
		t.Errorf("today's day file was deleted: %v", err)
	}
}

// A day file whose log lock is held belongs to a live monitor: coi clean
// leaves the whole log (days and legacy) for the daemon to bound.
func TestPruneAuditLogs_LockedDaysSkipped(t *testing.T) {
	orig := cleanNow
	cleanNow = func() time.Time { return cleanFixedNow }
	t.Cleanup(func() { cleanNow = orig })
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(audit, "coi-held-1.jsonl")
	agedDay := filepath.Join(audit, "coi-held-1."+cleanFixedNow.Add(-31*24*time.Hour).Format("2006-01-02")+".jsonl")
	if err := os.WriteFile(agedDay, []byte(`{"timestamp":"x","title":"a"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a, err := monitor.NewAuditLog(base) // stands in for the live daemon
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	n, err := pruneAuditLogs(30, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("counted %d entries from a locked log, want 0", n)
	}
	if _, err := os.Stat(agedDay); err != nil {
		t.Errorf("the locked log's aged day file was deleted: %v", err)
	}
}

// A dry run counts the aged day files without deleting them, and a dry run
// with no sidecar yet counts without locking (taking it would create the
// sidecar).
func TestPruneAuditLogs_DryRunKeepsAgedDays(t *testing.T) {
	orig := cleanNow
	cleanNow = func() time.Time { return cleanFixedNow }
	t.Cleanup(func() { cleanNow = orig })
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	agedDay := filepath.Join(audit, "coi-gone-1."+cleanFixedNow.Add(-31*24*time.Hour).Format("2006-01-02")+".jsonl")
	if err := os.WriteFile(agedDay, []byte(`{"timestamp":"x","title":"a"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	n, err := pruneAuditLogs(30, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("dry run counted %d, want 1", n)
	}
	if _, err := os.Stat(agedDay); err != nil {
		t.Errorf("the dry run deleted the aged day file: %v", err)
	}
	if _, err := os.Stat(monitor.AuditLockPath(filepath.Join(audit, "coi-gone-1.jsonl"))); !os.IsNotExist(err) {
		t.Errorf("the dry run created a lock sidecar: %v", err)
	}
}

// A legacy log a pre-lock writer may still be appending to (fresh mtime) is
// left for a later pass, but the same container's aged day files - written
// only by lock-taking writers - still go.
func TestPruneAuditLogs_FreshLegacyAgedDaysGo(t *testing.T) {
	orig := cleanNow
	cleanNow = func() time.Time { return cleanFixedNow }
	t.Cleanup(func() { cleanNow = orig })
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(audit, "coi-mix-1.jsonl")
	old := cleanFixedNow.Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	content := `{"timestamp":"` + old + `","title":"old"}` + "\n"
	if err := os.WriteFile(legacy, []byte(content), 0o644); err != nil { // fresh mtime
		t.Fatal(err)
	}
	agedDay := filepath.Join(audit, "coi-mix-1."+cleanFixedNow.Add(-31*24*time.Hour).Format("2006-01-02")+".jsonl")
	if err := os.WriteFile(agedDay, []byte(`{"timestamp":"x","title":"a"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	n, err := pruneAuditLogs(30, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("counted %d entries, want only the aged day's 1", n)
	}
	if _, err := os.Stat(agedDay); !os.IsNotExist(err) {
		t.Errorf("the aged day file survived: %v", err)
	}
	data, _ := os.ReadFile(legacy)
	if string(data) != content {
		t.Errorf("the fresh legacy log was rewritten:\n%s", data)
	}
}

// The legacy log and the day files of one container are one log: their
// counts add up to a single total.
func TestPruneAuditLogs_LegacyAndDaysOneCount(t *testing.T) {
	orig := cleanNow
	cleanNow = func() time.Time { return cleanFixedNow }
	t.Cleanup(func() { cleanNow = orig })
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(audit, "coi-gone-1.jsonl")
	old := cleanFixedNow.Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	if err := os.WriteFile(legacy, []byte(`{"timestamp":"`+old+`","title":"old"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	when := cleanFixedNow.Add(-time.Hour)
	if err := os.Chtimes(legacy, when, when); err != nil { // old enough to prune
		t.Fatal(err)
	}
	agedDay := filepath.Join(audit, "coi-gone-1."+cleanFixedNow.Add(-31*24*time.Hour).Format("2006-01-02")+".jsonl")
	if err := os.WriteFile(agedDay, []byte(`{"timestamp":"x","title":"a1"}`+"\n"+`{"timestamp":"x","title":"a2"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	n, err := pruneAuditLogs(30, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Errorf("counted %d entries, want 3 (1 legacy + 2 day)", n)
	}
	data, _ := os.ReadFile(legacy)
	if len(data) != 0 {
		t.Errorf("the legacy entry survived:\n%s", data)
	}
	if _, err := os.Stat(agedDay); !os.IsNotExist(err) {
		t.Errorf("the aged day file survived: %v", err)
	}
}

// A process killed mid-prune leaves its temp file; the next coi clean sweeps
// stale ones (a live prune's temp is far younger than the cutoff).
func TestPruneAuditLogs_RemovesStalePruneTemps(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(audit, ".coi-gone-1.jsonl.prune-123")
	fresh := filepath.Join(audit, ".coi-live-1.jsonl.prune-456")
	for _, p := range []string{stale, fresh} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}

	if _, err := pruneAuditLogs(30, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("the stale prune temp survived: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("a young prune temp was removed: %v", err)
	}
}

// --dry-run makes no changes: a stale prune temp file stays where it is.
func TestPruneAuditLogs_DryRunKeepsStalePruneTemps(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(audit, ".coi-gone-1.jsonl.prune-123")
	if err := os.WriteFile(stale, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}

	if _, err := pruneAuditLogs(30, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); err != nil {
		t.Errorf("--dry-run deleted a stale prune temp: %v", err)
	}
}

// --dry-run creates nothing: a log nobody holds is counted without its lock
// sidecar or the supervisor lock file being created.
func TestPruneAuditLogs_DryRunCreatesNoLockSidecars(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	old := cleanFixedNow.Add(-400 * 24 * time.Hour).Format(time.RFC3339)
	path := filepath.Join(audit, "coi-gone-1.jsonl")
	if err := os.WriteFile(path, []byte(`{"timestamp":"`+old+`","title":"old"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	when := cleanFixedNow.Add(-time.Hour)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}

	n, err := pruneAuditLogs(30, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("dry run counted %d entries, want 1", n)
	}
	if _, err := os.Stat(monitor.AuditLockPath(path)); err == nil {
		t.Error("--dry-run created the lock sidecar")
	}
	_, supLock, err := supervisorPaths("coi-gone-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(supLock); err == nil {
		t.Error("--dry-run created the supervisor lock file")
	}
}

// A monitor started before the sidecar lock existed (coi v0.19.0) holds its
// log with plain O_APPEND and takes no lock: pruning such a log would strand
// the writer's next entries in the replaced inode. A log written within the
// fresh window is treated as live.
func TestPruneAuditLogs_FreshLogSkipped(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	old := cleanFixedNow.Add(-400 * 24 * time.Hour).Format(time.RFC3339)
	path := filepath.Join(audit, "coi-old-1.jsonl")
	if err := os.WriteFile(path, []byte(`{"timestamp":"`+old+`","title":"old"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := os.Chtimes(path, now, now); err != nil { // a live writer just touched it
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644) // the v0.19.0 holder
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	n, err := pruneAuditLogs(30, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("pruned %d entries from a log an unlocked writer holds, want 0", n)
	}
	if _, err := f.Write([]byte(`{"timestamp":"` + cleanFixedNow.Format(time.RFC3339) + `","title":"kept"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "kept") {
		t.Errorf("the holder's write did not land in the file at the path:\n%s", data)
	}
}

// --dry-run counts the prunable audit entries without rewriting the files.
func TestCleanCommand_PrunesAuditLogsDryRun(t *testing.T) {
	cleanAll, cleanSessions, cleanForce, cleanDryRun = false, false, false, false
	fakeCleanIncus(t)
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	old := cleanFixedNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	content := `{"timestamp":"` + old + `","title":"old"}` + "\n"
	path := filepath.Join(audit, "coi-gone-1.jsonl")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	when := cleanFixedNow.Add(-time.Hour)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}

	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--dry-run"); err != nil {
			t.Error(err)
		}
	})
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != content {
		t.Errorf("--dry-run rewrote the audit log:\n%s", data)
	}
	if !strings.Contains(out, "Would prune 1 audit log entries older than 30 day(s)") {
		t.Errorf("output lacks the dry-run prune line:\n%s", out)
	}
}

// Retention 0 is a user setting that turns pruning off: every entry is kept.
func TestPruneAuditLogs_RetentionZeroKeepsEverything(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	old := cleanFixedNow.Add(-400 * 24 * time.Hour).Format(time.RFC3339)
	content := `{"timestamp":"` + old + `","title":"old"}` + "\n"
	path := filepath.Join(audit, "coi-gone-1.jsonl")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	n, err := pruneAuditLogs(0, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("pruned %d entries with retention 0, want 0", n)
	}
	data, _ := os.ReadFile(path)
	if string(data) != content {
		t.Errorf("retention 0 rewrote the audit log:\n%s", data)
	}
}

// A monitor that predates the sidecar lock (coi v0.19.0) takes no lock, so
// the listing, the mtime and the supervisor lock can save its log: a listed
// live container's log is skipped however quiet; an unlisted nft log is
// skipped until it has been quiet for a week, because the nft monitor
// writes only on a threat; and a log whose container's supervisor lock is
// held is skipped however quiet, because the supervisor holds that lock for
// its whole life.
func TestPruneAuditLogs_PreLockMonitorLogsSkipped(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	orig := cleanNow
	cleanNow = func() time.Time { return cleanFixedNow }
	t.Cleanup(func() { cleanNow = orig })
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	old := cleanFixedNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	content := `{"timestamp":"` + old + `","title":"old"}` + "\n"
	mtimes := map[string]time.Duration{
		"coi-live-1.jsonl":      30 * 24 * time.Hour, // listed running: skipped
		"coi-live-1-nft.jsonl":  30 * 24 * time.Hour, // listed running: skipped
		"other-abc-1-nft.jsonl": 2 * 24 * time.Hour,  // unlisted, quiet 2 days: skipped
		"other-abc-2-nft.jsonl": 8 * 24 * time.Hour,  // unlisted, quiet 8 days: pruned
		"other-abc-3.jsonl":     time.Hour,           // unlisted security log, quiet 1h: pruned
		// unlisted, supervisor lock held: skipped however quiet
		"other-abc-4-nft.jsonl": 8 * 24 * time.Hour,
		"other-abc-4.jsonl":     time.Hour,
		// the held supervisor covers the container's aged day files too
		"other-abc-4.2026-05-10.jsonl": 8 * 24 * time.Hour,
		// read as the nft log of container "x", but it is the security log
		// of container "x-nft", whose supervisor lock is held: skipped
		"x-nft.jsonl": 8 * 24 * time.Hour,
		// the nft log of container "y", whose supervisor lock is held
		// while no container "y-nft" runs: skipped
		"y-nft.jsonl": 8 * 24 * time.Hour,
	}
	for name, age := range mtimes {
		path := filepath.Join(audit, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		when := cleanFixedNow.Add(-age)
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []string{"other-abc-4", "x-nft", "y"} {
		_, lockPath, err := supervisorPaths(c)
		if err != nil {
			t.Fatal(err)
		}
		f, err := lockSupervisor(lockPath)
		if err != nil || f == nil {
			t.Fatalf("holding the supervisor lock of %s: got (%v, %v)", c, f, err)
		}
		t.Cleanup(func() { _ = f.Close() })
	}
	live := liveContainerNames([]ContainerInfo{
		{Name: "coi-live-1", Status: "Running"},
		{Name: "coi-stopped-1", Status: "Stopped"},
	})

	n, err := pruneAuditLogs(30, false, live)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("pruned %d entries, want 2", n)
	}
	for name := range mtimes {
		data, err := os.ReadFile(filepath.Join(audit, name))
		if err != nil {
			t.Fatal(err)
		}
		wantPruned := name == "other-abc-2-nft.jsonl" || name == "other-abc-3.jsonl"
		if gotPruned := string(data) != content; gotPruned != wantPruned {
			t.Errorf("%s: pruned=%v, want %v", name, gotPruned, wantPruned)
		}
	}
}

// A failing supervisor-lock probe keeps the log (fail safe): the warning
// names the log and its entries survive.
func TestPruneAuditLogs_SupervisorProbeErrorKeepsLog(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	orig := cleanNow
	cleanNow = func() time.Time { return cleanFixedNow }
	t.Cleanup(func() { cleanNow = orig })
	audit := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	old := cleanFixedNow.Add(-400 * 24 * time.Hour).Format(time.RFC3339)
	content := `{"timestamp":"` + old + `","title":"old"}` + "\n"
	path := filepath.Join(audit, "coi-bad-1.jsonl")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	when := cleanFixedNow.Add(-time.Hour)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
	// A directory where the lock file belongs: flock cannot open it.
	_, lockPath, err := supervisorPaths("coi-bad-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(lockPath, 0o700); err != nil {
		t.Fatal(err)
	}

	var n int
	out := captureOutput(t, &os.Stderr, func() {
		var err error
		n, err = pruneAuditLogs(30, false, nil)
		if err != nil {
			t.Error(err)
		}
	})
	if n != 0 {
		t.Errorf("pruned %d entries although the probe failed, want 0", n)
	}
	if !strings.Contains(out, "failed to check the supervisor of coi-bad-1.jsonl") {
		t.Errorf("stderr lacks the warning:\n%s", out)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != content {
		t.Errorf("the log was pruned although the probe failed:\n%s", data)
	}
}

// cleanPoolsProtectedIncusCases puts a delete-protected (expanded config)
// and an ephemeral stopped container in unreferenced pool "old".
const cleanPoolsProtectedIncusCases = `  *"storage list"*) echo '[{"name":"default"},{"name":"old"}]' ;;
  *"profile show default"*) echo 'devices:
  root:
    pool: default' ;;
  *"list "*"--format=json"*) echo '[` +
	`{"name":"coi-prot-1","status":"Stopped","expanded_config":{"security.protection.delete":"true"},"expanded_devices":{"root":{"pool":"old"}}},` +
	`{"name":"coi-eph-1","status":"Stopped","expanded_devices":{"root":{"pool":"old"}}}` +
	`]' ;;
` + cleanRecheckStopped

func TestCleanCommand_PoolsKeepProtected(t *testing.T) {
	logPath := fakeIncusCases(t, "none", "", "", cleanPoolsProtectedIncusCases)
	setupProfilesHome(t, nil, noSudoConfig)
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--pools", "--force"); err != nil {
			t.Error(err)
		}
	})
	calls, _ := os.ReadFile(logPath)
	_, poolCalls, _ := strings.Cut(string(calls), "storage list")
	if deleted := deletedContainers(poolCalls); !slices.Equal(deleted, []string{"coi-eph-1"}) {
		t.Errorf("deleted %v, want only the ephemeral container; calls:\n%s", deleted, poolCalls)
	}
	if strings.Contains(poolCalls, "stop coi-prot-1") {
		t.Errorf("the protected container was stopped in the pools step:\n%s", poolCalls)
	}
	if !strings.Contains(out, "Kept 1 delete-protected container(s)") {
		t.Errorf("output lacks the kept-protected note:\n%s", out)
	}
}

// TestCleanCommand_PoolsRunningProtected: RUNNING and FROZEN protected
// containers are kept as running-or-frozen, not as protected: unprotecting
// them would not make clean delete them either, so the unprotect remedy must
// not be promised for them.
func TestCleanCommand_PoolsRunningProtected(t *testing.T) {
	logPath := fakeIncusCases(t, "none", "", "", `  *"storage list"*) echo '[{"name":"default"},{"name":"old"}]' ;;
  *"profile show default"*) echo 'devices:
  root:
    pool: default' ;;
  *"list "*"--format=json"*) echo '[`+
		`{"name":"coi-prot-run","status":"Running","expanded_config":{"security.protection.delete":"true"},"expanded_devices":{"root":{"pool":"old"}}},`+
		`{"name":"coi-prot-frz","status":"Frozen","expanded_config":{"security.protection.delete":"true"},"expanded_devices":{"root":{"pool":"old"}}},`+
		`{"name":"coi-eph-1","status":"Stopped","expanded_devices":{"root":{"pool":"old"}}}`+
		`]' ;;
`+cleanRecheckStopped)
	setupProfilesHome(t, nil, noSudoConfig)
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--pools", "--force"); err != nil {
			t.Error(err)
		}
	})
	calls, _ := os.ReadFile(logPath)
	_, poolCalls, _ := strings.Cut(string(calls), "storage list")
	if deleted := deletedContainers(poolCalls); !slices.Equal(deleted, []string{"coi-eph-1"}) {
		t.Errorf("deleted %v, want only the ephemeral container; calls:\n%s", deleted, poolCalls)
	}
	if !strings.Contains(out, "Kept 2 running or frozen container(s) in unreferenced pools; coi clean never deletes them.\n") {
		t.Errorf("output lacks the kept running-or-frozen line:\n%s", out)
	}
	if strings.Contains(out, "delete-protected") {
		t.Errorf("the unprotect remedy was promised for a running or frozen container:\n%s", out)
	}
}

// cleanPoolsLiveIncusCases answers with a stopped ephemeral container, a
// running one, a frozen one, a running persistent one, one in Incus state
// Error and one whose status Incus did not report, all with root disks in
// pool "old", which no profile references.
const cleanPoolsLiveIncusCases = `  *"storage list"*) echo '[{"name":"default"},{"name":"old"}]' ;;
  *"profile show default"*) echo 'devices:
  root:
    pool: default' ;;
  *"list "*"--format=json"*) echo '[` +
	`{"name":"coi-eph-1","status":"Stopped","expanded_devices":{"root":{"pool":"old"}}},` +
	`{"name":"coi-run-1","status":"Running","expanded_devices":{"root":{"pool":"old"}}},` +
	`{"name":"coi-frz-1","status":"Frozen","expanded_devices":{"root":{"pool":"old"}}},` +
	`{"name":"coi-prun-1","status":"Running","config":{"user.coi.persistent":"true"},"expanded_devices":{"root":{"pool":"old"}}},` +
	`{"name":"coi-err-1","status":"Error","expanded_devices":{"root":{"pool":"old"}}},` +
	`{"name":"coi-unk-1","expanded_devices":{"root":{"pool":"old"}}}` +
	`]' ;;
` + cleanRecheckStopped

func TestCleanCommand_PoolsKeepRunningFrozen(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"pools", []string{"--pools", "--force"}},
		{"all", []string{"--all", "--force"}},
		{"include-persistent", []string{"--pools", "--force", "--include-persistent"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logPath := fakeIncusCases(t, "none", "", "", cleanPoolsLiveIncusCases)
			setupProfilesHome(t, nil, noSudoConfig)
			out := captureOutput(t, &os.Stdout, func() {
				if err := executeArgs(t, append([]string{"clean"}, tt.args...)...); err != nil {
					t.Error(err)
				}
			})
			calls, _ := os.ReadFile(logPath)
			// The stopped-container step runs first with --all: count the
			// pools step only.
			_, poolCalls, _ := strings.Cut(string(calls), "storage list")
			if deleted := deletedContainers(poolCalls); !slices.Equal(deleted, []string{"coi-eph-1"}) {
				t.Errorf("deleted %v, want only the stopped container; calls:\n%s", deleted, poolCalls)
			}
			if strings.Contains(poolCalls, "stop ") {
				t.Errorf("the pools step stopped a container:\n%s", poolCalls)
			}
			if !strings.Contains(out, "Kept 3 running or frozen container(s) in unreferenced pools; coi clean never deletes them.\n") {
				t.Errorf("output lacks the kept running-or-frozen line:\n%s", out)
			}
			if !strings.Contains(out, "Kept 2 container(s) in another state (Error, Unknown) in unreferenced pools; coi clean deletes only stopped containers.\n") {
				t.Errorf("output lacks the kept other-states line:\n%s", out)
			}
			for _, name := range []string{"coi-run-1", "coi-frz-1", "coi-prun-1", "coi-err-1", "coi-unk-1"} {
				if strings.Contains(out, "Deleting container "+name) || strings.Contains(out, "    - "+name) {
					t.Errorf("%s was listed or deleted:\n%s", name, out)
				}
			}
		})
	}
}

// TestCleanCommand_PoolsOnlyRunning: a pool whose only Coi containers run
// yields no plan at all, and the kept running-or-frozen line names them.
func TestCleanCommand_PoolsOnlyRunning(t *testing.T) {
	logPath := fakeIncusCases(t, "none", "", "", `  *"storage list"*) echo '[{"name":"old"}]' ;;
  *"list "*"--format=json"*) echo '[{"name":"coi-run-1","status":"Running","expanded_devices":{"root":{"pool":"old"}}}]' ;;
`)
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeWithProfiles(t, nil, noSudoConfig, "clean", "--pools", "--force"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "  (no Coi containers to delete in unreferenced pools)\nKept 1 running or frozen container(s) in unreferenced pools; coi clean never deletes them.\n") {
		t.Errorf("output lacks the kept line:\n%s", out)
	}
	if calls, _ := os.ReadFile(logPath); strings.Contains(string(calls), "delete") || strings.Contains(string(calls), "stop") {
		t.Errorf("a running container was stopped or deleted:\n%s", calls)
	}
}

// TestCleanCommand_PoolsRechecksBeforeDelete: the pools step reads the state
// again under the locks just before each delete; a container that started,
// froze, vanished, was recreated or whose state cannot be read since the
// listing is kept.
func TestCleanCommand_PoolsRechecksBeforeDelete(t *testing.T) {
	const listJSON = `[{"name":"coi-eph-1","status":"Stopped","config":{"volatile.uuid":"u1"},"expanded_devices":{"root":{"pool":"old"}}}]`
	tests := []struct {
		name       string
		recheck    string // the re-check's CSV row; "" when Incus does not list it
		fail       bool   // the re-check's Incus call fails
		wantDelete bool
		wantLine   string
		wantKept   string // the kept running-or-frozen line; "" when none must print
	}{
		{name: "same stopped instance", recheck: "coi-eph-1,STOPPED,u1", wantDelete: true, wantLine: "Deleting container coi-eph-1 (pool old)..."},
		{name: "started since the listing", recheck: "coi-eph-1,RUNNING,u1", wantLine: "Skipping coi-eph-1: it is RUNNING now", wantKept: "Kept 1 running or frozen container(s) in unreferenced pools; coi clean never deletes them."},
		{name: "frozen since the listing", recheck: "coi-eph-1,FROZEN,u1", wantLine: "Skipping coi-eph-1: it is FROZEN now", wantKept: "Kept 1 running or frozen container(s) in unreferenced pools; coi clean never deletes them."},
		{name: "gone", recheck: "", wantLine: "Skipping coi-eph-1: it no longer exists"},
		{name: "recreated", recheck: "coi-eph-1,STOPPED,u2", wantLine: "Skipping coi-eph-1: it was recreated since it was listed"},
		{name: "state unreadable", fail: true, wantLine: "Warning: Skipping coi-eph-1: could not check it again before deleting"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recheckCase := `  *"list ^"*"--columns=ns,volatile.uuid"*) echo "` + tt.recheck + `" ;;
`
			if tt.fail {
				recheckCase = `  *"list ^"*"--columns=ns,volatile.uuid"*) exit 1 ;;
`
			}
			logPath := fakeIncusCases(t, "none", "", "", `  *"storage list"*) echo '[{"name":"default"},{"name":"old"}]' ;;
  *"profile show default"*) echo 'devices:
  root:
    pool: default' ;;
  *"list "*"--format=json"*) echo '`+listJSON+`' ;;
`+recheckCase)
			setupProfilesHome(t, nil, noSudoConfig)
			var stderr string
			stdout := captureOutput(t, &os.Stdout, func() {
				stderr = captureOutput(t, &os.Stderr, func() {
					if err := executeArgs(t, "clean", "--pools", "--force"); err != nil {
						t.Error(err)
					}
				})
			})
			out := stdout + stderr
			calls, _ := os.ReadFile(logPath)
			_, poolCalls, _ := strings.Cut(string(calls), "storage list")
			deleted := deletedContainers(poolCalls)
			if tt.wantDelete != (len(deleted) > 0) {
				t.Errorf("deleted %v, want deleted = %v; calls:\n%s", deleted, tt.wantDelete, poolCalls)
			}
			if !strings.Contains(out, tt.wantLine) {
				t.Errorf("output lacks %q:\n%s", tt.wantLine, out)
			}
			if tt.wantKept != "" && !strings.Contains(out, tt.wantKept+"\n") {
				t.Errorf("output lacks %q:\n%s", tt.wantKept, out)
			}
			if tt.wantKept == "" && strings.Contains(out, "running or frozen container(s)") {
				t.Errorf("unexpected kept running-or-frozen line:\n%s", out)
			}
			// The run's summary counts only what was really deleted: a
			// container the re-check kept must not join it. The count is
			// the two steps' deletes (the default step sees the same
			// listing) plus the two lock files the re-check left behind.
			wantSummary := "✓ Cleaned 2 item(s)"
			if tt.wantDelete {
				wantSummary = "✓ Cleaned 4 item(s)"
			}
			if !strings.Contains(out, wantSummary+"\n") {
				t.Errorf("summary lacks %q:\n%s", wantSummary, out)
			}
		})
	}
}

// TestCleanCommand_PoolsKeptCountsAcrossRecheck: a container the re-check
// found frozen joins the count of the ones listed as running: the run kept
// both, so it must print "Kept 2".
func TestCleanCommand_PoolsKeptCountsAcrossRecheck(t *testing.T) {
	fakeIncusCases(t, "none", "", "", `  *"storage list"*) echo '[{"name":"default"},{"name":"old"}]' ;;
  *"profile show default"*) echo 'devices:
  root:
    pool: default' ;;
  *"list "*"--format=json"*) echo '[`+
		`{"name":"coi-run-1","status":"Running","expanded_devices":{"root":{"pool":"old"}}},`+
		`{"name":"coi-eph-1","status":"Stopped","config":{"volatile.uuid":"u1"},"expanded_devices":{"root":{"pool":"old"}}}`+
		`]' ;;
  *"list ^"*"--columns=ns,volatile.uuid"*) echo "coi-eph-1,FROZEN,u1" ;;
`)
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--pools", "--force"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "Skipping coi-eph-1: it is FROZEN now\n") {
		t.Errorf("output lacks the re-check skip line:\n%s", out)
	}
	if !strings.Contains(out, "Kept 2 running or frozen container(s) in unreferenced pools; coi clean never deletes them.\n") {
		t.Errorf("output lacks the kept 2 line:\n%s", out)
	}
}

// cleanPoolsRunAndLiveIncusCases puts a stopped ephemeral and a running
// container in unreferenced pool "old".
const cleanPoolsRunAndLiveIncusCases = `  *"storage list"*) echo '[{"name":"default"},{"name":"old"}]' ;;
  *"profile show default"*) echo 'devices:
  root:
    pool: default' ;;
  *"list "*"--format=json"*) echo '[` +
	`{"name":"coi-eph-1","status":"Stopped","expanded_devices":{"root":{"pool":"old"}}},` +
	`{"name":"coi-run-1","status":"Running","expanded_devices":{"root":{"pool":"old"}}}` +
	`]' ;;
` + cleanRecheckStopped

// TestCleanCommand_PoolsDryRunKeptLine: --dry-run prints the plan and the
// kept counts without deleting anything.
func TestCleanCommand_PoolsDryRunKeptLine(t *testing.T) {
	logPath := fakeIncusCases(t, "none", "", "", cleanPoolsRunAndLiveIncusCases)
	setupProfilesHome(t, nil, noSudoConfig)
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--pools", "--dry-run", "--force"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, `Pool "old" is not referenced`) {
		t.Errorf("dry-run lacks the pool plan:\n%s", out)
	}
	if !strings.Contains(out, "Kept 1 running or frozen container(s) in unreferenced pools; coi clean never deletes them.\n") {
		t.Errorf("dry-run lacks the kept line:\n%s", out)
	}
	calls, _ := os.ReadFile(logPath)
	_, poolCalls, _ := strings.Cut(string(calls), "storage list")
	if deleted := deletedContainers(poolCalls); len(deleted) > 0 {
		t.Errorf("dry-run deleted %v; calls:\n%s", deleted, poolCalls)
	}
}

// TestCleanCommand_PoolsDeclinedKeptLine: answering "n" at the prompt keeps
// everything, so the kept counts must print next to the cancellation.
// stopped_older_than leaves the default step nothing to plan (the listed
// containers have no dates), so the "n" answers the pools step's prompt.
func TestCleanCommand_PoolsDeclinedKeptLine(t *testing.T) {
	logPath := fakeIncusCases(t, "none", "", "", cleanPoolsRunAndLiveIncusCases)
	setupProfilesHome(t, nil, noSudoConfig+"[clean]\nstopped_older_than = \"7d\"\n")
	answer := filepath.Join(t.TempDir(), "answer")
	if err := os.WriteFile(answer, []byte("n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(answer)
	if err != nil {
		t.Fatal(err)
	}
	origStdin := os.Stdin
	os.Stdin = in
	t.Cleanup(func() { os.Stdin = origStdin; in.Close() })
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--pools"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "Cancelled.") {
		t.Errorf("the prompt was not declined:\n%s", out)
	}
	if !strings.Contains(out, "Kept 1 running or frozen container(s) in unreferenced pools; coi clean never deletes them.\n") {
		t.Errorf("output lacks the kept line:\n%s", out)
	}
	calls, _ := os.ReadFile(logPath)
	_, poolCalls, _ := strings.Cut(string(calls), "storage list")
	if deleted := deletedContainers(poolCalls); len(deleted) > 0 {
		t.Errorf("a declined run deleted %v; calls:\n%s", deleted, poolCalls)
	}
}

// TestCleanCommand_PoolsOnlyError: a pool whose only Coi container sits in
// Incus state Error is unreferenced and kept something: the run must say so,
// not that no unreferenced pool holds Coi containers.
func TestCleanCommand_PoolsOnlyError(t *testing.T) {
	fakeIncusCases(t, "none", "", "", `  *"storage list"*) echo '[{"name":"old"}]' ;;
  *"list "*"--format=json"*) echo '[{"name":"coi-err-1","status":"Error","expanded_devices":{"root":{"pool":"old"}}}]' ;;
`)
	setupProfilesHome(t, nil, noSudoConfig)
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--pools", "--force"); err != nil {
			t.Error(err)
		}
	})
	if strings.Contains(out, "no unreferenced pools contain Coi containers") {
		t.Errorf("the Error container was not counted as kept:\n%s", out)
	}
	if !strings.Contains(out, "Kept 1 container(s) in another state (Error) in unreferenced pools; coi clean deletes only stopped containers.\n") {
		t.Errorf("output lacks the kept other-states line:\n%s", out)
	}
}

// TestCleanCommand_PoolsOtherStateCase: the listing reports states
// title-cased and the re-check CSV upper-cased; one state must be named once
// in the kept line.
func TestCleanCommand_PoolsOtherStateCase(t *testing.T) {
	fakeIncusCases(t, "none", "", "", `  *"storage list"*) echo '[{"name":"default"},{"name":"old"}]' ;;
  *"profile show default"*) echo 'devices:
  root:
    pool: default' ;;
  *"list "*"--format=json"*) echo '[`+
		`{"name":"coi-err-1","status":"Error","expanded_devices":{"root":{"pool":"old"}}},`+
		`{"name":"coi-eph-1","status":"Stopped","config":{"volatile.uuid":"u1"},"expanded_devices":{"root":{"pool":"old"}}}`+
		`]' ;;
  *"list ^"*"--columns=ns,volatile.uuid"*) echo "coi-eph-1,ERROR,u1" ;;
`)
	setupProfilesHome(t, nil, noSudoConfig)
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--pools", "--force"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "Kept 2 container(s) in another state (Error) in unreferenced pools; coi clean deletes only stopped containers.\n") {
		t.Errorf("output lacks the kept line naming Error once:\n%s", out)
	}
}

// coi clean lists, may wait at its prompt, then deletes: a container that a
// launch has restarted or recreated meanwhile, or that a launch or session
// cleanup is busy with, must be kept (#1277 follow-up). The listing has each
// container stopped with UUID "u1"; the re-check under the locks answers
// recheck for coi-aaaaaaaa-1, which is deleted only when it is still the
// same stopped instance.
func TestCleanCommand_RechecksBeforeDelete(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "coi-")
	const listJSON = `[{"name":"coi-aaaaaaaa-1","status":"Stopped","config":{"volatile.uuid":"u1"}}]`
	tests := []struct {
		name       string
		recheck    string // the re-check's CSV row; "" when Incus no longer lists it
		lock       string // a lock file under ~/.coi/locks held during the run
		wantDelete bool
		wantLine   string
	}{
		{name: "same stopped instance", recheck: "coi-aaaaaaaa-1,STOPPED,u1", wantDelete: true, wantLine: "Deleting container coi-aaaaaaaa-1..."},
		{name: "restarted", recheck: "coi-aaaaaaaa-1,RUNNING,u1", wantLine: "Skipping coi-aaaaaaaa-1: it is RUNNING now"},
		{name: "recreated", recheck: "coi-aaaaaaaa-1,STOPPED,u2", wantLine: "Skipping coi-aaaaaaaa-1: it was recreated since it was listed"},
		{name: "gone", recheck: "", wantLine: "Skipping coi-aaaaaaaa-1: it no longer exists"},
		{name: "launch in progress", recheck: "coi-aaaaaaaa-1,STOPPED,u1", lock: "coi-aaaaaaaa.lock", wantLine: "Skipping coi-aaaaaaaa-1: a coi launch, cleanup or publish of it is in progress"},
		{name: "cleanup in progress", recheck: "coi-aaaaaaaa-1,STOPPED,u1", lock: "coi-aaaaaaaa-1.cleanup.lock", wantLine: "Skipping coi-aaaaaaaa-1: a coi launch, cleanup or publish of it is in progress"},
		{name: "publish in progress", recheck: "coi-aaaaaaaa-1,STOPPED,u1", lock: "coi-aaaaaaaa-1.publish.lock", wantLine: "Skipping coi-aaaaaaaa-1: a coi launch, cleanup or publish of it is in progress"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logPath := fakeIncusCases(t, "none", "", "", `  *"list "*"--format=json"*) echo '`+listJSON+`' ;;
  *"list ^"*"--columns=ns,volatile.uuid"*) echo "`+tt.recheck+`" ;;
`)
			setupProfilesHome(t, nil, noSudoConfig)
			if tt.lock != "" {
				dir := filepath.Join(os.Getenv("HOME"), ".coi", "locks")
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				held, err := flock.TryLock(filepath.Join(dir, tt.lock))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { held.Close() })
			}
			out := captureOutput(t, &os.Stdout, func() {
				if err := executeArgs(t, "clean", "--force"); err != nil {
					t.Error(err)
				}
			})
			calls, _ := os.ReadFile(logPath)
			if deleted := deletedContainers(string(calls)); (len(deleted) > 0) != tt.wantDelete {
				t.Errorf("deleted %v, want deleted = %v; calls:\n%s", deleted, tt.wantDelete, calls)
			}
			if !strings.Contains(out, tt.wantLine) {
				t.Errorf("output lacks %q:\n%s", tt.wantLine, out)
			}
		})
	}
}

func TestLockOwnerExists(t *testing.T) {
	existing := map[string]bool{"coi-abc-1": true, "other-9": true}
	cases := []struct {
		name string
		want bool
	}{
		{"coi-abc-1.cleanup.lock", true},
		{"coi-abc-2.cleanup.lock", false},
		{"coi-abc-1.publish.lock", true},
		{"coi-abc-2.publish.lock", false},
		{"coi-abc.lock", true},
		{"coi-ab.lock", false},
		{"other.lock", true},
		{"coi-abc-1.lock", false},
	}
	for _, c := range cases {
		if got := lockOwnerExists(c.name, existing); got != c.want {
			t.Errorf("lockOwnerExists(%q) = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPruneStaleLocks(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	locks := filepath.Join(os.Getenv("HOME"), ".coi", "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		t.Fatal(err)
	}
	names := []string{
		"coi-gone-1.cleanup.lock", // container gone
		"coi-gone-1.publish.lock", // container gone
		"coi-gone.lock",           // launch lock: no coi-gone-* container
		"coi-busy-1.cleanup.lock", // gone, but held: skipped, never waited on
		"coi-busy-1.publish.lock", // gone, but held: skipped, never waited on
		"coi-old-1.cleanup.lock",  // stopped container exists
		"coi-old-1.publish.lock",  // stopped container exists
		"coi-old.lock",            // launch lock: coi-old-1 exists
		"notes.txt",               // not a lock file
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(locks, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, heldName := range []string{"coi-busy-1.cleanup.lock", "coi-busy-1.publish.lock"} {
		held, err := flock.TryLock(filepath.Join(locks, heldName))
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
	}

	n, err := pruneStaleLocks(map[string]bool{"coi-old-1": true}, false)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Errorf("pruned %d lock files, want 3", n)
	}
	for _, name := range []string{"coi-gone-1.cleanup.lock", "coi-gone-1.publish.lock", "coi-gone.lock"} {
		if _, err := os.Stat(filepath.Join(locks, name)); !os.IsNotExist(err) {
			t.Errorf("%s was not removed: %v", name, err)
		}
	}
	for _, name := range []string{"coi-busy-1.cleanup.lock", "coi-busy-1.publish.lock", "coi-old-1.cleanup.lock", "coi-old-1.publish.lock", "coi-old.lock", "notes.txt"} {
		if _, err := os.Stat(filepath.Join(locks, name)); err != nil {
			t.Errorf("%s was removed: %v", name, err)
		}
	}
}

// A lock file replaced between taking its flock and the re-check is left
// alone: the flock guards the orphaned inode, and the file the path names
// now belongs to whoever replaced it.
func TestPruneStaleLocks_ReplacedFileKept(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	locks := filepath.Join(os.Getenv("HOME"), ".coi", "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(locks, "coi-gone-1.cleanup.lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	pruneLocksSwapHook = func(p string) {
		_ = os.Remove(p)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { pruneLocksSwapHook = nil })

	n, err := pruneStaleLocks(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("pruned %d, want 0: the path no longer named the locked inode", n)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "x" {
		t.Errorf("the replacement file was removed: %v %q", err, data)
	}
}

// The unlink must happen while the flock is held: releasing first would let
// a taker lock this inode just before it disappears.
func TestPruneStaleLocks_UnlinkUnderLock(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	locks := filepath.Join(os.Getenv("HOME"), ".coi", "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(locks, "coi-gone-1.cleanup.lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var releasedBeforeUnlink bool
	pruneLocksRemove = func(p string) error {
		f, err := flock.TryLock(p)
		if err == nil {
			_ = f.Close()
			releasedBeforeUnlink = true
		}
		return os.Remove(p)
	}
	t.Cleanup(func() { pruneLocksRemove = os.Remove })

	n, err := pruneStaleLocks(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("pruned %d, want 1", n)
	}
	if releasedBeforeUnlink {
		t.Error("the lock file was unlinked after its flock was released: a taker could lock that inode just before it disappears")
	}
}

// A dry run must not create a lock file that vanished since the listing. A
// dangling symlink is the deterministic form: without the stat pre-check the
// dry run's TryLock creates the target through O_CREATE.
func TestPruneStaleLocksDryRunNoCreateThroughSymlink(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	locks := filepath.Join(os.Getenv("HOME"), ".coi", "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target.lock")
	if err := os.Symlink(target, filepath.Join(locks, "coi-gone-1.cleanup.lock")); err != nil {
		t.Fatal(err)
	}
	n, err := pruneStaleLocks(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("dry run counted %d, want 0: the lock file is gone", n)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("the dry run created the lock file through the dangling symlink: %v", err)
	}
}

func TestPruneStaleLocksDryRunKeepsFiles(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	locks := filepath.Join(os.Getenv("HOME"), ".coi", "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(locks, "coi-gone-1.cleanup.lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := pruneStaleLocks(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("dry run counted %d, want 1", n)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("dry run removed the lock file: %v", err)
	}
}

func TestPruneStaleLocksMissingDir(t *testing.T) {
	setupProfilesHome(t, nil, noSudoConfig)
	n, err := pruneStaleLocks(nil, false)
	if err != nil || n != 0 {
		t.Errorf("pruneStaleLocks with no locks dir: n=%d err=%v, want 0 nil", n, err)
	}
}

func TestCleanCommand_PrunesStaleLocks(t *testing.T) {
	cleanAll, cleanSessions, cleanForce, cleanDryRun = false, false, false, false
	fakeCleanIncus(t)
	setupProfilesHome(t, nil, noSudoConfig)
	locks := filepath.Join(os.Getenv("HOME"), ".coi", "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"coi-gone-1.cleanup.lock", "coi-gone.lock", "coi-old-1.cleanup.lock", "coi-old.lock"} {
		if err := os.WriteFile(filepath.Join(locks, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--force"); err != nil {
			t.Error(err)
		}
	})
	for _, name := range []string{"coi-gone-1.cleanup.lock", "coi-gone.lock"} {
		if _, err := os.Stat(filepath.Join(locks, name)); !os.IsNotExist(err) {
			t.Errorf("%s survived coi clean: %v", name, err)
		}
	}
	for _, name := range []string{"coi-old-1.cleanup.lock", "coi-old.lock"} {
		if _, err := os.Stat(filepath.Join(locks, name)); err != nil {
			t.Errorf("%s was removed; its container exists: %v", name, err)
		}
	}
	if !strings.Contains(out, "Removed 2 stale lock file(s)") {
		t.Errorf("output lacks the lock prune line:\n%s", out)
	}
	if !strings.Contains(out, "Cleaned 6 item(s)") {
		t.Errorf("output lacks the cleaned total with the 2 lock files:\n%s", out)
	}
}

// A dry run deletes no containers, so the locks of the stopped containers
// the stopped step would delete must still count as stale: the dry-run
// count must match what the real run removes.
func TestCleanCommand_PrunesStaleLocksDryRunCountsStoppedStep(t *testing.T) {
	cleanAll, cleanSessions, cleanForce, cleanDryRun = false, false, false, false
	fakeCleanIncus(t)
	setupProfilesHome(t, nil, noSudoConfig)
	locks := filepath.Join(os.Getenv("HOME"), ".coi", "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"coi-old-1.cleanup.lock", "coi-old.lock"} {
		if err := os.WriteFile(filepath.Join(locks, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--dry-run"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "Would remove 2 stale lock file(s)") {
		t.Errorf("output lacks the lock line for the containers the stopped step would delete:\n%s", out)
	}
	for _, name := range []string{"coi-old-1.cleanup.lock", "coi-old.lock"} {
		if _, err := os.Stat(filepath.Join(locks, name)); err != nil {
			t.Errorf("the dry run removed %s: %v", name, err)
		}
	}
}

// The dry-run adjustment must use the stopped step's own selection: the
// locks of stopped containers the real run keeps (persistent, or last used
// within [clean] stopped_older_than) must not be counted.
func TestCleanCommand_PrunesStaleLocksDryRunKeepsStoppedStep(t *testing.T) {
	cleanAll, cleanSessions, cleanForce, cleanDryRun = false, false, false, false
	orig := cleanNow
	cleanNow = func() time.Time { return cleanFixedNow }
	t.Cleanup(func() { cleanNow = orig })
	fakeIncusCases(t, "none", "", "", `  *"list "*"--format=json"*) echo '`+cleanKeptStoppedJSON+`' ;;
  *"list "*"--all-projects"*) printf 'coi-old-1\ncoi-pers-1\ncoi-recent-1\n' ;;
`)
	setupProfilesHome(t, nil, noSudoConfig+"[clean]\nstopped_older_than = \"7d\"\n")
	locks := filepath.Join(os.Getenv("HOME"), ".coi", "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		t.Fatal(err)
	}
	names := []string{"coi-old-1.cleanup.lock", "coi-pers-1.cleanup.lock", "coi-recent-1.cleanup.lock"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(locks, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--dry-run"); err != nil {
			t.Error(err)
		}
	})
	// Only coi-old-1 goes in a real run: coi-pers-1 is persistent and
	// coi-recent-1 was used within stopped_older_than.
	if !strings.Contains(out, "Would remove 1 stale lock file(s)") {
		t.Errorf("output lacks the one-lock count (kept containers' locks must not count):\n%s", out)
	}
	for _, name := range names {
		if _, err := os.Stat(filepath.Join(locks, name)); err != nil {
			t.Errorf("the dry run removed %s: %v", name, err)
		}
	}
}

func TestCleanCommand_PrunesStaleLocksDryRun(t *testing.T) {
	cleanAll, cleanSessions, cleanForce, cleanDryRun = false, false, false, false
	fakeCleanIncus(t)
	setupProfilesHome(t, nil, noSudoConfig)
	locks := filepath.Join(os.Getenv("HOME"), ".coi", "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(locks, "coi-gone-1.cleanup.lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "clean", "--dry-run"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "Would remove 1 stale lock file(s)") {
		t.Errorf("output lacks the dry-run lock line:\n%s", out)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the dry run removed the lock file: %v", err)
	}
}
