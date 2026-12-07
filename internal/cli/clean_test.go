package cli

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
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

// fakeCleanIncus serves cleanListJSON, pins cleanNow and returns the call log.
func fakeCleanIncus(t *testing.T) string {
	t.Helper()
	orig := cleanNow
	cleanNow = func() time.Time { return cleanFixedNow }
	t.Cleanup(func() { cleanNow = orig })
	return fakeIncusCases(t, "none", "", "", `  *"list "*"--format=json"*) echo '`+cleanListJSON+`' ;;
`)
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
		got := stoppedContainerNames(containers, tt.olderThan, cleanFixedNow)
		if !slices.Equal(got, tt.want) {
			t.Errorf("olderThan %v: got %v, want %v", tt.olderThan, got, tt.want)
		}
	}
}

func TestStoppedContainerNames_UnknownLastUsedKept(t *testing.T) {
	containers := []ContainerInfo{{Name: "coi-x-1", Status: "Stopped"}}
	if got := stoppedContainerNames(containers, time.Hour, cleanFixedNow); len(got) != 0 {
		t.Errorf("container without a time: got %v, want it kept", got)
	}
	if got := stoppedContainerNames(containers, 0, cleanFixedNow); !slices.Equal(got, []string{"coi-x-1"}) {
		t.Errorf("no age limit: got %v, want it listed", got)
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
	var deleted []string
	for _, line := range strings.Split(string(calls), "\n") {
		f := strings.Fields(line)
		if i := slices.Index(f, "delete"); i >= 0 && i+1 < len(f) {
			deleted = append(deleted, f[i+1])
		}
	}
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
