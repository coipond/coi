package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/tool"
)

// dfIncusCases answers `incus list` with a running persistent container using
// 3 GiB, a stopped one using 1 GiB and a stopped one without usage, and
// `incus image list` with one coi image of 2 GiB and one other image.
const dfIncusCases = `  *"image list"*) echo '[{"fingerprint":"a","size":2147483648,"aliases":[{"name":"coi-default"}]},{"fingerprint":"b","size":999,"aliases":[{"name":"ubuntu"}]}]' ;;
  *"list "*"--format=json"*) echo '[
{"name":"coi-a-1","status":"Running","config":{"user.coi.persistent":"true"},"state":{"disk":{"root":{"usage":3221225472}}}},
{"name":"coi-b-1","status":"Stopped","config":{"user.coi.persistent":"false"},"state":{"disk":{"root":{"usage":1073741824}}}},
{"name":"coi-c-1","status":"Stopped","config":{"user.coi.persistent":"false"},"state":{"disk":{}}}]' ;;
`

// runDf runs `coi df <args>` against dfIncusCases with two saved sessions of
// 100 and 50 bytes, and returns stdout.
func runDf(t *testing.T, args ...string) string {
	t.Helper()
	t.Setenv("COI_CONTAINER_PREFIX", "")
	fakeIncusCases(t, "none", "", "", dfIncusCases)
	setupProfilesHome(t, nil, noSudoConfig)
	claude, err := tool.Get("claude")
	if err != nil {
		t.Fatal(err)
	}
	sessionsDir := session.GetSessionsDir(filepath.Join(os.Getenv("HOME"), ".coi"), claude)
	for name, size := range map[string]int{"s1": 100, "s2": 50} {
		dir := filepath.Join(sessionsDir, name, ".claude")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "f"), make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sessionsDir, "stray-file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	return captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, append([]string{"df"}, args...)...); err != nil {
			t.Error(err)
		}
	})
}

func TestDf_TextSummary(t *testing.T) {
	out := runDf(t)
	for _, want := range []string{
		"Containers  3      4.0GB (+1 unknown)  1.0GB (+1 unknown)  coi clean",
		"Images      1      2.0GB               0B                  -",
		"Sessions    2      150B                150B                coi clean --sessions",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "coi-a-1") {
		t.Errorf("resources listed without --verbose:\n%s", out)
	}
}

func TestDf_VerboseListsEachResource(t *testing.T) {
	out := runDf(t, "--verbose")
	for _, want := range []string{
		"container  coi-a-1      Running (persistent)  3.0GB    no",
		"container  coi-b-1      Stopped               1.0GB    yes",
		"container  coi-c-1      Stopped               unknown  yes",
		"image      coi-default  -                     2.0GB    no",
		"session    s1           -                     100B     yes",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ubuntu") || strings.Contains(out, "stray-file") {
		t.Errorf("non-coi image or non-session file listed:\n%s", out)
	}
}

func TestDf_JSON(t *testing.T) {
	out := runDf(t, "--json", "--verbose")
	var parsed struct {
		Summary   []dfSummary  `json:"summary"`
		Resources []dfResource `json:"resources"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := []dfSummary{
		{Type: "containers", Count: 3, Size: 4 << 30, Unknown: 1, ReclaimableCount: 2, ReclaimableSize: 1 << 30, ReclaimableUnknown: 1, ReclaimCommand: "coi clean"},
		{Type: "images", Count: 1, Size: 2 << 30},
		{Type: "sessions", Count: 2, Size: 150, ReclaimableCount: 2, ReclaimableSize: 150, ReclaimCommand: "coi clean --sessions"},
	}
	if len(parsed.Summary) != len(want) {
		t.Fatalf("summary = %+v, want %+v", parsed.Summary, want)
	}
	for i := range want {
		if parsed.Summary[i] != want[i] {
			t.Errorf("summary[%d] = %+v, want %+v", i, parsed.Summary[i], want[i])
		}
	}
	if len(parsed.Resources) != 6 {
		t.Fatalf("%d resources, want 6: %s", len(parsed.Resources), out)
	}
	if c := parsed.Resources[2]; c.Name != "coi-c-1" || c.Size != nil {
		t.Errorf("resource 2 = %+v, want coi-c-1 with size null", c)
	}
	if !strings.Contains(out, `"size_bytes": null`) {
		t.Errorf("unknown size not null in JSON:\n%s", out)
	}
}

func TestDf_JSONWithoutVerboseHasNoResources(t *testing.T) {
	out := runDf(t, "--format", "json")
	if strings.Contains(out, `"resources"`) {
		t.Errorf("resources without --verbose:\n%s", out)
	}
}

func TestDfContainerResources_StoppedPersistentNotReclaimable(t *testing.T) {
	containers := []ContainerInfo{
		{Name: "coi-eph-1", Status: "Stopped"},
		{Name: "coi-pers-1", Status: "Stopped"},
	}
	got := dfContainerResources(containers, map[string]bool{"coi-pers-1": true}, 0)
	if !got[0].Reclaimable || got[1].Reclaimable || !got[1].Persistent {
		t.Errorf("resources = %+v; want coi-eph-1 reclaimable, coi-pers-1 persistent and not", got)
	}
}

func TestDf_RejectsPositionalArgs(t *testing.T) {
	err := executeWithProfiles(t, nil, "", "df", "foo")
	if ExitCodeFor(err) != ExitUsage {
		t.Fatalf("coi df foo = %v, want exit code %d", err, ExitUsage)
	}
}

func TestFormatDfSize(t *testing.T) {
	tests := []struct {
		known          int64
		count, unknown int
		want           string
	}{
		{0, 0, 0, "0B"},
		{2048, 2, 0, "2.0KB"},
		{2048, 3, 1, "2.0KB (+1 unknown)"},
		{0, 2, 2, "unknown"},
	}
	for _, tt := range tests {
		if got := formatDfSize(tt.known, tt.count, tt.unknown); got != tt.want {
			t.Errorf("formatDfSize(%d, %d, %d) = %q, want %q", tt.known, tt.count, tt.unknown, got, tt.want)
		}
	}
}

func TestExtractRootDiskUsage(t *testing.T) {
	parse := func(s string) map[string]interface{} {
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if got := extractRootDiskUsage(parse(`{"state":{"disk":{"root":{"usage":0}}}}`)); got == nil || *got != 0 {
		t.Errorf("reported usage 0 = %v, want 0", got)
	}
	for _, s := range []string{`{}`, `{"state":null}`, `{"state":{"disk":null}}`, `{"state":{"disk":{"root":{}}}}`} {
		if got := extractRootDiskUsage(parse(s)); got != nil {
			t.Errorf("extractRootDiskUsage(%s) = %d, want nil", s, *got)
		}
	}
}

func TestDf_NoSessionsDir(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	fakeIncusCases(t, "none", "", "", `  *"image list"*) echo '[]' ;;
  *"list "*"--format=json"*) echo '[]' ;;
`)
	setupProfilesHome(t, nil, noSudoConfig)
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "df"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "Sessions    0      0B    0B           -") {
		t.Errorf("output lacks an empty sessions row:\n%s", out)
	}
}

func TestDf_RejectsInvalidFormat(t *testing.T) {
	logPath := fakeIncusCases(t, "none", "", "", "")
	err := executeWithProfiles(t, nil, noSudoConfig, "df", "--format", "yaml")
	if ExitCodeFor(err) != ExitUsage {
		t.Fatalf("coi df --format yaml = %v, want exit code %d", err, ExitUsage)
	}
	if b, _ := os.ReadFile(logPath); len(b) > 0 {
		t.Errorf("incus called before the usage error:\n%s", b)
	}
}

func TestDf_IncusUnavailable(t *testing.T) {
	fakeIncusCases(t, "none", "", "", `  *) echo "Error: daemon unreachable" >&2; exit 1 ;;
`)
	err := executeWithProfiles(t, nil, noSudoConfig, "df")
	if ExitCodeFor(err) != ExitIncusUnavailable {
		t.Fatalf("coi df with an unreachable Incus = %v, want exit code %d", err, ExitIncusUnavailable)
	}
}

func TestDfSessionResources_UnreadableSessionIsUnknown(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 directory")
	}
	sessionsDir := t.TempDir()
	locked := filepath.Join(sessionsDir, "s1", "locked")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	resources, err := dfSessionResources(sessionsDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(resources) != 1 || resources[0].Size != nil || !resources[0].Reclaimable {
		t.Errorf("resources = %+v, want one reclaimable session of unknown size", resources)
	}
}

func TestDirSize_DoesNotFollowSymlinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(outside, make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), make([]byte, 10), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(dir, "dirlink")); err != nil {
		t.Fatal(err)
	}
	got, err := dirSize(dir)
	if err != nil || got != 10 {
		t.Errorf("dirSize = %d, %v, want 10, nil", got, err)
	}
}

// runDfClean runs `coi df --json --verbose <args>` against cleanListJSON at
// cleanFixedNow and returns the reclaimable container names.
func runDfClean(t *testing.T, profiles map[string]string, cfg string, args ...string) ([]string, error) {
	t.Helper()
	t.Setenv("COI_CONTAINER_PREFIX", "")
	orig := cleanNow
	cleanNow = func() time.Time { return cleanFixedNow }
	t.Cleanup(func() { cleanNow = orig })
	fakeIncusCases(t, "none", "", "", `  *"image list"*) echo '[]' ;;
  *"list "*"--format=json"*) echo '`+cleanListJSON+`' ;;
`)
	var err error
	out := captureOutput(t, &os.Stdout, func() {
		err = executeWithProfiles(t, profiles, cfg, append([]string{"df", "--json", "--verbose"}, args...)...)
	})
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Resources []dfResource `json:"resources"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	names := []string{}
	for _, r := range parsed.Resources {
		if r.Type == "container" && r.Reclaimable {
			names = append(names, r.Name)
		}
	}
	return names, nil
}

func TestDf_ReclaimableFollowsStoppedOlderThan(t *testing.T) {
	profiles := map[string]string{"keep-month": "[clean]\nstopped_older_than = \"30d\"\n"}
	tests := []struct {
		name   string
		config string
		args   []string
		want   []string
	}{
		{"unset", noSudoConfig, nil, []string{"coi-old-1", "coi-recent-1", "coi-never-1", "coi-new-1-forensics-1781092800"}},
		{"config", noSudoConfig + "[clean]\nstopped_older_than = \"7d\"\n", nil, []string{"coi-old-1", "coi-never-1"}},
		{"profile", noSudoConfig + "[clean]\nstopped_older_than = \"7d\"\n", []string{"--profile", "keep-month"}, []string{}},
		{"defaults profile", noSudoConfig + "[defaults]\nprofile = \"keep-month\"\n", nil, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := runDfClean(t, profiles, tt.config, tt.args...)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("reclaimable = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDf_InvalidStoppedOlderThan(t *testing.T) {
	_, err := runDfClean(t, nil, noSudoConfig+"[clean]\nstopped_older_than = \"soon\"\n")
	var cfgErr *config.ConfigError
	if !errors.As(err, &cfgErr) || !strings.Contains(err.Error(), "stopped_older_than") {
		t.Fatalf("coi df = %v, want a ConfigError naming stopped_older_than", err)
	}
}
