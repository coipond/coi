package session

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/tool"
)

// ompCopiedDB is the copy record of a host agent.db pushed into the container.
func ompCopiedDB(home string) []CredentialEntry {
	return []CredentialEntry{{
		HostPath:      "/host/.omp/agent/agent.db",
		ContainerPath: home + "/.omp/agent/agent.db",
	}}
}

// TestSealedCredentialsOp covers when the probe op is planned and the command
// it runs: as the session user, with the flags that pin the bare `1` output,
// echoing the marker only on that sentinel. The whole command is compared
// exactly: a substring check would pass even if the runuser prefix were added
// or dropped.
func TestSealedCredentialsOp(t *testing.T) {
	const query = "SELECT 1 FROM auth_credentials WHERE salt IS NOT NULL LIMIT 1"
	wrap := func(probe string) string {
		return fmt.Sprintf("{ [ \"$(%s)\" = 1 ] && echo %s; } 2>/dev/null || true", probe, sealedStoreMarker)
	}
	cases := []struct {
		name     string
		toolName string
		homeDir  string
		copied   []CredentialEntry
		wantOK   bool
		wantCmd  string
	}{
		{
			name: "omp with a copied agent.db", toolName: "omp", homeDir: "/home/code",
			copied: ompCopiedDB("/home/code"), wantOK: true,
			wantCmd: wrap(`runuser -u 'code' -- sqlite3 -readonly -init /dev/null '/home/code/.omp/agent/agent.db' '` + query + `'`),
		},
		{
			name: "root-home session", toolName: "omp", homeDir: "/root",
			copied: ompCopiedDB("/root"), wantOK: true,
			wantCmd: wrap(`sqlite3 -readonly -init /dev/null '/root/.omp/agent/agent.db' '` + query + `'`),
		},
		{name: "host had no agent.db", toolName: "omp", homeDir: "/home/code"},
		{
			name: "tool without the probe", toolName: "claude", homeDir: "/home/code",
			copied: []CredentialEntry{{ContainerPath: "/home/code/.claude/.credentials.json"}},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			op, ok := sealedCredentialsOp(mustTool(t, c.toolName), c.homeDir, c.copied)
			if ok != c.wantOK {
				t.Fatalf("planned = %v, want %v", ok, c.wantOK)
			}
			if !c.wantOK {
				return
			}
			if op.cmd != c.wantCmd {
				t.Errorf("cmd = %q, want exactly %q", op.cmd, c.wantCmd)
			}
		})
	}
}

// TestReportSealedCredentials covers the marker report: exactly the one
// warning naming the host-side fix, and nothing else.
func TestReportSealedCredentials(t *testing.T) {
	cases := []struct {
		name     string
		toolName string
		out      string
		wantWarn bool
	}{
		{name: "marker present", toolName: "omp", out: "set -e\ncoi:sealed-credentials\n", wantWarn: true},
		{name: "no marker", toolName: "omp", out: "set -e\n"},
		{name: "tool without the probe", toolName: "claude", out: "coi:sealed-credentials\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var lines []string
			reportSealedCredentials(c.out, mustTool(t, c.toolName), func(s string) { lines = append(lines, s) })
			if n := countSealedWarnings(lines); n != boolInt(c.wantWarn) {
				t.Fatalf("warnings = %d, want %d; log: %q", n, boolInt(c.wantWarn), lines)
			}
			if !c.wantWarn {
				return
			}
			if len(lines) != 1 {
				t.Fatalf("log = %q, want exactly the one warning", lines)
			}
			w := lines[0]
			for _, want := range []string{"auth.encrypt: false", "OMP_AUTH_ENCRYPT=0"} {
				if !strings.Contains(w, want) {
					t.Errorf("warning %q lacks %q", w, want)
				}
			}
			if strings.Contains(w, "auth key") {
				t.Errorf("warning %q must not suggest the key export", w)
			}
		})
	}
}

// The probe query and its flags must hold against the real sqlite3: sealed ->
// the bare sentinel, plaintext -> no output, a store predating the salt
// column -> an error. Skips when sqlite3 is not installed.
func TestSealedProbeQueryRealSqlite3(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 not installed")
	}
	db, query := tool.NewOmp().(tool.ToolWithSealedCredentials).SealedCredentialsProbe()
	if db != "agent/agent.db" {
		t.Fatalf("probe db = %q, want agent/agent.db", db)
	}
	cases := []struct {
		name    string
		schema  string
		inserts []string
		want    string
		wantErr bool
	}{
		{
			name: "sealed store",
			schema: "CREATE TABLE auth_credentials (id INTEGER PRIMARY KEY, data TEXT, salt TEXT);" +
				"INSERT INTO auth_credentials(data,salt) VALUES('d','salt-value');",
			want: "1\n",
		},
		{
			name: "plaintext store",
			schema: "CREATE TABLE auth_credentials (id INTEGER PRIMARY KEY, data TEXT, salt TEXT);" +
				"INSERT INTO auth_credentials(data,salt) VALUES('d',NULL);",
			want: "",
		},
		{
			name:    "store predating the salt column",
			schema:  "CREATE TABLE auth_credentials (id INTEGER PRIMARY KEY, data TEXT);",
			wantErr: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := t.TempDir() + "/agent.db"
			if out, err := exec.Command("sqlite3", path, c.schema).CombinedOutput(); err != nil {
				t.Fatalf("seed failed: %v\n%s", err, out)
			}
			out, err := exec.Command("sqlite3", "-readonly", "-init", "/dev/null", path, query).Output()
			if c.wantErr {
				if err == nil {
					t.Fatalf("query on a salt-less store succeeded: %q", out)
				}
				return
			}
			if err != nil {
				t.Fatalf("query failed: %v", err)
			}
			if string(out) != c.want {
				t.Errorf("query output = %q, want %q", out, c.want)
			}
		})
	}
}

// The op must never stop the batch it rides in: a failing or silent probe
// leaves the rendered script running to its end.
func TestSealedCredentialsOpNonFatal(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	op, ok := sealedCredentialsOp(mustTool(t, "omp"), "/home/code", ompCopiedDB("/home/code"))
	if !ok {
		t.Fatal("op must be planned for omp with a copied agent.db")
	}
	script := renderGuestScript([]guestOp{op}) + "echo batch-survived\n"
	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("the probe stopped the batch: %v\n%s", err, out)
	}
	if strings.Contains(string(out), sealedStoreMarker) {
		t.Errorf("a store the host cannot read must print no marker; got %q", out)
	}
	if !strings.Contains(string(out), "batch-survived") {
		t.Errorf("the batch must run to its end; got %q", out)
	}
}

// boolInt maps the table's want flags to the counted warnings.
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// collectLogger gathers the setup log lines of a wiring test.
func collectLogger(lines *[]string) func(string) {
	return func(s string) { *lines = append(*lines, s) }
}

// countSealedWarnings counts the sealed-store warnings among collected log
// lines.
func countSealedWarnings(lines []string) int {
	n := 0
	for _, l := range lines {
		if strings.Contains(l, "auth.encrypt: false") {
			n++
		}
	}
	return n
}

// A fresh `coi shell` plans the probe into the context-files exec and warns
// once when the batch reports the marker.
func TestPhaseInjectContext_Omp_WarnsOnSealedStore(t *testing.T) {
	hostDir := t.TempDir()
	writeOmpHostFiles(t, hostDir, "agent.db")
	m := &fakeOpsManager{
		fakeDirsManager: newFakeDirsManager("/home/code/.omp", "/home/code/.omp/agent"),
		scriptOut:       sealedStoreMarker + "\n",
	}
	var lines []string
	st := &setupState{result: &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code", ContainerWorkspacePath: "/workspace"}}
	st.opts.Tool = mustTool(t, "omp")
	st.opts.CLIConfigPath = hostDir
	st.opts.Logger = collectLogger(&lines)

	if _, err := st.phaseSetupCLIConfig(t.Context()); err != nil {
		t.Fatalf("phaseSetupCLIConfig: %v", err)
	}
	if _, err := st.phaseInjectContext(t.Context()); err != nil {
		t.Fatalf("phaseInjectContext: %v", err)
	}
	if n := countSealedWarnings(lines); n != 1 {
		t.Errorf("warnings = %d, want exactly one; log: %q", n, lines)
	}
	if !strings.Contains(strings.Join(m.scripts, ""), "sqlite3 -readonly -init /dev/null '/home/code/.omp/agent/agent.db'") {
		t.Errorf("the context-files exec must carry the probe; scripts: %q", m.scripts)
	}
}

// A `coi shell --resume` re-injects the host credentials and warns exactly
// once for the whole setup.
func TestPhaseResumeRestore_Omp_WarnsOnceOnSealedStore(t *testing.T) {
	hostDir := t.TempDir()
	writeOmpHostFiles(t, hostDir, "agent.db")
	m := &fakeOpsManager{
		fakeDirsManager: newFakeDirsManager("/home/code/.omp"),
		scriptOut:       sealedStoreMarker + "\n",
	}
	var lines []string
	st := &setupState{skipLaunch: true, result: &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code", ContainerWorkspacePath: "/workspace"}}
	st.opts.Tool = mustTool(t, "omp")
	st.opts.ResumeFromID = "s1"
	st.opts.CLIConfigPath = hostDir
	st.opts.Logger = collectLogger(&lines)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	if _, err := st.phaseInjectContext(t.Context()); err != nil {
		t.Fatalf("phaseInjectContext: %v", err)
	}
	if n := countSealedWarnings(lines); n != 1 {
		t.Errorf("warnings = %d, want exactly one; log: %q", n, lines)
	}
	if !strings.Contains(strings.Join(m.scripts, ""), "sqlite3 -readonly -init /dev/null '/home/code/.omp/agent/agent.db'") {
		t.Errorf("the context-files exec must carry the probe; scripts: %q", m.scripts)
	}
}

// A batch without the marker stays silent.
func TestPhaseResumeRestore_Omp_SilentWithoutMarker(t *testing.T) {
	hostDir := t.TempDir()
	writeOmpHostFiles(t, hostDir, "agent.db")
	m := &fakeOpsManager{fakeDirsManager: newFakeDirsManager("/home/code/.omp")}
	var lines []string
	st := &setupState{skipLaunch: true, result: &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code", ContainerWorkspacePath: "/workspace"}}
	st.opts.Tool = mustTool(t, "omp")
	st.opts.ResumeFromID = "s1"
	st.opts.CLIConfigPath = hostDir
	st.opts.Logger = collectLogger(&lines)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	if _, err := st.phaseInjectContext(t.Context()); err != nil {
		t.Fatalf("phaseInjectContext: %v", err)
	}
	if n := countSealedWarnings(lines); n != 0 {
		t.Errorf("warnings = %d, want none; log: %q", n, lines)
	}
}

// The headless `coi run` seed warns like the interactive paths.
func TestSeedToolConfigForRun_Omp_WarnsOnSealedStore(t *testing.T) {
	hostDir := t.TempDir()
	writeOmpHostFiles(t, hostDir, "agent.db")
	m := &fakeOpsManager{
		fakeDirsManager: newFakeDirsManager("/home/code/.omp", "/home/code/.omp/agent"),
		scriptOut:       sealedStoreMarker + "\n",
	}
	var lines []string
	opts := SetupOptions{Tool: mustTool(t, "omp"), CLIConfigPath: hostDir, Logger: collectLogger(&lines)}
	err := SeedToolConfigForRun(context.Background(), &SetupResult{Manager: m, HomeDir: "/home/code", ContainerName: "c", ContainerWorkspacePath: "/workspace"}, opts)
	if err != nil {
		t.Fatalf("SeedToolConfigForRun: %v", err)
	}
	if n := countSealedWarnings(lines); n != 1 {
		t.Errorf("warnings = %d, want exactly one; log: %q", n, lines)
	}
	if !strings.Contains(strings.Join(m.scripts, ""), "sqlite3 -readonly -init /dev/null '/home/code/.omp/agent/agent.db'") {
		t.Errorf("the context-files exec must carry the probe; scripts: %q", m.scripts)
	}
}
