package session

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// ompCopiedDB is the copy record of a host agent.db pushed into the container.
func ompCopiedDB(home string) []CredentialEntry {
	return []CredentialEntry{{
		HostPath:      "/host/.omp/agent/agent.db",
		ContainerPath: home + "/.omp/agent/agent.db",
	}}
}

// TestWarnSealedCredentials covers the probe: it warns once only on the exact
// sentinel output of a freshly copied sealed store, runs as the session user,
// and stays silent on a plaintext store, any probe failure, a store that was
// never copied, and tools without the probe.
func TestWarnSealedCredentials(t *testing.T) {
	const query = "SELECT 1 FROM auth_credentials WHERE salt IS NOT NULL LIMIT 1"
	notFound := errors.New(`exec: "sqlite3": executable file not found in $PATH`)
	cases := []struct {
		name      string
		toolName  string
		homeDir   string
		copied    []CredentialEntry
		out       string
		execErr   error
		wantProbe bool
		wantWarn  bool
	}{
		{
			name: "sealed store", toolName: "omp", homeDir: "/home/code", copied: ompCopiedDB("/home/code"),
			out: "1\n", wantProbe: true, wantWarn: true,
		},
		{
			name: "plaintext store", toolName: "omp", homeDir: "/home/code", copied: ompCopiedDB("/home/code"),
			out: "", wantProbe: true,
		},
		{
			name: "no sqlite3 in the image", toolName: "omp", homeDir: "/home/code", copied: ompCopiedDB("/home/code"),
			execErr: notFound, wantProbe: true,
		},
		{
			name: "store predating the salt column", toolName: "omp", homeDir: "/home/code", copied: ompCopiedDB("/home/code"),
			execErr: errors.New("Error: no such column: salt"), wantProbe: true,
		},
		{
			name: "corrupt db", toolName: "omp", homeDir: "/home/code", copied: ompCopiedDB("/home/code"),
			execErr: errors.New("file is not a database"), wantProbe: true,
		},
		{
			name: "probe output is not the sentinel", toolName: "omp", homeDir: "/home/code", copied: ompCopiedDB("/home/code"),
			out: "0\n", wantProbe: true,
		},
		{name: "host had no agent.db", toolName: "omp", homeDir: "/home/code", wantProbe: false},
		{
			name: "tool without the probe", toolName: "claude", homeDir: "/home/code",
			copied: []CredentialEntry{{ContainerPath: "/home/code/.claude/.credentials.json"}},
			out:    "1\n", wantProbe: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &fakeOpsManager{captureOut: c.out, captureErr: c.execErr}
			var lines []string
			warnSealedCredentials(m, mustTool(t, c.toolName), c.homeDir, c.copied,
				func(s string) { lines = append(lines, s) })
			probed := m.captureArgs != nil
			if probed != c.wantProbe {
				t.Errorf("probe ran = %v, want %v", probed, c.wantProbe)
			}
			warnings := 0
			for _, l := range lines {
				if strings.Contains(l, "auth.encrypt: false") {
					warnings++
				}
			}
			if warnings != boolInt(c.wantWarn) {
				t.Fatalf("warnings = %d, want %d; log: %q", warnings, boolInt(c.wantWarn), lines)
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
			wantArgv := []string{"sqlite3", "-readonly", c.homeDir + "/.omp/agent/agent.db", query}
			if strings.Join(m.captureArgs, " ") != strings.Join(wantArgv, " ") {
				t.Errorf("probe argv = %q, want %q", m.captureArgs, wantArgv)
			}
			if !m.captureOpts.Capture {
				t.Error("probe must capture its output")
			}
			if m.captureOpts.User == nil {
				t.Fatal("probe must run as the session user, not root")
			}
			if *m.captureOpts.User != 1000 {
				t.Errorf("probe user = %d, want 1000", *m.captureOpts.User)
			}
		})
	}
}

// The probe runs as the session user so sqlite3's -shm side file is owned by
// omp, not root: in a root-home session that user is root itself.
func TestWarnSealedCredentials_RootHome(t *testing.T) {
	m := &fakeOpsManager{captureOut: "1\n"}
	var lines []string
	warnSealedCredentials(m, mustTool(t, "omp"), "/root", ompCopiedDB("/root"), func(s string) { lines = append(lines, s) })
	if len(lines) != 1 {
		t.Fatalf("log = %q, want the one warning", lines)
	}
	if m.captureOpts.User == nil || *m.captureOpts.User != 0 {
		t.Errorf("probe user = %v, want 0", m.captureOpts.User)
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

// A fresh `coi shell` seeds the omp config and warns once when the copied
// agent.db holds sealed credentials.
func TestPhaseSetupCLIConfig_Omp_WarnsOnSealedStore(t *testing.T) {
	hostDir := t.TempDir()
	writeOmpHostFiles(t, hostDir, "agent.db")
	m := &fakeOpsManager{fakeDirsManager: newFakeDirsManager("/home/code/.omp", "/home/code/.omp/agent"), captureOut: "1\n"}
	var lines []string
	st := &setupState{result: &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"}}
	st.opts.Tool = mustTool(t, "omp")
	st.opts.CLIConfigPath = hostDir
	st.opts.Logger = collectLogger(&lines)

	if _, err := st.phaseSetupCLIConfig(t.Context()); err != nil {
		t.Fatalf("phaseSetupCLIConfig: %v", err)
	}
	if n := countSealedWarnings(lines); n != 1 {
		t.Errorf("warnings = %d, want exactly one; log: %q", n, lines)
	}
}

// A `coi shell --resume` re-injects the host credentials and warns exactly
// once for the whole setup.
func TestPhaseResumeRestore_Omp_WarnsOnceOnSealedStore(t *testing.T) {
	hostDir := t.TempDir()
	writeOmpHostFiles(t, hostDir, "agent.db")
	m := &fakeOpsManager{fakeDirsManager: newFakeDirsManager("/home/code/.omp"), captureOut: "1\n"}
	var lines []string
	st := &setupState{skipLaunch: true, result: &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"}}
	st.opts.Tool = mustTool(t, "omp")
	st.opts.ResumeFromID = "s1"
	st.opts.CLIConfigPath = hostDir
	st.opts.Logger = collectLogger(&lines)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	if n := countSealedWarnings(lines); n != 1 {
		t.Errorf("warnings = %d, want exactly one; log: %q", n, lines)
	}
}

// A plaintext store on resume stays silent.
func TestPhaseResumeRestore_Omp_SilentOnPlaintextStore(t *testing.T) {
	hostDir := t.TempDir()
	writeOmpHostFiles(t, hostDir, "agent.db")
	m := &fakeOpsManager{fakeDirsManager: newFakeDirsManager("/home/code/.omp")}
	var lines []string
	st := &setupState{skipLaunch: true, result: &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"}}
	st.opts.Tool = mustTool(t, "omp")
	st.opts.ResumeFromID = "s1"
	st.opts.CLIConfigPath = hostDir
	st.opts.Logger = collectLogger(&lines)

	if _, err := st.phaseResumeRestore(t.Context()); err != nil {
		t.Fatalf("phaseResumeRestore: %v", err)
	}
	if n := countSealedWarnings(lines); n != 0 {
		t.Errorf("warnings = %d, want none; log: %q", n, lines)
	}
}

// The headless `coi run` seed warns like the interactive paths.
func TestSeedToolConfigForRun_Omp_WarnsOnSealedStore(t *testing.T) {
	hostDir := t.TempDir()
	writeOmpHostFiles(t, hostDir, "agent.db")
	m := &fakeOpsManager{fakeDirsManager: newFakeDirsManager("/home/code/.omp", "/home/code/.omp/agent"), captureOut: "1\n"}
	var lines []string
	opts := SetupOptions{Tool: mustTool(t, "omp"), CLIConfigPath: hostDir, Logger: collectLogger(&lines)}
	err := SeedToolConfigForRun(context.Background(), &SetupResult{Manager: m, HomeDir: "/home/code", ContainerName: "c"}, opts)
	if err != nil {
		t.Fatalf("SeedToolConfigForRun: %v", err)
	}
	if n := countSealedWarnings(lines); n != 1 {
		t.Errorf("warnings = %d, want exactly one; log: %q", n, lines)
	}
}
