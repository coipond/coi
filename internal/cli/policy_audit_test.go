package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/policyaudit"
	"github.com/coipond/coi/internal/session"
)

// policyRecords returns the policy records in home's audit log for c: its
// legacy file and its day files, in read order.
func policyRecords(t *testing.T, home, c string) []policyaudit.Record {
	t.Helper()
	paths, err := auditfile.Files(filepath.Join(home, ".coi", "audit", c+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []policyaudit.Record
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			var r policyaudit.Record
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			out = append(out, r)
		}
	}
	return out
}

// findRecord returns the record with this point, action and resource, or nil.
func findRecord(records []policyaudit.Record, point policyaudit.Point, action policyaudit.Action, resource string) *policyaudit.Record {
	for i, r := range records {
		if r.Evidence.Policy.Point == point && r.Action == action && r.Evidence.Policy.Resource == resource {
			return &records[i]
		}
	}
	return nil
}

// coi run records each protected path and git common-dir path it mounts
// read-only, and each common-dir path it refuses.
func TestApplySecurityMounts_RecordsProtectedPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := t.TempDir()
	if err := os.Mkdir(filepath.Join(ws, ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}
	common := t.TempDir()
	if err := os.Mkdir(filepath.Join(common, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", filepath.Join(common, "config")); err != nil {
		t.Fatal(err)
	}
	cfg := config.GetDefaultConfig()
	off := false
	cfg.Security.HostImmutable = &off
	cfg.Security.ProtectedPaths = []string{".vscode"}

	if err := (&App{cfg: cfg}).applySecurityMounts(&mountRecorder{}, ws, "/workspace", "c1", false, &session.GitWorktreeLayout{CommonDir: common}, session.NestedGitScan{}); err != nil {
		t.Fatal(err)
	}
	records := policyRecords(t, home, "c1")
	for _, resource := range []string{".vscode", filepath.Join(common, "hooks")} {
		if findRecord(records, policyaudit.PointProtectedPath, policyaudit.ActionApplied, resource) == nil {
			t.Errorf("no applied record for %s in %+v", resource, records)
		}
	}
	if r := findRecord(records, policyaudit.PointProtectedPath, policyaudit.ActionRefused, filepath.Join(common, "config")); r == nil || !strings.Contains(r.Description, "symlink") {
		t.Errorf("no refused record for the symlinked common-dir config in %+v", records)
	}
}

// coi run's launch phase gates untrusted project config through
// session.GateTrusted: the shell path's warning on stderr, the refused
// settings and dropped resources in the audit log, and a restarted
// container's kept mounts recorded as applied.
func TestLaunchContainerRunPhase_GatesUntrustedConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	t.Setenv(session.TrustEnvVar, "")
	ws := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		t.Fatal(err)
	}
	toml := "[network]\nmode = \"open\"\n\n[[mounts.default]]\nhost = \"/etc\"\ncontainer = \"/mnt/etc\"\n" +
		"\n[[sockets]]\nhost = \"/run/x.sock\"\ncontainer = \"/x.sock\"\n" +
		"\n[[credentials]]\nhost = \"/etc/hostname\"\ncontainer = \"/cred\"\n" +
		"\n[[credentials]]\nbundle = \"ollama\"\n" +
		"\n[[ports.map]]\nname = \"web\"\ncontainer = 3000\n"
	if err := os.WriteFile(src, []byte(toml), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	app := func(persistent bool) *App {
		cfg, err := config.LoadWithoutProfiles()
		if err != nil {
			t.Fatal(err)
		}
		cfg.Network.Mode = config.NetworkModeOpen
		cfg.Security.DisableProtection = true
		cfg.Limits = config.LimitsConfig{}
		return &App{cfg: cfg, persistent: persistent}
	}

	fakeIncusCases(t, "run-gate", "", "", "")
	s := &runState{absWorkspace: ws, containerName: "run-gate", img: "coi-default", slot: 1}
	stderr := captureOutput(t, &os.Stderr, func() {
		if _, err := app(false).launchContainerRunPhase(s).Run(context.Background()); err != nil {
			t.Error(err)
		}
	})
	for _, want := range []string{
		"Warning: ignoring untrusted mount from " + src + ": /etc -> /mnt/etc (resolves outside the workspace; run 'coi trust' or set COI_TRUST_ALL=1)",
		"Warning: ignoring untrusted socket from " + src + ": /run/x.sock -> /x.sock (run 'coi trust' or set COI_TRUST_ALL=1)",
		"Warning: ignoring untrusted credential entry from " + src + ": /etc/hostname -> /cred (run 'coi trust' or set COI_TRUST_ALL=1)",
		"Warning: ignoring untrusted credential bundle \"ollama\" from " + src + " (run 'coi trust' or set COI_TRUST_ALL=1)",
		"Warning: ignoring untrusted port \"web\" (container:3000) from " + src + " (a repo declaring host listeners can squat localhost ports; run 'coi trust' or set COI_TRUST_ALL=1)",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	if s.mountConfig == nil || len(s.mountConfig.Mounts) != 0 {
		t.Errorf("untrusted mount kept: %+v", s.mountConfig)
	}
	if s.socketConfig == nil || len(s.socketConfig.Sockets) != 0 {
		t.Errorf("untrusted socket kept: %+v", s.socketConfig)
	}
	if s.credentialConfig == nil || len(s.credentialConfig.Entries) != 0 {
		t.Errorf("untrusted credential entry kept: %+v", s.credentialConfig)
	}
	if s.portConfig == nil || len(s.portConfig.Ports) != 0 {
		t.Errorf("untrusted port kept: %+v", s.portConfig)
	}
	records := policyRecords(t, home, "run-gate")
	if r := findRecord(records, policyaudit.PointUntrustedConfig, policyaudit.ActionRefused, "network.mode=open"); r == nil || r.Evidence.Policy.Source != src {
		t.Errorf("refused network.mode=open with source %s missing: %+v", src, records)
	}
	if findRecord(records, policyaudit.PointTrustGate, policyaudit.ActionRefused, "/etc -> /mnt/etc") == nil {
		t.Errorf("no refused record for the mount in %+v", records)
	}

	fakeStoppedIncus(t, "run-gate-restart", "config: {}\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n")
	s = &runState{absWorkspace: ws, containerName: "run-gate-restart", img: "coi-default", slot: 1}
	stderr = captureOutput(t, &os.Stderr, func() {
		if _, err := app(true).launchContainerRunPhase(s).Run(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(stderr, "Warning: 1 untrusted mount(s) remain attached from when this container was created") {
		t.Errorf("restarted container: no remain-attached warning:\n%s", stderr)
	}
	if findRecord(policyRecords(t, home, "run-gate-restart"), policyaudit.PointTrustGate, policyaudit.ActionApplied, "/etc -> /mnt/etc") == nil {
		t.Errorf("restarted container: kept mount not recorded as applied")
	}
}

// coi run in open mode records the network policy, though it sets up no
// network manager.
func TestApplyNetworkIsolation_OpenModeRecordsPolicy(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeIncusLog(t) // the user-hosts reconcile clears an unknown-state block
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	off := false
	cfg.Network.BlockMetadataEndpoint = &off

	td, err := (&App{cfg: cfg}).applyNetworkIsolation(t.Context(), "c1")
	if err != nil || td != nil {
		t.Fatalf("applyNetworkIsolation = (%v, %v), want (nil, nil)", td, err)
	}
	r := findRecord(policyRecords(t, home, "c1"), policyaudit.PointNetworkPolicy, policyaudit.ActionApplied, "open")
	if r == nil || r.Evidence.Policy.Network == nil || r.Evidence.Policy.Network.BlockMetadataEndpoint {
		t.Errorf("open-mode record = %+v, want open with no metadata block", r)
	}
}
