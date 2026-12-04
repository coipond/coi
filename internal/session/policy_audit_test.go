package session

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/policyaudit"
)

func TestTrustGateDecisions(t *testing.T) {
	mounts := []MountEntry{{HostPath: "/h", ContainerPath: "/c", SourcePath: "/w/.coi/config.toml"}}
	sockets := []SocketEntry{{HostPath: "/run/s.sock", ContainerPath: "/s.sock", SourcePath: "/w/.coi/config.toml"}}
	creds := []CredentialEntry{{HostPath: "/k", ContainerPath: "/root/k", SourcePath: "/w/.coi/config.toml"}}
	ports := []PortEntry{{Name: "web", ContainerPort: 80, SourcePath: "/w/.coi/config.toml"}}

	got := TrustGateDecisions(mounts, sockets, creds, ports, false)
	want := []string{"/h -> /c", "/run/s.sock -> /s.sock", "/k -> /root/k", `port "web" (container:80)`}
	if len(got) != len(want) {
		t.Fatalf("got %d decisions, want %d: %+v", len(got), len(want), got)
	}
	for i, d := range got {
		if d.Point != policyaudit.PointTrustGate || d.Action != policyaudit.ActionRefused || d.Resource != want[i] || d.Source != "/w/.coi/config.toml" || !strings.Contains(d.Reason, "coi trust") {
			t.Errorf("decision %d = %+v, want resource %q", i, d, want[i])
		}
	}

	// A reused container keeps its mounts: recorded as applied.
	got = TrustGateDecisions(mounts, nil, nil, nil, true)
	if len(got) != 1 || got[0].Action != policyaudit.ActionApplied || got[0].Resource != "/h -> /c" || got[0].Source != "/w/.coi/config.toml" || !strings.Contains(got[0].Reason, "recreate") {
		t.Errorf("kept mount decisions = %+v, want one applied", got)
	}
}

func TestUntrustedConfigDecisions(t *testing.T) {
	got := UntrustedConfigDecisions([]config.UntrustedRefusal{{Source: "/w/.coi/config.toml", Setting: "network.mode=open", Reason: "downgrade"}})
	if len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
	d := got[0]
	if d.Point != policyaudit.PointUntrustedConfig || d.Action != policyaudit.ActionRefused || d.Resource != "network.mode=open" || d.Source != "/w/.coi/config.toml" || d.Reason != "downgrade" {
		t.Errorf("decision = %+v", d)
	}
}

func TestProtectedPathDecisions(t *testing.T) {
	ws := t.TempDir()
	for _, p := range []string{".vscode", ".git/hooks", ".idea"} {
		if err := os.MkdirAll(filepath.Join(ws, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	warn := &ProtectWarningsError{Refused: []ProtectRefusal{{Path: ".idea", Reason: "symlinked path"}}, Other: []string{"pin failed"}}

	got := ProtectedPathDecisions(ws, []string{".vscode", ".git/hooks", ".idea", ".missing"}, warn)
	type key struct {
		action   policyaudit.Action
		resource string
	}
	want := []key{{policyaudit.ActionApplied, ".vscode"}, {policyaudit.ActionApplied, ".git/hooks"}, {policyaudit.ActionRefused, ".idea"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %v", got, want)
	}
	for i, d := range got {
		if d.Point != policyaudit.PointProtectedPath || (key{d.Action, d.Resource}) != want[i] || d.Reason == "" {
			t.Errorf("decision %d = %+v, want %v", i, d, want[i])
		}
	}
	if got[2].Reason != "symlinked path" {
		t.Errorf("refused reason = %q", got[2].Reason)
	}

	// No workspace: every path counts (git common-dir protections).
	if got := ProtectedPathDecisions("", []string{"/repo/.git/hooks"}, nil); len(got) != 1 || got[0].Resource != "/repo/.git/hooks" {
		t.Errorf("common-dir decisions = %+v", got)
	}
}

func TestProtectWarningsError_Error(t *testing.T) {
	var err error = &ProtectWarningsError{Refused: []ProtectRefusal{{Path: "a", Reason: "x"}, {Path: "b", Reason: "y"}}, Other: []string{"z"}}
	if err.Error() != "a: x; b: y; z" {
		t.Errorf("Error() = %q", err.Error())
	}
	var w *ProtectWarningsError
	if !errors.As(err, &w) || errors.Is(err, ErrProtectFailed) {
		t.Error("ProtectWarningsError must be non-fatal and reachable with errors.As")
	}
}

// phaseFilterTrusted records each dropped resource in the container's audit
// log.
func TestPhaseFilterTrusted_RecordsDecisions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	st := &setupState{
		opts: SetupOptions{
			WorkspacePath: ws,
			Logger:        func(string) {},
			MountConfig:   &MountConfig{Mounts: []MountEntry{{HostPath: "/etc", ContainerPath: "/mnt/etc", Untrusted: true, SourcePath: filepath.Join(ws, ".coi", "config.toml")}}},
		},
		result: &SetupResult{ContainerName: "coi-test-1"},
	}
	if _, err := st.phaseFilterTrusted(context.Background()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(home, ".coi", "audit", "coi-test-1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var r policyaudit.Record
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatalf("%s: %v", data, err)
	}
	if r.Category != "policy" || r.Action != policyaudit.ActionRefused || r.Evidence.Policy.Resource != "/etc -> /mnt/etc" {
		t.Errorf("record = %s", data)
	}
}

// A refused protected path comes back as a ProtectWarningsError entry, so the
// caller can record it.
func TestSetupSecurityMounts_RefusedPathInProtectWarningsError(t *testing.T) {
	ws := t.TempDir()
	if err := os.Mkdir(filepath.Join(ws, ".real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".real", filepath.Join(ws, ".vscode")); err != nil {
		t.Fatal(err)
	}
	_, err := SetupSecurityMounts(&recordingDevices{}, ws, "/workspace", []string{".vscode"}, false, nil, NestedGitScan{}, false)
	var w *ProtectWarningsError
	if !errors.As(err, &w) || len(w.Refused) != 1 || w.Refused[0].Path != ".vscode" || w.Refused[0].Reason == "" {
		t.Fatalf("err = %v, want one ProtectWarningsError refusal for .vscode", err)
	}
	got := ProtectedPathDecisions(ws, []string{".vscode"}, err)
	if len(got) != 1 || got[0].Action != policyaudit.ActionRefused {
		t.Errorf("decisions = %+v, want one refused", got)
	}
}
