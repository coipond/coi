package cli

import (
	"path/filepath"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/tool"
)

func TestSaveEarlyMetadata_RecordsProvenance(t *testing.T) {
	fakeIncusCases(t, "coi-prov0002-1", "config:\n  user.coi.image: coi-default\n  volatile.base_image: abc123\n", "RUNNING", "")
	oldVersion := Version
	Version = "v0.9.0"
	t.Cleanup(func() { Version = oldVersion })
	sessionsDir := t.TempDir()
	a := &App{cfg: config.GetDefaultConfig()}
	s := &shellState{
		sessionID: "s1", sessionsDir: sessionsDir, absWorkspace: "/ws", toolInstance: tool.NewCodex(),
		result: &session.SetupResult{ContainerName: "coi-prov0002-1"},
	}
	if err := a.saveEarlyMetadata(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	md, err := session.LoadSessionMetadata(filepath.Join(sessionsDir, "s1", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := session.Provenance{CoiVersion: "v0.9.0", Tool: "codex", ImageAlias: "coi-default", ImageFingerprint: "abc123"}
	if md.Provenance != want {
		t.Errorf("provenance = %+v, want %+v", md.Provenance, want)
	}
}
