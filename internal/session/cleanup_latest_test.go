package session

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coipond/coi/internal/tool"
)

// writeRawSessionMetadata writes body as the metadata.json of session id
// under sessionsDir.
func writeRawSessionMetadata(t *testing.T, sessionsDir, id, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(sessionsDir, id), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessionsDir, id, "metadata.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeSessionSavedAt writes the metadata of session id under sessionsDir,
// naming containerName and saved at savedAt.
func writeSessionSavedAt(t *testing.T, sessionsDir, id, containerName, savedAt string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(sessionsDir, id), 0o755); err != nil {
		t.Fatal(err)
	}
	m := SessionMetadata{SessionID: id, ContainerName: containerName, SavedAt: savedAt}
	if err := saveMetadata(filepath.Join(sessionsDir, id, "metadata.json"), m); err != nil {
		t.Fatal(err)
	}
}

// waitForSecondStart returns early in a wall-clock second, so the saves
// that follow share it.
func waitForSecondStart(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Nanosecond() > 100*int(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no start of a second within 3s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestListSavedSessions_MissingDir(t *testing.T) {
	got, err := ListSavedSessions(filepath.Join(t.TempDir(), "missing"))
	if err != nil || len(got) != 0 {
		t.Fatalf("ListSavedSessions() = %v, %v; want empty, nil", got, err)
	}
}

func TestListSavedSessions_SkipsEntriesWithoutMetadataFile(t *testing.T) {
	dir := t.TempDir()
	writeSessionSavedAt(t, dir, "good", "coi-abcdef12-1", "2026-01-01T00:00:00Z")
	if err := os.MkdirAll(filepath.Join(dir, "no-metadata"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "metadata-dir", "metadata.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stray-file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := ListSavedSessions(dir)
	if err != nil || len(got) != 1 || got[0] != "good" {
		t.Fatalf("ListSavedSessions() = %v, %v; want [good]", got, err)
	}
	for id, want := range map[string]bool{"good": true, "no-metadata": false, "metadata-dir": false} {
		if got := SessionExists(dir, id); got != want {
			t.Errorf("SessionExists(%q) = %v, want %v", id, got, want)
		}
	}
}

func TestGetLatestSession_MissingOrEmptyDir(t *testing.T) {
	if _, err := GetLatestSession(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("GetLatestSession(missing dir) = nil error")
	}
	if _, err := GetLatestSession(t.TempDir()); err == nil {
		t.Error("GetLatestSession(empty dir) = nil error")
	}
}

func TestGetLatestSession_SkipsInvalidMetadata(t *testing.T) {
	dir := t.TempDir()
	writeSessionSavedAt(t, dir, "ok", "coi-abcdef12-1", "2026-01-01T00:00:00Z")
	writeRawSessionMetadata(t, dir, "corrupt", `{"session_id":"corrupt","saved_at":"2027-`)
	writeRawSessionMetadata(t, dir, "empty", ``)
	writeRawSessionMetadata(t, dir, "no-id", `{"saved_at":"2028-01-01T00:00:00Z"}`)
	writeSessionSavedAt(t, dir, "bad-time", "coi-abcdef12-1", "2028-01-01 00:00:00")
	writeSessionSavedAt(t, dir, "no-time", "coi-abcdef12-1", "")

	got, err := GetLatestSession(dir)
	if err != nil || got != "ok" {
		t.Fatalf("GetLatestSession() = %q, %v; want ok", got, err)
	}
}

func TestGetLatestSession_AllInvalid(t *testing.T) {
	dir := t.TempDir()
	writeRawSessionMetadata(t, dir, "corrupt", `{`)
	writeSessionSavedAt(t, dir, "bad-time", "coi-abcdef12-1", "2028-01-01 00:00:00")
	if _, err := GetLatestSession(dir); err == nil || err.Error() != "no valid sessions found" {
		t.Fatalf("GetLatestSession() error = %v, want %q", err, "no valid sessions found")
	}
}

func TestGetLatestSession_ComparesInstantsAcrossOffsets(t *testing.T) {
	dir := t.TempDir()
	writeSessionSavedAt(t, dir, "a", "coi-abcdef12-1", "2026-03-29T10:00:00+02:00")
	writeSessionSavedAt(t, dir, "b", "coi-abcdef12-1", "2026-03-29T09:00:00Z")
	writeSessionSavedAt(t, dir, "c", "coi-abcdef12-1", "2026-03-29T03:30:00-05:00")

	got, err := GetLatestSession(dir)
	if err != nil || got != "b" {
		t.Fatalf("GetLatestSession() = %q, %v; want b (09:00Z)", got, err)
	}
}

func TestGetLatestSession_ReadsSecondResolutionSavedAt(t *testing.T) {
	dir := t.TempDir()
	writeSessionSavedAt(t, dir, "a", "coi-abcdef12-1", "2026-03-29T09:00:00.5Z")
	writeSessionSavedAt(t, dir, "b", "coi-abcdef12-1", "2026-03-29T09:00:01Z")

	got, err := GetLatestSession(dir)
	if err != nil || got != "b" {
		t.Fatalf("GetLatestSession() = %q, %v; want b", got, err)
	}
}

func TestGetLatestSession_NewerSaveInTheSameSecondWins(t *testing.T) {
	ws := "/tmp/ws-same-second"
	containerName := ContainerName(ws, "", 1)
	for _, order := range [][2]string{{"aa-older", "zz-newer"}, {"zz-older", "aa-newer"}} {
		older, newer := order[0], order[1]
		t.Run(older+"_then_"+newer, func(t *testing.T) {
			dir := t.TempDir()
			waitForSecondStart(t)
			if err := SaveMetadataEarly(dir, older, containerName, ws, false, "", false); err != nil {
				t.Fatal(err)
			}
			if err := SaveMetadataEarly(dir, newer, containerName, ws, false, "", false); err != nil {
				t.Fatal(err)
			}

			if got, err := GetLatestSession(dir); err != nil || got != newer {
				t.Errorf("GetLatestSession() = %q, %v; want %q", got, err, newer)
			}
			if got, err := GetLatestSessionForWorkspace(dir, ws, ""); err != nil || got != newer {
				t.Errorf("GetLatestSessionForWorkspace() = %q, %v; want %q", got, err, newer)
			}
		})
	}
}

func TestGetLatestSessionForWorkspace_ScopesByIdentity(t *testing.T) {
	dir := t.TempDir()
	ws := "/tmp/ws-a"
	writeSessionSavedAt(t, dir, "mine-old", ContainerName(ws, "", 1), "2026-01-01T00:00:00Z")
	writeSessionSavedAt(t, dir, "mine-new", ContainerName(ws, "", 2), "2026-01-02T00:00:00+05:00")
	writeSessionSavedAt(t, dir, "theirs", ContainerName("/tmp/ws-b", "", 1), "2030-01-01T00:00:00Z")
	writeSessionSavedAt(t, dir, "bad-name", "not-a-coi-name", "2031-01-01T00:00:00Z")

	for _, path := range []string{ws, "/tmp/ws-a/./"} {
		if got, err := GetLatestSessionForWorkspace(dir, path, ""); err != nil || got != "mine-new" {
			t.Errorf("GetLatestSessionForWorkspace(%q) = %q, %v; want mine-new", path, got, err)
		}
	}
	if _, err := GetLatestSessionForWorkspace(dir, "/tmp/ws-none", ""); err == nil {
		t.Error("GetLatestSessionForWorkspace(workspace without sessions) = nil error")
	}
}

func TestGetLatestSessionForWorkspace_NamedBeatsNewerLegacy(t *testing.T) {
	dir := t.TempDir()
	ws := "/tmp/ws-named"
	writeSessionSavedAt(t, dir, "named", ContainerName(ws, "proj", 1), "2026-01-01T00:00:00Z")
	writeSessionSavedAt(t, dir, "legacy", ContainerName(ws, "", 1), "2027-01-01T00:00:00Z")

	tests := []struct {
		name, path, sessionName, want string
	}{
		{name: "named wins over newer legacy", path: ws, sessionName: "proj", want: "named"},
		{name: "named from another path", path: "/elsewhere", sessionName: "proj", want: "named"},
		{name: "legacy when no named session", path: ws, sessionName: "other", want: "legacy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := GetLatestSessionForWorkspace(dir, tt.path, tt.sessionName); err != nil || got != tt.want {
				t.Errorf("GetLatestSessionForWorkspace() = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestGetLatestSessionForWorkspace_NewestLegacyWins(t *testing.T) {
	ws := "/tmp/ws-legacy"
	for _, order := range [][2]string{{"aa-older", "zz-newer"}, {"zz-older", "aa-newer"}} {
		older, newer := order[0], order[1]
		t.Run(older+"_then_"+newer, func(t *testing.T) {
			dir := t.TempDir()
			writeSessionSavedAt(t, dir, older, ContainerName(ws, "", 1), "2026-01-01T00:00:00.1Z")
			writeSessionSavedAt(t, dir, newer, ContainerName(ws, "", 2), "2026-01-01T00:00:00.2Z")

			if got, err := GetLatestSessionForWorkspace(dir, ws, "proj"); err != nil || got != newer {
				t.Errorf("GetLatestSessionForWorkspace() = %q, %v; want %q", got, err, newer)
			}
		})
	}
}

func TestGetLatestSessionForWorkspace_OtherToolsDirIsSeparate(t *testing.T) {
	base := t.TempDir()
	ws := "/tmp/ws-tools"
	codexDir := GetSessionsDir(base, tool.NewCodex())
	writeSessionSavedAt(t, codexDir, "cx", ContainerName(ws, "", 1), "2026-01-01T00:00:00Z")

	if got, err := GetLatestSessionForWorkspace(GetSessionsDir(base, tool.NewClaude()), ws, ""); err == nil {
		t.Errorf("claude sessions dir: got %q, want an error", got)
	}
	if got, err := GetLatestSessionForWorkspace(codexDir, ws, ""); err != nil || got != "cx" {
		t.Errorf("codex sessions dir: got %q, %v; want cx", got, err)
	}
}
