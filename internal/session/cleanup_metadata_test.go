package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

func TestSaveAndLoadMetadata_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "metadata.json")

	in := SessionMetadata{
		SessionID:     "abc123",
		ContainerName: "claude-aabbcc-1",
		Persistent:    true,
		ProfileName:   "default",
		Workspace:     "/home/user/myproject",
		SavedAt:       "2024-01-15T10:30:00Z",
	}

	if err := saveMetadata(path, in); err != nil {
		t.Fatalf("saveMetadata: %v", err)
	}

	out, err := LoadSessionMetadata(path)
	if err != nil {
		t.Fatalf("LoadSessionMetadata: %v", err)
	}

	if *out != in {
		t.Errorf("roundtrip mismatch:\n got  %+v\n want %+v", *out, in)
	}
}

func TestSaveAndLoadMetadata_SpecialCharsInPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "metadata.json")

	// Characters that would break fmt.Sprintf hand-built JSON
	in := SessionMetadata{
		SessionID:     "sess-99",
		ContainerName: "claude-ff0011-2",
		Persistent:    false,
		ProfileName:   `my"special"profile`,
		Workspace:     `/home/user/path with spaces/and "quotes" and \backslash`,
		SavedAt:       "2024-06-01T00:00:00Z",
	}

	if err := saveMetadata(path, in); err != nil {
		t.Fatalf("saveMetadata: %v", err)
	}

	out, err := LoadSessionMetadata(path)
	if err != nil {
		t.Fatalf("LoadSessionMetadata: %v", err)
	}

	if *out != in {
		t.Errorf("roundtrip mismatch for special chars:\n got  %+v\n want %+v", *out, in)
	}
}

func TestSaveMetadata_ProducesValidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "metadata.json")

	in := SessionMetadata{
		SessionID:     "json-check",
		ContainerName: "claude-001122-3",
		Persistent:    false,
		ProfileName:   "default",
		Workspace:     "/workspace",
		SavedAt:       "2024-01-01T00:00:00Z",
	}

	if err := saveMetadata(path, in); err != nil {
		t.Fatalf("saveMetadata: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Errorf("saved file is not valid JSON: %v\ncontent: %s", err, data)
	}
}

func TestLoadSessionMetadata_MissingSessionID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "metadata.json")

	if err := os.WriteFile(path, []byte(`{"container_name":"c","persistent":false}`), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := LoadSessionMetadata(path)
	if err == nil {
		t.Fatal("expected error for missing session_id, got nil")
	}
}

func TestLoadSessionMetadata_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "metadata.json")

	if err := os.WriteFile(path, []byte(`not json at all`), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := LoadSessionMetadata(path)
	if err == nil {
		t.Fatal("expected error for invalid JSON, got nil")
	}
}

func TestLoadSessionMetadata_FileNotFound(t *testing.T) {
	_, err := LoadSessionMetadata("/nonexistent/path/metadata.json")
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestSaveMetadata_PersistentFlagRoundTrip(t *testing.T) {
	dir := t.TempDir()

	for _, persistent := range []bool{true, false} {
		path := filepath.Join(dir, "meta.json")
		in := SessionMetadata{
			SessionID:     "p-test",
			ContainerName: "claude-aabb-1",
			Persistent:    persistent,
			ProfileName:   "default",
			Workspace:     "/workspace",
			SavedAt:       "2024-01-01T00:00:00Z",
		}
		if err := saveMetadata(path, in); err != nil {
			t.Fatalf("saveMetadata(persistent=%v): %v", persistent, err)
		}
		out, err := LoadSessionMetadata(path)
		if err != nil {
			t.Fatalf("LoadSessionMetadata(persistent=%v): %v", persistent, err)
		}
		if out.Persistent != persistent {
			t.Errorf("Persistent=%v roundtrip: got %v", persistent, out.Persistent)
		}
	}
}

func TestSaveMetadataEarly_CreatesFileAndDirectory(t *testing.T) {
	dir := t.TempDir()
	sessionsDir := filepath.Join(dir, "sessions")

	err := SaveMetadataEarly(sessionsDir, "early-sess", "claude-early-1", "/workspace", false, "default", true, Provenance{})
	if err != nil {
		t.Fatalf("SaveMetadataEarly: %v", err)
	}

	metaPath := filepath.Join(sessionsDir, "early-sess", "metadata.json")
	out, err := LoadSessionMetadata(metaPath)
	if err != nil {
		t.Fatalf("LoadSessionMetadata after SaveMetadataEarly: %v", err)
	}

	if out.SessionID != "early-sess" {
		t.Errorf("SessionID: got %q, want %q", out.SessionID, "early-sess")
	}
	if out.ContainerName != "claude-early-1" {
		t.Errorf("ContainerName: got %q, want %q", out.ContainerName, "claude-early-1")
	}
	if out.Workspace != "/workspace" {
		t.Errorf("Workspace: got %q, want %q", out.Workspace, "/workspace")
	}
	if out.ProfileName != "default" {
		t.Errorf("ProfileName: got %q, want %q", out.ProfileName, "default")
	}
	if !out.ProfileFromDefault {
		t.Error("ProfileFromDefault: got false, want true")
	}
}

// pullDirManager fakes a successful PullDirectory; other methods are unused.
type pullDirManager struct {
	container.ContainerManager
}

func (pullDirManager) PullDirectory(_, localPath string) error {
	return os.MkdirAll(localPath, 0o755)
}

func TestSaveSessionData_SavesProfileFromDefault(t *testing.T) {
	for _, fromDefault := range []bool{true, false} {
		sessionsDir := t.TempDir()
		err := saveSessionData(pullDirManager{}, "c-1", "s1", false, "work", fromDefault, "/ws", sessionsDir, tool.GetDefault(), func(string) {}, nil)
		if err != nil {
			t.Fatalf("saveSessionData: %v", err)
		}
		out, err := LoadSessionMetadata(filepath.Join(sessionsDir, "s1", "metadata.json"))
		if err != nil {
			t.Fatalf("LoadSessionMetadata: %v", err)
		}
		if out.ProfileName != "work" || out.ProfileFromDefault != fromDefault {
			t.Errorf("metadata profile = %q, from default %v; want %q, %v", out.ProfileName, out.ProfileFromDefault, "work", fromDefault)
		}
	}
}

func TestSaveMetadataEarly_Overwrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s", "metadata.json")
	if err := SaveMetadataEarly(dir, "s", "coi-abcdef12-3", "/w", true, "prof", true, Provenance{}); err != nil {
		t.Fatal(err)
	}
	out, err := LoadSessionMetadata(path)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Persistent {
		t.Error("Persistent: got false, want true")
	}
	if _, err := time.Parse(time.RFC3339, out.SavedAt); err != nil {
		t.Errorf("SavedAt %q is not RFC 3339: %v", out.SavedAt, err)
	}

	if err := SaveMetadataEarly(dir, "s", "coi-abcdef12-3", "/w", false, "", false, Provenance{}); err != nil {
		t.Fatal(err)
	}
	out, err = LoadSessionMetadata(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.Persistent || out.ProfileName != "" || out.ProfileFromDefault {
		t.Errorf("after overwrite: got %+v, want not persistent, no profile", *out)
	}
}

// A session start carries the memory match time across: an existing value
// wins, and a session that never saved in full falls back to the previous
// saved_at - the newest moment its copy can claim - so turns written before
// a later start stay newer than a save that stops early.
func TestSaveMetadataEarly_CarriesMemoryMatchTime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s", "metadata.json")
	if err := SaveMetadataEarly(dir, "s", "coi-abc-1", "/w", true, "", false, Provenance{}); err != nil {
		t.Fatal(err)
	}
	first, err := LoadSessionMetadata(path)
	if err != nil {
		t.Fatal(err)
	}
	if first.MemoryMatchedAt != "" {
		t.Errorf("a first start has no match time: %+v", first)
	}
	if err := SaveMetadataEarly(dir, "s", "coi-abc-1", "/w", true, "", false, Provenance{}); err != nil {
		t.Fatal(err)
	}
	second, err := LoadSessionMetadata(path)
	if err != nil {
		t.Fatal(err)
	}
	if second.MemoryMatchedAt != first.SavedAt {
		t.Errorf("the second start must carry the previous saved_at: got %q, want %q", second.MemoryMatchedAt, first.SavedAt)
	}
	if err := rewriteMemoryMatched(dir, "s", "2025-06-15T15:06:40Z"); err != nil {
		t.Fatal(err)
	}
	if err := SaveMetadataEarly(dir, "s", "coi-abc-1", "/w", true, "", false, Provenance{}); err != nil {
		t.Fatal(err)
	}
	third, err := LoadSessionMetadata(path)
	if err != nil {
		t.Fatal(err)
	}
	if third.MemoryMatchedAt != "2025-06-15T15:06:40Z" {
		t.Errorf("an existing match time must survive: %q", third.MemoryMatchedAt)
	}
}

func TestDisplaySavedAt(t *testing.T) {
	tests := []struct{ in, want string }{
		{in: "2026-03-29T09:00:00.123456789Z", want: "2026-03-29T09:00:00Z"},
		{in: "2026-03-29T09:00:00.5+02:00", want: "2026-03-29T09:00:00+02:00"},
		{in: "2026-03-29T09:00:00Z", want: "2026-03-29T09:00:00Z"},
		{in: "2026-03-29 09:00:00", want: "2026-03-29 09:00:00"},
		{in: "", want: ""},
	}
	for _, tt := range tests {
		if got := DisplaySavedAt(tt.in); got != tt.want {
			t.Errorf("DisplaySavedAt(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestLoadSessionMetadata_WithoutProvenance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metadata.json")
	data := `{"session_id":"s","container_name":"coi-abcdef12-1","persistent":true,"profile_name":"","workspace":"/w","saved_at":"2026-03-29T09:00:00Z"}`
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := LoadSessionMetadata(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.SessionID != "s" || !out.Persistent || out.Provenance != (Provenance{}) {
		t.Errorf("got %+v, want the old fields and no provenance", *out)
	}
}

func TestSaveMetadataEarly_RecordsProvenance(t *testing.T) {
	dir := t.TempDir()
	p := Provenance{CoiVersion: "v0.9.0", Tool: "claude", ImageAlias: "coi-default", ImageFingerprint: "abc123"}
	if err := SaveMetadataEarly(dir, "s", "coi-abcdef12-1", "/w", false, "", false, p); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "s", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"coi_version": "v0.9.0"`, `"tool": "claude"`, `"image_alias": "coi-default"`, `"image_fingerprint": "abc123"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("metadata.json = %s; want %s", data, want)
		}
	}
}

func TestSaveSessionData_KeepsProvenance(t *testing.T) {
	sessionsDir := t.TempDir()
	p := Provenance{CoiVersion: "v0.9.0", Tool: "claude", ImageAlias: "coi-default", ImageFingerprint: "abc123"}
	if err := SaveMetadataEarly(sessionsDir, "s1", "c-1", "/ws", false, "", false, p); err != nil {
		t.Fatal(err)
	}
	if err := saveSessionData(pullDirManager{}, "c-1", "s1", false, "", false, "/ws", sessionsDir, tool.NewClaude(), func(string) {}, nil); err != nil {
		t.Fatalf("saveSessionData: %v", err)
	}
	out, err := LoadSessionMetadata(filepath.Join(sessionsDir, "s1", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if out.Provenance != p {
		t.Errorf("provenance after save = %+v, want %+v", out.Provenance, p)
	}
}

func TestContainerProvenance(t *testing.T) {
	logPath := fakeLimitsIncus(t, "coi-prov0001-1", "config:\n  user.coi.image: coi-default\n  volatile.base_image: abc123\n")
	if _, err := container.NewManager("coi-prov0001-1").AppliedState(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	got := ContainerProvenance(t.Context(), "coi-prov0001-1", "v0.9.0", tool.NewClaude())
	if calls, err := os.ReadFile(logPath); err == nil {
		t.Errorf("incus calls after the applied-state read: %s; want none", calls)
	}
	want := Provenance{CoiVersion: "v0.9.0", Tool: "claude", ImageAlias: "coi-default", ImageFingerprint: "abc123"}
	if got != want {
		t.Errorf("ContainerProvenance = %+v, want %+v", got, want)
	}
}
