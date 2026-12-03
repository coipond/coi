package session

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

// fakeCodexSetupManager extends the package's shared in-memory fake
// (fakeAutoCtxManager, see setup_context_autoctx_test.go) with the two things
// the codex setup path additionally needs: ExecArgs (chmod from seedHostFile,
// mkdir -p from injectCredentials) and CreateFile call tracking, so tests can
// assert that NO synthesized settings writes happen for codex. The files map,
// PushFile, Chown, and ExecCommand handling (cat, and a permissive default for
// homeMkdirCmd and chown -R) are inherited. Note the inherited ExecCommand
// returns ("", nil) for unrecognized command strings — un-overridden interface
// METHODS panic via the embedded nil interface, but unknown command strings do
// not.
type fakeCodexSetupManager struct {
	*fakeAutoCtxManager
	createdFiles []string // paths written via CreateFile (settings injection writes)
}

func newFakeCodexSetupManager() *fakeCodexSetupManager {
	return &fakeCodexSetupManager{fakeAutoCtxManager: newFakeAutoCtxManager()}
}

func (f *fakeCodexSetupManager) ExecArgs(args []string, _ container.ExecCommandOptions) error {
	// chmod from seedHostFile, mkdir -p from injectCredentials
	return nil
}

func (f *fakeCodexSetupManager) CreateFile(path, content string) error {
	f.createdFiles = append(f.createdFiles, path)
	return f.fakeAutoCtxManager.CreateFile(path, content)
}

func (f *fakeCodexSetupManager) CreateFileWithOwner(path, content string, _, _ int, _ string) error {
	return f.CreateFile(path, content)
}

func toolWithConfigDirFiles(t *testing.T, name string) tool.ToolWithConfigDirFiles {
	t.Helper()
	c, err := tool.Get(name)
	if err != nil {
		t.Fatalf("Get(%s): %v", name, err)
	}
	tcf, ok := c.(tool.ToolWithConfigDirFiles)
	if !ok {
		t.Fatalf("%s must implement ToolWithConfigDirFiles", name)
	}
	return tcf
}

// TestSetupCLIConfig_Codex_SeedsFilesVerbatim verifies the codex seeding
// contract: auth.json, config.toml, and AGENTS.md are copied from the host
// byte-identical — in particular config.toml is TOML and must NEVER go through
// the JSON settings merge (codex has no sandbox_settings_file precisely so the
// JSON-only merge machinery cannot touch it).
func TestSetupCLIConfig_Codex_SeedsFilesVerbatim(t *testing.T) {
	hostDir := t.TempDir()
	const tomlContent = "# user config\nmodel = \"gpt-5-codex\"\n[sandbox_workspace_write]\nnetwork_access = true\n"
	const authContent = `{"tokens": {"access_token": "secret"}}`
	const agentsContent = "# My global codex instructions\n"
	for name, content := range map[string]string{
		"config.toml": tomlContent,
		"auth.json":   authContent,
		"AGENTS.md":   agentsContent,
	} {
		if err := os.WriteFile(filepath.Join(hostDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mgr := newFakeCodexSetupManager()
	copied, err := setupCLIConfig(mgr, hostDir, "/home/code", toolWithConfigDirFiles(t, "codex"), func(string) {})
	if err != nil {
		t.Fatalf("setupCLIConfig failed: %v", err)
	}
	// The copied files are returned for the grants report (auth.json is the
	// login token, so it must be among them).
	gotCopied := map[string]string{}
	for _, c := range copied {
		gotCopied[c.ContainerPath] = c.HostPath
	}
	for _, name := range []string{"config.toml", "auth.json", "AGENTS.md"} {
		if gotCopied["/home/code/.codex/"+name] != filepath.Join(hostDir, name) {
			t.Errorf("copied = %+v, missing %s", copied, name)
		}
	}

	for name, want := range map[string]string{
		"config.toml": tomlContent,
		"auth.json":   authContent,
		"AGENTS.md":   agentsContent,
	} {
		got, ok := mgr.files["/home/code/.codex/"+name]
		if !ok {
			t.Errorf("%s was not seeded into /home/code/.codex/", name)
			continue
		}
		if got != want {
			t.Errorf("%s was modified during seeding:\n got: %q\nwant: %q", name, got, want)
		}
	}

	// No settings injection may happen: codex has no JSON settings file, so no
	// CreateFile writes (which is how merged settings land) are expected at all.
	if len(mgr.createdFiles) != 0 {
		t.Errorf("setupCLIConfig wrote synthesized files %v; codex must seed host files verbatim only", mgr.createdFiles)
	}
	// And nothing may appear outside ~/.codex (e.g. a sibling state file like
	// ~/.claude.json — codex has none).
	for path := range mgr.files {
		if !strings.HasPrefix(path, "/home/code/.codex/") {
			t.Errorf("unexpected file created outside ~/.codex: %s", path)
		}
	}
}

// TestSetupCLIConfig_Codex_MissingHostFilesSkipped covers the keyring case: the
// host stores codex credentials in the OS keyring, so ~/.codex exists but has
// no auth.json. Seeding must skip missing files without failing the session.
func TestSetupCLIConfig_Codex_MissingHostFilesSkipped(t *testing.T) {
	hostDir := t.TempDir() // empty ~/.codex — no auth.json, config.toml, or AGENTS.md

	mgr := newFakeCodexSetupManager()
	var logs []string
	logger := func(msg string) { logs = append(logs, msg) }

	if _, err := setupCLIConfig(mgr, hostDir, "/home/code", toolWithConfigDirFiles(t, "codex"), logger); err != nil {
		t.Fatalf("setupCLIConfig must tolerate missing host files, got: %v", err)
	}
	if len(mgr.files) != 0 {
		t.Errorf("no host files existed, but container files were created: %v", mgr.files)
	}
	skips := 0
	for _, msg := range logs {
		if strings.Contains(msg, "Skipping") {
			skips++
		}
	}
	if skips != 3 {
		t.Errorf("expected 3 skip logs (auth.json, config.toml, AGENTS.md), got %d in %q", skips, logs)
	}
}

// TestInjectCredentials_Codex_RefreshesWithoutSettingsWrite verifies the resume
// path: host credential files are re-pushed (fresh auth) and, because codex has
// no sandbox settings and no state file, no merged-settings writes occur.
func TestInjectCredentials_Codex_RefreshesWithoutSettingsWrite(t *testing.T) {
	hostDir := t.TempDir()
	const refreshedAuth = `{"tokens": {"access_token": "rotated"}}`
	if err := os.WriteFile(filepath.Join(hostDir, "auth.json"), []byte(refreshedAuth), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr := newFakeCodexSetupManager()
	// Simulate in-container state from the previous session.
	mgr.files["/home/code/.codex/auth.json"] = `{"tokens": {"access_token": "stale"}}`

	copied, err := injectCredentials(mgr, hostDir, "/home/code", toolWithConfigDirFiles(t, "codex"), func(string) {})
	if err != nil {
		t.Fatalf("injectCredentials failed: %v", err)
	}
	wantCopied := []CredentialEntry{{HostPath: filepath.Join(hostDir, "auth.json"), ContainerPath: "/home/code/.codex/auth.json"}}
	if !reflect.DeepEqual(copied, wantCopied) {
		t.Errorf("injectCredentials copied = %+v, want %+v", copied, wantCopied)
	}

	if got := mgr.files["/home/code/.codex/auth.json"]; got != refreshedAuth {
		t.Errorf("auth.json not refreshed on resume: %q", got)
	}
	if len(mgr.createdFiles) != 0 {
		t.Errorf("injectCredentials wrote synthesized files %v; codex resume must only re-push host files", mgr.createdFiles)
	}
}

// TestInjectCredentials_Codex_NoMkdir verifies that a tool whose files all sit
// in the config dir itself runs no extra command on resume.
func TestInjectCredentials_Codex_NoMkdir(t *testing.T) {
	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "auth.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr := newFakeDirsManager("/home/code/.codex")
	if _, err := injectCredentials(mgr, hostDir, "/home/code", toolWithConfigDirFiles(t, "codex"), func(string) {}); err != nil {
		t.Fatalf("injectCredentials failed: %v", err)
	}
	if len(mgr.execArgs) != 0 {
		t.Errorf("ExecArgs calls = %v, want none", mgr.execArgs)
	}
	if _, ok := mgr.files["/home/code/.codex/auth.json"]; !ok {
		t.Error("auth.json not refreshed on resume")
	}
}
