package alias

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
)

func TestLoadProjectAlias(t *testing.T) {
	t.Run("valid config with alias", func(t *testing.T) {
		dir := t.TempDir()
		coiDir := filepath.Join(dir, ".coi")
		if err := os.MkdirAll(coiDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(coiDir, "config.toml"), []byte("[container]\nalias = \"myproject\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		got := loadProjectAlias(dir)
		if got != "myproject" {
			t.Errorf("loadProjectAlias() = %q, want %q", got, "myproject")
		}
	})

	t.Run("no config file", func(t *testing.T) {
		dir := t.TempDir()
		got := loadProjectAlias(dir)
		if got != "" {
			t.Errorf("loadProjectAlias() = %q, want empty", got)
		}
	})

	t.Run("config without alias", func(t *testing.T) {
		dir := t.TempDir()
		coiDir := filepath.Join(dir, ".coi")
		if err := os.MkdirAll(coiDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(coiDir, "config.toml"), []byte("[container]\nimage = \"ubuntu\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		got := loadProjectAlias(dir)
		if got != "" {
			t.Errorf("loadProjectAlias() = %q, want empty", got)
		}
	})

	t.Run("empty alias", func(t *testing.T) {
		dir := t.TempDir()
		coiDir := filepath.Join(dir, ".coi")
		if err := os.MkdirAll(coiDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(coiDir, "config.toml"), []byte("[container]\nalias = \"\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		got := loadProjectAlias(dir)
		if got != "" {
			t.Errorf("loadProjectAlias() = %q, want empty", got)
		}
	})

	t.Run("malformed toml", func(t *testing.T) {
		dir := t.TempDir()
		coiDir := filepath.Join(dir, ".coi")
		if err := os.MkdirAll(coiDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(coiDir, "config.toml"), []byte("not valid toml [[["), 0o644); err != nil {
			t.Fatal(err)
		}

		got := loadProjectAlias(dir)
		if got != "" {
			t.Errorf("loadProjectAlias() = %q, want empty", got)
		}
	})
}

// withTempHome sets HOME to a temp directory so Load() uses an isolated
// aliases.json. Returns a cleanup function to restore the original HOME.
func withTempHome(t *testing.T) string {
	t.Helper()
	tmpHome := t.TempDir()
	origHome := os.Getenv("HOME")
	t.Setenv("HOME", tmpHome)
	t.Cleanup(func() { os.Setenv("HOME", origHome) })
	return tmpHome
}

func TestResolveAliasForLaunch_CWDFallback(t *testing.T) {
	tmpHome := withTempHome(t)

	// Create a workspace directory with .coi/config.toml
	workspace := t.TempDir()
	coiDir := filepath.Join(workspace, ".coi")
	if err := os.MkdirAll(coiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(coiDir, "config.toml"), []byte("[container]\nalias = \"testfallback\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Change CWD to the workspace to trigger the fallback
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workspace); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(origDir) })

	// Call the production function — alias is not in registry, so
	// CWD fallback should kick in and auto-register it.
	resolved, err := ResolveAliasForLaunch("testfallback")
	if err != nil {
		t.Fatalf("ResolveAliasForLaunch() returned error: %v", err)
	}

	absWorkspace, _ := filepath.Abs(workspace)
	if resolved.Workspace != absWorkspace {
		t.Errorf("Workspace = %q, want %q", resolved.Workspace, absWorkspace)
	}

	// Verify the alias was persisted to the registry
	regPath := filepath.Join(tmpHome, ".coi", "aliases.json")
	reg, err := LoadFrom(regPath)
	if err != nil {
		t.Fatalf("LoadFrom failed: %v", err)
	}
	entry := reg.Lookup("testfallback")
	if entry == nil {
		t.Fatal("alias not found in registry after CWD fallback auto-registration")
	}
	if entry.Workspace != absWorkspace {
		t.Errorf("persisted Workspace = %q, want %q", entry.Workspace, absWorkspace)
	}
}

func TestResolveAliasForLaunch_CWDFallback_NoMatch(t *testing.T) {
	withTempHome(t)

	// Create a workspace directory with a different alias
	workspace := t.TempDir()
	coiDir := filepath.Join(workspace, ".coi")
	if err := os.MkdirAll(coiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(coiDir, "config.toml"), []byte("[container]\nalias = \"differentalias\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Change CWD to the workspace
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workspace); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(origDir) })

	// Querying a non-matching alias should fail — CWD has "differentalias"
	// but we ask for "nonexistent".
	_, err = ResolveAliasForLaunch("nonexistent")
	if err == nil {
		t.Fatal("expected error for non-matching alias, got nil")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("expected 'not found' in error, got: %v", err)
	}
}

func TestResolveAliasForLaunch_CWDFallback_SlotSuffix(t *testing.T) {
	withTempHome(t)

	workspace := t.TempDir()
	coiDir := filepath.Join(workspace, ".coi")
	if err := os.MkdirAll(coiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(coiDir, "config.toml"), []byte("[container]\nalias = \"slottest\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	origDir, _ := os.Getwd()
	os.Chdir(workspace)
	t.Cleanup(func() { os.Chdir(origDir) })

	// Alias with slot suffix should resolve via CWD fallback
	resolved, err := ResolveAliasForLaunch("slottest-3")
	if err != nil {
		t.Fatalf("ResolveAliasForLaunch(\"slottest-3\") returned error: %v", err)
	}
	if resolved.Slot != 3 {
		t.Errorf("Slot = %d, want 3", resolved.Slot)
	}
}

func TestResolveAliasForLaunch_WholeNameWinsOverSlotSuffix(t *testing.T) {
	tmpHome := withTempHome(t)
	t.Chdir(t.TempDir()) // CWD without .coi/config.toml: no fallback

	reg, err := LoadFrom(filepath.Join(tmpHome, ".coi", "aliases.json"))
	if err != nil {
		t.Fatal(err)
	}
	for a, ws := range map[string]string{"app-2": "/ws/a", "app": "/ws/b", "site-2025": "/ws/s", "web": "/ws/w"} {
		if err := reg.Register(a, ws, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		arg       string
		workspace string
		slot      int
	}{
		{"app-2", "/ws/a", 0},   // whole name is an alias: no split
		{"app-2-3", "/ws/a", 3}, // no alias "app-2-3": split to alias app-2, slot 3
		{"site-2025", "/ws/s", 0},
		{"app-3", "/ws/b", 3}, // no alias "app-3": split to alias app, slot 3
		{"web-2", "/ws/w", 2}, // plain alias-N keeps working
	}
	for _, tt := range tests {
		t.Run(tt.arg, func(t *testing.T) {
			got, err := ResolveAliasForLaunch(tt.arg)
			if err != nil {
				t.Fatalf("ResolveAliasForLaunch(%q) error: %v", tt.arg, err)
			}
			if got.Workspace != tt.workspace || got.Slot != tt.slot {
				t.Errorf("ResolveAliasForLaunch(%q) = {%s, slot %d}, want {%s, slot %d}",
					tt.arg, got.Workspace, got.Slot, tt.workspace, tt.slot)
			}
		})
	}
}

func TestResolveAliasForLaunch_CWDFallback_WholeNameWithDigits(t *testing.T) {
	withTempHome(t)
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, ".coi", "config.toml"), []byte("[container]\nalias = \"app-2\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(workspace)

	got, err := ResolveAliasForLaunch("app-2")
	if err != nil {
		t.Fatalf("ResolveAliasForLaunch(\"app-2\") error: %v", err)
	}
	abs, _ := filepath.Abs(workspace)
	if got.Workspace != abs || got.Slot != 0 {
		t.Errorf("got {%s, slot %d}, want {%s, slot 0}", got.Workspace, got.Slot, abs)
	}
}

// fakeIncus puts an `incus` on PATH that answers `list` with listJSON.
func fakeIncus(t *testing.T, listJSON string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "list.json"), []byte(listJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ncat " + filepath.Join(dir, "list.json") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestResolveAliasForRunning_WholeNameWinsOverSlotSuffix(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	withTempHome(t)
	fakeIncus(t, `[
 {"name":"coi-aaaaaaaa-1","status":"Running","config":{"user.coi.alias":"app-2"}},
 {"name":"coi-bbbbbbbb-1","status":"Running","config":{"user.coi.alias":"app"}},
 {"name":"coi-bbbbbbbb-2","status":"Running","config":{"user.coi.alias":"app"}},
 {"name":"coi-cccccccc-1","status":"Running","config":{"user.coi.alias":"site-2025"}}
]`)
	tests := map[string]string{
		"app-2":     "coi-aaaaaaaa-1",
		"site-2025": "coi-cccccccc-1",
		"app-1":     "coi-bbbbbbbb-1", // no alias "app-1": split still works
	}
	for arg, want := range tests {
		t.Run(arg, func(t *testing.T) {
			got, err := ResolveAliasForRunning(arg)
			if err != nil {
				t.Fatalf("ResolveAliasForRunning(%q) error: %v", arg, err)
			}
			if got != want {
				t.Errorf("ResolveAliasForRunning(%q) = %q, want %q", arg, got, want)
			}
		})
	}
}

func TestResolveAliasForRunning_RegisteredStoppedAliasNotSplit(t *testing.T) {
	tmpHome := withTempHome(t)
	reg, err := LoadFrom(filepath.Join(tmpHome, ".coi", "aliases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("app-2", "/ws/a", ""); err != nil {
		t.Fatal(err)
	}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}
	fakeIncus(t, `[
 {"name":"coi-aaaaaaaa-1","status":"Stopped","config":{"user.coi.alias":"app-2"}},
 {"name":"coi-bbbbbbbb-2","status":"Running","config":{"user.coi.alias":"app"}}
]`)

	got, err := ResolveAliasForRunning("app-2")
	if err == nil {
		t.Fatalf("ResolveAliasForRunning(\"app-2\") = %q, want error", got)
	}
	if !strings.Contains(err.Error(), `"app-2" not found`) {
		t.Errorf("error = %q, want it to name alias \"app-2\"", err)
	}
}

func TestResolveAliasForRunning_SlotZeroNotSplit(t *testing.T) {
	withTempHome(t)
	fakeIncus(t, `[
 {"name":"coi-bbbbbbbb-1","status":"Running","config":{"user.coi.alias":"app"}}
]`)

	got, err := ResolveAliasForRunning("app-0")
	if err == nil {
		t.Fatalf("ResolveAliasForRunning(\"app-0\") = %q, want error", got)
	}
}

func TestResolveAliasForRunning_UnreadableRegistryNotSplit(t *testing.T) {
	tmpHome := withTempHome(t)
	if err := os.MkdirAll(filepath.Join(tmpHome, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpHome, ".coi", "aliases.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeIncus(t, `[
 {"name":"coi-bbbbbbbb-2","status":"Running","config":{"user.coi.alias":"app"}}
]`)

	got, err := ResolveAliasForRunning("app-2")
	if err == nil {
		t.Fatalf("ResolveAliasForRunning(\"app-2\") = %q, want error", got)
	}
}

func TestResolveAliasForLaunch_SlotZeroNotSplit(t *testing.T) {
	tmpHome := withTempHome(t)
	t.Chdir(t.TempDir()) // CWD without .coi/config.toml: no fallback

	reg, err := LoadFrom(filepath.Join(tmpHome, ".coi", "aliases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("app", "/ws/b", ""); err != nil {
		t.Fatal(err)
	}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}

	if got, err := ResolveAliasForLaunch("app-0"); err == nil {
		t.Errorf("ResolveAliasForLaunch(\"app-0\") = {%s, slot %d}, want error", got.Workspace, got.Slot)
	}

	got, err := ResolveAliasForLaunch("app-1")
	if err != nil {
		t.Fatalf("ResolveAliasForLaunch(\"app-1\") error: %v", err)
	}
	if got.Workspace != "/ws/b" || got.Slot != 1 {
		t.Errorf("ResolveAliasForLaunch(\"app-1\") = {%s, slot %d}, want {/ws/b, slot 1}", got.Workspace, got.Slot)
	}
}

func TestResolveAliasForRunning_PrefixedAlias(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	tmpHome := withTempHome(t)
	reg, err := LoadFrom(filepath.Join(tmpHome, ".coi", "aliases.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"coi-web", "coi-aaaaaaaa-1", "coi-cccccccc-1"} {
		if err := reg.Register(a, "/ws/"+a, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}
	fakeIncus(t, `[
 {"name":"coi-aaaaaaaa-1","status":"Running","config":{"user.coi.alias":"other"}},
 {"name":"coi-bbbbbbbb-1","status":"Running","config":{"user.coi.alias":"coi-web"}},
 {"name":"coi-bbbbbbbb-2","status":"Running","config":{"user.coi.alias":"coi-web"}},
 {"name":"coi-cccccccc-1","status":"Stopped","config":{"user.coi.alias":"other"}},
 {"name":"coi-dddddddd-1","status":"Running","config":{"user.coi.alias":"coi-aaaaaaaa-1"}},
 {"name":"coi-eeeeeeee-1","status":"Running","config":{"user.coi.alias":"coi-cccccccc-1"}}
]`)

	tests := map[string]string{
		"coi-web-2":      "coi-bbbbbbbb-2", // registered alias with a slot suffix
		"coi-aaaaaaaa-1": "coi-aaaaaaaa-1", // the container wins over its alias
		"coi-cccccccc-1": "coi-cccccccc-1", // also when it is stopped
		"coi-bbbbbbbb-1": "coi-bbbbbbbb-1", // no alias of that name
	}
	for arg, want := range tests {
		t.Run(arg, func(t *testing.T) {
			got, err := ResolveAliasForRunning(arg)
			if err != nil {
				t.Fatalf("ResolveAliasForRunning(%q) error: %v", arg, err)
			}
			if got != want {
				t.Errorf("ResolveAliasForRunning(%q) = %q, want %q", arg, got, want)
			}
		})
	}

	if got, err := ResolveAliasForRunning("coi-web"); err == nil || !strings.Contains(err.Error(), "matches 2 running containers") {
		t.Errorf("ResolveAliasForRunning(\"coi-web\") = %q, %v; want the disambiguation error", got, err)
	}
}

func TestResolveAliasForRunning_PrefixedAliasSingleContainer(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	tmpHome := withTempHome(t)
	reg, err := LoadFrom(filepath.Join(tmpHome, ".coi", "aliases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("coi-web", "/ws/web", ""); err != nil {
		t.Fatal(err)
	}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}
	fakeIncus(t, `[
 {"name":"coi-bbbbbbbb-1","status":"Running","config":{"user.coi.alias":"coi-web"}}
]`)

	got, err := ResolveAliasForRunning("coi-web")
	if err != nil {
		t.Fatalf("ResolveAliasForRunning(\"coi-web\") error: %v", err)
	}
	if got != "coi-bbbbbbbb-1" {
		t.Errorf("ResolveAliasForRunning(\"coi-web\") = %q, want %q", got, "coi-bbbbbbbb-1")
	}
}

func TestResolveAliasForRunning_UnknownPrefixedNamePassesThrough(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	withTempHome(t)
	t.Setenv("PATH", t.TempDir()) // no incus: a call would fail

	got, err := ResolveAliasForRunning("coi-x")
	if err != nil {
		t.Fatalf("ResolveAliasForRunning(\"coi-x\") error: %v", err)
	}
	if got != "coi-x" {
		t.Errorf("ResolveAliasForRunning(\"coi-x\") = %q, want %q", got, "coi-x")
	}
}

func TestResolveAliasForRunning_PrefixedNameUnreadableRegistryPassesThrough(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	tmpHome := withTempHome(t)
	if err := os.MkdirAll(filepath.Join(tmpHome, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpHome, ".coi", "aliases.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir()) // no incus: a call would fail

	if !IsContainerName("coi-web") {
		t.Error("IsContainerName(\"coi-web\") = false, want true")
	}
	got, err := ResolveAliasForRunning("coi-web")
	if err != nil {
		t.Fatalf("ResolveAliasForRunning(\"coi-web\") error: %v", err)
	}
	if got != "coi-web" {
		t.Errorf("ResolveAliasForRunning(\"coi-web\") = %q, want %q", got, "coi-web")
	}
}

func TestIsContainerName_RegisteredPrefixedAlias(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	tmpHome := withTempHome(t)
	reg, err := LoadFrom(filepath.Join(tmpHome, ".coi", "aliases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("coi-web", "/ws/web", ""); err != nil {
		t.Fatal(err)
	}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}

	tests := map[string]bool{"coi-web": false, "coi-web-3": false, "coi-x": true, "coi-aaaaaaaa-1": true}
	for name, want := range tests {
		if got := IsContainerName(name); got != want {
			t.Errorf("IsContainerName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestResolveAliasForFrozen(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	tmpHome := withTempHome(t)
	reg, err := LoadFrom(filepath.Join(tmpHome, ".coi", "aliases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("coi-web", "/ws/web", ""); err != nil {
		t.Fatal(err)
	}
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}
	fakeIncus(t, `[
 {"name":"coi-aaaaaaaa-1","status":"Frozen","config":{"user.coi.alias":"app"}},
 {"name":"coi-aaaaaaaa-2","status":"Running","config":{"user.coi.alias":"app"}},
 {"name":"coi-bbbbbbbb-1","status":"Running","config":{"user.coi.alias":"site"}},
 {"name":"coi-cccccccc-1","status":"Frozen","config":{"user.coi.alias":"coi-web"}},
 {"name":"coi-dddddddd-1","status":"Frozen","config":{"user.coi.alias":"db"}},
 {"name":"coi-dddddddd-2","status":"Frozen","config":{"user.coi.alias":"db"}},
 {"name":"coi-eeeeeeee-1","status":"Stopped","config":{"user.coi.alias":"old"}},
 {"name":"coi-ffffffff-1","status":"Running","config":{"user.coi.alias":"two"}},
 {"name":"coi-ffffffff-2","status":"Running","config":{"user.coi.alias":"two"}}
]`)

	tests := map[string]string{
		"app":            "coi-aaaaaaaa-1", // the frozen one wins over a running one
		"app-2":          "coi-aaaaaaaa-2", // a slot reaches a running one
		"site":           "coi-bbbbbbbb-1", // no frozen one: the running one
		"coi-web":        "coi-cccccccc-1", // prefixed alias
		"db-2":           "coi-dddddddd-2",
		"coi-eeeeeeee-1": "coi-eeeeeeee-1", // a container name passes through
	}
	for arg, want := range tests {
		t.Run(arg, func(t *testing.T) {
			got, err := ResolveAliasForFrozen(arg)
			if err != nil {
				t.Fatalf("ResolveAliasForFrozen(%q) error: %v", arg, err)
			}
			if got != want {
				t.Errorf("ResolveAliasForFrozen(%q) = %q, want %q", arg, got, want)
			}
		})
	}

	errs := map[string]string{
		"db":  "matches 2 frozen containers",
		"old": "no frozen container matches",
		"two": "matches 2 running containers", // names the fallback's status
	}
	for arg, want := range errs {
		if got, err := ResolveAliasForFrozen(arg); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ResolveAliasForFrozen(%q) = %q, %v; want error containing %q", arg, got, err, want)
		}
	}

	// Running-container commands keep resolving to running containers only
	if got, err := ResolveAliasForRunning("app"); err != nil || got != "coi-aaaaaaaa-2" {
		t.Errorf("ResolveAliasForRunning(\"app\") = %q, %v; want %q", got, err, "coi-aaaaaaaa-2")
	}
	if got, err := ResolveAliasForRunning("coi-web"); err == nil {
		t.Errorf("ResolveAliasForRunning(\"coi-web\") = %q, want error for a frozen container", got)
	}
}

// A foreign project .coi must not lend its alias: the CWD fallback skips it
// and nothing is auto-registered.
func TestResolveAliasForLaunch_CWDFallback_ForeignProjectDirSkipped(t *testing.T) {
	tmpHome := withTempHome(t)
	workspace := t.TempDir()
	coiDir := filepath.Join(workspace, ".coi")
	if err := os.MkdirAll(coiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(coiDir, "config.toml"), []byte("[container]\nalias = \"foreignalias\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(workspace)
	old := foreignProjectDir
	var checked string
	foreignProjectDir = func(dir string) bool {
		checked = dir
		return true
	}
	t.Cleanup(func() { foreignProjectDir = old })

	if _, err := ResolveAliasForLaunch("foreignalias"); err == nil {
		t.Error("alias resolved from another user's .coi, want not found")
	}
	if checked != filepath.Join(workspace, ".coi") {
		t.Errorf("owner check ran on %q, want %q", checked, filepath.Join(workspace, ".coi"))
	}
	reg, err := LoadFrom(filepath.Join(tmpHome, ".coi", "aliases.json"))
	if err != nil {
		t.Fatalf("LoadFrom failed: %v", err)
	}
	if entry := reg.Lookup("foreignalias"); entry != nil {
		t.Errorf("foreign alias auto-registered: %+v", entry)
	}
}

// A container that is frozen only for a moment resolves as running.
func TestResolveAliasForRunning_ShortFreeze(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	withTempHome(t)
	const name = "coi-aaaaaaaa-1"
	container.LockFreeze(t.Context(), name)() // leaves the lock file
	dir := t.TempDir()
	script := `#!/bin/sh
case "$*" in
  *--format=json) echo '[{"name":"` + name + `","status":"Frozen","config":{"user.coi.alias":"app"}}]' ;;
  *) echo ` + name + `,RUNNING ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if got, err := ResolveAliasForRunning("app"); err != nil || got != name {
		t.Errorf("got %q, %v, want %q", got, err, name)
	}
}

// The lock of a frozen container without the alias does not hold the lookup up.
func TestResolveAliasForRunning_IgnoresLocksOfOthers(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	withTempHome(t)
	fakeIncus(t, `[
 {"name":"coi-aaaaaaaa-1","status":"Running","config":{"user.coi.alias":"app"}},
 {"name":"coi-bbbbbbbb-1","status":"Frozen","config":{"user.coi.alias":"other"}},
 {"name":"coi-bbbbbbbb-2","status":"Frozen","config":{}}
]`)
	for _, name := range []string{"coi-bbbbbbbb-1", "coi-bbbbbbbb-2"} {
		release := time.AfterFunc(2*time.Second, container.LockFreeze(t.Context(), name))
		for _, arg := range []string{"app", "app-1"} {
			if got, err := ResolveAliasForRunning(arg); err != nil || got != "coi-aaaaaaaa-1" {
				t.Errorf("%s: got %q, %v", arg, got, err)
			}
		}
		if !release.Stop() {
			t.Errorf("the lookup waited for the lock of %s", name)
		}
	}
}
