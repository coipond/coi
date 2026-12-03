package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/BurntSushi/toml"
)

func TestShellTmux_Defaults(t *testing.T) {
	cfg := GetDefaultConfig()
	if !cfg.Shell.TmuxEnabled() {
		t.Error("tmux must be enabled by default")
	}
	if cfg.Shell.TmuxRightClickMenuEnabled() {
		t.Error("tmux right-click menu must be off by default")
	}
}

func TestShellTmux_TOMLAndProfileInheritance(t *testing.T) {
	var shell ShellConfig
	if _, err := toml.Decode("[tmux]\nenabled = false\nright_click_menu = true\n", &shell); err != nil {
		t.Fatal(err)
	}
	if shell.TmuxEnabled() || !shell.TmuxRightClickMenuEnabled() {
		t.Fatalf("[shell.tmux] not decoded: %+v", shell.Tmux)
	}

	cfg := GetDefaultConfig()
	on := true
	cfg.Profiles["menu"] = ProfileConfig{Shell: &ShellConfig{Tmux: TmuxConfig{RightClickMenu: &on}}}
	cfg.Profiles["child"] = ProfileConfig{Inherits: "menu"}
	if err := cfg.ResolveProfileInheritance(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyProfile("child"); err != nil {
		t.Fatal(err)
	}
	if !cfg.Shell.TmuxRightClickMenuEnabled() {
		t.Error("inherited [shell.tmux] right_click_menu = true was not applied")
	}
	if !cfg.Shell.TmuxEnabled() {
		t.Error("tmux disabled by an unrelated profile setting")
	}
}

// TestShellTmux_ConfigFileMerge loads a config file through Merge, the path a
// user's ~/.coi/config.toml takes.
func TestShellTmux_ConfigFileMerge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("[shell.tmux]\nright_click_menu = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var fileCfg Config
	if _, err := toml.DecodeFile(path, &fileCfg); err != nil {
		t.Fatal(err)
	}
	cfg := GetDefaultConfig()
	cfg.Merge(&fileCfg)
	if !cfg.Shell.TmuxRightClickMenuEnabled() || !cfg.Shell.TmuxEnabled() {
		t.Errorf("merged [shell.tmux] wrong: %+v", cfg.Shell)
	}
}

// TestShellTmux_UseTmuxRemoved: [shell] use_tmux is gone ([shell.tmux]
// enabled replaces it): it no longer decodes into ShellConfig, so the loader
// reports it as an unknown key (TestConfigFile_UnknownKeysRejected covers
// that error).
func TestShellTmux_UseTmuxRemoved(t *testing.T) {
	var shell ShellConfig
	md, err := toml.Decode("use_tmux = false\n", &shell)
	if err != nil {
		t.Fatal(err)
	}
	if len(md.Undecoded()) != 1 || !shell.TmuxEnabled() {
		t.Errorf("use_tmux must not decode into ShellConfig; undecoded=%v enabled=%v", md.Undecoded(), shell.TmuxEnabled())
	}
	off := false
	if (ShellConfig{Tmux: TmuxConfig{Enabled: &off}}).TmuxEnabled() {
		t.Error("[shell.tmux] enabled = false must disable tmux")
	}
}
