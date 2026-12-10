package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

func TestBuildTmuxOptionCmds(t *testing.T) {
	on, off := true, false
	if cmds := buildTmuxOptionCmds(config.ShellConfig{Tmux: config.TmuxConfig{RightClickMenu: &on}}); cmds != nil {
		t.Errorf("right_click_menu = true: want no commands, got %q", cmds)
	}
	want := []string{"tmux unbind-key -q -n MouseDown3Pane", "tmux unbind-key -q -n M-MouseDown3Pane"}
	for name, s := range map[string]config.ShellConfig{
		"unset (default)":          {},
		"right_click_menu = false": {Tmux: config.TmuxConfig{RightClickMenu: &off}},
	} {
		if got := buildTmuxOptionCmds(s); strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

// TestBuildTmuxPrepScript_OptionCmds runs the prep script against a fake tmux:
// the unbind runs for a new and for an existing session, and a failing option
// command does not fail the launch.
func TestBuildTmuxPrepScript_OptionCmds(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	fake := "#!/bin/sh\necho \"$*\" >> " + log + "\n" +
		"case \"$1\" in has-session) [ -n \"$FAKE_EXISTS\" ] ;; unbind-key) [ -z \"$FAKE_UNBIND_FAILS\" ] ;; esac\n"
	if err := os.WriteFile(filepath.Join(dir, "tmux"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	script := buildTmuxPrepScript("coi-x", buildTmuxOptionCmds(config.ShellConfig{}))
	input := buildTmuxPrepInput(buildTmuxNewSessionCmd("coi-x", "/w", "claude", nil), nil, "")

	for _, extra := range [][]string{nil, {"FAKE_EXISTS=1"}, {"FAKE_UNBIND_FAILS=1"}} {
		_ = os.Remove(log)
		cmd := exec.Command("bash", "-c", script)
		cmd.Env = append([]string{"PATH=" + dir + ":" + os.Getenv("PATH")}, extra...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.Output()
		calls, _ := os.ReadFile(log)
		if err != nil || !strings.Contains(string(out), "coi:tmux-") {
			t.Errorf("%v: launch failed; out=%q err=%v", extra, out, err)
		}
		for _, k := range []string{"unbind-key -q -n MouseDown3Pane", "unbind-key -q -n M-MouseDown3Pane"} {
			if !strings.Contains(string(calls), k) {
				t.Errorf("%v: missing %q in calls %q", extra, k, calls)
			}
		}
	}
}
