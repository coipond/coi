package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
)

// Against a real tmux: the prep script gives the session's first pane and a
// later window the exact env values, for a new and for an existing session,
// and no process has a value in its command line while the session runs.
func TestTmuxPrep_EnvNotInCmdline(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}
	dir := t.TempDir()
	tmuxEnv := append(os.Environ(), "TMUX_TMPDIR="+dir, "TMUX=")
	tmux := func(args ...string) error {
		c := exec.Command("tmux", args...)
		c.Env = tmuxEnv
		return c.Run()
	}
	t.Cleanup(func() { _ = tmux("kill-server") })

	name := session.TmuxSessionName("c1")
	prep := func(env map[string]string, cliCmd, wantMarker string) {
		t.Helper()
		c := exec.Command("bash", "-c", buildTmuxPrepScript(name, nil))
		c.Env = tmuxEnv
		c.Stdin = strings.NewReader(buildTmuxPrepInput(buildTmuxNewSessionCmd(name, dir, cliCmd, env), buildTmuxSetEnvironmentCmds(name, env), ""))
		out, err := c.CombinedOutput()
		if err != nil || !strings.Contains(string(out), wantMarker) || strings.Contains(string(out), tmuxPrepEnvFailed) {
			t.Fatalf("prep: want %s; out=%q err=%v", wantMarker, out, err)
		}
	}
	// waitForEnv reads the NUL-separated env a pane wrote to path.
	waitForEnv := func(path string) map[string]string {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			if data, err := os.ReadFile(path); err == nil && bytes.HasSuffix(data, []byte{0}) {
				env := map[string]string{}
				for _, kv := range strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00") {
					k, v, _ := strings.Cut(kv, "=")
					env[k] = v
				}
				return env
			}
			if time.Now().After(deadline) {
				t.Fatalf("no env written to %s", path)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	checkEnv := func(where string, got, want map[string]string) {
		t.Helper()
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s = %q, want %q", where, k, got[k], v)
			}
		}
	}
	checkCmdlines := func(secrets ...string) {
		t.Helper()
		paths, _ := filepath.Glob("/proc/[0-9]*/cmdline")
		for _, p := range paths {
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			for _, s := range secrets {
				if bytes.Contains(data, []byte(s)) {
					t.Errorf("%s holds an env value: %q", p, data)
				}
			}
		}
	}

	env := map[string]string{
		"COI_TEST_TOKEN":   "coi-test-secret-first-7f3a",
		"COI_TEST_AWKWARD": "it's \"q\" $HOME ~ #{session_name} %if \\ ;\nline\t\x01é\xff",
	}
	prep(env, "env -0 >"+filepath.Join(dir, "pane"), tmuxPrepCreated)
	checkEnv("first pane", waitForEnv(filepath.Join(dir, "pane")), env)
	checkCmdlines(env["COI_TEST_TOKEN"])

	env["COI_TEST_TOKEN"] = "coi-test-secret-second-9b2c"
	prep(env, "true", tmuxPrepExisting)
	if err := tmux("new-window", "-t", session.TmuxSessionTarget("c1"), "env -0 >"+filepath.Join(dir, "window")); err != nil {
		t.Fatalf("new-window: %v", err)
	}
	checkEnv("later window", waitForEnv(filepath.Join(dir, "window")), env)
	checkCmdlines("coi-test-secret-first-7f3a", env["COI_TEST_TOKEN"])
}

// Against a real tmux: the prep script keeps the attach env file only when it
// creates the session and an attach env was sent; sourcing the file gives the
// exact values.
func TestTmuxPrep_AttachEnvFile(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}
	dir := t.TempDir()
	tmpDir := t.TempDir()
	tmuxEnv := append(os.Environ(), "TMUX_TMPDIR="+dir, "TMUX=", "TMPDIR="+tmpDir)
	t.Cleanup(func() {
		c := exec.Command("tmux", "kill-server")
		c.Env = tmuxEnv
		_ = c.Run()
	})
	const secret = "att'ach\n$s3cret"
	env := map[string]string{"COI_ATTACH_SECRET": secret}
	attachEnv, err := container.EnvScript(env)
	if err != nil {
		t.Fatal(err)
	}
	name := session.TmuxSessionName("c1")
	prep := func(attachEnv string) string {
		t.Helper()
		c := exec.Command("bash", "-c", buildTmuxPrepScript(name, nil))
		c.Env = tmuxEnv
		c.Stdin = strings.NewReader(buildTmuxPrepInput(buildTmuxNewSessionCmd(name, dir, "sleep 60", env), buildTmuxSetEnvironmentCmds(name, env), attachEnv))
		out, err := c.CombinedOutput()
		if err != nil || strings.Contains(string(out), tmuxPrepEnvFailed) {
			t.Fatalf("prep: out=%q err=%v", out, err)
		}
		return string(out)
	}
	leftovers := func() []string {
		names, _ := filepath.Glob(filepath.Join(tmpDir, "*"))
		return names
	}

	out := prep(attachEnv)
	path := tmuxPrepAttachEnvFile(out)
	if !strings.Contains(out, tmuxPrepCreated) || path == "" {
		t.Fatalf("new session: want %s and an attach env file; out=%q", tmuxPrepCreated, out)
	}
	if got := leftovers(); len(got) != 1 || got[0] != path {
		t.Errorf("temp files = %q, want only the attach env file %s", got, path)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("attach env file: %v, mode %v; want 0600", err, info)
	}
	got, err := exec.Command("sh", "-c", `. "$1" && printf %s "$COI_ATTACH_SECRET"`, "sh", path).Output()
	if err != nil || string(got) != secret {
		t.Errorf("sourced COI_ATTACH_SECRET = %q (err %v), want %q", got, err, secret)
	}
	_ = os.Remove(path)

	if out := prep(attachEnv); !strings.Contains(out, tmuxPrepExisting) || tmuxPrepAttachEnvFile(out) != "" {
		t.Errorf("existing session: want %s and no attach env file; out=%q", tmuxPrepExisting, out)
	}
	if got := leftovers(); len(got) != 0 {
		t.Errorf("existing session left temp files %q", got)
	}

	// A new session nothing attaches to (detached) gets no attach env file.
	kill := exec.Command("tmux", "kill-server")
	kill.Env = tmuxEnv
	_ = kill.Run()
	if out := prep(""); !strings.Contains(out, tmuxPrepCreated) || tmuxPrepAttachEnvFile(out) != "" {
		t.Errorf("detached new session: want %s and no attach env file; out=%q", tmuxPrepCreated, out)
	}
	if got := leftovers(); len(got) != 0 {
		t.Errorf("detached new session left temp files %q", got)
	}
}
