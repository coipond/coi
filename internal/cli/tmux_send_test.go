package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/session"
)

// Against a real tmux: the argv tmuxSendKeysArgs builds types the text into
// the pane byte for byte — no shell expands $ or backticks, a text equal to
// a key name is typed as text, a trailing ';' survives, and multi-line text
// arrives line by line. The pane runs cat, which echoes every typed byte.
func TestTmuxSendKeysArgs_Literal(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}
	dir := t.TempDir()
	env := append(os.Environ(), "TMUX_TMPDIR="+dir, "TMUX=")
	run := func(args ...string) {
		t.Helper()
		c := exec.Command(args[0], args[1:]...)
		c.Env = env
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
	}
	t.Cleanup(func() {
		c := exec.Command("tmux", "kill-server")
		c.Env = env
		_ = c.Run()
	})

	run("tmux", "-f", "/dev/null", "new-session", "-d", "-s", session.TmuxSessionName("c1"), "cat")

	waitPane := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			c := exec.Command("tmux", "capture-pane", "-p", "-t", session.TmuxPaneTarget("c1"))
			c.Env = env
			out, _ := c.Output()
			if strings.Contains(string(out), want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("pane does not show %q:\n%s", want, out)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	for _, text := range []string{
		"costs $HOME `date`",
		"Enter",
		"x;",
		`x\;`,
		"-n",
		"line-one\nline-two",
	} {
		run(tmuxSendKeysArgs("c1", text)...)
		waitPane(text)
	}

	// Empty text submits nothing but the Enter.
	run(tmuxSendKeysArgs("c1", "")...)
}

// fakeTmuxSendIncus puts an incus script on PATH: c1 runs, its code user is
// UID 1000 and every exec succeeds. It logs each call's arguments NUL-
// separated, one call per line, and returns the log path.
func fakeTmuxSendIncus(t *testing.T) string {
	t.Helper()
	t.Setenv("COI_CONTAINER_PREFIX", "")
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	script := `#!/bin/sh
for a in "$@"; do printf '%s\000' "$a" >> ` + logPath + `; done
printf '\n' >> ` + logPath + `
case "$*" in
  *"--format=csv --columns=ns"*) echo "c1,Running" ;;
  *"id -u"*) echo 1000 ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// incusArgvCalls returns the logged calls, each a slice of its arguments.
func incusArgvCalls(t *testing.T, logPath string) [][]string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		args := strings.Split(strings.TrimSuffix(line, "\x00"), "\x00")
		calls = append(calls, args)
	}
	return calls
}

// coi tmux send passes the text to tmux as one argv element typed with
// send-keys -l --: no bash -c string, so nothing expands it, and a trailing
// ';' is escaped so tmux keeps it as text instead of ending the command. A
// text starting with '-' reaches the CLI only behind `--`, which the CLI's
// own flag parser strips. The empty text keeps the submitting Enter.
func TestTmuxSend_TypesTextAsArgv(t *testing.T) {
	tests := []struct {
		name string
		args []string // after "tmux send c1"
		text string   // the text as it must reach tmux
	}{
		{"literal", []string{"costs $5 `d` x;"}, "costs $5 `d` x\\;"},
		{"dash behind --", []string{"--", "-n"}, "-n"},
		{"empty behind --", []string{"--", ""}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logPath := fakeTmuxSendIncus(t)
			args := append([]string{"tmux", "send", "c1"}, tt.args...)
			if err := executeWithProfiles(t, nil, "", args...); err != nil {
				t.Fatalf("coi %v: %v", args, err)
			}

			want := []string{
				"--project", "default", "exec", "c1", "--user", "1000", "--group", "1000", "--",
				"tmux", "copy-mode", "-q", "-t", "=coi-c1:", ";",
				"send-keys", "-t", "=coi-c1:", "-l", "--", tt.text, ";",
				"send-keys", "-t", "=coi-c1:", "Enter",
			}
			got := incusArgvCalls(t, logPath)
			for _, call := range got {
				if slices.Equal(call, want) {
					return
				}
			}
			var dump []string
			for _, c := range got {
				dump = append(dump, strings.Join(c, " | "))
			}
			t.Errorf("no incus call matches the send; calls:\n%s", strings.Join(dump, "\n"))
		})
	}
}

// coi shell --background into a running session sends the tool command
// through the same argv mechanism: the text reaches tmux unexpanded.
func TestEnterTmux_ExistingDetachedSendsTextAsArgv(t *testing.T) {
	uid := 1000
	mgr := &fakeAttachManager{}
	l := &tmuxLaunch{session: "coi-c1", cliCmd: "codex 'costs $5'", userPtr: &uid, existing: true}
	res := &session.SetupResult{ContainerName: "c1", Manager: mgr}

	if err := (&App{}).enterTmux(res, l, true); err != nil {
		t.Fatalf("enterTmux: %v", err)
	}

	want := []string{
		"tmux", "copy-mode", "-q", "-t", "=coi-c1:", ";",
		"send-keys", "-t", "=coi-c1:", "-l", "--", "codex 'costs $5'", ";",
		"send-keys", "-t", "=coi-c1:", "Enter",
	}
	if len(mgr.captureArgv) != 1 || !slices.Equal(mgr.captureArgv[0], want) {
		t.Errorf("send exec = %q, want %q", mgr.captureArgv, want)
	}
}
