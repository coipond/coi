package container

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A captured ExecCommand hands opts.Stdin to the incus exec; without it the
// command reads no input.
func TestExecCommandStdin(t *testing.T) {
	fakeIncusScript(t, "cat")

	out, err := NewManager("c1").ExecCommand("x", ExecCommandOptions{Capture: true, Stdin: strings.NewReader("in\n")})
	if err != nil || out != "in" {
		t.Errorf("with Stdin: (%q, %v), want (%q, nil)", out, err, "in")
	}
	out, err = NewManager("c1").ExecCommand("x", ExecCommandOptions{Capture: true})
	if err != nil || out != "" {
		t.Errorf("without Stdin: (%q, %v), want (\"\", nil)", out, err)
	}
}

// ExecScript hands the script to `bash -s` on stdin: the argv carries no
// script text, so no argument-length limit applies, and an env still reaches
// the script without touching argv.
func TestExecScript_ScriptOnStdinNotArgv(t *testing.T) {
	log := fakeIncusScript(t, "cat")
	script := "echo SCRIPT-MARKER-" + strings.Repeat("x", 200*1024) + "\n"

	out, err := NewManager("c1").ExecScript(script, ExecCommandOptions{})
	if err != nil || out != strings.TrimSpace(script) {
		t.Fatalf("ExecScript: err=%v, out len %d, want script echoed back (len %d)", err, len(out), len(strings.TrimSpace(script)))
	}
	argv, _ := os.ReadFile(log)
	if strings.Contains(string(argv), "SCRIPT-MARKER") {
		t.Errorf("script text on argv: %.200s", argv)
	}
	if !strings.Contains(string(argv), "bash -s") {
		t.Errorf("argv lacks `bash -s`: %.200s", argv)
	}
	if _, err := NewManager("c1").ExecScript("x", ExecCommandOptions{Stdin: strings.NewReader("y")}); err == nil {
		t.Error("ExecScript with opts.Stdin must fail")
	}
}

// With an env, user and cwd, ExecScript still passes them to incus exec like
// ExecCommand does: the user/group/cwd flags are on argv, the env is staged in
// a container file (never on argv, since stdin carries the script), and the
// script text stays off argv.
func TestExecScript_EnvUserCwdStillApplied(t *testing.T) {
	envCopy := filepath.Join(t.TempDir(), "staged-env")
	log := fakeIncusScript(t, `case "$*" in *"file push"*) cat > `+envCopy+` ;; *) cat ;; esac`)
	uid := 1234
	const secret = "ENV-SECRET-VALUE"
	script := "echo SCRIPT-MARKER\n"

	out, err := NewManager("c1").ExecScript(script, ExecCommandOptions{
		User: &uid,
		Cwd:  "/work",
		Env:  map[string]string{"COI_TEST_VAR": secret},
	})
	if err != nil || out != strings.TrimSpace(script) {
		t.Fatalf("ExecScript: out=%q err=%v, want the script echoed back", out, err)
	}
	b, _ := os.ReadFile(log)
	argv := string(b)
	for _, want := range []string{"--user 1234", "--group 1234", "--cwd /work", "bash -s", "/tmp/coi-env-"} {
		if !strings.Contains(argv, want) {
			t.Errorf("argv lacks %q:\n%s", want, argv)
		}
	}
	for _, leak := range []string{"SCRIPT-MARKER", secret} {
		if strings.Contains(argv, leak) {
			t.Errorf("%q on argv:\n%s", leak, argv)
		}
	}
	staged, err := os.ReadFile(envCopy)
	if err != nil || !strings.Contains(string(staged), "COI_TEST_VAR") || !strings.Contains(string(staged), secret) {
		t.Errorf("env not staged for the script: %q, %v", staged, err)
	}
}
