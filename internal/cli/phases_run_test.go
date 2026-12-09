package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

func TestStartRunTimeoutMonitor_LogsToStderr(t *testing.T) {
	cfg := config.GetDefaultConfig()
	cfg.Limits.Runtime.MaxDuration = "1h"
	a := &App{cfg: cfg}

	var stderr string
	stdout := captureOutput(t, &os.Stdout, func() {
		stderr = captureOutput(t, &os.Stderr, func() {
			mon := a.startRunTimeoutMonitor(t.Context(), "coi-run-timeout")
			if mon == nil {
				t.Fatal("max_duration set: want a timeout monitor")
			}
			mon.Stop()
		})
	})

	if want := "[limits] Container will auto-stop after 1h0m0s\n"; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want it empty", stdout)
	}
}

// stageEnvCase is a fake incus `case` line that answers the exec staging an
// exec's env (container.StageExecEnv) with a file path.
const stageEnvCase = `  *"mktemp"*) printf /tmp/coi-env ;;
`

func TestRunCommandPhase_MaxDurationExitCode(t *testing.T) {
	for _, tc := range []struct {
		name, maxDuration string
		autoStop          bool
		exec              string
		wantCode          int
		wantLine, notLine string
	}{
		{
			name: "stopped at max_duration", maxDuration: "100ms", autoStop: true,
			exec:     `while [ ! -f "$STOPPED" ]; do sleep 0.05; done; exit 143`,
			wantCode: 124, wantLine: "Command stopped: max_duration reached", notLine: "exited with code",
		},
		{
			name: "stopped at max_duration, command exits 0 on SIGTERM", maxDuration: "100ms", autoStop: true,
			exec:     `while [ ! -f "$STOPPED" ]; do sleep 0.05; done; exit 0`,
			wantCode: 124, wantLine: "Command stopped: max_duration reached", notLine: "completed successfully",
		},
		{
			name: "auto_stop off keeps the command's code", maxDuration: "100ms", autoStop: false,
			exec:     `sleep 0.5; exit 143`,
			wantCode: 143, wantLine: "Command exited with code 143", notLine: "max_duration reached",
		},
		{
			name: "no limit, command succeeds", exec: `exit 0`,
			wantCode: 0, wantLine: "Command completed successfully", notLine: "max_duration reached",
		},
		{
			name: "no limit keeps the command's code", exec: `exit 143`,
			wantCode: 143, wantLine: "Command exited with code 143", notLine: "max_duration reached",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("STOPPED", filepath.Join(t.TempDir(), "stopped"))
			fakeIncusCases(t, "c1", "", "", stageEnvCase+`  *" exec "*) `+tc.exec+` ;;
  *"stop c1"*) touch "$STOPPED" ;;
`)
			cfg := config.GetDefaultConfig()
			cfg.Limits.Runtime.MaxDuration = tc.maxDuration
			cfg.Limits.Runtime.AutoStop = &tc.autoStop
			a := &App{cfg: cfg}
			s := &runState{containerName: "c1", containerWorkspace: "/workspace"}

			var err error
			stderr := captureOutput(t, &os.Stderr, func() {
				_, err = a.runCommandPhase([]string{"true"}, s).Run(t.Context())
			})

			if got := ExitCodeFor(err); got != tc.wantCode {
				t.Fatalf("exit code = %d (err %v), want %d; stderr:\n%s", got, err, tc.wantCode, stderr)
			}
			if !strings.Contains(stderr, tc.wantLine) || strings.Contains(stderr, tc.notLine) {
				t.Errorf("stderr = %q, want %q and no %q", stderr, tc.wantLine, tc.notLine)
			}
		})
	}
}

func TestRunPromptPhase_MaxDurationBeforeAgentExitCode(t *testing.T) {
	for _, tc := range []struct {
		name        string
		maxDuration string
		wantCode    int
	}{
		{"stopped while seeding", "100ms", 124},
		{"seeding fails without a limit", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stopped := filepath.Join(t.TempDir(), "stopped")
			t.Setenv("STOPPED", stopped)
			if tc.maxDuration == "" {
				if err := os.WriteFile(stopped, nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			fakeIncusCases(t, "c1", "", "", `  *" exec "*) while [ ! -f "$STOPPED" ]; do sleep 0.05; done; echo "Error: Instance is not running" >&2; exit 1 ;;
  *"stop c1"*) touch "$STOPPED" ;;
`)
			autoStop := true
			cfg := config.GetDefaultConfig()
			cfg.Limits.Runtime.MaxDuration = tc.maxDuration
			cfg.Limits.Runtime.AutoStop = &autoStop
			a := &App{cfg: cfg}
			s := &runState{containerName: "c1", mgr: container.NewManager("c1"), promptTool: tool.NewClaude()}

			var err error
			stderr := captureOutput(t, &os.Stderr, func() {
				_, err = a.runPromptPhase(s).Run(t.Context())
			})

			if got := ExitCodeFor(err); got != tc.wantCode {
				t.Fatalf("exit code = %d (err %v), want %d; stderr:\n%s", got, err, tc.wantCode, stderr)
			}
			if got := strings.Contains(stderr, "Agent stopped: max_duration reached"); got != (tc.wantCode == 124) {
				t.Errorf("stop line printed = %v; stderr:\n%s", got, stderr)
			}
		})
	}
}

// coi run's env (baseline, forward_env, env_commands) reaches the command but
// no value is on any incus argv, and the staged env file is gone afterwards.
func TestRunCommandPhase_EnvOffIncusArgv(t *testing.T) {
	const fwdSecret, minted = "fwd-s3cret value", "minted-t0ken"
	t.Setenv("COI_TEST_FWD", fwdSecret)
	out := filepath.Join(t.TempDir(), "out")
	// The fake runs the command on the host: drop coi's own copy first.
	logPath := fakeIncusCases(t, "c1", "", "", `  *" exec "*) while [ "$1" != "--" ]; do shift; done; shift; exec env -u COI_TEST_FWD "$@" ;;
`)
	cfg := config.GetDefaultConfig()
	cfg.Defaults.ForwardEnv = []string{"COI_TEST_FWD"}
	cfg.Defaults.EnvCommands = map[string]string{"COI_TEST_TOKEN": "printf " + minted}
	a := &App{cfg: cfg}
	s := &runState{containerName: "c1", containerWorkspace: "/workspace", tz: "Europe/Warsaw"}

	var err error
	captureOutput(t, &os.Stderr, func() {
		_, err = a.runCommandPhase([]string{"sh", "-c", `printf '%s|%s|%s|%s' "$COI_TEST_FWD" "$COI_TEST_TOKEN" "$TZ" "$USER" > ` + container.ShellQuote(out)}, s).Run(t.Context())
	})
	if err != nil {
		t.Fatalf("run-command: %v", err)
	}
	readFile := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got, want := readFile(out), fwdSecret+"|"+minted+"|Europe/Warsaw|"+container.CodeUser; got != want {
		t.Errorf("command env = %q, want %q", got, want)
	}
	log := readFile(logPath)
	for _, v := range []string{fwdSecret, minted, "--env"} {
		if strings.Contains(log, v) {
			t.Errorf("%q on the incus argv:\n%s", v, log)
		}
	}
	execs := 0
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, " exec c1 ") {
			execs++
			if !strings.Contains(line, " --user ") {
				t.Errorf("exec not run as the code user: %s", line)
			}
		}
		if i := strings.LastIndex(line, " sh /"); i >= 0 && strings.Contains(line, `. "$f"`) {
			staged := strings.Fields(line[i+4:])[0]
			if _, err := os.Stat(staged); !os.IsNotExist(err) {
				t.Errorf("staged env file %s left behind (err %v)", staged, err)
			}
		}
	}
	if execs != 2 {
		t.Errorf("incus execs = %d, want 2 (stage env, run):\n%s", execs, log)
	}
}

// runExecArgs writes the files it is given (the --prompt file) in the exec
// that stages the env: one exec before the command.
func TestRunExecArgs_StagesFilesWithEnv(t *testing.T) {
	logPath := fakeIncusCases(t, "c1", "", "", `  *" exec "*) while [ "$1" != "--" ]; do shift; done; shift; exec "$@" ;;
`)
	prompt := filepath.Join(t.TempDir(), "id.prompt")
	a := &App{cfg: config.GetDefaultConfig()}
	argv, err := a.runExecArgs(t.Context(), "c1", 1000, "/workspace", "/home/code", "", nil, []string{"true"},
		container.StagedFile{Path: prompt, Content: "do it\n"})
	if err != nil {
		t.Fatalf("runExecArgs: %v", err)
	}
	if got, err := os.ReadFile(prompt); err != nil || string(got) != "do it\n" {
		t.Errorf("prompt file = %q (err %v), want %q", got, err, "do it\n")
	}
	b, _ := os.ReadFile(logPath)
	if n := strings.Count(string(b), " exec c1 "); n != 1 {
		t.Errorf("incus execs = %d, want 1:\n%s", n, b)
	}
	if !slices.Contains(argv, "true") {
		t.Errorf("argv = %q, want the command", argv)
	}
}
