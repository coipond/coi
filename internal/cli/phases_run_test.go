package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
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
			fakeIncusCases(t, "c1", "", "", `  *" exec "*) `+tc.exec+` ;;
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

// promptRunFakeCases answers the incus calls of a prompt run against a fake
// container: the code-user probe, the file pushes and the execs whose command
// mentions the runs dir run on the host under $FAKEHOME, which stands in for
// the container's /home/code. The probe answers with the host user's own uid
// so the runs-dir chown the fake performs on the host succeeds under any UID
// (CI's runner is not the local 1000). Other execs (tool seeding) answer as
// no-ops.
const promptRunFakeCases = `  *"id -u code"*) id -u ;;
  *"file push "*) n=$#; eval 'src="${'"$((n-1))"'}"'; eval 'd="${'"$n"'}"'; d="${d#c1}"; d=$(printf '%s' "$d" | sed "s|/home/code|$FAKEHOME|"); mkdir -p "$(dirname "$d")"; cp "$src" "$d" ;;
  *"exec "*) n=$#; eval 's="${'"$n"'}"'; case "$s" in *.coi/runs*) printf '%s' "$s" | sed "s|/home/code|$FAKEHOME|g" > "$FAKEHOME/s.sh"; bash "$FAKEHOME/s.sh"; exit $? ;; esac ;;
`

// A fire removes its staged prompt file from the container once the agent
// exits — on a zero exit, a non-zero exit and a missing tool — keeping the
// agent's exit code.
func TestRunPromptPhase_RemovesStagedPrompt(t *testing.T) {
	for _, tc := range []struct {
		name     string
		binary   string // stub tool in the PATH dir; coi-no-such-agent = not installed
		wantCode int
	}{
		{"success", "agent", 0},
		{"agent failure", "agent", 3},
		{"tool missing", "coi-no-such-agent", 127},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("FAKEHOME", home)
			stubs := t.TempDir()
			if tc.binary == "agent" {
				agent := "#!/bin/sh\ncat >/dev/null\nexit " + strconv.Itoa(tc.wantCode) + "\n"
				if err := os.WriteFile(filepath.Join(stubs, "agent"), []byte(agent), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", stubs+string(os.PathListSeparator)+os.Getenv("PATH"))
			fakeIncusCases(t, "c1", "", "", promptRunFakeCases)
			cfg := config.GetDefaultConfig()
			cfg.Tool.Name = "claude"
			cfg.Tool.Binary = tc.binary
			tl, err := getConfiguredTool(cfg)
			if err != nil {
				t.Fatal(err)
			}
			a := &App{cfg: cfg, persistent: true}
			s := &runState{
				containerName: "c1", containerWorkspace: "/workspace",
				mgr: container.NewManager("c1"), promptTool: tl,
				promptText: "do it", promptSessionID: "sid",
			}
			var runErr error
			stderr := captureOutput(t, &os.Stderr, func() {
				_, runErr = a.runPromptPhase(s).Run(t.Context())
			})
			if got := ExitCodeFor(runErr); got != tc.wantCode {
				t.Fatalf("exit code = %d (err %v), want %d; stderr:\n%s", got, runErr, tc.wantCode, stderr)
			}
			if _, err := os.Stat(filepath.Join(home, ".coi", "runs", "sid.prompt")); !os.IsNotExist(err) {
				t.Errorf("staged prompt file left behind (err %v)", err)
			}
		})
	}
}

// The fire removes its staged prompt file once the agent exits — on success,
// on a non-zero exit and when the tool is missing — keeping the agent's exit
// code, and the agent reads the prompt before it goes. The agent also checks
// it was not handed the prompt's spare descriptor (stdinPrompt's `3<&-`).
func TestBuildPromptRunScript_RemovesStagedPrompt(t *testing.T) {
	const prompt = "do it"
	for _, tc := range []struct {
		name     string
		binary   string // stub tool in dir; coi-no-such-agent = not installed
		wantCode int
	}{
		{"success", "agent", 0},
		{"agent failure", "agent", 3},
		{"tool missing", "coi-no-such-agent", 127},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			received := filepath.Join(dir, "received")
			t.Setenv("RECEIVED", received)
			promptPath := filepath.Join(dir, "p.prompt")
			if err := os.WriteFile(promptPath, []byte(prompt), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.binary == "agent" {
				agent := "#!/bin/sh\n[ ! -e /proc/$$/fd/3 ] || echo 'fd 3 is open' >&2\n" +
					"cat > \"$RECEIVED\"\nexit " + strconv.Itoa(tc.wantCode) + "\n"
				if err := os.WriteFile(filepath.Join(dir, "agent"), []byte(agent), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cfg := &config.Config{}
			cfg.Tool.Name = "claude"
			cfg.Tool.Binary = tc.binary
			tl, err := getConfiguredTool(cfg)
			if err != nil {
				t.Fatal(err)
			}
			script, err := buildPromptRunScript(tl, "sid", promptPath)
			if err != nil {
				t.Fatal(err)
			}
			_, stderr, code := runGuarded(t, dir, script)
			if code != tc.wantCode {
				t.Errorf("exit code = %d, want %d; stderr:\n%s", code, tc.wantCode, stderr)
			}
			if _, err := os.Stat(promptPath); !os.IsNotExist(err) {
				t.Errorf("staged prompt file left behind (err %v)", err)
			}
			if tc.binary == "agent" {
				if strings.Contains(stderr, "fd 3 is open") {
					t.Errorf("the agent inherited the prompt descriptor; stderr:\n%s", stderr)
				}
				got, err := os.ReadFile(received)
				if err != nil || string(got) != prompt {
					t.Errorf("the agent read %q (err %v), want the prompt", got, err)
				}
			}
		})
	}
}

// The delete cannot race claude's background prompt reader. The launch shell
// opens the prompt file before the agent starts (stdinPrompt), so the reader
// works from an open descriptor and an agent that exits without reading
// leaves no process that could still open the path. The stub `cat` delays
// 0.3 s before touching its input either way: with the fd-3 redirect it
// reads the open descriptor after the file is gone (no error); if the
// redirect ever regresses to opening the path, the file is already deleted
// by then and the stub prints the false `cat: ... No such file or
// directory` this test rejects. runGuarded reads stderr only once every
// writer (the stub included) has closed it.
func TestBuildPromptRunScript_DeleteCannotRaceReader(t *testing.T) {
	dir := t.TempDir()
	promptPath := filepath.Join(dir, "p.prompt")
	if err := os.WriteFile(promptPath, []byte("do it"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agent"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\nsleep 0.3\nif [ \"$#\" -gt 0 ]; then exec /bin/cat \"$@\"; else exec /bin/cat <&3; fi\n"
	if err := os.WriteFile(filepath.Join(dir, "cat"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Tool.Name = "claude"
	cfg.Tool.Binary = "agent"
	tl, err := getConfiguredTool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	script, err := buildPromptRunScript(tl, "sid", promptPath)
	if err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runGuarded(t, dir, script)
	if code != 1 {
		t.Errorf("exit code = %d, want the agent's 1", code)
	}
	if strings.Contains(stderr, "cat:") {
		t.Errorf("the prompt was removed while a reader could still open it; stderr:\n%s", stderr)
	}
	if _, err := os.Stat(promptPath); !os.IsNotExist(err) {
		t.Errorf("staged prompt file left behind (err %v)", err)
	}
}

// coi run's env (baseline, forward_env, env_commands) reaches the command but
// no value is on any incus argv, and the staged env file is gone afterwards.
func TestRunCommandPhase_EnvOffIncusArgv(t *testing.T) {
	const fwdSecret, minted = "fwd-s3cret value", "minted-t0ken"
	t.Setenv("COI_TEST_FWD", fwdSecret)
	out := filepath.Join(t.TempDir(), "out")
	// The fake runs the command on the host: drop coi's own copy first.
	logPath := fakeIncusCases(t, "c1", "", "", `  *"file push "*) for a; do :; done; cat > "/${a#*/}" ;;
  *" exec "*) while [ "$1" != "--" ]; do shift; done; shift; exec env -u COI_TEST_FWD "$@" ;;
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
	execs, pushes := 0, 0
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, " file push --uid 1000 --gid 1000 --mode 0600 - c1/tmp/coi-env-") {
			pushes++
		}
		if strings.Contains(line, " exec c1 ") {
			execs++
			if !strings.Contains(line, " --user ") {
				t.Errorf("exec not run as the code user: %s", line)
			}
		}
		if i := strings.LastIndex(line, " sh /"); i >= 0 && strings.Contains(line, `rm -f -- "$1"`) {
			staged := strings.Fields(line[i+4:])[0]
			if _, err := os.Stat(staged); !os.IsNotExist(err) {
				t.Errorf("staged env file %s left behind (err %v)", staged, err)
			}
		}
	}
	if execs != 1 || pushes != 1 {
		t.Errorf("incus execs = %d, env pushes as the code user = %d, want 1 each:\n%s", execs, pushes, log)
	}
}

// validateEnvRunPhase refuses a [[mounts]] source that contains ~/.coi or lies
// in it before the image build, the launch lock and any container call; the
// trusted setting lets the launch go on.
func TestValidateEnvRunRefusesCoiDirMountSource(t *testing.T) {
	logPath := fakeIncusCases(t, "no-such", "", "", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"coi-default"}]}]' ;;
`)
	home := t.TempDir()
	t.Setenv("HOME", home)
	run := func(allow bool) error {
		cfg := config.GetDefaultConfig()
		cfg.Network.Mode = config.NetworkModeOpen
		cfg.Security.DisableProtection = true
		if allow {
			on := true
			cfg.Security.AllowCoiDirMounts = &on
		}
		cfg.Mounts.Default = []config.MountEntry{
			{Host: filepath.Join(home, ".coi"), Container: "/mnt/coi"},
		}
		a := &App{cfg: cfg}
		return (&session.Pipeline{}).Run(t.Context(),
			a.validateEnvRunPhase(&runState{absWorkspace: t.TempDir()}))
	}

	err := run(false)
	if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
		t.Fatalf("err = %v, want the coi-dir mount refusal", err)
	}
	if ExitCodeFor(err) != ExitConfig {
		t.Errorf("exit code = %d, want ExitConfig", ExitCodeFor(err))
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "image") {
		t.Errorf("want no image call before the refusal; calls:\n%s", b)
	}
	if err := run(true); err != nil {
		t.Errorf("with allow_coi_dir_mounts = true: err = %v, want the launch to go on", err)
	}
}

// An unapproved project mount pointing at ~/.coi is dropped by the trust gate,
// so the run is not refused: the gate's warning is the answer there.
func TestValidateEnvRunUnapprovedProjectMountNotRefused(t *testing.T) {
	fakeIncusCases(t, "no-such", "", "", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"coi-default"}]}]' ;;
`)
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := t.TempDir()
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Mounts.Default = []config.MountEntry{{
		Host: filepath.Join(home, ".coi"), Container: "/mnt/coi",
		Untrusted: true, SourcePath: filepath.Join(ws, ".coi", "config.toml"),
	}}
	a := &App{cfg: cfg}

	if err := (&session.Pipeline{}).Run(t.Context(), a.validateEnvRunPhase(&runState{absWorkspace: ws})); err != nil {
		t.Fatalf("err = %v, want the dropped project mount to pass unchecked", err)
	}
}

// The check must see every kind the approval fingerprint covers: an approved
// project source whose entries also name a socket, a credential and a port is
// kept by the gate, so its ~/.coi mount is refused. Dropping any kind at the
// call site makes the fingerprint miss and the mount slip through.
func TestValidateEnvRunRefusesApprovedProjectSourceWithAllKinds(t *testing.T) {
	fakeIncusCases(t, "no-such", "", "", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"coi-default"}]}]' ;;
`)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(session.TrustEnvVar, "")
	ws := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Mounts.Default = []config.MountEntry{{
		Host: filepath.Join(home, ".coi"), Container: "/mnt/coi",
		Untrusted: true, SourcePath: src,
	}}
	cfg.Sockets = []config.SocketEntry{{
		Host: filepath.Join(home, ".ssh", "agent"), Container: "/mnt/agent",
		Untrusted: true, SourcePath: src,
	}}
	cfg.Credentials = []config.CredentialEntry{{
		Host: filepath.Join(home, ".netrc"), Container: "/mnt/netrc",
		Untrusted: true, SourcePath: src,
	}}
	cfg.Ports.Map = []config.PortEntry{{
		Name: "srv", Container: 8080,
		Untrusted: true, SourcePath: src,
	}}
	mc, err := ParseMountConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ParseSocketConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := ParseCredentialConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.TrustSources(mc, sc, cc, ParsePortConfig(cfg), ws); err != nil {
		t.Fatal(err)
	}

	a := &App{cfg: cfg}
	err = (&session.Pipeline{}).Run(t.Context(), a.validateEnvRunPhase(&runState{absWorkspace: ws}))
	if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
		t.Fatalf("err = %v, want the refusal of the approved project mount", err)
	}
}

// A `coi trust` given after validate-env — an image build can wait minutes for
// one in another terminal — is caught by the launch's own check of what the
// gate keeps, before any call for the container.
func TestLaunchContainerRunPhase_RefusesProjectMountApprovedAfterValidateEnv(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(session.TrustEnvVar, "")
	ws := t.TempDir()
	logPath := fakeIncusCases(t, "run-mount",
		"config:\n  user.coi.persistent: \"true\"\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n",
		"STOPPED", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"coi-default"}]}]' ;;
`)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Mounts.Default = []config.MountEntry{{
		Host: filepath.Join(home, ".coi"), Container: "/mnt/coi",
		Untrusted: true, SourcePath: filepath.Join(ws, ".coi", "config.toml"),
	}}
	a := &App{cfg: cfg, persistent: true}
	s := &runState{absWorkspace: ws, containerName: "run-mount", img: "coi-default", slot: 1}

	if err := (&session.Pipeline{}).Run(t.Context(), a.validateEnvRunPhase(s)); err != nil {
		t.Fatalf("validate-env with the mount unapproved: err = %v, want the gate to drop it unchecked", err)
	}
	mc, err := ParseMountConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.TrustSources(mc, nil, nil, nil, ws); err != nil {
		t.Fatal(err)
	}

	_, err = a.launchContainerRunPhase(s).Run(t.Context())
	if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
		t.Fatalf("err = %v, want the refusal of the mount approved after validate-env", err)
	}
	b, _ := os.ReadFile(logPath)
	for _, verb := range []string{"init run-mount", "start run-mount", "device add run-mount"} {
		if strings.Contains(string(b), verb) {
			t.Errorf("want no %q before the refusal; calls:\n%s", verb, b)
		}
	}
}

// At launch the gate's answer still rules: a project mount pointing at ~/.coi
// that nobody approved is dropped, so the launch is not refused.
func TestLaunchContainerRunPhase_UnapprovedProjectMountNotRefused(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(session.TrustEnvVar, "")
	ws := t.TempDir()
	fakeIncusCases(t, "run-mount",
		"config:\n  user.coi.persistent: \"true\"\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n",
		"STOPPED", "")
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Mounts.Default = []config.MountEntry{{
		Host: filepath.Join(home, ".coi"), Container: "/mnt/coi",
		Untrusted: true, SourcePath: filepath.Join(ws, ".coi", "config.toml"),
	}}
	a := &App{cfg: cfg, persistent: true}
	s := &runState{absWorkspace: ws, containerName: "run-mount", img: "coi-default", slot: 1}

	if _, err := a.launchContainerRunPhase(s).Run(t.Context()); err != nil {
		t.Fatalf("err = %v, want the dropped project mount to pass unchecked", err)
	}
}

// The late check honours the setting: with allow_coi_dir_mounts = true a kept
// ~/.coi mount passes and the launch proceeds.
func TestLaunchContainerRunPhase_AllowCoiDirMountsKeepsLaunch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeIncusCases(t, "run-mount",
		"config:\n  user.coi.persistent: \"true\"\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n",
		"STOPPED", "")
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	on := true
	cfg.Security.AllowCoiDirMounts = &on
	cfg.Mounts.Default = []config.MountEntry{{
		Host: filepath.Join(home, ".coi"), Container: "/mnt/coi",
	}}
	a := &App{cfg: cfg, persistent: true}
	s := &runState{absWorkspace: ws, containerName: "run-mount", img: "coi-default", slot: 1}

	if _, err := a.launchContainerRunPhase(s).Run(t.Context()); err != nil {
		t.Fatalf("err = %v, want the setting to allow the kept ~/.coi mount", err)
	}
}
