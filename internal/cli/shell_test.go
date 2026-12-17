package cli

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/session"
	"github.com/coipond/coi/internal/tool"
)

func TestResolveDomainsToHostCIDRs_EmptyInput(t *testing.T) {
	if got, _, _ := resolveDomainsToHostCIDRs(nil); got != nil {
		t.Errorf("expected nil for nil input, got %v", got)
	}
	if got, _, _ := resolveDomainsToHostCIDRs([]string{}); got != nil {
		t.Errorf("expected nil for empty slice, got %v", got)
	}
}

func TestResolveDomainsToHostCIDRs_IPv4Input(t *testing.T) {
	// Raw IPv4 addresses resolve immediately without DNS and return /32 CIDRs.
	got, _, _ := resolveDomainsToHostCIDRs([]string{"1.2.3.4", "5.6.7.8"})
	if len(got) == 0 {
		t.Fatal("expected non-empty CIDRs for IPv4 inputs")
	}
	for _, cidr := range got {
		if !strings.HasSuffix(cidr, "/32") {
			t.Errorf("expected /32 CIDR, got %q", cidr)
		}
	}
}

func TestResolveDomainsToHostCIDRs_CIDRPassthrough(t *testing.T) {
	// CIDRs must come back unchanged — no /32 appended.
	got, _, _ := resolveDomainsToHostCIDRs([]string{"54.231.0.0/17", "10.0.0.0/8"})
	if len(got) == 0 {
		t.Fatal("expected non-empty result for CIDR inputs")
	}
	want := map[string]bool{
		"54.231.0.0/17": false,
		"10.0.0.0/8":    false,
	}
	for _, cidr := range got {
		if _, ok := want[cidr]; ok {
			want[cidr] = true
		}
	}
	for cidr, found := range want {
		if !found {
			t.Errorf("expected %q in output, got %v", cidr, got)
		}
	}
	// Guard against the regression: appending /32 to a CIDR produces "54.231.0.0/17/32"
	for _, cidr := range got {
		if strings.Count(cidr, "/") > 1 {
			t.Errorf("malformed CIDR with double slash: %q", cidr)
		}
	}
}

func TestResolveDomainsToHostCIDRs_MixedInputs(t *testing.T) {
	// Raw IPs get /32; CIDRs stay as-is.
	got, _, _ := resolveDomainsToHostCIDRs([]string{"1.2.3.4", "10.0.0.0/8"})
	if len(got) == 0 {
		t.Fatal("expected non-empty result")
	}
	hasRaw := false
	hasCIDR := false
	for _, cidr := range got {
		if strings.Count(cidr, "/") > 1 {
			t.Errorf("malformed CIDR with double slash: %q", cidr)
		}
		if cidr == "1.2.3.4/32" {
			hasRaw = true
		}
		if cidr == "10.0.0.0/8" {
			hasCIDR = true
		}
	}
	if !hasRaw {
		t.Errorf("expected 1.2.3.4/32 in output, got %v", got)
	}
	if !hasCIDR {
		t.Errorf("expected 10.0.0.0/8 in output, got %v", got)
	}
}

func TestBuildTmuxNewSessionCmd_PassesEnvViaDashE(t *testing.T) {
	env := map[string]string{
		"GITHUB_TOKEN": "ghp_secret",
		"JIRA_USER":    "alice",
	}
	got := buildTmuxNewSessionCmd("coi-x", "/workspace", "claude --verbose", env)

	for _, want := range []string{
		`-e "GITHUB_TOKEN=ghp_secret"`,
		`-e "JIRA_USER=alice"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q in command, got: %s", want, got)
		}
	}
	if strings.Contains(got, "export") {
		t.Errorf("env must not be inlined as `export` statements (would not propagate to new windows): %s", got)
	}
	if !strings.HasPrefix(got, `new-session -d -s "coi-x"`) {
		t.Errorf("expected detached new-session for coi-x, got: %s", got)
	}
	if !strings.Contains(got, `-c "/workspace"`) {
		t.Errorf("expected workspace path -c flag, got: %s", got)
	}
	if want := tmuxQuote("bash -c 'trap : INT; claude --verbose; exec bash'"); !strings.HasSuffix(got, " "+want) {
		t.Errorf("expected the pane command %s last, got: %s", want, got)
	}
}

func TestBuildTmuxNewSessionCmd_DeterministicOrder(t *testing.T) {
	env := map[string]string{"BBB": "2", "AAA": "1", "CCC": "3"}
	got := buildTmuxNewSessionCmd("s", "/w", "cmd", env)
	a := strings.Index(got, "AAA=")
	b := strings.Index(got, "BBB=")
	c := strings.Index(got, "CCC=")
	if a < 0 || b < 0 || c < 0 || a >= b || b >= c {
		t.Errorf("expected env flags in lexicographic order, got: %s", got)
	}
}

func TestBuildTmuxNewSessionCmd_EmptyEnv(t *testing.T) {
	got := buildTmuxNewSessionCmd("s", "/w", "cmd", nil)
	if strings.Contains(got, " -e ") {
		t.Errorf("expected no -e flags for nil env, got: %s", got)
	}
	if !strings.HasPrefix(got, `new-session -d -s "s"`) {
		t.Errorf("expected new-session header, got: %s", got)
	}
}

func TestTmuxQuote(t *testing.T) {
	for in, want := range map[string]string{
		"":                  `""`,
		"two words":         `"two words"`,
		"a=b/c.d:e@f+g,h-_": `"a=b/c.d:e@f+g,h-_"`,
		`it's "$HOME"`:      `"it\047s \042\044HOME\042"`,
		"~#{x};\\":          `"\176\043\173x\175\073\134"`,
		"a\nb\x00\xff":      `"a\012b\000\377"`,
	} {
		if got := tmuxQuote(in); got != want {
			t.Errorf("tmuxQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestBuildTmuxSetEnvironmentCmds_OnePerVar(t *testing.T) {
	env := map[string]string{"FOO": "1", "BAR": "two words"}
	got := buildTmuxSetEnvironmentCmds("coi-x", env)

	if len(got) != 2 {
		t.Fatalf("expected 2 commands, got %d: %v", len(got), got)
	}
	// Sorted: BAR before FOO. Session-scoped (no -g) so values don't leak
	// to other tmux sessions sharing the server.
	if got[0] != `set-environment -t "coi-x" "BAR" "two words"` {
		t.Errorf("unexpected first command: %q", got[0])
	}
	if got[1] != `set-environment -t "coi-x" "FOO" "1"` {
		t.Errorf("unexpected second command: %q", got[1])
	}
}

func TestBuildTmuxSetEnvironmentCmds_EmptyEnv(t *testing.T) {
	if got := buildTmuxSetEnvironmentCmds("s", nil); len(got) != 0 {
		t.Errorf("expected no commands for nil env, got: %v", got)
	}
}

// The tmux prep script must create a missing session, reuse an existing one,
// apply env either way, and report each outcome — checked against a fake tmux
// that logs its argv and the files it is given to source. The env values
// travel only in those files, which are gone when the script ends.
func TestBuildTmuxPrepScript_Exec(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	argvLog := filepath.Join(dir, "argv")
	sourced := filepath.Join(dir, "sourced")
	fake := "#!/bin/sh\necho \"$*\" >> " + argvLog + "\n" +
		"case \"$1\" in has-session) [ -n \"$FAKE_EXISTS\" ] ;; " +
		"start-server) cat \"$4\" >> " + sourced + "; [ -z \"$FAKE_CREATE_FAILS\" ] ;; " +
		"source-file) cat \"$2\" >> " + sourced + "; [ -z \"$FAKE_ENV_FAILS\" ] ;; esac\n"
	if err := os.WriteFile(filepath.Join(dir, "tmux"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"A": "secret-value"}
	script := buildTmuxPrepScript("coi-x", nil)
	input := buildTmuxPrepInput(buildTmuxNewSessionCmd("coi-x", "/w", "claude", env), buildTmuxSetEnvironmentCmds("coi-x", env), "")

	run := func(extra ...string) (string, string, error) {
		_ = os.Remove(argvLog)
		_ = os.Remove(sourced)
		cmd := exec.Command("bash", "-c", script)
		cmd.Env = append([]string{"PATH=" + dir + ":" + os.Getenv("PATH"), "TMPDIR=" + tmp}, extra...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.Output()
		argv, _ := os.ReadFile(argvLog)
		if strings.Contains(string(argv), "secret-value") {
			t.Errorf("%v: env value in a tmux command line: %q", extra, argv)
		}
		if left, _ := os.ReadDir(tmp); len(left) != 0 {
			t.Errorf("%v: command files left behind: %v", extra, left)
		}
		calls, _ := os.ReadFile(sourced)
		return string(out), string(calls), err
	}

	out, calls, err := run()
	if err != nil || !strings.Contains(out, tmuxPrepCreated) || !strings.Contains(calls, "new-session") || !strings.Contains(calls, "set-environment") {
		t.Errorf("missing session: want create + env; out=%q err=%v calls=%q", out, err, calls)
	}
	out, calls, err = run("FAKE_EXISTS=1")
	if err != nil || !strings.Contains(out, tmuxPrepExisting) || strings.Contains(calls, "new-session") || !strings.Contains(calls, "set-environment") {
		t.Errorf("existing session: want reuse + env, no create; out=%q err=%v calls=%q", out, err, calls)
	}
	out, _, err = run("FAKE_CREATE_FAILS=1")
	if err == nil || strings.Contains(out, tmuxPrepCreated) {
		t.Errorf("failed create must exit non-zero without the created marker; out=%q err=%v", out, err)
	}
	out, _, err = run("FAKE_ENV_FAILS=1")
	if err != nil || !strings.Contains(out, tmuxPrepEnvFailed) || !strings.Contains(out, tmuxPrepCreated) {
		t.Errorf("env failure is a warning, not fatal; out=%q err=%v", out, err)
	}
}

// The allowlist policy returned for monitoring carries the :ports permits (the
// proxy case) to network.NewExplicitPortPermits.
func TestResolveDomainsToHostCIDRs_PolicyCarriesPortPermits(t *testing.T) {
	_, policy, resolved := resolveDomainsToHostCIDRs([]string{"10.0.0.5:8080"})
	if policy == nil {
		t.Fatal("expected a policy")
	}
	p := network.NewExplicitPortPermits("c", nil, policy, resolved)
	if !p.Permits("tcp", "10.0.0.5", 8080) {
		t.Error("10.0.0.5:8080 should have an explicit permit")
	}
	if p.Permits("tcp", "10.0.0.5", 8081) {
		t.Error("10.0.0.5:8081 must not have an explicit permit")
	}
}

// The monitors' explicit permit check counts only port-explicit entries, not
// a host entry without ports.
func TestStartExplicitPortPermits(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // no runtime host ports record
	permits, stop := startExplicitPortPermits(t.Context(), "c", []config.HostEntry{
		{IP: "192.168.1.50", Ports: []int{8080}},
		{IP: "192.168.1.60"},
	}, nil, nil, true)
	defer stop()
	if !permits("tcp", "192.168.1.50", 8080) {
		t.Error("a host entry with ports should permit its port")
	}
	if permits("tcp", "192.168.1.60", 8080) {
		t.Error("a host entry without ports must not count")
	}
}

// The name refresh runs in production: a changed address the firewall
// installed (the container's IP cache) gets the name's port permit.
func TestStartExplicitPortPermits_FollowsNameAddresses(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	home := t.TempDir()
	t.Setenv("HOME", home)
	policy, err := network.NewAllowPolicy([]string{"proxy.example.com:8080"})
	if err != nil {
		t.Fatal(err)
	}
	cache := `{"domains": {"proxy.example.com": ["203.0.113.31"]}}`
	if err := os.MkdirAll(filepath.Join(home, ".coi", "network-cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".coi", "network-cache", "c.json"), []byte(cache), 0o600); err != nil {
		t.Fatal(err)
	}
	permits, stop := startExplicitPortPermits(t.Context(), "c", nil, policy, map[string][]string{"proxy.example.com": {"203.0.113.30"}}, true)
	defer stop()
	deadline := time.Now().Add(5 * time.Second)
	for !permits("tcp", "203.0.113.31", 8080) {
		if time.Now().After(deadline) {
			t.Fatal("the address from the IP cache never got the name's permit")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !permits("tcp", "203.0.113.30", 8080) {
		t.Error("the address resolved at start must stay permitted")
	}
}

// `coi run` in open mode drops a runtime host ports record of an earlier
// session, also without [[network.hosts]].
func TestApplyNetworkIsolation_OpenClearsRuntimeHostPorts(t *testing.T) {
	fakeIncusLog(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	record := filepath.Join(home, ".coi", "network-cache", "c.host-ports.json")
	if err := os.MkdirAll(filepath.Dir(record), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(record, []byte(`[{"IP":"203.0.113.10","Ports":[8080]}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: &config.Config{Network: config.NetworkConfig{Mode: config.NetworkModeOpen}}}
	if _, err := a.applyNetworkIsolation(t.Context(), "c", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Errorf("runtime host ports record not removed: %v", err)
	}
}

// A new session's attach sources the env file the prep exec wrote, with no
// env (no env push); without that file it passes the env, which is pushed.
func TestEnterTmux_AttachUsesPrepEnvFile(t *testing.T) {
	env := map[string]string{"COI_TEST_SECRET": "v"}
	for _, tc := range []struct {
		name, file string
		wantArgs   bool
	}{
		{name: "prep env file", file: "/tmp/tmp.abc", wantArgs: true},
		{name: "no prep env file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := &fakeAttachManager{}
			result := &session.SetupResult{Manager: mgr, ContainerName: "c1"}
			l := &tmuxLaunch{session: "coi-c1", workspacePath: "/workspace", env: env, attachEnvFile: tc.file}
			if err := (&App{}).enterTmux(result, l, false); err != nil {
				t.Fatalf("enterTmux = %v", err)
			}
			if tc.wantArgs {
				want := append(container.EnvFileArgs(tc.file), "bash", "-c", "tmux attach -t "+container.ShellQuote(session.TmuxSessionTarget("c1")))
				if !slices.Equal(mgr.argv, want) || mgr.opts.Env != nil || !mgr.opts.Interactive {
					t.Errorf("attach = %q env %v, want %q and no env", mgr.argv, mgr.opts.Env, want)
				}
				return
			}
			if mgr.argv != nil || !maps.Equal(mgr.opts.Env, env) {
				t.Errorf("attach = argv %q env %v, want ExecCommand with env %v", mgr.argv, mgr.opts.Env, env)
			}
		})
	}
}

// prepareTmux sends the attach env script on the prep exec's stdin only when
// the session will be attached, and keeps the env file the prep names.
func TestPrepareTmux_AttachEnvOnPrepStdin(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	for _, attach := range []bool{true, false} {
		mgr := &fakeDiscoveryManager{out: "[]", prepOut: tmuxPrepAttachEnv + "/tmp/tmp.env\n"}
		a := &App{cfg: &config.Config{}}
		result := &session.SetupResult{ContainerName: "coi-test-1", Manager: mgr, ContainerWorkspacePath: "/workspace"}
		env := map[string]string{"COI_TEST_SECRET": "v1"}
		uid := 1000
		l, err := a.prepareTmux(result, env, &uid, "coi-id", false, false, attach, t.TempDir(), "coi-id", tool.NewOpencode())
		if err != nil {
			t.Fatalf("attach=%v: prepareTmux() error = %v", attach, err)
		}
		if l.attachEnvFile != "/tmp/tmp.env" {
			t.Errorf("attach=%v: attachEnvFile = %q, want the file the prep named", attach, l.attachEnvFile)
		}
		script, err := container.EnvScript(env)
		if err != nil {
			t.Fatal(err)
		}
		if len(mgr.execCommands) != 1 || strings.HasSuffix(mgr.execCommands[0], script) != attach {
			t.Errorf("attach=%v: prep exec = %q, want the attach env script at the end: %v", attach, mgr.execCommands, attach)
		}
	}
}

// runToolPhase in tmux mode: an attached new session gets its env in the
// prep's file and attaches through it with no env (no push); a --background
// one sends no attach env, so no env file is kept, and attaches nothing.
func TestRunToolPhase_TmuxAttachEnvFileOnlyWhenAttached(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	t.Setenv("COI_TEST_SECRET", "s3cret")
	for _, bg := range []bool{false, true} {
		prev := background
		background = bg
		t.Cleanup(func() { background = prev })

		mgr := &fakeDiscoveryManager{out: "[]", prepOut: tmuxPrepAttachEnv + "/tmp/coi-attach.env\n"}
		a := &App{cfg: &config.Config{Defaults: config.DefaultsConfig{ForwardEnv: []string{"COI_TEST_SECRET"}}}}
		s := &shellState{
			useTmux:      true,
			sessionID:    "coi-id",
			sessionsDir:  t.TempDir(),
			toolInstance: tool.NewOpencode(),
			result:       &session.SetupResult{ContainerName: "coi-test-1", Manager: mgr, ContainerWorkspacePath: "/workspace", HomeDir: "/home/code"},
		}
		captureOutput(t, &os.Stderr, func() {
			if _, err := a.runToolPhase(s).Run(t.Context()); err != nil {
				t.Fatalf("background=%v: run-tool: %v", bg, err)
			}
		})

		if len(mgr.execCommands) != 1 {
			t.Fatalf("background=%v: prep execs = %d, want 1", bg, len(mgr.execCommands))
		}
		hasAttachEnv := strings.Contains(mgr.execCommands[0], "export COI_TEST_SECRET='s3cret'")
		if hasAttachEnv == bg {
			t.Errorf("background=%v: prep stdin has the attach env script = %v, want %v", bg, hasAttachEnv, !bg)
		}
		if bg {
			if mgr.execArgs != nil {
				t.Errorf("background: attach exec %q, want none", mgr.execArgs)
			}
			continue
		}
		want := container.EnvFileArgs("/tmp/coi-attach.env")
		if len(mgr.execArgs) < len(want) || !slices.Equal(mgr.execArgs[:len(want)], want) || mgr.execArgsOpts.Env != nil {
			t.Errorf("attached: attach = %q env %v, want it through %q with no env", mgr.execArgs, mgr.execArgsOpts.Env, want)
		}
	}
}

// prepareTmux refuses a container env name a POSIX shell cannot export, for an
// attached and a --background launch alike, before it runs anything in the
// container.
func TestPrepareTmux_RefusesNonShellEnvName(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	pi := tool.NewPi()
	pi.(tool.ToolWithAutoContextPath).SetAutoContextPath("/home/code/SANDBOX_CONTEXT.md")
	for _, tc := range []struct {
		name   string
		attach bool
		tool   tool.Tool
	}{
		{name: "attach", attach: true, tool: tool.NewOpencode()},
		{name: "background", tool: tool.NewOpencode()},
		{name: "background pre-launch tool", tool: pi},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := &fakeDiscoveryManager{out: "[]", prepOut: tmuxPrepAttachEnv + "/tmp/tmp.env\n"}
			a := &App{cfg: &config.Config{}}
			result := &session.SetupResult{ContainerName: "coi-test-1", Manager: mgr, ContainerWorkspacePath: "/workspace"}
			uid := 1000
			_, err := a.prepareTmux(result, map[string]string{"BAD-NAME": "v"}, &uid, "coi-id", false, false, tc.attach, t.TempDir(), "coi-id", tc.tool)
			if err == nil || !strings.Contains(err.Error(), `invalid environment variable name "BAD-NAME"`) {
				t.Fatalf("prepareTmux() error = %v, want the invalid env name error", err)
			}
			if strings.Contains(err.Error(), "pre-launch command") {
				t.Errorf("prepareTmux() error = %v, want the plain env name error", err)
			}
			if len(mgr.execCommands) != 0 {
				t.Errorf("prep execs = %q, want none", mgr.execCommands)
			}
			if mgr.execArgs != nil {
				t.Errorf("exec args = %q, want none (no pre-launch or attach exec)", mgr.execArgs)
			}
		})
	}
}

// runToolPhase in tmux --background mode refuses a non-shell env name from
// [defaults.environment] the way an attached launch does, and fails the launch
// with the generic exit code.
func TestRunToolPhase_BackgroundRefusesNonShellEnvName(t *testing.T) {
	t.Setenv("COI_USE_DUMMY", "")
	prev := background
	background = true
	t.Cleanup(func() { background = prev })

	mgr := &fakeDiscoveryManager{out: "[]", prepOut: tmuxPrepAttachEnv + "/tmp/coi-attach.env\n"}
	a := &App{cfg: &config.Config{Defaults: config.DefaultsConfig{Environment: map[string]string{"BAD-NAME": "v"}}}}
	s := &shellState{
		useTmux:      true,
		sessionID:    "coi-id",
		sessionsDir:  t.TempDir(),
		toolInstance: tool.NewOpencode(),
		result:       &session.SetupResult{ContainerName: "coi-test-1", Manager: mgr, ContainerWorkspacePath: "/workspace", HomeDir: "/home/code"},
	}
	var err error
	captureOutput(t, &os.Stderr, func() { _, err = a.runToolPhase(s).Run(t.Context()) })
	if err == nil || !strings.Contains(err.Error(), `invalid environment variable name "BAD-NAME"`) {
		t.Fatalf("run-tool error = %v, want the invalid env name error", err)
	}
	if code := ExitCodeFor(err); code != 1 {
		t.Errorf("ExitCodeFor(err) = %d, want 1", code)
	}
	if len(mgr.execCommands) != 0 {
		t.Errorf("prep execs = %q, want none", mgr.execCommands)
	}
}
