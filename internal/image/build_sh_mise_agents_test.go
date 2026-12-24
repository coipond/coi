package image

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// miseAgentsRun is one run of the REAL install_selected_agents with the mise
// agent installers from build.sh.
type miseAgentsRun struct {
	root    string // holds usr/local/bin, etc/goose and etc/claude-code
	miseLog []string
	out     string
	err     error
}

// runMiseAgents runs install_selected_agents from build.sh for agents, with
// /usr/local/bin, /etc/goose and /etc/claude-code moved into a temp root, su
// running the command with $ROOT/shims ahead of PATH (the image's `mise
// activate` puts the default data dir's shims ahead of /usr/local/bin), and a
// fake mise on PATH. The fake fails `mise install` while $FAIL_INSTALL is set;
// an install into the default data dir (no MISE_DATA_DIR) leaves a shim per
// agent that refuses to run, as mise does for a tool in no config. `mise exec
// <spec> -- which <cmd>` answers with a fake agent that prints a [PROMPT]
// positional for `resume --help` unless $NO_PROMPT is set, and fails
// `--version` while $FAIL_VERSION is set. opencode2 and pi are stubbed out.
func runMiseAgents(t *testing.T, agents string, env ...string) miseAgentsRun {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	res := miseAgentsRun{root: t.TempDir()}
	fakeBin := t.TempDir()
	miseLog := filepath.Join(fakeBin, "mise.log")
	fakes := map[string]string{
		"mise": `#!/bin/bash
echo "$*" >> "$MISE_LOG"
case "$1" in
    install)
        [ -z "$FAIL_INSTALL" ] || exit 1
        if [ -z "$MISE_DATA_DIR" ]; then
            mkdir -p "$ROOT/shims"
            for c in claude opencode codex omp goose; do
                printf '#!/bin/sh\necho "mise ERROR No version is set for shim: %s" >&2\nexit 1\n' "$c" > "$ROOT/shims/$c"
                chmod +x "$ROOT/shims/$c"
            done
        fi
        ;;
    exec)
        cmd="${*: -1}"
        mkdir -p "$ROOT/installs"
        printf '#!/bin/sh\n[ "$1" = --version ] && [ -n "$FAIL_VERSION" ] && exit 1\n[ "$1" = resume ] && [ -z "$NO_PROMPT" ] && echo "Usage: x resume [PROMPT]"\necho "%s 9.9.9"\n' "$cmd" > "$ROOT/installs/$cmd"
        chmod +x "$ROOT/installs/$cmd"
        echo "$ROOT/installs/$cmd"
        ;;
esac
`,
		"sleep": "#!/bin/sh\n",
	}
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(fakeBin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(res.root, "usr", "local", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	driver := `set -euo pipefail
CODE_USER=code
log() { echo "LOG: $*"; }
su() { PATH="$ROOT/shims:$PATH" bash -c "${@: -1}"; }
install_opencode2() { :; }
install_pi() { :; }
eval "$(grep -E '^[A-Z0-9_]+_VERSION=' "$1")"
for fn in install_selected_agents install_claude_cli install_opencode install_codex \
    install_omp install_goose install_mise_agents check_codex_resume_grammar configure_goose configure_claude; do
    source <(sed -n "/^$fn()/,/^}/p" "$1" | sed "s#/usr/local/bin#$ROOT/usr/local/bin#g; s#/etc/goose#$ROOT/etc/goose#g; s#/etc/claude-code#$ROOT/etc/claude-code#g")
done
install_selected_agents
`
	cmd := exec.Command("bash", "-c", driver, "bash", writeBuildScript(t))
	cmd.Env = append(os.Environ(),
		"PATH="+fakeBin+":"+filepath.Join(res.root, "usr", "local", "bin")+":"+os.Getenv("PATH"),
		"ROOT="+res.root, "MISE_LOG="+miseLog, "COI_AGENTS="+agents)
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	res.out, res.err = string(out), err
	if b, err := os.ReadFile(miseLog); err == nil {
		res.miseLog = strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	return res
}

// installs returns the logged `mise install` calls.
func (r miseAgentsRun) installs() []string {
	var calls []string
	for _, l := range r.miseLog {
		if strings.HasPrefix(l, "install ") {
			calls = append(calls, l)
		}
	}
	return calls
}

// buildShVersion returns the value of NAME_VERSION="..." in build.sh.
func buildShVersion(t *testing.T, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^` + name + `="([^"]*)"$`).FindStringSubmatch(string(embeddedCoiBuildScript))
	if m == nil {
		t.Fatalf("build.sh has no %s", name)
	}
	return m[1]
}

// All selected mise agents go through one `mise install --raw` call at their
// pinned versions; --raw keeps the checksum lines in a non-TTY build log.
// Each command is linked into /usr/local/bin and Claude Code's auto-updater is
// turned off so it cannot replace the pinned claude. The download cache is
// cleared once for the whole build, in cleanup(), not per installer.
func TestInstallMiseAgents_OneInstallCallWithPins(t *testing.T) {
	res := runMiseAgents(t, "claude,opencode2,pi,opencode,codex,omp,goose")
	if res.err != nil {
		t.Fatalf("install_selected_agents failed: %v\n%s", res.err, res.out)
	}
	want := "install --raw --yes" +
		" claude@" + buildShVersion(t, "CLAUDE_VERSION") +
		" aqua:anomalyco/opencode@" + buildShVersion(t, "OPENCODE_VERSION") +
		" codex@" + buildShVersion(t, "CODEX_VERSION") +
		" oh-my-pi@" + buildShVersion(t, "OMP_VERSION") +
		" goose-agent@" + buildShVersion(t, "GOOSE_VERSION")
	if got := res.installs(); len(got) != 1 || got[0] != want {
		t.Errorf("mise install calls = %q, want [%q]", got, want)
	}
	for _, name := range []string{"claude", "opencode", "codex", "omp", "goose"} {
		link := filepath.Join(res.root, "usr", "local", "bin", name)
		target, err := os.Readlink(link)
		if err != nil {
			t.Errorf("/usr/local/bin/%s not linked: %v\n%s", name, err, res.out)
			continue
		}
		if target != filepath.Join(res.root, "installs", name) {
			t.Errorf("/usr/local/bin/%s -> %s, want its mise install", name, target)
		}
	}
	if slices.Contains(res.miseLog, "cache clear") {
		t.Errorf("mise calls = %q, want no cache clear here: cleanup() clears the download cache once for the whole build", res.miseLog)
	}
	cfg, err := os.ReadFile(filepath.Join(res.root, "etc", "goose", "config.yaml"))
	if err != nil {
		t.Fatalf("/etc/goose/config.yaml not written: %v", err)
	}
	if string(cfg) != "GOOSE_TELEMETRY_ENABLED: false\nGOOSE_DISABLE_KEYRING: true\n" {
		t.Errorf("/etc/goose/config.yaml = %q", cfg)
	}
	policy, err := os.ReadFile(filepath.Join(res.root, "etc", "claude-code", "managed-settings.d", "coi.json"))
	if err != nil {
		t.Fatalf("Claude Code's managed-settings.d/coi.json not written: %v", err)
	}
	if string(policy) != `{"env": {"DISABLE_AUTOUPDATER": "1"}}`+"\n" {
		t.Errorf("managed-settings.d/coi.json = %q, want the auto-updater off", policy)
	}
}

// Agents not installed with mise run no mise command at all.
func TestInstallMiseAgents_NoMiseAgentsNoInstall(t *testing.T) {
	res := runMiseAgents(t, "opencode2,pi")
	if res.err != nil {
		t.Fatalf("install_selected_agents failed: %v\n%s", res.err, res.out)
	}
	if len(res.miseLog) != 0 {
		t.Errorf("mise calls = %q, want none", res.miseLog)
	}
}

// Claude Code's managed setting is written when claude is selected, and only
// then.
func TestInstallMiseAgents_ClaudeUpdaterOffOnlyWithClaude(t *testing.T) {
	for agents, want := range map[string]bool{"claude": true, "goose": false} {
		res := runMiseAgents(t, agents)
		if res.err != nil {
			t.Fatalf("install_selected_agents %s failed: %v\n%s", agents, res.err, res.out)
		}
		_, err := os.Stat(filepath.Join(res.root, "etc", "claude-code", "managed-settings.d", "coi.json"))
		if got := err == nil; got != want {
			t.Errorf("agents %s: managed-settings.d/coi.json written = %v, want %v", agents, got, want)
		}
	}
}

// A mise install that keeps failing fails the build after 3 attempts and
// links nothing.
func TestInstallMiseAgents_FailsAfterThreeAttempts(t *testing.T) {
	res := runMiseAgents(t, "claude,goose", "FAIL_INSTALL=1")
	if res.err == nil {
		t.Fatalf("install_selected_agents succeeded with a failing mise install:\n%s", res.out)
	}
	if got := len(res.installs()); got != 3 {
		t.Errorf("mise install calls = %d, want 3", got)
	}
	if !strings.Contains(res.out, "ERROR: mise agent installation failed after 3 attempts.") {
		t.Errorf("missing the failure message:\n%s", res.out)
	}
	if _, err := os.Lstat(filepath.Join(res.root, "usr", "local", "bin", "claude")); err == nil {
		t.Error("claude was linked despite the failed install")
	}
	if _, err := os.Stat(filepath.Join(res.root, "etc", "goose")); err == nil {
		t.Error("/etc/goose was written despite the failed install")
	}
	if _, err := os.Stat(filepath.Join(res.root, "etc", "claude-code")); err == nil {
		t.Error("/etc/claude-code was written despite the failed install")
	}
}

// An agent whose --version fails in the code user's login shell fails the
// build.
func TestInstallMiseAgents_FailingVersionFails(t *testing.T) {
	res := runMiseAgents(t, "claude", "FAIL_VERSION=1")
	if res.err == nil {
		t.Fatalf("install_selected_agents succeeded with a failing claude --version:\n%s", res.out)
	}
	if !strings.Contains(res.out, "ERROR: claude --version fails in the code user's login shell.") {
		t.Errorf("missing the --version error:\n%s", res.out)
	}
}

// A codex whose `resume --help` lacks the [PROMPT] positional fails the build.
func TestInstallMiseAgents_CodexWithoutResumePromptFails(t *testing.T) {
	res := runMiseAgents(t, "codex", "NO_PROMPT=1")
	if res.err == nil {
		t.Fatalf("install_selected_agents succeeded with a codex lacking [PROMPT]:\n%s", res.out)
	}
	if !strings.Contains(res.out, "ERROR: 'codex resume' no longer advertises a [PROMPT] positional.") {
		t.Errorf("missing the codex grammar error:\n%s", res.out)
	}
}

// mise and every agent are pinned to an exact version: nothing installs the
// latest release at build time.
func TestBuildScriptPinsMiseAndAgents(t *testing.T) {
	exact := regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)
	names := []string{
		"MISE_VERSION", "CLAUDE_VERSION", "OPENCODE_VERSION", "OPENCODE2_VERSION",
		"CODEX_VERSION", "OMP_VERSION", "GOOSE_VERSION",
	}
	for _, name := range names {
		if v := buildShVersion(t, name); !exact.MatchString(v) {
			t.Errorf("%s = %q, want an exact version", name, v)
		}
	}
	install := extractShellFunc(t, string(embeddedCoiBuildScript), "install_mise")
	if !strings.Contains(install, `MISE_VERSION="$MISE_VERSION"`) {
		t.Error("install_mise does not pass MISE_VERSION to mise's installer")
	}
}

// renovate.json's regex manager reads every pin in build.sh, with the
// dependency it names, and bumps them a day after a release.
func TestRenovateBumpsEveryBuildShPin(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "renovate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		CustomManagers []struct {
			ManagerFilePatterns []string `json:"managerFilePatterns"`
			MatchStrings        []string `json:"matchStrings"`
		} `json:"customManagers"`
		PackageRules []struct {
			MatchFileNames    []string `json:"matchFileNames"`
			MinimumReleaseAge string   `json:"minimumReleaseAge"`
		} `json:"packageRules"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	var re *regexp.Regexp
	for _, m := range cfg.CustomManagers {
		if slices.Contains(m.ManagerFilePatterns, `/^internal/image/build\.sh$/`) && len(m.MatchStrings) == 1 {
			re = regexp.MustCompile(m.MatchStrings[0])
		}
	}
	if re == nil {
		t.Fatal("renovate.json has no regex manager with one matchString for internal/image/build.sh")
	}
	got := map[string]string{}
	for _, m := range re.FindAllSubmatch(embeddedCoiBuildScript, -1) {
		got[string(m[re.SubexpIndex("depName")])] = string(m[re.SubexpIndex("currentValue")])
	}
	want := map[string]string{
		"jdx/mise":               "MISE_VERSION",
		"anthropics/claude-code": "CLAUDE_VERSION",
		"opencode":               "OPENCODE_VERSION",
		"opencode2":              "OPENCODE2_VERSION",
		"openai/codex":           "CODEX_VERSION",
		"can1357/oh-my-pi":       "OMP_VERSION",
		"aaif-goose/goose":       "GOOSE_VERSION",
	}
	if len(got) != len(want) {
		t.Errorf("renovate.json matches %d pins in build.sh (%v), want %d", len(got), got, len(want))
	}
	for dep, name := range want {
		if v := buildShVersion(t, name); got[dep] != v {
			t.Errorf("renovate.json reads %s as %q, want %s=%q", dep, got[dep], name, v)
		}
	}
	day := false
	for _, r := range cfg.PackageRules {
		if slices.Contains(r.MatchFileNames, "internal/image/build.sh") && r.MinimumReleaseAge == "24 hours" {
			day = true
		}
	}
	if !day {
		t.Error("renovate.json has no 24 hours minimumReleaseAge rule for internal/image/build.sh")
	}
}
