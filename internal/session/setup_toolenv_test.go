package session

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

func TestPlanToolContainerEnv_SetsDesired(t *testing.T) {
	plan := planContainerEnv("", map[string]string{
		"ANTHROPIC_MODEL":          "opus",
		"CLAUDE_CODE_EFFORT_LEVEL": "high",
	})
	if !reflect.DeepEqual(plan.setKeys, []string{"ANTHROPIC_MODEL", "CLAUDE_CODE_EFFORT_LEVEL"}) {
		t.Errorf("setKeys = %v, want sorted [ANTHROPIC_MODEL CLAUDE_CODE_EFFORT_LEVEL]", plan.setKeys)
	}
	if plan.set["ANTHROPIC_MODEL"] != "opus" || plan.set["CLAUDE_CODE_EFFORT_LEVEL"] != "high" {
		t.Errorf("set = %v", plan.set)
	}
	if plan.marker != "ANTHROPIC_MODEL,CLAUDE_CODE_EFFORT_LEVEL" {
		t.Errorf("marker = %q", plan.marker)
	}
	if len(plan.unset) != 0 {
		t.Errorf("unset = %v, want none", plan.unset)
	}
}

// A profile switch (opus+high -> just sonnet) must unset the key the previous
// profile set but the new one no longer wants — the core reuse-staleness fix.
func TestPlanToolContainerEnv_ReconcilesStaleKeys(t *testing.T) {
	prev := "ANTHROPIC_MODEL,CLAUDE_CODE_EFFORT_LEVEL"
	plan := planContainerEnv(prev, map[string]string{"ANTHROPIC_MODEL": "sonnet"})

	if !reflect.DeepEqual(plan.setKeys, []string{"ANTHROPIC_MODEL"}) {
		t.Errorf("setKeys = %v, want [ANTHROPIC_MODEL]", plan.setKeys)
	}
	if plan.set["ANTHROPIC_MODEL"] != "sonnet" {
		t.Errorf("model not updated: %v", plan.set)
	}
	if !reflect.DeepEqual(plan.unset, []string{"CLAUDE_CODE_EFFORT_LEVEL"}) {
		t.Errorf("unset = %v, want [CLAUDE_CODE_EFFORT_LEVEL]", plan.unset)
	}
	if plan.marker != "ANTHROPIC_MODEL" {
		t.Errorf("marker = %q, want ANTHROPIC_MODEL", plan.marker)
	}
}

// Nothing desired but keys set before -> unset them all and clear the marker.
func TestPlanToolContainerEnv_ClearsWhenEmpty(t *testing.T) {
	plan := planContainerEnv("ANTHROPIC_MODEL", map[string]string{})
	if len(plan.setKeys) != 0 {
		t.Errorf("setKeys = %v, want none", plan.setKeys)
	}
	if !reflect.DeepEqual(plan.unset, []string{"ANTHROPIC_MODEL"}) {
		t.Errorf("unset = %v, want [ANTHROPIC_MODEL]", plan.unset)
	}
	if plan.marker != "" {
		t.Errorf("marker = %q, want empty", plan.marker)
	}
}

// An unsafe value (newline) is skipped, not set — and because it isn't applied,
// a previously-set key of the same name is reconciled away.
func TestPlanToolContainerEnv_SkipsUnsafeValue(t *testing.T) {
	plan := planContainerEnv("ANTHROPIC_MODEL", map[string]string{
		"ANTHROPIC_MODEL": "opus\nenvironment.EVIL=1",
	})
	if len(plan.setKeys) != 0 {
		t.Errorf("setKeys = %v, want none (unsafe skipped)", plan.setKeys)
	}
	if !reflect.DeepEqual(plan.skipped, []string{"ANTHROPIC_MODEL"}) {
		t.Errorf("skipped = %v, want [ANTHROPIC_MODEL]", plan.skipped)
	}
	if !reflect.DeepEqual(plan.unset, []string{"ANTHROPIC_MODEL"}) {
		t.Errorf("unset = %v, want [ANTHROPIC_MODEL] (unsafe means no longer set)", plan.unset)
	}
}

func TestValidContainerEnvValue(t *testing.T) {
	for _, v := range []string{"opus", "claude-opus-4-8", "high", "/workspace/.local/share", ""} {
		if !validContainerEnvValue(v) {
			t.Errorf("validContainerEnvValue(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"a\nb", "a\rb", "a\x00b"} {
		if validContainerEnvValue(v) {
			t.Errorf("validContainerEnvValue(%q) = true, want false", v)
		}
	}
}

func TestSplitCSV(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"   ", nil},
		{"A", []string{"A"}},
		{"A,B", []string{"A", "B"}},
		{" A , ,B ", []string{"A", "B"}},
	}
	for _, tc := range cases {
		if got := splitCSV(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitCSV(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// fakeEnvIncus answers the config reads of one container and records the body
// of its `config edit`, returning the incus log and the body path.
func fakeEnvIncus(t *testing.T, name, configYAML string) (logPath, editPath string) {
	t.Helper()
	dir := t.TempDir()
	editPath = filepath.Join(dir, "edit.yaml")
	logPath = fakeLimitsIncusCases(t, name, configYAML, "",
		`  *"config edit "*`+name+`) cat > `+editPath+` ;;
`)
	return logPath, editPath
}

// A tool's env value reaches Incus on stdin only: no incus argv carries it, and
// the write is one `config edit` rather than a `config set` per key.
func TestApplyToolContainerEnv_ValuesOffArgv(t *testing.T) {
	const model = "s3cr3t-model-value"
	claude := tool.NewClaude()
	claude.(tool.ToolWithModel).SetModel(model)
	logPath, editPath := fakeEnvIncus(t, "te-argv", "config:\n  limits.memory: 2GiB\ndevices: {}\n")

	var warnings []string
	applyToolContainerEnv(context.Background(), "te-argv", "/workspace", claude, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	logged := mustRead(t, logPath)
	if strings.Contains(logged, model) {
		t.Errorf("an incus argv carries the value:\n%s", logged)
	}
	if strings.Contains(logged, "config set ") || strings.Contains(logged, "config unset ") {
		t.Errorf("per-key writes still run:\n%s", logged)
	}
	body := mustRead(t, editPath)
	for _, want := range []string{"environment.ANTHROPIC_MODEL: " + model, "user.coi.tool_env_keys: ANTHROPIC_MODEL"} {
		if !strings.Contains(body, want) {
			t.Errorf("edit body misses %q:\n%s", want, body)
		}
	}
}

// A reused container whose config already matches costs no write at all.
func TestApplyToolContainerEnv_UnchangedWritesNothing(t *testing.T) {
	const model = "s3cr3t-model-value"
	claude := tool.NewClaude()
	claude.(tool.ToolWithModel).SetModel(model)
	logPath, _ := fakeEnvIncus(t, "te-same", "config:\n  environment.ANTHROPIC_MODEL: "+model+
		"\n  user.coi.tool_env_keys: ANTHROPIC_MODEL\ndevices: {}\n")

	var warnings []string
	applyToolContainerEnv(context.Background(), "te-same", "/workspace", claude, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	logged := mustRead(t, logPath)
	for _, verb := range []string{"config set ", "config unset ", "config edit "} {
		if strings.Contains(logged, verb) {
			t.Errorf("unchanged container wrote (%s):\n%s", verb, logged)
		}
	}
	// The no-change check answers from the reads the marker lookup already made:
	// without it the write path would read the whole config a second time.
	if n := strings.Count(logged, "config show "); n != 1 {
		t.Errorf("config show ran %d times, want 1:\n%s", n, logged)
	}
}

// A key an earlier profile set and this one does not want is dropped from the
// config by the same write.
func TestApplyToolContainerEnv_StaleKeyUnset(t *testing.T) {
	const model = "s3cr3t-model-value"
	claude := tool.NewClaude()
	claude.(tool.ToolWithModel).SetModel(model)
	_, editPath := fakeEnvIncus(t, "te-stale", "config:\n  environment.STALE_KEY: stale-value\n"+
		"  user.coi.tool_env_keys: ANTHROPIC_MODEL,STALE_KEY\ndevices: {}\n")

	applyToolContainerEnv(context.Background(), "te-stale", "/workspace", claude, func(string) {})

	body := mustRead(t, editPath)
	if strings.Contains(body, "environment.STALE_KEY") {
		t.Errorf("stale key kept:\n%s", body)
	}
	if !strings.Contains(body, "environment.ANTHROPIC_MODEL: "+model) {
		t.Errorf("new key missing:\n%s", body)
	}
}

// Switching a persistent container to a tool without container env (codex)
// reconciles away the previous tool's keys: the marker lists what an earlier
// launch set, and only those keys go — other environment.* keys (the git
// identity's) stay.
func TestApplyToolContainerEnv_SwitchToCodexUnsetsToolEnv(t *testing.T) {
	_, editPath := fakeEnvIncus(t, "te-codex", "config:\n"+
		"  environment.ANTHROPIC_MODEL: opus\n"+
		"  environment.CLAUDE_CODE_EFFORT_LEVEL: high\n"+
		"  environment.GIT_AUTHOR_NAME: A Coder\n"+
		"  user.coi.git_env_keys: GIT_AUTHOR_NAME\n"+
		"  user.coi.tool_env_keys: ANTHROPIC_MODEL,CLAUDE_CODE_EFFORT_LEVEL\ndevices: {}\n")

	var warnings []string
	applyToolContainerEnv(context.Background(), "te-codex", "/workspace", tool.NewCodex(), func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	body := mustRead(t, editPath)
	for _, gone := range []string{"ANTHROPIC_MODEL", "CLAUDE_CODE_EFFORT_LEVEL", "user.coi.tool_env_keys"} {
		if strings.Contains(body, gone) {
			t.Errorf("%s survived the switch:\n%s", gone, body)
		}
	}
	for _, keep := range []string{"environment.GIT_AUTHOR_NAME: A Coder", "user.coi.git_env_keys: GIT_AUTHOR_NAME"} {
		if !strings.Contains(body, keep) {
			t.Errorf("unrelated key dropped (%s):\n%s", keep, body)
		}
	}
}

// GOOSE_MODE left by an interactive goose session goes with a codex switch.
func TestApplyToolContainerEnv_SwitchToCodexUnsetsGooseMode(t *testing.T) {
	_, editPath := fakeEnvIncus(t, "te-goose-codex", "config:\n"+
		"  environment.GOOSE_MODE: approve\n"+
		"  user.coi.tool_env_keys: GOOSE_MODE\ndevices: {}\n")

	applyToolContainerEnv(context.Background(), "te-goose-codex", "/workspace", tool.NewCodex(), func(string) {})

	body := mustRead(t, editPath)
	if strings.Contains(body, "GOOSE_MODE") {
		t.Errorf("GOOSE_MODE survived the switch:\n%s", body)
	}
}

// A marker naming a key that is already gone is still cleared: leaving it would
// make every later launch reconcile a missing key.
func TestApplyToolContainerEnv_SwitchToCodexClearsGhostMarker(t *testing.T) {
	_, editPath := fakeEnvIncus(t, "te-codex-ghost", "config:\n"+
		"  user.coi.tool_env_keys: GONE_KEY\ndevices: {}\n")

	applyToolContainerEnv(context.Background(), "te-codex-ghost", "/workspace", tool.NewCodex(), func(string) {})

	body := mustRead(t, editPath)
	if strings.Contains(body, "tool_env_keys") || strings.Contains(body, "GONE_KEY") {
		t.Errorf("ghost marker not cleared:\n%s", body)
	}
}

// The normal codex launch — nothing was ever set — costs no write.
func TestApplyToolContainerEnv_CodexWithoutMarkerWritesNothing(t *testing.T) {
	logPath, _ := fakeEnvIncus(t, "te-codex-clean", "config:\n  limits.memory: 2GiB\ndevices: {}\n")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	var warnings []string
	applyToolContainerEnv(context.Background(), "te-codex-clean", "/workspace", tool.NewCodex(), func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	logged := mustRead(t, logPath)
	for _, verb := range []string{"config set ", "config unset ", "config edit "} {
		if strings.Contains(logged, verb) {
			t.Errorf("clean codex launch wrote (%s):\n%s", verb, logged)
		}
	}
}

// The coi shell setup phase reaches the reconcile: a codex launch through
// phaseApplyToolEnv unsets the stale key. Deleting the phase's call, or
// skipping codex there, fails this test.
func TestPhaseApplyToolEnv_CodexSwitchUnsetsToolEnv(t *testing.T) {
	name := "te-wire-shell"
	_, editPath := fakeEnvIncus(t, name, "config:\n"+
		"  environment.ANTHROPIC_MODEL: opus\n"+
		"  user.coi.tool_env_keys: ANTHROPIC_MODEL\ndevices: {}\n")
	st := &setupState{
		opts:   SetupOptions{Tool: tool.NewCodex(), Logger: func(string) {}},
		result: &SetupResult{Manager: container.NewManager(name), ContainerName: name, ContainerWorkspacePath: "/workspace"},
	}
	if _, err := st.phaseApplyToolEnv(context.Background()); err != nil {
		t.Fatalf("phaseApplyToolEnv: %v", err)
	}
	st.awaitApplied()

	body := mustRead(t, editPath)
	if strings.Contains(body, "ANTHROPIC_MODEL") || strings.Contains(body, "tool_env_keys") {
		t.Errorf("the setup phase did not reconcile the stale key:\n%s", body)
	}
}

// The headless `coi run --prompt` seed reaches the reconcile: a codex launch
// through SeedToolConfigForRun unsets the stale key. Deleting the call there
// fails this test.
func TestSeedToolConfigForRun_CodexSwitchUnsetsToolEnv(t *testing.T) {
	name := "te-wire-run"
	_, editPath := fakeEnvIncus(t, name, "config:\n"+
		"  environment.GOOSE_MODE: approve\n"+
		"  user.coi.tool_env_keys: GOOSE_MODE\ndevices: {}\n")
	result := &SetupResult{Manager: container.NewManager(name), HomeDir: "/home/code", ContainerName: name, ContainerWorkspacePath: "/workspace"}
	opts := SetupOptions{Tool: tool.NewCodex(), Logger: func(string) {}}

	if err := SeedToolConfigForRun(context.Background(), result, opts); err != nil {
		t.Fatalf("SeedToolConfigForRun: %v", err)
	}
	body := mustRead(t, editPath)
	if strings.Contains(body, "GOOSE_MODE") {
		t.Errorf("the run seed did not reconcile the stale key:\n%s", body)
	}
}

// A failed write is one warning naming the phase, not a silent no-op.
func TestApplyToolContainerEnv_WriteFailureWarns(t *testing.T) {
	const model = "s3cr3t-model-value"
	claude := tool.NewClaude()
	claude.(tool.ToolWithModel).SetModel(model)
	name := "te-write-fail"
	fakeLimitsIncusCases(t, name, "config: {}\ndevices: {}\n", "",
		`  *"config edit "*`+name+`) exit 1 ;;
`)

	var warnings []string
	applyToolContainerEnv(context.Background(), name, "/workspace", claude, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 1 || !strings.Contains(warnings[0], "failed to set container env") {
		t.Errorf("warnings = %v, want one naming the container env phase", warnings)
	}
}
