package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/image"
	"github.com/coipond/coi/internal/tool"
)

func TestValidateBuildAgents(t *testing.T) {
	if err := validateBuildAgents(nil); err != nil {
		t.Errorf("empty (all agents) must be valid, got %v", err)
	}
	// Derive the valid case from the registry so this stays honest when a new
	// agent is added (rather than hardcoding the current three).
	if err := validateBuildAgents(tool.ListSupported()); err != nil {
		t.Errorf("all supported agents must be valid, got %v", err)
	}
	err := validateBuildAgents([]string{"claude", "bogus"})
	if err == nil {
		t.Fatal("an unknown agent must be rejected")
	}
	if !strings.Contains(err.Error(), "bogus") {
		t.Errorf("error should name the offending agent, got %v", err)
	}
}

func TestEffectiveToolName(t *testing.T) {
	cfg := &config.Config{}
	cfg.Tool.Name = "claude"

	// Nil profile falls back to the top-level config (auto-build path).
	if got := effectiveToolName(cfg, nil); got != "claude" {
		t.Errorf("nil profile should use cfg tool, got %q", got)
	}

	// A profile [tool] name overrides the top-level config.
	p := &config.ProfileConfig{Tool: &config.ToolConfig{Name: "opencode"}}
	if got := effectiveToolName(cfg, p); got != "opencode" {
		t.Errorf("profile tool should override, got %q", got)
	}

	// An empty profile tool name does not clobber the config value.
	p = &config.ProfileConfig{Tool: &config.ToolConfig{Name: ""}}
	if got := effectiveToolName(cfg, p); got != "claude" {
		t.Errorf("empty profile tool should fall back to cfg, got %q", got)
	}

	// Nothing configured anywhere defaults to claude.
	if got := effectiveToolName(&config.Config{}, nil); got != "claude" {
		t.Errorf("unset tool should default to claude, got %q", got)
	}
}

func TestPrepareBuildAgents(t *testing.T) {
	// Empty selection installs the default agent set — always valid, and never
	// warns when the configured tool is in that set (claude is).
	if err := prepareBuildAgents(nil, "claude"); err != nil {
		t.Errorf("empty agents must be valid, got %v", err)
	}

	// An unknown agent is a hard error (fail fast, before any build).
	if err := prepareBuildAgents([]string{"bogus"}, "claude"); err == nil {
		t.Fatal("unknown agent must error")
	}

	// A selection that includes the configured tool is fine (warn is non-fatal
	// anyway; here it must not fire and must not error).
	if err := prepareBuildAgents([]string{"claude", "pi"}, "claude"); err != nil {
		t.Errorf("valid selection must not error, got %v", err)
	}

	// A selection that omits the configured tool warns but is non-fatal.
	if err := prepareBuildAgents([]string{"opencode"}, "claude"); err != nil {
		t.Errorf("omitting the tool must warn, not error, got %v", err)
	}

	// An EMPTY selection installs the default agent set, which excludes opt-in
	// agents (#698): a codex user with no explicit agents list still gets an
	// image without their tool, so the footgun warning must fire (non-fatal).
	if err := prepareBuildAgents(nil, "codex"); err != nil {
		t.Errorf("empty agents with an opt-in tool must warn, not error, got %v", err)
	}

	// Explicitly selecting the opt-in agent alongside its tool is clean.
	if err := prepareBuildAgents([]string{"claude", "codex"}, "codex"); err != nil {
		t.Errorf("explicit codex selection must not error, got %v", err)
	}
}

// coiImageBuildOptions carries a resolved [container.build] — compression,
// base, agents — and the [network] policy into the coi default image build,
// for both `coi build` and `coi build --all`.
func TestCoiImageBuildOptions(t *testing.T) {
	b := &config.BuildConfig{}
	b.Compression = "none"
	b.Agents = []string{"claude"}
	net := &config.NetworkConfig{Mode: config.NetworkModeRestricted}
	opts := coiImageBuildOptions(b, net, true, "fast", nil)
	if opts.Compression != "none" || opts.StoragePool != "fast" || !opts.Force ||
		opts.ImageType != "coi" || opts.AliasName != image.CoiAlias || opts.BaseImage != image.BaseImage ||
		len(opts.Agents) != 1 {
		t.Errorf("unexpected options: %+v", opts)
	}
	if opts.Network != net {
		t.Errorf("Network = %v, want the caller's policy", opts.Network)
	}

	b.Base = "images:ubuntu/24.04/cloud"
	if got := coiImageBuildOptions(b, nil, false, "", nil).BaseImage; got != "images:ubuntu/24.04/cloud" {
		t.Errorf("base override not applied: %q", got)
	}
}

// A declared tool cannot be added to [container.build] agents: the warning
// names the steps that can install it instead.
func TestPrepareBuildAgents_DeclaredToolWarning(t *testing.T) {
	writeToolDefinition(t, "aider", `binary = "aider"`)
	var err error
	stderr := captureOutput(t, &os.Stderr, func() { err = prepareBuildAgents(nil, "aider") })
	if err != nil {
		t.Fatalf("declared tool must warn, not error, got %v", err)
	}
	if !strings.Contains(stderr, `"aider" is declared in ~/.coi/tools, and coi build does not install it`) ||
		!strings.Contains(stderr, "[container.build] script or commands or [tool] pre_launch") ||
		strings.Contains(stderr, "to [container.build] agents") {
		t.Errorf("stderr = %q, want the declared-tool warning only", stderr)
	}
}

// An unknown name is not called declared: the warning is the unknown tool
// error.
func TestPrepareBuildAgents_UnknownToolWarning(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var err error
	stderr := captureOutput(t, &os.Stderr, func() { err = prepareBuildAgents(nil, "cluade") })
	if err != nil {
		t.Fatalf("unknown tool must warn, not error, got %v", err)
	}
	if !strings.Contains(stderr, "Warning: [tool] name: unknown tool: cluade") || strings.Contains(stderr, "coi build does not install it") {
		t.Errorf("stderr = %q, want the unknown tool warning only", stderr)
	}
}
