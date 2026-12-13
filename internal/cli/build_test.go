package cli

import (
	"reflect"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/image"
)

// planBuildAll builds coi-default once, from the source profile, and skips the
// other profiles that share the coi-default alias without their own build.
func TestPlanBuildAll_CoiDefaultOnce(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container.build]\nagents = [\"claude\", \"codex\"]\n",
		map[string]string{
			"rust": "[network]\nmode = \"restricted\"\n",
		})
	targets, warnings := planBuildAll(cfg, "default")

	var coiDefault []buildTarget
	for _, tgt := range targets {
		if tgt.image == image.CoiAlias {
			coiDefault = append(coiDefault, tgt)
		}
	}
	if len(coiDefault) != 1 {
		t.Fatalf("coi-default targets = %d, want 1 (%+v)", len(coiDefault), targets)
	}
	if coiDefault[0].profile != "default" {
		t.Errorf("coi-default built from %q, want default", coiDefault[0].profile)
	}
	if !reflect.DeepEqual(coiDefault[0].build.Agents, []string{"claude", "codex"}) {
		t.Errorf("coi-default agents = %v, want inherited [claude codex]", coiDefault[0].build.Agents)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
}

// The [defaults] profile passed as the source is what coi-default is built
// from, not the built-in default — even when its name sorts after "default".
func TestPlanBuildAll_DefaultsProfileIsSource(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[defaults]\nprofile = \"zdev\"\n[container.build]\nagents = [\"claude\"]\n",
		map[string]string{
			"zdev": "[container.build]\nagents = [\"codex\"]\n",
		})
	targets, warnings := planBuildAll(cfg, "zdev")

	if len(targets) != 1 {
		t.Fatalf("targets = %d, want 1 (%+v)", len(targets), targets)
	}
	if targets[0].profile != "zdev" {
		t.Errorf("coi-default built from %q, want zdev", targets[0].profile)
	}
	if !reflect.DeepEqual(targets[0].build.Agents, []string{"codex"}) {
		t.Errorf("coi-default agents = %v, want zdev's [codex]", targets[0].build.Agents)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
}

// A profile that maps to coi-default with its own agents that disagree with the
// source warns and does not add a second coi-default build.
func TestPlanBuildAll_ConflictingAgentsWarns(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container.build]\nagents = [\"claude\"]\n",
		map[string]string{
			"rust": "[container.build]\nagents = [\"codex\"]\n",
		})
	targets, warnings := planBuildAll(cfg, "default")

	var coiDefault int
	for _, tgt := range targets {
		if tgt.image == image.CoiAlias {
			coiDefault++
		}
	}
	if coiDefault != 1 {
		t.Errorf("coi-default targets = %d, want 1", coiDefault)
	}
	if len(warnings) != 1 {
		t.Fatalf("warnings = %v, want one naming rust and default", warnings)
	}
	if !strings.Contains(warnings[0], "rust") || !strings.Contains(warnings[0], "default") {
		t.Errorf("warning = %q, want it to name rust and default", warnings[0])
	}
}

// A custom-image profile is built from its own [container.build]: the top-level
// base does not leak into it.
func TestPlanBuildAll_CustomProfileKeepsRawBuild(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container.build]\nbase = \"images:x\"\n",
		map[string]string{
			"custom": "[container]\nimage = \"myimg\"\n[container.build]\ncommands = [\"echo hi\"]\n",
		})
	targets, _ := planBuildAll(cfg, "default")

	var custom *buildTarget
	for i, tgt := range targets {
		if tgt.image == "myimg" {
			custom = &targets[i]
		}
	}
	if custom == nil {
		t.Fatalf("no custom target for myimg (%+v)", targets)
	}
	if custom.build.Base == "images:x" {
		t.Error("top-level [container.build] base leaked into the custom image build")
	}
	if !custom.custom {
		t.Error("myimg target should be marked custom")
	}
}

// A profile whose coi-default build matches the source's is skipped silently.
func TestPlanBuildAll_SameBuildNoWarning(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container.build]\nagents = [\"claude\"]\n",
		map[string]string{
			"rust": "[container.build]\nagents = [\"claude\"]\n",
		})
	_, warnings := planBuildAll(cfg, "default")
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none (identical build)", warnings)
	}
}
