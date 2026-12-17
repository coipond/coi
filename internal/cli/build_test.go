package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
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

// --all builds a shared custom alias once, from the first profile that maps to
// it, and warns about each later profile whose own build differs.
func TestPlanBuildAll_SharedCustomAliasOnce(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container]\nimage = \"team-img\"\n[container.build]\ncommands = [\"echo base\"]\n",
		map[string]string{
			"a": "[container.build]\ncommands = [\"echo a\"]\n",
			"b": "[container.build]\ncommands = [\"echo b\"]\n",
		})
	targets, warnings := planBuildAll(cfg, "default")

	var teamImg []buildTarget
	for _, tgt := range targets {
		if tgt.image == "team-img" {
			teamImg = append(teamImg, tgt)
		}
	}
	if len(teamImg) != 1 {
		t.Fatalf("team-img targets = %d, want 1 (%+v)", len(teamImg), targets)
	}
	if teamImg[0].profile != "default" {
		t.Errorf("team-img built from %q, want default (first in order)", teamImg[0].profile)
	}
	if len(warnings) != 2 {
		t.Fatalf("warnings = %v, want one each for a and b", warnings)
	}
}

// captureBuildOptions drives a `coi build` command with a fake incus and a stub
// buildImage, returning the image.BuildOptions of every build it would run. The
// stub reports each build skipped, so nothing is recorded.
func captureBuildOptions(t *testing.T, profiles map[string]string, userConfig string, args ...string) []image.BuildOptions {
	t.Helper()
	fakeIncusLog(t)
	var opts []image.BuildOptions
	orig := buildImage
	buildImage = func(o image.BuildOptions) *image.BuildResult {
		opts = append(opts, o)
		return &image.BuildResult{Skipped: true}
	}
	t.Cleanup(func() { buildImage = orig })
	if err := executeWithProfiles(t, profiles, userConfig, args...); err != nil {
		t.Fatalf("coi %v: %v", args, err)
	}
	return opts
}

// coiDefaultOptions returns the coi-default builds among opts.
func coiDefaultOptions(opts []image.BuildOptions) []image.BuildOptions {
	var out []image.BuildOptions
	for _, o := range opts {
		if o.AliasName == image.CoiAlias {
			out = append(out, o)
		}
	}
	return out
}

// `coi build --all --profile X` still builds coi-default from the [defaults]
// profile: --all ignores --profile.
func TestBuildAllUsesDefaultsProfileDespiteProfileFlag(t *testing.T) {
	opts := captureBuildOptions(t,
		map[string]string{
			"codexdev": "[container.build]\nagents = [\"claude\", \"codex\"]\n",
			"rust":     "[network]\nmode = \"restricted\"\n",
		},
		"[defaults]\nprofile = \"codexdev\"\n[container.build]\nagents = [\"claude\"]\n",
		"build", "--all", "--profile", "rust")
	coi := coiDefaultOptions(opts)
	if len(coi) != 1 {
		t.Fatalf("coi-default builds = %d, want 1 (%+v)", len(coi), opts)
	}
	if !reflect.DeepEqual(coi[0].Agents, []string{"claude", "codex"}) {
		t.Errorf("coi-default agents = %v, want codexdev's [claude codex]", coi[0].Agents)
	}
}

// A bare `coi build` builds coi-default even when [defaults] profile has its
// own image: the remedy coi health and install.sh give ("run coi build")
// builds coi-default.
func TestBuildDefaultsProfileCustomImageStillBuildsCoiDefault(t *testing.T) {
	opts := captureBuildOptions(t,
		map[string]string{
			"rustimg": "[container]\nimage = \"coi-rust\"\n[container.build]\ncommands = [\"echo hi\"]\n",
		},
		"[defaults]\nprofile = \"rustimg\"\n",
		"build")
	if len(opts) != 1 {
		t.Fatalf("builds = %d, want 1 (%+v)", len(opts), opts)
	}
	if opts[0].AliasName != image.CoiAlias {
		t.Errorf("bare build built %q, want coi-default", opts[0].AliasName)
	}
}

// A bare `coi build` applies the [defaults] profile when it maps to
// coi-default, so coi-default is built from that profile's resolved build.
func TestBuildDefaultsProfileCoiDefaultAppliesProfile(t *testing.T) {
	opts := captureBuildOptions(t,
		map[string]string{
			"codexdev": "[container.build]\nagents = [\"claude\", \"codex\"]\n",
		},
		"[defaults]\nprofile = \"codexdev\"\n[container.build]\nagents = [\"claude\"]\n",
		"build")
	if len(opts) != 1 {
		t.Fatalf("builds = %d, want 1 (%+v)", len(opts), opts)
	}
	if opts[0].AliasName != image.CoiAlias {
		t.Fatalf("built %q, want coi-default", opts[0].AliasName)
	}
	if !reflect.DeepEqual(opts[0].Agents, []string{"claude", "codex"}) {
		t.Errorf("coi-default agents = %v, want codexdev's [claude codex]", opts[0].Agents)
	}
}

// `coi build --profile X` where X has no [container.build] builds coi-default
// from the resolved build (top-level agents inherited), not the raw profile.
func TestBuildProfileInheritsTopLevelBuild(t *testing.T) {
	opts := captureBuildOptions(t,
		map[string]string{
			"rust": "[network]\nmode = \"restricted\"\n",
		},
		"[container.build]\nagents = [\"claude\", \"codex\"]\n",
		"build", "--profile", "rust")
	if len(opts) != 1 {
		t.Fatalf("builds = %d, want 1 (%+v)", len(opts), opts)
	}
	if !reflect.DeepEqual(opts[0].Agents, []string{"claude", "codex"}) {
		t.Errorf("coi-default agents = %v, want inherited [claude codex]", opts[0].Agents)
	}
}

// `coi build --all --profile X` must not let X's [container] leak into the
// coi-default build: --all plans against a config without X applied. The source
// is a [defaults] profile (plain) that maps to coi-default without its own
// agents, so it inherits the top-level agents — the leak would replace them.
func TestBuildAllIgnoresProfileLeak(t *testing.T) {
	opts := captureBuildOptions(t,
		map[string]string{
			"leaky": "[container.build]\nagents = [\"opencode\"]\n",
			"plain": "[network]\nmode = \"restricted\"\n",
		},
		"[defaults]\nprofile = \"plain\"\n[container.build]\nagents = [\"claude\"]\n",
		"build", "--all", "--profile", "leaky")
	coi := coiDefaultOptions(opts)
	if len(coi) != 1 {
		t.Fatalf("coi-default builds = %d, want 1 (%+v)", len(coi), opts)
	}
	if !reflect.DeepEqual(coi[0].Agents, []string{"claude"}) {
		t.Errorf("coi-default agents = %v, want top-level [claude], not leaky's [opencode]", coi[0].Agents)
	}
}

// `coi build --all` builds coi-default from the resolved build: the [defaults]
// source profile without its own [container.build] inherits the top-level
// agents.
func TestBuildAllCoiDefaultUsesResolvedBuild(t *testing.T) {
	opts := captureBuildOptions(t,
		map[string]string{
			"rust": "[network]\nmode = \"restricted\"\n",
		},
		"[defaults]\nprofile = \"rust\"\n[container.build]\nagents = [\"claude\", \"codex\"]\n",
		"build", "--all")
	coi := coiDefaultOptions(opts)
	if len(coi) != 1 {
		t.Fatalf("coi-default builds = %d, want 1 (%+v)", len(coi), opts)
	}
	if !reflect.DeepEqual(coi[0].Agents, []string{"claude", "codex"}) {
		t.Errorf("coi-default agents = %v, want inherited [claude codex]", coi[0].Agents)
	}
}

// builtMetaKeys runs `coi build` with a stub that reports every build done and
// returns the aliases recorded in image-meta.json.
func builtMetaKeys(t *testing.T, profiles map[string]string, userConfig string, args ...string) map[string]image.BuildMeta {
	t.Helper()
	fakeVersionIncus(t, "7.8.0")
	stubPruneUbuntuCache(t)
	orig := buildImage
	buildImage = func(image.BuildOptions) *image.BuildResult {
		return &image.BuildResult{Fingerprint: "fp", VersionAlias: "v1"}
	}
	t.Cleanup(func() { buildImage = orig })
	if err := executeWithProfiles(t, profiles, userConfig, args...); err != nil {
		t.Fatalf("coi %v: %v", args, err)
	}
	dir, err := coiDataDir()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "image-meta.json"))
	if err != nil {
		t.Fatalf("no image-meta.json: %v", err)
	}
	var meta map[string]image.BuildMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	return meta
}

// A VM build is recorded under the alias it is stored as (the -vm one), for
// coi-default and for a custom image; a container build keeps the plain alias.
func TestBuildRecordsAVMBuildUnderTheVMAlias(t *testing.T) {
	custom := map[string]string{"rustimg": "[container]\nimage = \"coi-rust\"\n[container.build]\ncommands = [\"echo hi\"]\n"}
	for _, tc := range []struct {
		name, backend string
		args          []string
		want, notWant string
	}{
		{"vm coi-default", "vm", []string{"build"}, "coi-default-vm", "coi-default"},
		{"vm custom", "vm", []string{"build", "--profile", "rustimg"}, "coi-rust-vm", "coi-rust"},
		{"container coi-default", "container", []string{"build"}, "coi-default", "coi-default-vm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := builtMetaKeys(t, custom, "[container]\nbackend = \""+tc.backend+"\"\n", tc.args...)
			if _, ok := meta[tc.want]; !ok {
				t.Errorf("recorded %v, want %q", meta, tc.want)
			}
			if _, ok := meta[tc.notWant]; ok {
				t.Errorf("recorded %v, must not hold %q", meta, tc.notWant)
			}
		})
	}
}
