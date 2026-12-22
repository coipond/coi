package cli

import (
	"os"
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
// buildImage, returning the image.BuildOptions of every build it would run and
// the contents of each build script. The script is read inside the stub:
// cleanup removes the temporary file when the command returns. The stub reports
// each build skipped, so nothing is recorded.
func captureBuildOptions(t *testing.T, profiles map[string]string, userConfig string, args ...string) ([]image.BuildOptions, []string) {
	t.Helper()
	fakeIncusLog(t)
	var opts []image.BuildOptions
	var scripts []string
	orig := buildImage
	buildImage = func(o image.BuildOptions) *image.BuildResult {
		opts = append(opts, o)
		script := ""
		if b, err := os.ReadFile(o.BuildScript); err == nil {
			script = string(b)
		}
		scripts = append(scripts, script)
		return &image.BuildResult{Skipped: true}
	}
	t.Cleanup(func() { buildImage = orig })
	if err := executeWithProfiles(t, profiles, userConfig, args...); err != nil {
		t.Fatalf("coi %v: %v", args, err)
	}
	return opts, scripts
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
	opts, _ := captureBuildOptions(t,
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
	opts, _ := captureBuildOptions(t,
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
	opts, _ := captureBuildOptions(t,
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
	opts, _ := captureBuildOptions(t,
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

// `coi build --profile X` builds a custom image from the profile's own
// [container.build]: the top-level base, compression and commands do not leak
// into it.
func TestBuildProfileCustomImageUsesRawBuild(t *testing.T) {
	opts, scripts := captureBuildOptions(t,
		map[string]string{
			"custom": "[container]\nimage = \"myimg\"\n[container.build]\ncommands = [\"echo own\"]\n",
		},
		"[container.build]\nbase = \"images:leak\"\ncompression = \"xz\"\ncommands = [\"echo top\"]\n",
		"build", "--profile", "custom")
	if len(opts) != 1 {
		t.Fatalf("builds = %d, want 1 (%+v)", len(opts), opts)
	}
	if opts[0].AliasName != "myimg" || opts[0].ImageType != "custom" {
		t.Errorf("built %q type %q, want custom image myimg", opts[0].AliasName, opts[0].ImageType)
	}
	if opts[0].BaseImage != image.CoiAlias {
		t.Errorf("base = %q, want %q, not the top-level images:leak", opts[0].BaseImage, image.CoiAlias)
	}
	if opts[0].Compression != "" {
		t.Errorf("compression = %q, want empty, not the top-level xz", opts[0].Compression)
	}
	if !strings.Contains(scripts[0], "echo own") || strings.Contains(scripts[0], "echo top") {
		t.Errorf("build script = %q, want the profile's own commands only", scripts[0])
	}
}

// `coi build --profile X` with a custom image but no [container.build] of its
// own fails: the top-level build is not used for a custom image.
func TestBuildProfileCustomImageWithoutOwnBuildFails(t *testing.T) {
	fakeIncusLog(t)
	built := 0
	orig := buildImage
	buildImage = func(o image.BuildOptions) *image.BuildResult {
		built++
		return &image.BuildResult{Skipped: true}
	}
	t.Cleanup(func() { buildImage = orig })
	err := executeWithProfiles(t,
		map[string]string{
			"custom": "[container]\nimage = \"myimg\"\n",
		},
		"[container.build]\ncommands = [\"echo top\"]\n",
		"build", "--profile", "custom")
	if err == nil || !strings.Contains(err.Error(), "has no [container.build] section") {
		t.Fatalf("err = %v, want the no-[container.build] error", err)
	}
	if built != 0 {
		t.Errorf("builds = %d, want none", built)
	}
}

// A bare `coi build` builds a custom image set in the top-level config from
// the top-level [container.build], as the launch auto-build does; a trusted
// ~/.coi/profiles/default does not author it.
func TestBuildNoProfileCustomImageUsesTopLevelBuild(t *testing.T) {
	opts, scripts := captureBuildOptions(t,
		map[string]string{
			"default": "[container.build]\ncommands = [\"echo def\"]\n",
		},
		"[container]\nimage = \"proj-img\"\n[container.build]\ncommands = [\"echo top\"]\n",
		"build")
	if len(opts) != 1 {
		t.Fatalf("builds = %d, want 1 (%+v)", len(opts), opts)
	}
	if opts[0].AliasName != "proj-img" {
		t.Errorf("built %q, want custom image proj-img", opts[0].AliasName)
	}
	if !strings.Contains(scripts[0], "echo top") || strings.Contains(scripts[0], "echo def") {
		t.Errorf("build script = %q, want the top-level commands only", scripts[0])
	}
}

// A trusted ~/.coi/profiles/default without a build does not stop a bare
// `coi build` of a top-level custom image: the top-level [container.build]
// builds it.
func TestBuildNoProfileCustomImageTrustedDefaultWithoutBuild(t *testing.T) {
	opts, scripts := captureBuildOptions(t,
		map[string]string{
			"default": "[container]\npersistent = false\n",
		},
		"[container]\nimage = \"proj-img\"\n[container.build]\ncommands = [\"echo top\"]\n",
		"build")
	if len(opts) != 1 {
		t.Fatalf("builds = %d, want 1 (%+v)", len(opts), opts)
	}
	if !strings.Contains(scripts[0], "echo top") {
		t.Errorf("build script = %q, want the top-level commands", scripts[0])
	}
}

// `coi build --all` plans a top-level custom image from the same source a
// bare `coi build` uses: a trusted ~/.coi/profiles/default does not author
// it, whether or not it has its own [container.build].
func TestBuildAllMatchesCoiBuildForTopLevelImage(t *testing.T) {
	user := "[container]\nimage = \"proj-img\"\n[container.build]\ncommands = [\"echo top\"]\n"
	for _, def := range []string{
		"[container.build]\ncommands = [\"echo def\"]\n",
		"[container]\npersistent = false\n",
	} {
		projScript := func(args ...string) string {
			opts, scripts := captureBuildOptions(t, map[string]string{"default": def}, user, args...)
			var out []string
			for i, o := range opts {
				if o.AliasName == "proj-img" {
					out = append(out, scripts[i])
				}
			}
			if len(out) != 1 {
				t.Fatalf("coi %v: proj-img builds = %d, want 1", args, len(out))
			}
			return out[0]
		}
		bare := projScript("build")
		all := projScript("build", "--all")
		if !strings.Contains(bare, "echo top") || !strings.Contains(all, "echo top") || strings.Contains(all, "echo def") {
			t.Errorf("bare script = %q, --all script = %q, want both from the top-level commands", bare, all)
		}
	}
}

// `coi build --all` skips a custom image whose profile has no
// [container.build] of its own: the top-level build is not used for it.
func TestBuildAllSkipsCustomProfileWithoutBuild(t *testing.T) {
	opts, _ := captureBuildOptions(t,
		map[string]string{
			"custom": "[container]\nimage = \"myimg\"\n",
		},
		"[container.build]\ncommands = [\"echo top\"]\n",
		"build", "--all")
	for _, o := range opts {
		if o.AliasName == "myimg" {
			t.Fatalf("myimg built (%+v), want the profile skipped: no own [container.build]", o)
		}
	}
}

// A bare `coi build` of a top-level custom image with no [container.build]
// names the config that must hold it, not the built-in "default" profile:
// a trusted ~/.coi/profiles/default's own build is not the source.
func TestBuildNoProfileCustomImageWithoutBuildFailsNamingConfig(t *testing.T) {
	fakeIncusLog(t)
	built := 0
	orig := buildImage
	buildImage = func(o image.BuildOptions) *image.BuildResult {
		built++
		return &image.BuildResult{Skipped: true}
	}
	t.Cleanup(func() { buildImage = orig })
	err := executeWithProfiles(t,
		map[string]string{
			"default": "[container.build]\ncommands = [\"echo def\"]\n",
		},
		"[container]\nimage = \"proj-img\"\n",
		"build")
	if err == nil || !strings.Contains(err.Error(), "no [container.build] section in the top-level or project config") {
		t.Fatalf("err = %v, want the no-[container.build] config error", err)
	}
	if strings.Contains(err.Error(), "profile 'default'") {
		t.Errorf("err = %v, must not name the default profile", err)
	}
	if built != 0 {
		t.Errorf("builds = %d, want none", built)
	}
}

// The bare `coi build` progress line names the source it builds from: the
// top-level config, not the built-in "default" profile.
func TestBuildNoProfileCustomImageProgressNamesConfig(t *testing.T) {
	var opts []image.BuildOptions
	out := captureOutput(t, &os.Stderr, func() {
		opts, _ = captureBuildOptions(t,
			map[string]string{
				"default": "[container.build]\ncommands = [\"echo def\"]\n",
			},
			"[container]\nimage = \"proj-img\"\n[container.build]\ncommands = [\"echo top\"]\n",
			"build")
	})
	if len(opts) != 1 {
		t.Fatalf("builds = %d, want 1 (%+v)", len(opts), opts)
	}
	if !strings.Contains(out, "Building image 'proj-img' from the top-level or project config") {
		t.Errorf("stderr = %q, want the progress line to name the config", out)
	}
	if strings.Contains(out, "from profile 'default'") {
		t.Errorf("stderr = %q, must not name the default profile", out)
	}
}

// `coi build --all --profile X` must not let X's [container] leak into the
// coi-default build: --all plans against a config without X applied. The source
// is a [defaults] profile (plain) that maps to coi-default without its own
// agents, so it inherits the top-level agents — the leak would replace them.
func TestBuildAllIgnoresProfileLeak(t *testing.T) {
	opts, _ := captureBuildOptions(t,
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
	opts, _ := captureBuildOptions(t,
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

// `coi build --all` builds a custom image from the profile's own
// [container.build]: the top-level base and compression do not leak into it.
func TestBuildAllCustomProfileUsesRawBuild(t *testing.T) {
	opts, scripts := captureBuildOptions(t,
		map[string]string{
			"custom": "[container]\nimage = \"myimg\"\n[container.build]\ncommands = [\"echo own\"]\n",
		},
		"[container.build]\nbase = \"images:leak\"\ncompression = \"xz\"\n",
		"build", "--all")
	var custom *image.BuildOptions
	var script string
	for i, o := range opts {
		if o.AliasName == "myimg" {
			custom = &opts[i]
			script = scripts[i]
		}
	}
	if custom == nil {
		t.Fatalf("no build for myimg (%+v)", opts)
	}
	if custom.BaseImage != image.CoiAlias {
		t.Errorf("base = %q, want %q, not the top-level images:leak", custom.BaseImage, image.CoiAlias)
	}
	if custom.Compression != "" {
		t.Errorf("compression = %q, want empty, not the top-level xz", custom.Compression)
	}
	if !strings.Contains(script, "echo own") {
		t.Errorf("build script = %q, want the profile's own commands", script)
	}
}
