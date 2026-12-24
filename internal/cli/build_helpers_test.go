package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/image"
)

// captureInlineBuild runs runInlineBuild with a stub buildImage and returns
// the options of the build it ran (nil when it ran none) and the contents of
// the build script. The script is read inside the stub: cleanup removes the
// temporary file when runInlineBuild returns. The stub reports the build
// skipped, so nothing is recorded.
func captureInlineBuild(t *testing.T, cfg *config.Config, profileName, imageName string) (*image.BuildOptions, string, error) {
	t.Helper()
	var got *image.BuildOptions
	var script string
	orig := buildImage
	buildImage = func(o image.BuildOptions) *image.BuildResult {
		got = &o
		if b, err := os.ReadFile(o.BuildScript); err == nil {
			script = string(b)
		}
		return &image.BuildResult{Skipped: true}
	}
	t.Cleanup(func() { buildImage = orig })
	err := runInlineBuild(cfg, profileName, imageName)
	return got, script, err
}

// The launch auto-build builds a custom image from the profile's own
// [container.build]: the top-level base, compression and commands do not leak
// into it.
func TestRunInlineBuild_CustomImageUsesProfileRawBuild(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container.build]\nbase = \"images:leak\"\ncompression = \"xz\"\ncommands = [\"echo top\"]\n",
		map[string]string{
			"custom": "[container]\nimage = \"myimg\"\n[container.build]\ncommands = [\"echo own\"]\n",
		})
	if err := cfg.ApplyProfile("custom"); err != nil {
		t.Fatal(err)
	}

	opts, script, err := captureInlineBuild(t, cfg, "custom", "myimg")
	if err != nil {
		t.Fatal(err)
	}
	if opts == nil {
		t.Fatal("no build ran")
	}
	if opts.AliasName != "myimg" || opts.ImageType != "custom" {
		t.Errorf("built %q type %q, want custom image myimg", opts.AliasName, opts.ImageType)
	}
	if opts.BaseImage != image.CoiAlias {
		t.Errorf("base = %q, want %q, not the top-level images:leak", opts.BaseImage, image.CoiAlias)
	}
	if opts.Compression != "" {
		t.Errorf("compression = %q, want empty, not the top-level xz", opts.Compression)
	}
	if !strings.Contains(script, "echo own") || strings.Contains(script, "echo top") {
		t.Errorf("build script = %q, want the profile's own commands only", script)
	}
}

// A profile without its own [container.build] cannot be auto-built: the error
// names the profile, and no build runs.
func TestRunInlineBuild_CustomImageWithoutOwnBuildFails(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container.build]\ncommands = [\"echo top\"]\n",
		map[string]string{
			"custom": "[container]\nimage = \"myimg\"\n",
		})
	if err := cfg.ApplyProfile("custom"); err != nil {
		t.Fatal(err)
	}

	opts, _, err := captureInlineBuild(t, cfg, "custom", "myimg")
	if err == nil || !strings.Contains(err.Error(), "cannot auto-build 'myimg'") || !strings.Contains(err.Error(), "'custom'") ||
		!strings.Contains(err.Error(), "then run 'coi build --profile custom'") {
		t.Fatalf("err = %v, want cannot auto-build 'myimg' naming profile 'custom' and its build command", err)
	}
	if opts != nil {
		t.Error("no build must run when the profile has no [container.build]")
	}
}

// With no profile selected no --profile value authors the image: the remedy
// points at the config that sets the image and the directory `coi build` must
// run in to read that config — the launch may have overlaid another
// workspace's config, which `coi build` there would not see.
func TestRunInlineBuild_NoProfileWithoutBuildFails(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t, "[container]\nimage = \"myimg\"\n", nil)

	opts, _, err := captureInlineBuild(t, cfg, "", "myimg")
	if err == nil || !strings.Contains(err.Error(), "cannot auto-build 'myimg'") ||
		!strings.Contains(err.Error(), "top-level or project config") ||
		!strings.Contains(err.Error(), "add a build script or commands to the config that sets this image") ||
		!strings.Contains(err.Error(), "then run 'coi build' in that project's directory") ||
		strings.Contains(err.Error(), "--profile") {
		t.Fatalf("err = %v, want cannot auto-build 'myimg' pointing at the config that sets the image and its project directory", err)
	}
	if opts != nil {
		t.Error("no build must run when the config has no [container.build]")
	}
}

// With no profile selected the top-level [container.build] is the only build
// config, and the auto-build uses it.
func TestRunInlineBuild_NoProfileUsesTopLevelBuild(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container]\nimage = \"myimg\"\n[container.build]\ncommands = [\"echo top\"]\n",
		nil)

	opts, script, err := captureInlineBuild(t, cfg, "", "myimg")
	if err != nil {
		t.Fatal(err)
	}
	if opts == nil {
		t.Fatal("no build ran")
	}
	if opts.AliasName != "myimg" {
		t.Errorf("built %q, want myimg", opts.AliasName)
	}
	if !strings.Contains(script, "echo top") {
		t.Errorf("build script = %q, want the top-level commands", script)
	}
}

// The profile's [container.build] compression applies to the auto-build, as it
// does to `coi build --profile`.
func TestRunInlineBuild_ProfileCompressionApplied(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"",
		map[string]string{
			"custom": "[container]\nimage = \"myimg\"\n[container.build]\ncommands = [\"echo own\"]\ncompression = \"xz\"\n",
		})
	if err := cfg.ApplyProfile("custom"); err != nil {
		t.Fatal(err)
	}

	opts, _, err := captureInlineBuild(t, cfg, "custom", "myimg")
	if err != nil {
		t.Fatal(err)
	}
	if opts == nil {
		t.Fatal("no build ran")
	}
	if opts.Compression != "xz" {
		t.Errorf("compression = %q, want xz", opts.Compression)
	}
}

// The coi-default auto-build applies the resolved [container.build]
// compression, as `coi build` does.
func TestRunInlineBuild_CoiDefaultCompressionApplied(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container.build]\ncompression = \"xz\"\n", nil)

	opts, _, err := captureInlineBuild(t, cfg, "", image.CoiAlias)
	if err != nil {
		t.Fatal(err)
	}
	if opts == nil {
		t.Fatal("no build ran")
	}
	if opts.Compression != "xz" {
		t.Errorf("compression = %q, want xz", opts.Compression)
	}
	if opts.Force {
		t.Error("force = true, want false")
	}
}

// The coi-default auto-build builds on the configured storage pool and
// records the configured base once the build succeeds.
func TestRunInlineBuild_CoiDefaultUsesPoolAndRecordsBase(t *testing.T) {
	fakeIncusCases(t, "none", "", "", "  *\"storage list\"*) echo '[{\"name\":\"default\"},{\"name\":\"fast\"}]' ;;\n")
	cfg := loadOnDemandWithProfiles(t,
		"[container]\nstorage_pool = \"fast\"\n[container.build]\nbase = \"images:mybase\"\n", nil)

	var got *image.BuildOptions
	orig := buildImage
	buildImage = func(o image.BuildOptions) *image.BuildResult {
		got = &o
		return &image.BuildResult{}
	}
	t.Cleanup(func() { buildImage = orig })
	stubPruneUbuntuCache(t)

	if err := runInlineBuild(cfg, "", image.CoiAlias); err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("no build ran")
	}
	if got.StoragePool != "fast" {
		t.Errorf("storage pool = %q, want fast", got.StoragePool)
	}

	data, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".coi", "image-meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]image.BuildMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	if base := meta[image.CoiAlias].BaseImage; base != "images:mybase" {
		t.Errorf("recorded base = %q, want images:mybase", base)
	}
}

// A [defaults] profile that declares no image of its own does not author the
// custom-image build: the top-level config's [container.build] builds the
// image, so the printed remedy is a command that works.
func TestAutoBuildProfileDefaultsProfileTopLevelImage(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[defaults]\nprofile = \"work\"\n[container]\nimage = \"proj-img\"\n[container.build]\ncommands = [\"echo top\"]\n",
		map[string]string{
			"work": "[container]\npersistent = false\n",
		})
	if err := cfg.ApplyProfile("work"); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: cfg, profile: "work", profileFromDefault: true}

	if got := a.autoBuildProfile(); got != "" {
		t.Errorf("autoBuildProfile = %q, want \"\"", got)
	}
	opts, script, err := captureInlineBuild(t, cfg, a.autoBuildProfile(), "proj-img")
	if err != nil {
		t.Fatal(err)
	}
	if opts == nil || !strings.Contains(script, "echo top") {
		t.Errorf("opts = %+v script = %q, want a build from the top-level commands", opts, script)
	}
}

// A [defaults] profile with its own [container.build] but no image of its own
// must not contribute to the top-level custom image either: the auto-build
// must produce exactly what a bare `coi build` produces for that image — the
// top-level [container.build] with no profile applied.
func TestAutoBuildMatchesCoiBuildForTopLevelImage(t *testing.T) {
	top := "[defaults]\nprofile = \"work\"\n[container]\nimage = \"proj-img\"\n[container.build]\ncommands = [\"echo top\"]\n"
	profiles := map[string]string{
		"work": "[container.build]\nbase = \"images:work\"\ncompression = \"xz\"\n",
	}

	cfg := loadOnDemandWithProfiles(t, top, profiles)
	if err := cfg.ApplyProfile("work"); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: cfg, profile: "work", profileFromDefault: true}

	auto, autoScript, err := captureInlineBuild(t, cfg, a.autoBuildProfile(), "proj-img")
	if err != nil {
		t.Fatal(err)
	}
	if auto == nil {
		t.Fatal("no auto-build ran")
	}
	builds, buildScripts := captureBuildOptions(t, profiles, top, "build")
	if len(builds) != 1 {
		t.Fatalf("coi build ran %d builds, want 1", len(builds))
	}
	if auto.BaseImage != builds[0].BaseImage || auto.Compression != builds[0].Compression || autoScript != buildScripts[0] {
		t.Errorf("auto-build base=%q compression=%q script=%q, but `coi build` gives base=%q compression=%q script=%q",
			auto.BaseImage, auto.Compression, autoScript,
			builds[0].BaseImage, builds[0].Compression, buildScripts[0])
	}
}

// projectWorkspace creates a temp dir holding .coi/config.toml, for
// OverlayProjectConfig tests.
func projectWorkspace(t *testing.T, content string) string {
	t.Helper()
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".coi", "config.toml"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return ws
}

// A no-profile launch builds a project custom image from the project's own
// [container.build] even when the project config was overlaid after load —
// the `-w <dir>` / alias case, where config.Load never saw the workspace file.
func TestAutoBuildNoProfileProjectOverlay(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t, "", nil)
	ws := projectWorkspace(t, "[container]\nimage = \"proj-img\"\n[container.build]\ncommands = [\"echo proj\"]\n")
	if err := cfg.OverlayProjectConfig(ws); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: cfg}

	if got := a.autoBuildProfile(); got != "" {
		t.Errorf("autoBuildProfile = %q, want \"\"", got)
	}
	opts, script, err := captureInlineBuild(t, cfg, a.autoBuildProfile(), "proj-img")
	if err != nil {
		t.Fatal(err)
	}
	if opts == nil || opts.BaseImage != image.CoiAlias || !strings.Contains(script, "echo proj") {
		t.Errorf("opts = %+v script = %q, want a build from the project's commands", opts, script)
	}
}

// The same overlay applied after the [defaults] fallback was applied (the
// launch order): the fallback profile authors no image, so the project's
// [container.build] still builds the custom image.
func TestAutoBuildDefaultsProfileWithProjectOverlay(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[defaults]\nprofile = \"work\"\n",
		map[string]string{"work": "[container]\npersistent = false\n"})
	if err := cfg.ApplyProfile("work"); err != nil {
		t.Fatal(err)
	}
	ws := projectWorkspace(t, "[container]\nimage = \"proj-img\"\n[container.build]\ncommands = [\"echo proj\"]\n")
	if err := cfg.OverlayProjectConfig(ws); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: cfg, profile: "work", profileFromDefault: true}

	if got := a.autoBuildProfile(); got != "" {
		t.Errorf("autoBuildProfile = %q, want \"\"", got)
	}
	opts, script, err := captureInlineBuild(t, cfg, a.autoBuildProfile(), "proj-img")
	if err != nil {
		t.Fatal(err)
	}
	if opts == nil || !strings.Contains(script, "echo proj") {
		t.Errorf("opts = %+v script = %q, want a build from the project's commands", opts, script)
	}
}

// A trusted ~/.coi/profiles/default without a build does not replace the
// top-level [container.build] as the source of the top-level custom image.
func TestAutoBuildTrustedDefaultProfileNoBuild(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container]\nimage = \"proj-img\"\n[container.build]\ncommands = [\"echo top\"]\n",
		map[string]string{"default": "[container]\npersistent = false\n"})
	a := &App{cfg: cfg}

	if got := a.autoBuildProfile(); got != "" {
		t.Errorf("autoBuildProfile = %q, want \"\"", got)
	}
	opts, script, err := captureInlineBuild(t, cfg, a.autoBuildProfile(), "proj-img")
	if err != nil {
		t.Fatal(err)
	}
	if opts == nil || !strings.Contains(script, "echo top") {
		t.Errorf("opts = %+v script = %q, want a build from the top-level commands", opts, script)
	}
}

// A [defaults] profile that declares its own image authors that custom image:
// the top-level base, compression and commands do not leak into it.
func TestAutoBuildProfileDefaultsProfileOwnImage(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[defaults]\nprofile = \"rust\"\n[container.build]\nbase = \"images:leak\"\ncompression = \"xz\"\ncommands = [\"echo top\"]\n",
		map[string]string{
			"rust": "[container]\nimage = \"coi-rust\"\n[container.build]\ncommands = [\"echo own\"]\n",
		})
	if err := cfg.ApplyProfile("rust"); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: cfg, profile: "rust", profileFromDefault: true}

	if got := a.autoBuildProfile(); got != "rust" {
		t.Errorf("autoBuildProfile = %q, want rust", got)
	}
	opts, script, err := captureInlineBuild(t, cfg, a.autoBuildProfile(), "coi-rust")
	if err != nil {
		t.Fatal(err)
	}
	if opts == nil {
		t.Fatal("no build ran")
	}
	if opts.BaseImage != image.CoiAlias {
		t.Errorf("base = %q, want %q, not the top-level images:leak", opts.BaseImage, image.CoiAlias)
	}
	if opts.Compression != "" {
		t.Errorf("compression = %q, want empty, not the top-level xz", opts.Compression)
	}
	if !strings.Contains(script, "echo own") || strings.Contains(script, "echo top") {
		t.Errorf("build script = %q, want the profile's own commands only", script)
	}
}

// An explicitly selected profile is the build source even when it does not
// map to coi-default.
func TestAutoBuildProfileExplicitProfile(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container]\nimage = \"proj-img\"\n",
		map[string]string{
			"work": "[container]\npersistent = false\n",
		})
	if err := cfg.ApplyProfile("work"); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: cfg, profile: "work"}

	if got := a.autoBuildProfile(); got != "work" {
		t.Errorf("autoBuildProfile = %q, want work", got)
	}
}
