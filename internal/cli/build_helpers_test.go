package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/image"
	"github.com/coipond/coi/internal/session"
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

// With no profile selected no --profile value authors the image: the remedy
// for a missing image is a bare `coi build`, which builds it from the config
// that declares it — and `coi build` reads the config of the directory it
// runs in, so the remedy names that directory.
func TestImageNotFoundErrorNoProfileNamesBareBuild(t *testing.T) {
	err := imageNotFoundError("myimg", "")
	if msg := err.Error(); !strings.Contains(msg, "image 'myimg' not found — run 'coi build' in the project directory whose config sets this image: that config's [container.build] builds it") ||
		strings.Contains(msg, "--profile") {
		t.Fatalf("err = %v, want a bare 'coi build' remedy naming the authoring project directory, with no --profile", err)
	}
}

// The profile authors the image.
func TestImageNotFoundErrorProfileNamesItsBuild(t *testing.T) {
	err := imageNotFoundError("myimg", "rust")
	if msg := err.Error(); !strings.Contains(msg, "image 'myimg' not found — run 'coi build --profile rust' first") {
		t.Fatalf("err = %v, want the remedy to name 'coi build --profile rust'", err)
	}
}

// coi-default is built by a bare `coi build` whatever the profile.
func TestImageNotFoundErrorCoiDefaultNamesBareBuild(t *testing.T) {
	err := imageNotFoundError(image.CoiAlias, "rust")
	if msg := err.Error(); !strings.Contains(msg, "run 'coi build' first") ||
		strings.Contains(msg, "--profile") {
		t.Fatalf("err = %v, want a bare 'coi build' remedy with no --profile", err)
	}
}

// Wiring: proves AutoBuildIfNeeded passes its profile into the error; the
// direct helper tests stay green without that call.
func TestAutoBuildIfNeededMissingImageRemedyFollowsProfile(t *testing.T) {
	fakeIncusCases(t, "no-such", "", "", "*\"image list\"*) echo '[]' ;;\n")
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	origStdin := os.Stdin
	os.Stdin = devNull
	t.Cleanup(func() { os.Stdin = origStdin; devNull.Close() })

	cfg := loadOnDemandWithProfiles(t, "[container]\nimage = \"myimg\"\n", nil)
	if err := AutoBuildIfNeeded(cfg, "", "myimg"); err == nil ||
		!strings.Contains(err.Error(), "image 'myimg' not found — run 'coi build' in the project directory whose config sets this image") ||
		strings.Contains(err.Error(), "--profile") {
		t.Errorf("no-profile err = %v, want a bare 'coi build' remedy with no --profile", err)
	}
	if err := AutoBuildIfNeeded(cfg, "rust", "myimg"); err == nil ||
		!strings.Contains(err.Error(), "image 'myimg' not found — run 'coi build --profile rust' first") {
		t.Errorf("profile err = %v, want the remedy to name 'coi build --profile rust'", err)
	}
}

// Wiring: declining the build prompt must keep the profile in the remedy.
func TestAutoBuildIfNeededDeclinedBuildKeepsProfile(t *testing.T) {
	fakeIncusCases(t, "no-such", "", "", "*\"image list\"*) echo '[]' ;;\n")
	origTerm := stdinIsTerminal
	stdinIsTerminal = func() bool { return true }
	t.Cleanup(func() { stdinIsTerminal = origTerm })

	answer := filepath.Join(t.TempDir(), "answer")
	if err := os.WriteFile(answer, []byte("n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(answer)
	if err != nil {
		t.Fatal(err)
	}
	origStdin := os.Stdin
	os.Stdin = in
	t.Cleanup(func() { os.Stdin = origStdin; in.Close() })

	cfg := loadOnDemandWithProfiles(t, "[container]\nimage = \"myimg\"\n", nil)
	if err := AutoBuildIfNeeded(cfg, "rust", "myimg"); err == nil ||
		!strings.Contains(err.Error(), "image 'myimg' not found — run 'coi build --profile rust' first") {
		t.Fatalf("err = %v, want the remedy to name 'coi build --profile rust'", err)
	}
}

// writeStaleBaseMeta records each alias as built on images:base before the
// base was last rebuilt, so the stale-base check fires for it.
func writeStaleBaseMeta(t *testing.T, aliases ...string) {
	t.Helper()
	if len(aliases) == 0 {
		aliases = []string{"myimg"}
	}
	dir, err := coiDataDir()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	meta := map[string]image.BuildMeta{
		"images:base": {BuiltAt: now},
	}
	for _, alias := range aliases {
		meta[alias] = image.BuildMeta{BuiltAt: now.Add(-2 * time.Hour), BaseImage: "images:base"}
	}
	data, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "image-meta.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// The command that rebuilds the image depends on its author: the profile,
// or the config that declares the image when no profile does. The image
// exists when this message fires, so the command needs --force.
func TestCheckAndReportStaleBaseRemedyFollowsProfile(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t, "[container]\nstale_base_check = \"error\"\n", nil)
	writeStaleBaseMeta(t)

	if err := CheckAndReportStaleBase(cfg, "", "myimg"); err == nil ||
		!strings.Contains(err.Error(), "run 'coi build --force' in the project directory whose config sets this image to rebuild it from that config's [container.build]") ||
		strings.Contains(err.Error(), "--profile") {
		t.Errorf("no-profile err = %v, want a bare 'coi build --force' remedy naming the authoring project directory, with no --profile", err)
	}
	if err := CheckAndReportStaleBase(cfg, "rust", "myimg"); err == nil ||
		!strings.Contains(err.Error(), "run 'coi build --profile rust --force' to rebuild") {
		t.Errorf("profile err = %v, want the remedy to name 'coi build --profile rust --force'", err)
	}
}

// Wiring: proves the run phase passes the launch's profile to the
// stale-base check; the direct tests stay green without that call.
func TestValidateEnvRunStaleBaseRemedyFollowsProfile(t *testing.T) {
	fakeIncusCases(t, "no-such", "", "", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"myimg"},{"name":"work-img"}]}]' ;;
`)
	for _, tt := range []struct{ profile, want string }{
		{"", "run 'coi build --force' in the project directory whose config sets this image to rebuild it from that config's [container.build]"},
		{"rust", "run 'coi build --profile rust --force' to rebuild"},
	} {
		cfg := loadOnDemandWithProfiles(t, "[container]\nimage = \"myimg\"\nstale_base_check = \"error\"\n", nil)
		writeStaleBaseMeta(t, "myimg", "work-img")
		a := &App{cfg: cfg, profile: tt.profile}
		err := (&session.Pipeline{}).Run(t.Context(), a.validateEnvRunPhase(&runState{absWorkspace: t.TempDir()}))
		if err == nil || !strings.Contains(err.Error(), tt.want) ||
			(tt.profile == "" && strings.Contains(err.Error(), "--profile")) {
			t.Errorf("profile %q err = %v, want %q", tt.profile, err, tt.want)
		}
	}
}

// A [defaults] profile authors the launch image only when it declares one:
// without its own image the remedy stays bare, with one it names the profile.
// The phase must pass autoBuildProfile's answer, not the resolved name.
func TestValidateEnvRunStaleBaseDefaultsProfileAuthorship(t *testing.T) {
	fakeIncusCases(t, "no-such", "", "", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"myimg"},{"name":"work-img"}]}]' ;;
`)
	for _, tt := range []struct {
		profileImage string
		want         string
	}{
		{"", "run 'coi build --force' in the project directory whose config sets this image to rebuild it from that config's [container.build]"},
		{"work-img", "run 'coi build --profile work --force' to rebuild"},
	} {
		cfg := loadOnDemandWithProfiles(t,
			"[defaults]\nprofile = \"work\"\n[container]\nimage = \"myimg\"\nstale_base_check = \"error\"\n",
			map[string]string{"work": fmt.Sprintf("[container]\nimage = %q\n", tt.profileImage)})
		if err := cfg.ApplyProfile("work"); err != nil {
			t.Fatal(err)
		}
		writeStaleBaseMeta(t, "myimg", "work-img")
		a := &App{cfg: cfg, profile: "work", profileFromDefault: true}
		err := (&session.Pipeline{}).Run(t.Context(), a.validateEnvRunPhase(&runState{absWorkspace: t.TempDir()}))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("defaults image %q err = %v, want %q", tt.profileImage, err, tt.want)
		}
	}
}

// Wiring: proves the shell phase passes the launch's profile to the
// stale-base check.
func TestConfigureSessionShellStaleBaseRemedyFollowsProfile(t *testing.T) {
	fakeIncusCases(t, "no-such", "", "", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"myimg"},{"name":"work-img"}]}]' ;;
`)
	for _, tt := range []struct{ profile, want string }{
		{"", "run 'coi build --force' in the project directory whose config sets this image to rebuild it from that config's [container.build]"},
		{"rust", "run 'coi build --profile rust --force' to rebuild"},
	} {
		cfg := loadOnDemandWithProfiles(t, "[container]\nimage = \"myimg\"\nstale_base_check = \"error\"\n", nil)
		writeStaleBaseMeta(t, "myimg", "work-img")
		a := &App{cfg: cfg, profile: tt.profile}
		cmd := &cobra.Command{Use: "shell"}
		cmd.Flags().StringVar(&a.profile, "profile", tt.profile, "")
		cmd.Flags().StringVar(&a.resume, "resume", "", "")
		cmd.Flags().StringVar(&a.continueSession, "continue", "", "")
		cmd.Flags().IntVar(&a.slot, "slot", 0, "")
		err := (&session.Pipeline{}).Run(t.Context(), a.configureSessionPhase(cmd, &shellState{absWorkspace: t.TempDir()}))
		if err == nil || !strings.Contains(err.Error(), tt.want) ||
			(tt.profile == "" && strings.Contains(err.Error(), "--profile")) {
			t.Errorf("profile %q err = %v, want %q", tt.profile, err, tt.want)
		}
	}
}

// The `coi shell` launch judges a [defaults] profile's authorship the same
// way the run phase does.
func TestConfigureSessionShellStaleBaseDefaultsProfileAuthorship(t *testing.T) {
	fakeIncusCases(t, "no-such", "", "", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"myimg"},{"name":"work-img"}]}]' ;;
`)
	for _, tt := range []struct {
		profileImage string
		want         string
	}{
		{"", "run 'coi build --force' in the project directory whose config sets this image to rebuild it from that config's [container.build]"},
		{"work-img", "run 'coi build --profile work --force' to rebuild"},
	} {
		cfg := loadOnDemandWithProfiles(t,
			"[defaults]\nprofile = \"work\"\n[container]\nimage = \"myimg\"\nstale_base_check = \"error\"\n",
			map[string]string{"work": fmt.Sprintf("[container]\nimage = %q\n", tt.profileImage)})
		if err := cfg.ApplyProfile("work"); err != nil {
			t.Fatal(err)
		}
		writeStaleBaseMeta(t, "myimg", "work-img")
		a := &App{cfg: cfg, profile: "work", profileFromDefault: true}
		cmd := &cobra.Command{Use: "shell"}
		cmd.Flags().StringVar(&a.profile, "profile", "work", "")
		cmd.Flags().StringVar(&a.resume, "resume", "", "")
		cmd.Flags().StringVar(&a.continueSession, "continue", "", "")
		cmd.Flags().IntVar(&a.slot, "slot", 0, "")
		err := (&session.Pipeline{}).Run(t.Context(), a.configureSessionPhase(cmd, &shellState{absWorkspace: t.TempDir()}))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("defaults image %q err = %v, want %q", tt.profileImage, err, tt.want)
		}
	}
}
