package cli

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/image"
	"github.com/coipond/coi/internal/tool"
	"github.com/spf13/cobra"
)

var buildForce bool

var buildAll bool

// buildImage builds an image from opts. Tests replace it to capture the
// options and skip the real Incus build.
var buildImage = func(opts image.BuildOptions) *image.BuildResult {
	return image.NewBuilder(opts).Build()
}

var buildCmd = &cobra.Command{
	Use:   "build",
	Short: "Build Incus image for AI coding sessions",
	Long: `Build an Incus image using a profile's build configuration.

By default, builds the "coi-default" image from the config with the selected
profile applied over ~/.coi/config.toml — the same resolution coi shell/run use.
A profile without its own [container.build] inherits the top-level agents, base,
compression and cloud_init. Use --profile to select a profile; with none, the
[defaults] profile applies, else the built-in default.

Use --all to build coi-default once plus every profile that has its own image
and [container.build]. Profiles that share the coi-default alias are skipped.

The build container runs under your [network] policy: restricted, open and
learn build under their own settings; allowlist and none build in restricted
mode with the private-network and metadata blocks on, so package downloads
still work.

Profile discovery for --all: global profiles (~/.coi/profiles/) are always
included. Project-local profiles (.coi/profiles/ in the current directory) are
only loaded when you run coi from inside that project directory. Run coi build
--all from your project directory to include its profiles.

Examples:
  coi build
  coi build --force
  coi build --profile rust-dev
  coi build --all
  coi build --all --force
`,
	Args: usageArgs(cobra.NoArgs),
	RunE: app.buildCommand,
}

func init() {
	buildCmd.Flags().BoolVarP(&buildForce, "force", "f", false, "Force rebuild even if image exists")
	buildCmd.Flags().BoolVarP(&buildAll, "all", "a", false, "Build coi-default once plus every profile with its own image and [container.build], visible from the current directory (global ~/.coi/profiles + project .coi/profiles)")
}

func (a *App) buildCommand(cmd *cobra.Command, args []string) error {
	// Check if Incus is available
	if !container.Available() {
		return container.IncusNotAvailableError()
	}

	// Check minimum Incus version
	if err := checkIncusVersion(); err != nil {
		return err
	}

	// Warn if kernel is too old (non-blocking)
	if warning := container.CheckKernelVersion(); warning != "" {
		fmt.Fprintf(os.Stderr, "%s\n", warning)
	}

	if buildAll {
		return a.buildAllProfiles(cmd)
	}

	// A bare `coi build` builds coi-default. Apply the [defaults] profile only
	// when it maps to coi-default (the same rule --all uses): a [defaults]
	// profile with its own image must not change what a bare build produces,
	// because coi health and install.sh tell the user to run `coi build` to get
	// coi-default. An explicit --profile is already applied by the root hook.
	if a.profile == "" && !cmd.Flags().Changed("profile") {
		name, err := buildDefaultSource(a.cfg)
		if err != nil {
			return err
		}
		if name != "" {
			if err := a.cfg.ApplyProfile(name); err != nil {
				return err
			}
			a.profile = name
			a.profileFromDefault = true
			container.Configure(a.cfg.Incus.Project, a.cfg.Incus.CodeUser, a.cfg.Incus.CodeUID)
		}
	}

	profileName := a.profile // from --profile or the [defaults] fallback
	if profileName == "" {
		profileName = "default"
	}

	p := a.cfg.GetProfile(profileName)
	if p == nil {
		return fmt.Errorf("profile '%s' not found", profileName)
	}

	// a.cfg.Container is the resolved config: the top-level [container] with
	// the selected profile applied. coi-default is built from it, so a profile
	// without its own [container.build] inherits the top-level agents, base,
	// compression and cloud_init — exactly as a launch resolves them.
	ctr := a.cfg.Container
	imageName := ctr.Image
	if imageName == "" {
		imageName = image.CoiAlias
	}
	if err := container.ValidateStoragePool(ctr.StoragePool); err != nil {
		return err
	}

	// For coi-default image: always use the embedded build script
	if imageName == image.CoiAlias {
		// Validate the agent selection (#454) and warn if the image would be built
		// without the tool the user actually runs.
		if err := prepareBuildAgents(ctr.Build.Agents, effectiveToolName(a.cfg, p)); err != nil {
			return err
		}

		opts := coiImageBuildOptions(&ctr.Build, &a.cfg.Network, buildForce, ctr.StoragePool, func(msg string) {
			fmt.Fprintf(os.Stderr, "%s\n", msg)
		})
		coiBaseImage := opts.BaseImage

		fmt.Fprintf(os.Stderr, "Building image '%s' from profile '%s'...\n", imageName, profileName)
		result := buildImage(imageBuildOptions(a.cfg, opts))

		if result.Error != nil {
			return fmt.Errorf("build failed: %w", result.Error)
		}

		if result.Skipped {
			fmt.Fprintf(os.Stderr, "\nImage '%s' already exists. Use --force to rebuild.\n", opts.AliasName)
			return nil
		}

		fmt.Fprintf(os.Stderr, "\nImage '%s' built successfully!\n", opts.AliasName)
		fmt.Fprintf(os.Stderr, "  Version: %s\n", result.VersionAlias)
		fmt.Fprintf(os.Stderr, "  Fingerprint: %s\n", result.Fingerprint)
		recordBuildAndPrune(a.cfg, opts.AliasName, coiBaseImage)
		return nil
	}

	// Custom profile build: uses the profile's own [container.build] (raw),
	// not the merged config — a top-level [container.build] base is meant for
	// coi-default and must not leak into a custom image. Same source the
	// launch auto-build resolves (customBuildSource).
	src, err := customBuildSource(a.cfg, a.profile)
	if err != nil {
		return err
	}
	if !src.HasBuildConfig() {
		if a.profile == "" {
			return fmt.Errorf("no [container.build] section in the top-level or project config — add a build script or commands there")
		}
		return fmt.Errorf("profile '%s' has no [container.build] section — add a build script or commands to the profile", profileName)
	}

	opts, cleanup, err := customImageBuildOptions(src, &a.cfg.Network, imageName, buildForce, ctr.StoragePool, stderrLogFn)
	if err != nil {
		return err
	}
	defer cleanup()

	from := fmt.Sprintf("profile '%s'", profileName)
	if a.profile == "" {
		from = "the top-level or project config"
	}
	fmt.Fprintf(os.Stderr, "Building image '%s' from %s (base: %s)...\n", imageName, from, opts.BaseImage)
	result := buildImage(imageBuildOptions(a.cfg, opts))

	if result.Error != nil {
		return fmt.Errorf("build failed: %w", result.Error)
	}

	if result.Skipped {
		fmt.Fprintf(os.Stderr, "\nImage '%s' already exists. Use --force to rebuild.\n", imageName)
		return nil
	}

	fmt.Fprintf(os.Stderr, "\nImage '%s' built successfully!\n", imageName)
	fmt.Fprintf(os.Stderr, "  Fingerprint: %s\n", result.Fingerprint)
	recordBuildAndPrune(a.cfg, imageName, opts.BaseImage)
	return nil
}

// buildTarget is one image `coi build --all` builds: the source profile, the
// image alias, the [container.build] to build it with, the [network] policy
// the build container runs under, the storage pool, and whether it is a
// custom image (from the profile's own build config) or the shared
// coi-default.
type buildTarget struct {
	profile string
	image   string
	build   config.BuildConfig
	network config.NetworkConfig
	pool    string
	custom  bool
}

// planBuildAll decides which images `coi build --all` builds and with which
// options, without touching Incus. Each image alias is built once, from the
// first profile in order that maps to it: coi-default from sourceProfile, and
// every custom image from the first profile that resolves to it. A later
// profile that maps to an already-planned alias is skipped; if it authored its
// own [container.build] and that build differs, warnings name it, since one
// alias cannot hold both.
func planBuildAll(cfg *config.Config, sourceProfile string) (targets []buildTarget, warnings []string) {
	// Order: the source profile first (so coi-default is built from it), then
	// "default", then the rest alphabetically.
	order := []string{sourceProfile}
	if sourceProfile != "default" {
		order = append(order, "default")
	}
	for _, name := range cfg.ProfileNames() {
		if name != sourceProfile && name != "default" {
			order = append(order, name)
		}
	}

	type plannedAlias struct {
		build  config.BuildConfig
		source string
	}
	planned := map[string]plannedAlias{}

	for _, name := range order {
		p := cfg.GetProfile(name)
		if p == nil {
			continue
		}
		ctr, err := cfg.ResolvedContainer(name)
		if err != nil {
			continue
		}
		net, err := cfg.ResolvedNetwork(name)
		if err != nil {
			continue
		}
		img := ctr.Image
		if img == "" {
			img = image.CoiAlias
		}
		isDefault := img == image.CoiAlias

		// coi-default is built from the resolved build (top-level inherited);
		// a custom image from the profile's own [container.build], which it
		// must have to author that image. The default row of a top-level
		// custom image has no authoring profile: it plans from the same
		// source a bare `coi build` uses (customBuildSource), not from a
		// trusted ~/.coi/profiles/default's own build.
		build := p.Container.Build
		if isDefault {
			build = ctr.Build
		} else if name == "default" && img == cfg.Container.Image {
			src, err := customBuildSource(cfg, "")
			if err != nil {
				continue
			}
			build = *src
			net = cfg.Network
		}
		if !isDefault && !build.HasBuildConfig() {
			continue
		}

		if prev, ok := planned[img]; ok {
			// img is already built from an earlier profile. A profile that
			// authored its own [container.build] and disagrees cannot fit the
			// one alias: name it. Built-in profiles mirror the top-level config
			// rather than author a build, so they never count as a conflict.
			if p.Source != "(built-in)" && buildHasSettings(p.Container.Build) && buildConfigDiffers(build, prev.build, !isDefault) {
				warnings = append(warnings, fmt.Sprintf(
					"profile '%s' sets [container.build] for image '%s', but '%s' is built once, from profile '%s'; set [container] image in '%s' to build it separately",
					name, img, img, prev.source, name))
			}
			continue
		}

		targets = append(targets, buildTarget{
			profile: name,
			image:   img,
			build:   build,
			network: net,
			pool:    ctr.StoragePool,
			custom:  !isDefault,
		})
		planned[img] = plannedAlias{build: build, source: name}
	}
	return targets, warnings
}

// buildConfigDiffers reports whether two [container.build] sections would build
// a different image. For coi-default the build is the embedded script, so only
// base, compression, agents and cloud-init change the result; for a custom
// image the build is the profile's own script/commands, so those (plus base
// and compression) decide.
func buildConfigDiffers(a, b config.BuildConfig, custom bool) bool {
	if a.Base != b.Base || a.Compression != b.Compression {
		return true
	}
	if custom {
		return a.Script != b.Script || !slices.Equal(a.Commands, b.Commands)
	}
	return !slices.Equal(a.Agents, b.Agents) ||
		a.IsCloudInitEnabled() != b.IsCloudInitEnabled()
}

// buildHasSettings reports whether a raw [container.build] sets any field — a
// profile authored build settings rather than inheriting the top-level ones.
// HasBuildConfig is narrower: it gates custom-image builds on a script or
// commands only.
func buildHasSettings(b config.BuildConfig) bool {
	return b.Base != "" || b.Script != "" || len(b.Commands) > 0 ||
		b.Compression != "" || len(b.Agents) > 0 || b.CloudInit != nil
}

// buildDefaultSource returns the profile a bare `coi build`, or the
// coi-default build of `coi build --all`, uses when the user selected none: the
// [defaults] profile, but only when it maps to the coi-default image. A
// [defaults] profile with its own image must not change what these build —
// coi health and install.sh tell the user to run `coi build` to get
// coi-default. It returns "" when no [defaults] profile is set or it maps to a
// custom image. An unknown [defaults] profile is an error.
func buildDefaultSource(cfg *config.Config) (string, error) {
	name, err := defaultsProfileName(cfg)
	if err != nil || name == "" {
		return "", err
	}
	ctr, err := cfg.ResolvedContainer(name)
	if err != nil {
		return "", nil
	}
	if ctr.Image == "" || ctr.Image == image.CoiAlias {
		return name, nil
	}
	return "", nil
}

// buildAllProfiles builds images for every profile that has a build
// configuration. coi-default is built once, from the resolved default (the
// [defaults] profile when it maps to coi-default, else "default"); profiles
// that share the coi-default alias are skipped. Custom-image profiles are built
// from their own [container.build]. Errors are collected and reported together.
func (a *App) buildAllProfiles(cmd *cobra.Command) error {
	// `coi build --all` builds every profile and ignores --profile. If one was
	// applied to a.cfg by the root hook, plan against a freshly loaded config so
	// that profile's [container] does not leak into the profiles --all builds.
	cfg := a.cfg
	if cmd.Flags().Changed("profile") {
		fresh, err := config.Load()
		if err != nil {
			return fmt.Errorf("failed to load config: %w", err)
		}
		cfg = fresh
	}

	source := "default"
	if name, err := buildDefaultSource(cfg); err != nil {
		return err
	} else if name != "" {
		source = name
	}

	targets, warnings := planBuildAll(cfg, source)
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", w)
	}

	var built, skipped, errored int
	var buildErrors []string

	for _, t := range targets {
		if err := container.ValidateStoragePool(t.pool); err != nil {
			buildErrors = append(buildErrors, fmt.Sprintf("  profile '%s': %v", t.profile, err))
			errored++
			continue
		}

		fmt.Fprintf(os.Stderr, "\n[%s] Building image '%s'...\n", t.profile, t.image)

		if !t.custom {
			// coi-default: validate the agent selection (#454) and warn if the
			// image would be built without the tool the user runs.
			if err := prepareBuildAgents(t.build.Agents, effectiveToolName(cfg, cfg.GetProfile(t.profile))); err != nil {
				buildErrors = append(buildErrors, fmt.Sprintf("  profile '%s': %v", t.profile, err))
				errored++
				continue
			}
			opts := coiImageBuildOptions(&t.build, &t.network, buildForce, t.pool, stderrLogFn)
			coiBaseImage := opts.BaseImage
			result := buildImage(profileBuildOptions(cfg, t.profile, opts))
			if result.Error != nil {
				buildErrors = append(buildErrors, fmt.Sprintf("  profile '%s': %v", t.profile, result.Error))
				errored++
				if errors.Is(result.Error, image.ErrInterrupted) {
					break // Ctrl-C ends the whole run, not just this image
				}
				continue
			}
			if result.Skipped {
				fmt.Fprintf(os.Stderr, "[%s] Image '%s' already exists (use --force to rebuild).\n", t.profile, t.image)
				skipped++
				continue
			}
			fmt.Fprintf(os.Stderr, "[%s] Image '%s' built successfully.\n", t.profile, t.image)
			if dir, err := coiDataDir(); err == nil {
				image.RecordBuild(dir, t.image, coiBaseImage)
			}
			built++
			continue
		}

		// Custom image: built from the profile's own [container.build].
		opts, cleanup, err := customImageBuildOptions(&t.build, &t.network, t.image, buildForce, t.pool, stderrLogFn)
		if err != nil {
			buildErrors = append(buildErrors, fmt.Sprintf("  profile '%s': %v", t.profile, err))
			errored++
			continue
		}
		result := buildImage(profileBuildOptions(cfg, t.profile, opts))
		cleanup()

		if result.Error != nil {
			buildErrors = append(buildErrors, fmt.Sprintf("  profile '%s': %v", t.profile, result.Error))
			errored++
			if errors.Is(result.Error, image.ErrInterrupted) {
				break // Ctrl-C ends the whole run, not just this image
			}
			continue
		}
		if result.Skipped {
			fmt.Fprintf(os.Stderr, "[%s] Image '%s' already exists (use --force to rebuild).\n", t.profile, t.image)
			skipped++
			continue
		}
		fmt.Fprintf(os.Stderr, "[%s] Image '%s' built successfully.\n", t.profile, t.image)
		if dir, err := coiDataDir(); err == nil {
			image.RecordBuild(dir, t.image, opts.BaseImage)
		}
		built++
	}

	pruneAfterBuildAll(cfg, built)

	fmt.Fprintf(os.Stderr, "\n--- Build summary ---\n")
	fmt.Fprintf(os.Stderr, "  Built:   %d\n", built)
	fmt.Fprintf(os.Stderr, "  Skipped: %d\n", skipped)
	fmt.Fprintf(os.Stderr, "  Failed:  %d\n", errored)

	if len(buildErrors) > 0 {
		return fmt.Errorf("%d build(s) failed:\n%s", errored, strings.Join(buildErrors, "\n"))
	}
	return nil
}

// coiImageBuildOptions returns the options for building the coi default image
// from a resolved [container.build]: the base image (base, else the stock
// base), compression, agent selection and cloud-init, plus the target storage
// pool and the [network] policy the build container runs under. Shared by
// `coi build`, `coi build --all` and the launch auto-build.
func coiImageBuildOptions(b *config.BuildConfig, network *config.NetworkConfig, force bool, pool string, logger func(string)) image.BuildOptions {
	base := image.BaseImage
	if b.Base != "" {
		base = b.Base
	}
	return image.BuildOptions{
		Force:       force,
		ImageType:   "coi",
		BaseImage:   base,
		AliasName:   image.CoiAlias,
		Description: "coi image (Docker + build tools + AI agents + GitHub CLI)",
		Compression: b.Compression,
		StoragePool: pool,
		Agents:      b.Agents,
		CloudInit:   b.IsCloudInitEnabled(),
		Network:     network,
		Logger:      logger,
	}
}

// customImageBuildOptions returns the options for building a custom image
// from a raw [container.build]: its script or commands, base (else
// coi-default), compression, the target storage pool and the [network]
// policy the build container runs under. Shared by `coi build`, `coi build
// --all` and the launch auto-build, so a custom image is always authored by
// one profile's own section and a top-level [container.build] cannot leak
// into it. The returned cleanup removes the temporary script generated from
// commands; callers run it after the build.
func customImageBuildOptions(b *config.BuildConfig, network *config.NetworkConfig, imageName string, force bool, pool string, logger func(string)) (image.BuildOptions, func(), error) {
	scriptPath, cleanup, err := resolveBuildScript(b)
	if err != nil {
		return image.BuildOptions{}, cleanup, err
	}
	baseImage := b.Base
	if baseImage == "" {
		baseImage = image.CoiAlias
	}
	return image.BuildOptions{
		ImageType:   "custom",
		AliasName:   imageName,
		Description: fmt.Sprintf("Custom image (%s)", imageName),
		BaseImage:   baseImage,
		BuildScript: scriptPath,
		Force:       force,
		Compression: b.Compression,
		StoragePool: pool,
		Network:     network,
		Logger:      logger,
	}, cleanup, nil
}

// validateBuildAgents checks that every name in a [container.build] agents list is a
// supported agent (the tool registry is the single source of truth). Empty is valid
// (installs the default agent set). Issue #454.
func validateBuildAgents(agents []string) error {
	if len(agents) == 0 {
		return nil
	}
	supported := tool.ListSupported()
	known := make(map[string]bool, len(supported))
	for _, s := range supported {
		known[s] = true
	}
	for _, a := range agents {
		if !known[a] {
			return fmt.Errorf("unknown agent %q in [container.build] agents (supported: %s)", a, strings.Join(supported, ", "))
		}
	}
	return nil
}

// effectiveToolName resolves the AI tool the user actually runs: the profile's
// [tool] name override when set, else the top-level config, defaulting to claude.
// p may be nil (e.g. the auto-build path, which works from an already-resolved cfg).
func effectiveToolName(cfg *config.Config, p *config.ProfileConfig) string {
	name := cfg.Tool.Name
	if p != nil && p.Tool != nil && p.Tool.Name != "" {
		name = p.Tool.Name
	}
	if name == "" {
		name = "claude"
	}
	return name
}

// prepareBuildAgents validates the [container.build] agents selection and warns
// when it omits the tool the user runs, so the "image built without your tool ->
// cryptic exit 127 later" footgun surfaces at build time. Shared by every
// coi-default build entry point — `coi build`, `coi build --all`, and the
// auto-build on `coi run`/`coi shell` — so they cannot drift. Issue #454.
func prepareBuildAgents(agents []string, toolName string) error {
	if err := validateBuildAgents(agents); err != nil {
		return err
	}
	if toolName == "" {
		toolName = "claude"
	}
	if !tool.IsBuiltin(toolName) {
		if _, err := tool.Get(toolName); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: [tool] name: %v\n", err)
			return nil
		}
		fmt.Fprintf(os.Stderr,
			"Warning: your configured tool %q is declared in ~/.coi/tools, and coi build does not install it; "+
				"%s, or coi shell/run will fail\n",
			toolName, declaredToolRemedy)
		return nil
	}
	// An unset selection installs the default agent set, which does not include
	// opt-in agents like codex (#698) — check the tool against what will
	// actually be installed so the warning still fires for those.
	effective := agents
	if len(effective) == 0 {
		effective = tool.DefaultBuildAgents()
	}
	for _, a := range effective {
		if a == toolName {
			return nil
		}
	}
	fmt.Fprintf(os.Stderr,
		"Warning: building the image without your configured tool %q (agents = %s); "+
			"add %q to [container.build] agents or change [tool] name, "+
			"or coi shell/run will fail\n",
		toolName, strings.Join(effective, ", "), toolName)
	return nil
}
