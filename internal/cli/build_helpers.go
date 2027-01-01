package cli

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/image"
	"github.com/coipond/coi/internal/session"
)

// resolveBuildScript returns the path to the build script to use.
// If build.Script is set, it verifies the file exists.
// If build.Commands are set, it creates a temporary script.
// Script takes precedence over commands.
// Returns the path, a cleanup function, and any error.
func resolveBuildScript(build *config.BuildConfig) (string, func(), error) {
	noop := func() {}

	// Script takes precedence over commands
	if build.Script != "" {
		scriptPath := build.Script
		if _, err := os.Stat(scriptPath); err != nil {
			return "", noop, fmt.Errorf("build script not found: %s", scriptPath)
		}
		return scriptPath, noop, nil
	}

	// Generate temporary script from commands
	if len(build.Commands) > 0 {
		tmpFile, err := os.CreateTemp("", "coi-build-*.sh")
		if err != nil {
			return "", noop, fmt.Errorf("failed to create temporary build script: %w", err)
		}

		// Write shebang and commands
		content := "#!/bin/bash\nset -e\n"
		for _, cmd := range build.Commands {
			content += cmd + "\n"
		}

		if _, err := tmpFile.WriteString(content); err != nil {
			tmpFile.Close()
			os.Remove(tmpFile.Name())
			return "", noop, fmt.Errorf("failed to write temporary build script: %w", err)
		}
		tmpFile.Close()

		if err := os.Chmod(tmpFile.Name(), 0o755); err != nil {
			os.Remove(tmpFile.Name())
			return "", noop, fmt.Errorf("failed to make temporary build script executable: %w", err)
		}

		cleanup := func() { os.Remove(tmpFile.Name()) }
		return tmpFile.Name(), cleanup, nil
	}

	return "", noop, fmt.Errorf("no build script or commands configured")
}

// ResolveImageName returns the effective image name using: config
// container.image (globally, per project, or per profile) > CoiAlias.
func ResolveImageName(cfg *config.Config) string {
	if cfg.Container.Image != "" {
		return cfg.Container.Image
	}
	return image.CoiAlias
}

// autoBuildProfile returns the profile the launch auto-build builds a custom
// image from: the resolved profile, except a [defaults] profile that does
// not declare an image of its own — it authors no custom image, so the
// top-level config builds the launch image instead, as a bare `coi build`
// does. A [defaults] profile that declares its own image stays the source:
// `coi build --profile` builds that image from the profile's raw build, and
// the auto-build must agree.
func (a *App) autoBuildProfile() string {
	if !a.profileFromDefault {
		return a.profile
	}
	p, err := a.cfg.LookupProfile(a.profile)
	if err != nil || p == nil || p.Container.Image == "" {
		return ""
	}
	return a.profile
}

// AutoBuildIfNeeded checks if the image is missing. When stdin is an
// interactive terminal it prompts the user to build the image on the spot;
// otherwise it returns an actionable error with build instructions.
// profileName is the profile the launch resolved, "" when none was selected.
func AutoBuildIfNeeded(cfg *config.Config, profileName, imageName string) error {
	exists, err := container.ImageExists(imageName)
	if err != nil {
		return fmt.Errorf("failed to check image: %w", err)
	}
	if exists {
		return nil
	}

	if !stdinIsTerminal() {
		return imageNotFoundError(imageName, profileName)
	}

	if !promptYesNo(buildPrompt(cfg, profileName, imageName)) {
		return imageNotFoundError(imageName, profileName)
	}

	return runInlineBuild(cfg, profileName, imageName)
}

// buildPrompt is the auto-build prompt. For a custom image it names the
// config file that set the build steps, so the user sees where the script
// that is about to run comes from before agreeing to the build. coi-default
// builds from the script embedded in the binary, so its prompt stays plain.
func buildPrompt(cfg *config.Config, profileName, imageName string) string {
	const ask = "Build it now? (~5 min) [y/N]: "
	if imageName != image.CoiAlias {
		if b, err := customBuildSource(cfg, profileName); err == nil && b.HasBuildConfig() {
			if file := b.StepsSource(); file != "" {
				return fmt.Sprintf("Image '%s' not found. Its build steps come from %q.\n%s", imageName, file, ask)
			}
		}
	}
	return fmt.Sprintf("Image '%s' not found. %s", imageName, ask)
}

// buildCommandFor returns the `coi build` command that builds the launch
// image: with a profile in use it names the profile that authors the image;
// with none, the bare command builds the image from the [container.build]
// section of the top-level or project config of the directory it runs in.
func buildCommandFor(profileName string) string {
	if profileName != "" {
		return fmt.Sprintf("coi build --profile %s", profileName)
	}
	return "coi build"
}

// projectDirClause names where a bare `coi build` authors the launch image:
// the command reads the config of the directory it runs in, so a no-profile
// remedy must name the project whose config sets the image.
const projectDirClause = " in the project directory whose config sets this image"

// imageNotFoundError returns the standard actionable error for a missing image.
// profileName is the profile the launch resolved, "" when none was selected.
func imageNotFoundError(imageName, profileName string) error {
	if imageName == image.CoiAlias {
		return fmt.Errorf("image '%s' not found — run 'coi build' first", imageName)
	}
	if profileName != "" {
		return fmt.Errorf("image '%s' not found — run '%s' first", imageName, buildCommandFor(profileName))
	}
	return fmt.Errorf("image '%s' not found — run '%s'%s: that config's [container.build] builds it", imageName, buildCommandFor(profileName), projectDirClause)
}

// stdinIsTerminal reports whether os.Stdin is connected to a real terminal;
// tests replace it to answer the build prompt.
var stdinIsTerminal = container.StdinIsTerminal

// promptYesNo prints prompt and reads a single line from stdin.
// Returns true only if the user types "y" or "Y".
func promptYesNo(prompt string) bool {
	fmt.Fprint(os.Stderr, prompt)
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "\nWarning: failed to read input: %v\n", err)
		}
		return false
	}
	answer := strings.TrimSpace(scanner.Text())
	return strings.EqualFold(answer, "y")
}

// runInlineBuild builds imageName using the same logic as `coi build`,
// driven by the already-resolved config (profile already applied, and with it
// the [network] policy the build container runs under). A custom image is
// built from the profile's own raw [container.build], never the merged one,
// so top-level build settings cannot leak into it.
func runInlineBuild(cfg *config.Config, profileName, imageName string) error {
	buildPool := cfg.Container.StoragePool
	if err := container.ValidateStoragePool(buildPool); err != nil {
		return err
	}

	if imageName == image.CoiAlias {
		// Validate the agent selection (#454) and warn if the image would be built
		// without the tool the user runs — same as `coi build`. cfg is already
		// resolved (profile applied), so there is no separate profile to consult.
		if err := prepareBuildAgents(cfg.Container.Build.Agents, effectiveToolName(cfg, nil)); err != nil {
			return err
		}

		opts := coiImageBuildOptions(&cfg.Container.Build, &cfg.Network, false, buildPool, stderrLogFn)
		fmt.Fprintf(os.Stderr, "Building image '%s'...\n", imageName)
		result := buildImage(imageBuildOptions(cfg, opts))
		if result.Error != nil {
			return fmt.Errorf("build failed: %w", result.Error)
		}
		if result.Skipped {
			fmt.Fprintf(os.Stderr, "\nImage '%s' already exists — skipping build.\n", imageName)
			return nil
		}
		fmt.Fprintf(os.Stderr, "\nImage '%s' built successfully!\n", imageName)
		recordBuildAndPrune(cfg, imageName, opts.BaseImage)
		return nil
	}

	// Custom image: built from the profile's own [container.build], as
	// `coi build --profile` does.
	b, err := customBuildSource(cfg, profileName)
	if err != nil {
		return err
	}
	if !b.HasBuildConfig() {
		if profileName != "" {
			return fmt.Errorf("cannot auto-build '%s': profile '%s' has no [container.build] section — add a build script or commands to the profile, then run '%s'", imageName, profileName, buildCommandFor(profileName))
		}
		return fmt.Errorf("cannot auto-build '%s': no [container.build] section in the top-level or project config — add a build script or commands to the config that sets this image, then run '%s' in that project's directory", imageName, buildCommandFor(profileName))
	}

	opts, cleanup, err := customImageBuildOptions(b, &cfg.Network, imageName, false, buildPool, stderrLogFn)
	if err != nil {
		return err
	}
	defer cleanup()

	fmt.Fprintf(os.Stderr, "Building image '%s' (base: %s)...\n", imageName, opts.BaseImage)
	result := buildImage(imageBuildOptions(cfg, opts))
	if result.Error != nil {
		return fmt.Errorf("build failed: %w", result.Error)
	}
	if result.Skipped {
		fmt.Fprintf(os.Stderr, "\nImage '%s' already exists — skipping build.\n", imageName)
		return nil
	}
	fmt.Fprintf(os.Stderr, "\nImage '%s' built successfully!\n", imageName)
	recordBuildAndPrune(cfg, imageName, opts.BaseImage)
	return nil
}

// customBuildSource returns the [container.build] a launch auto-build uses
// for a custom image: the authoring profile's own raw section, never merged
// with the resolved config — a top-level [container.build] is meant for
// coi-default, and a [defaults] profile applied at launch must not leak into
// a custom image either. With no authoring profile the source is the raw
// top-level + project [container.build] with no profile applied
// (Config.PreProfileBuild): the same source a bare `coi build` uses for that
// image. It is not the load-time "default" profile — that one misses a
// project overlay applied later and can be replaced by a trusted profile.
func customBuildSource(cfg *config.Config, profileName string) (*config.BuildConfig, error) {
	if profileName == "" {
		return cfg.PreProfileBuild(), nil
	}
	p, err := cfg.LookupProfile(profileName)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("profile '%s' not found", profileName)
	}
	return &p.Container.Build, nil
}

// coiDataDir returns the path to the ~/.coi directory used for Coi state files.
func coiDataDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".coi"), nil
}

// pruneUbuntuCache is image.PruneUbuntuCache; tests replace it.
var pruneUbuntuCache = image.PruneUbuntuCache

// recordBuildAndPrune records imageName's base in ~/.coi/image-meta.json,
// then removes the Ubuntu base caches no build needs.
func recordBuildAndPrune(cfg *config.Config, imageName, baseImage string) {
	dir, err := coiDataDir()
	if err != nil {
		return
	}
	image.RecordBuild(dir, imageName, baseImage)
	pruneUbuntuCache(dir, configuredBases(cfg), stderrLogFn)
}

// pruneAfterBuildAll removes the Ubuntu base caches no build needs once
// `coi build --all` has built at least one image.
func pruneAfterBuildAll(cfg *config.Config, built int) {
	if built == 0 {
		return
	}
	if dir, err := coiDataDir(); err == nil {
		pruneUbuntuCache(dir, configuredBases(cfg), stderrLogFn)
	}
}

// configuredBases returns every [container.build] base set in cfg or one of
// its profiles. A profile that fails to load is skipped.
func configuredBases(cfg *config.Config) []string {
	var bases []string
	if cfg.Container.Build.Base != "" {
		bases = append(bases, cfg.Container.Build.Base)
	}
	for _, name := range cfg.ProfileNames() {
		if p := cfg.GetProfile(name); p != nil && p.Container.Build.Base != "" && !slices.Contains(bases, p.Container.Build.Base) {
			bases = append(bases, p.Container.Build.Base)
		}
	}
	return bases
}

// CheckAndReportStaleBase checks whether imageName's recorded base was rebuilt
// more recently than imageName itself, and acts according to
// cfg.Container.StaleBaseCheck: "error" returns an error, "warn" prints to
// stderr and continues, "off" does nothing. Missing metadata is always silent.
// profileName is the profile the launch resolved, "" when none was selected.
func CheckAndReportStaleBase(cfg *config.Config, profileName, imageName string) error {
	dir, err := coiDataDir()
	if err != nil {
		return nil
	}

	result, stale := image.CheckStaleBase(dir, imageName)
	if !stale {
		return nil
	}

	// The check only fires for an existing image and `coi build` skips one
	// unless told to force, so the rebuild carries --force.
	rebuild := fmt.Sprintf("%s --force", buildCommandFor(profileName))
	remedy := fmt.Sprintf("run '%s' to rebuild", rebuild)
	if profileName == "" {
		remedy = fmt.Sprintf("run '%s'%s to rebuild it from that config's [container.build]", rebuild, projectDirClause)
	}

	msg := fmt.Sprintf(
		"image '%s' (built %s) is older than its base '%s' (rebuilt %s) — %s",
		result.ChildAlias,
		result.ChildBuiltAt.Format("2006-01-02 15:04 UTC"),
		result.BaseAlias,
		result.BaseBuiltAt.Format("2006-01-02 15:04 UTC"),
		remedy,
	)

	switch cfg.Container.StaleBaseCheck {
	case "error":
		return fmt.Errorf("%s", msg)
	case "off":
		return nil
	default: // "warn" and any unrecognised value
		fmt.Fprintf(os.Stderr, "WARNING: %s\n", msg)
		return nil
	}
}

// imageBuildOptions adds the configured [limits.network] egress cap to opts so
// the build container, which runs [container.build] commands that can come
// from an untrusted project config, is capped before it boots.
func imageBuildOptions(cfg *config.Config, opts image.BuildOptions) image.BuildOptions {
	opts.EgressRate = session.EgressRate(&cfg.Limits)
	return opts
}

// profileBuildOptions is imageBuildOptions for one `coi build --all` target:
// the profile's own egress cap wins over the top-level one, as it does when
// `coi build --profile` applies that profile.
func profileBuildOptions(cfg *config.Config, profile string, opts image.BuildOptions) image.BuildOptions {
	opts = imageBuildOptions(cfg, opts)
	if p := cfg.GetProfile(profile); p != nil {
		if rate := session.EgressRate(p.Limits); rate.Rate != "" {
			opts.EgressRate = rate
		}
	}
	return opts
}
