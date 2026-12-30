package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/image"
)

// Every build entry point hands the builder the [network] policy that applies
// to it: the config's own for a bare `coi build`, the profile's for
// --profile, and each profile's own for its image under --all.
func TestBuildPassesNetworkPolicy(t *testing.T) {
	profiles := map[string]string{
		"rust": "[network]\nmode = \"restricted\"\nallowed_ports = [443]\n",
		"open": "[container]\nimage = \"img-open\"\n[container.build]\ncommands = [\"echo open\"]\n[network]\nmode = \"open\"\n",
	}
	user := "[network]\nmode = \"learn\"\n"

	t.Run("bare build uses the config's policy", func(t *testing.T) {
		opts, _ := captureBuildOptions(t, profiles, user, "build")
		if len(opts) != 1 || opts[0].Network == nil {
			t.Fatalf("opts = %+v, want one build with a policy", opts)
		}
		if opts[0].Network.Mode != config.NetworkModeLearn {
			t.Errorf("mode = %q, want learn", opts[0].Network.Mode)
		}
	})

	t.Run("--profile uses the profile's policy", func(t *testing.T) {
		opts, _ := captureBuildOptions(t, profiles, user, "build", "--profile", "rust")
		if len(opts) != 1 || opts[0].Network == nil {
			t.Fatalf("opts = %+v, want one build with a policy", opts)
		}
		if opts[0].Network.Mode != config.NetworkModeRestricted {
			t.Errorf("mode = %q, want restricted", opts[0].Network.Mode)
		}
		if len(opts[0].Network.AllowedPorts) != 1 || opts[0].Network.AllowedPorts[0] != 443 {
			t.Errorf("allowed_ports = %v, want [443]", opts[0].Network.AllowedPorts)
		}
	})

	t.Run("a profile's custom image uses its own policy", func(t *testing.T) {
		opts, _ := captureBuildOptions(t, profiles, user, "build", "--profile", "open")
		if len(opts) != 1 || opts[0].Network == nil {
			t.Fatalf("opts = %+v, want one build with a policy", opts)
		}
		if opts[0].AliasName != "img-open" || opts[0].Network.Mode != config.NetworkModeOpen {
			t.Errorf("built %q mode %v, want img-open under open", opts[0].AliasName, opts[0].Network.Mode)
		}
	})

	t.Run("--all uses each profile's policy", func(t *testing.T) {
		opts, _ := captureBuildOptions(t,
			map[string]string{
				"plain": "[container.build]\nagents = [\"claude\"]\n",
				"open":  "[container]\nimage = \"img-open\"\n[container.build]\ncommands = [\"echo open\"]\n[network]\nmode = \"open\"\n",
			},
			"[defaults]\nprofile = \"plain\"\n[network]\nmode = \"learn\"\n",
			"build", "--all")
		var forImage, forDefault *config.NetworkConfig
		for _, o := range opts {
			switch o.AliasName {
			case "img-open":
				forImage = o.Network
			case image.CoiAlias:
				forDefault = o.Network
			}
		}
		if forImage == nil || forImage.Mode != config.NetworkModeOpen {
			t.Errorf("img-open policy = %+v, want open", forImage)
		}
		if forDefault == nil || forDefault.Mode != config.NetworkModeLearn {
			t.Errorf("coi-default policy = %+v, want the config's learn", forDefault)
		}
	})
}

// The launch auto-build builds under the resolved policy of the launch it
// came from, for a custom image and for coi-default.
func TestRunInlineBuildPassesNetworkPolicy(t *testing.T) {
	t.Run("custom image", func(t *testing.T) {
		cfg := loadOnDemandWithProfiles(t,
			"[container]\nimage = \"myimg\"\n[container.build]\ncommands = [\"echo hi\"]\n[network]\nmode = \"open\"\n",
			nil)
		if err := cfg.ApplyProfile("default"); err != nil {
			t.Fatal(err)
		}
		opts, _, err := captureInlineBuild(t, cfg, "default", "myimg")
		if err != nil {
			t.Fatal(err)
		}
		if opts == nil || opts.Network == nil {
			t.Fatalf("opts = %+v, want a build with a policy", opts)
		}
		if opts.Network.Mode != config.NetworkModeOpen {
			t.Errorf("mode = %q, want open", opts.Network.Mode)
		}
	})

	t.Run("coi-default", func(t *testing.T) {
		cfg := loadOnDemandWithProfiles(t, "[network]\nmode = \"restricted\"\nallowed_ports = [443]\n", nil)
		opts, _, err := captureInlineBuild(t, cfg, "", image.CoiAlias)
		if err != nil {
			t.Fatal(err)
		}
		if opts == nil || opts.Network == nil {
			t.Fatalf("opts = %+v, want a build with a policy", opts)
		}
		if opts.Network.Mode != config.NetworkModeRestricted {
			t.Errorf("mode = %q, want restricted", opts.Network.Mode)
		}
	})
}

// The auto-build prompt names the config file the build steps come from, so
// the user sees what is about to run before agreeing. coi-default builds from
// the script embedded in the binary, so its prompt stays plain, as does a
// custom image with no build steps to name.
func TestBuildPromptNamesConfigFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".coi")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	userPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(userPath, []byte(
		"[container]\nimage = \"myimg\"\n[container.build]\ncommands = [\"echo hi\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadOnDemand()
	if err != nil {
		t.Fatal(err)
	}

	got := buildPrompt(cfg, "default", "myimg")
	if !strings.Contains(got, userPath) {
		t.Errorf("prompt = %q, want it to name %s", got, userPath)
	}
	if !strings.Contains(got, "Build it now?") {
		t.Errorf("prompt = %q, want the build question", got)
	}

	if got := buildPrompt(cfg, "default", image.CoiAlias); strings.Contains(got, userPath) {
		t.Errorf("coi-default prompt = %q, want the plain question", got)
	}

	// A custom image whose steps come from a profile names the profile file.
	profiles := map[string]string{
		"p": "[container]\nimage = \"pimg\"\n[container.build]\ncommands = [\"echo p\"]\n",
	}
	pcfg := loadOnDemandWithProfiles(t, "[container]\nimage = \"pimg\"\n", profiles)
	got = buildPrompt(pcfg, "p", "pimg")
	if !strings.Contains(got, filepath.Join(".coi", "profiles", "p", "config.toml")) {
		t.Errorf("prompt = %q, want it to name the profile's config file", got)
	}
}

// captureBuildAllInterrupt drives `coi build --all` with a stub buildImage
// that reports ErrInterrupted on the nth build, and returns the aliases of
// every build it was asked to run.
func captureBuildAllInterrupt(t *testing.T, profiles map[string]string, userConfig string, failAt int) []string {
	t.Helper()
	fakeIncusLog(t)
	var attempted []string
	orig := buildImage
	buildImage = func(o image.BuildOptions) *image.BuildResult {
		attempted = append(attempted, o.AliasName)
		if len(attempted) == failAt {
			return &image.BuildResult{Error: image.ErrInterrupted}
		}
		return &image.BuildResult{Skipped: true}
	}
	t.Cleanup(func() { buildImage = orig })
	_ = executeWithProfiles(t, profiles, userConfig, "build", "--all")
	return attempted
}

// Ctrl-C ends the whole `--all` run, not just the image it struck: the break
// after a coi-default error and the one after a custom-image error are two
// different paths.
func TestBuildAllStopsOnInterrupt(t *testing.T) {
	profiles := map[string]string{
		"a": "[container]\nimage = \"img-a\"\n[container.build]\ncommands = [\"echo a\"]\n",
		"b": "[container]\nimage = \"img-b\"\n[container.build]\ncommands = [\"echo b\"]\n",
	}
	user := "[container.build]\ncommands = [\"echo top\"]\n"

	got := captureBuildAllInterrupt(t, profiles, user, 1)
	if len(got) != 1 || got[0] != image.CoiAlias {
		t.Errorf("interrupted at coi-default: attempted %v, want [%s]", got, image.CoiAlias)
	}

	got = captureBuildAllInterrupt(t, profiles, user, 2)
	if len(got) != 2 || got[0] != image.CoiAlias || !strings.HasPrefix(got[1], "img-") {
		t.Errorf("interrupted at the first custom image: attempted %v, want [coi-default img-*]", got)
	}
}

// The default row of a top-level custom image has no authoring profile, so its
// build container runs under the config's own [network], not a default
// profile's.
func TestPlanBuildAllTopLevelCustomImageUsesConfigNetwork(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t,
		"[container]\nimage = \"topcustom\"\n[container.build]\ncommands = [\"echo top\"]\n[network]\nmode = \"open\"\n",
		map[string]string{"default": "[network]\nmode = \"restricted\"\n"})
	targets, _ := planBuildAll(cfg, "default")
	var found *config.NetworkConfig
	for i := range targets {
		if targets[i].image == "topcustom" {
			found = &targets[i].network
		}
	}
	if found == nil {
		t.Fatalf("no target for the top-level custom image: %+v", targets)
	}
	if found.Mode != config.NetworkModeOpen {
		t.Errorf("mode = %q, want the config's open", found.Mode)
	}
}

// seedBuildPerfConfig writes a home config plus n profiles, each with its own
// [container.build] and [network], and points HOME at it.
func seedBuildPerfConfig(b *testing.B, n int) {
	b.Helper()
	home := b.TempDir()
	b.Setenv("HOME", home)
	b.Setenv("COI_CONFIG", "")
	b.Chdir(b.TempDir())
	if err := os.MkdirAll(filepath.Join(home, ".coi"), 0o755); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".coi", "config.toml"),
		[]byte("[network]\nmode = \"restricted\"\n[container.build]\ncommands = [\"true\"]\n"), 0o600); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < n; i++ {
		dir := filepath.Join(home, ".coi", "profiles", fmt.Sprintf("p%03d", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		body := fmt.Sprintf("[container]\nimage = \"img-%d\"\n[container.build]\ncommands = [\"echo %d\"]\n"+
			"[network]\nmode = \"allowlist\"\nallowed_domains = [\"a.example.com\", \"b.example.com\"]\n", i, i)
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(body), 0o600); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkBuildPerf measures the two config reads a build does before it
// builds anything: `config.Load`, which records the file each profile's build
// steps came from, and `planBuildAll`, which resolves each profile's network
// policy. Both run once per `coi build --all`, in front of builds that take
// minutes, so they must stay cheap as the profile count grows.
//
// Run with: go test -run '^$' -bench BenchmarkBuildPerf ./internal/cli/
func BenchmarkBuildPerf(b *testing.B) {
	for _, n := range []int{1, 10, 100} {
		b.Run(fmt.Sprintf("load/%d", n), func(b *testing.B) {
			seedBuildPerfConfig(b, n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := config.Load(); err != nil {
					b.Fatal(err)
				}
			}
		})

		b.Run(fmt.Sprintf("plan-all/%d", n), func(b *testing.B) {
			seedBuildPerfConfig(b, n)
			cfg, err := config.Load()
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				targets, _ := planBuildAll(cfg, "default")
				if len(targets) < n {
					b.Fatalf("%d profiles planned %d targets", n, len(targets))
				}
			}
		})
	}
}
