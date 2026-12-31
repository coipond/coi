package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// ResolvedNetwork reports the [network] ApplyProfile would leave, so
// `coi build --all` picks the policy each profile's build container runs
// under without mutating the config it is planning from.
func TestResolvedNetwork(t *testing.T) {
	const top = "[network]\nmode = \"open\"\nallowed_ports = [80]\n"

	t.Run("a profile's [network] overrides", func(t *testing.T) {
		cfg := loadWithConfigs(t, top, "", map[string]string{
			"rust": "[network]\nmode = \"restricted\"\nallowed_ports = [443]\n",
		})
		net, err := cfg.ResolvedNetwork("rust")
		if err != nil {
			t.Fatal(err)
		}
		if net.Mode != NetworkModeRestricted {
			t.Errorf("mode = %q, want the profile's restricted", net.Mode)
		}
		if !reflect.DeepEqual(net.AllowedPorts, []int{443}) {
			t.Errorf("allowed_ports = %v, want the profile's [443]", net.AllowedPorts)
		}
		if cfg.Network.Mode != NetworkModeOpen {
			t.Errorf("the config's own mode changed to %q", cfg.Network.Mode)
		}
	})

	t.Run("a profile without [network] inherits", func(t *testing.T) {
		cfg := loadWithConfigs(t, top, "", map[string]string{
			"rust": "[container]\nimage = \"rusty\"\n",
		})
		net, err := cfg.ResolvedNetwork("rust")
		if err != nil {
			t.Fatal(err)
		}
		if net.Mode != NetworkModeOpen {
			t.Errorf("mode = %q, want the config's open", net.Mode)
		}
	})

	t.Run("an unknown profile fails", func(t *testing.T) {
		cfg := loadWithConfigs(t, top, "", nil)
		if _, err := cfg.ResolvedNetwork("nope"); err == nil {
			t.Error("ResolvedNetwork(nope) succeeded")
		}
	})

	t.Run("matches ApplyProfile", func(t *testing.T) {
		cfg := loadWithConfigs(t, top, "", map[string]string{
			"rust": "[network]\nmode = \"restricted\"\nallowed_ports = [443]\n",
		})
		resolved, err := cfg.ResolvedNetwork("rust")
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.ApplyProfile("rust"); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(resolved.Mode, cfg.Network.Mode) ||
			!reflect.DeepEqual(resolved.AllowedPorts, cfg.Network.AllowedPorts) {
			t.Errorf("resolved %+v, want what ApplyProfile leaves (%+v)", resolved, cfg.Network)
		}
	})
}

// StepsSource names the config file that set the build steps: the script's
// file when a script is set (it wins over commands), else the commands'.
func TestStepsSource(t *testing.T) {
	t.Run("script wins", func(t *testing.T) {
		b := &BuildConfig{
			Script:         "s.sh",
			ScriptSource:   "/a/config.toml",
			Commands:       []string{"echo"},
			CommandsSource: "/b/config.toml",
		}
		if got := b.StepsSource(); got != "/a/config.toml" {
			t.Errorf("StepsSource = %q, want the script's file", got)
		}
	})

	t.Run("commands otherwise", func(t *testing.T) {
		b := &BuildConfig{Commands: []string{"echo"}, CommandsSource: "/b/config.toml"}
		if got := b.StepsSource(); got != "/b/config.toml" {
			t.Errorf("StepsSource = %q, want the commands' file", got)
		}
	})

	t.Run("no steps, no source", func(t *testing.T) {
		if got := (&BuildConfig{}).StepsSource(); got != "" {
			t.Errorf("StepsSource = %q, want empty", got)
		}
	})

	// The loader records the file it read the steps from, so the prompt can
	// name it: the project config here, not the user config it merges into.
	t.Run("the loader records the file", func(t *testing.T) {
		cfg := loadWithConfigs(t, "[container.build]\nbase = \"img\"\n",
			"[container.build]\ncommands = [\"echo project\"]\n", nil)
		work, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(work, ".coi", "config.toml")
		if got := cfg.Container.Build.StepsSource(); got != want {
			t.Errorf("StepsSource = %q, want %s", got, want)
		}
	})

	t.Run("a script records its file too", func(t *testing.T) {
		cfg := loadWithConfigs(t, "", "[container.build]\nscript = \"build.sh\"\n", nil)
		work, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(work, ".coi", "config.toml")
		if got := cfg.Container.Build.StepsSource(); got != want {
			t.Errorf("StepsSource = %q, want %s", got, want)
		}
	})

	// A profile that sets its own steps carries their file with them, so the
	// resolved build a launch or `coi build --all` plans names the right file.
	t.Run("a profile's steps replace the inherited source", func(t *testing.T) {
		cfg := loadWithConfigs(t, "[container.build]\ncommands = [\"echo top\"]\n", "", map[string]string{
			"rust": "[container.build]\nscript = \"build.sh\"\n",
		})
		ctr, err := cfg.ResolvedContainer("rust")
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(os.Getenv("HOME"), ".coi", "profiles", "rust", "config.toml")
		if got := ctr.Build.StepsSource(); got != want {
			t.Errorf("StepsSource = %q, want %s", got, want)
		}
	})

	t.Run("an inherited build keeps the config's source", func(t *testing.T) {
		cfg := loadWithConfigs(t, "[container.build]\ncommands = [\"echo top\"]\n", "", map[string]string{
			"rust": "[container]\nimage = \"rusty\"\n",
		})
		ctr, err := cfg.ResolvedContainer("rust")
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(os.Getenv("HOME"), ".coi", "config.toml")
		if got := ctr.Build.StepsSource(); got != want {
			t.Errorf("StepsSource = %q, want %s", got, want)
		}
	})

	t.Run("a profile's own build names the profile file", func(t *testing.T) {
		cfg := loadWithConfigs(t, "", "", map[string]string{
			"rust": "[container.build]\ncommands = [\"echo rust\"]\n",
		})
		home := os.Getenv("HOME")
		profile, err := cfg.LookupProfile("rust")
		if err != nil || profile == nil {
			t.Fatalf("LookupProfile(rust) = %v, %v", profile, err)
		}
		want := filepath.Join(home, ".coi", "profiles", "rust", "config.toml")
		if got := profile.Container.Build.StepsSource(); got != want {
			t.Errorf("StepsSource = %q, want %s", got, want)
		}
	})
}
