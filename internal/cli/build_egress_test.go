package cli

import (
	"reflect"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/image"
)

// Every image build (coi build, build --all, the inline auto-build) caps its
// build container with the configured [limits.network] egress.
func TestNewImageBuilder_CarriesEgressCap(t *testing.T) {
	cfg := config.GetDefaultConfig()
	cfg.Limits.Network.Egress = "10Mbit"
	if got := imageBuildOptions(cfg, image.BuildOptions{}).EgressRate.Rate; got != "10Mbit" {
		t.Errorf("EgressRate = %q, want 10Mbit", got)
	}
	cfg.Limits.Network.Egress = ""
	if got := imageBuildOptions(cfg, image.BuildOptions{}).EgressRate.Rate; got != "" {
		t.Errorf("EgressRate = %q, want none", got)
	}
}

// `coi build --all` caps each build with the [limits.network] egress of the
// profile it builds, as `coi build --profile X` does, and with the top-level
// cap when that profile sets none.
func TestBuildAll_UsesEachProfilesEgressCap(t *testing.T) {
	profiles := map[string]string{
		"capped": "[container]\nimage = \"coi-capped\"\n[container.build]\ncommands = [\"echo hi\"]\n[limits.network]\negress = \"2Mbit\"\n",
		"plain":  "[container]\nimage = \"coi-plain\"\n[container.build]\ncommands = [\"echo hi\"]\n",
		"source": "[limits.network]\negress = \"3Mbit\"\n",
	}
	userConfig := "[defaults]\nprofile = \"source\"\n[limits.network]\negress = \"10Mbit\"\n"
	opts, _ := captureBuildOptions(t, profiles, userConfig, "build", "--all", "--profile", "plain")

	got := map[string]string{}
	for _, o := range opts {
		got[o.AliasName] = o.EgressRate.Rate
	}
	want := map[string]string{image.CoiAlias: "3Mbit", "coi-capped": "2Mbit", "coi-plain": "10Mbit"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("build caps = %v, want %v", got, want)
	}
}

// A single `coi build`, of coi-default and of a custom image, caps its build
// container with the configured egress.
func TestBuild_CarriesEgressCap(t *testing.T) {
	profiles := map[string]string{
		"custom": "[container]\nimage = \"coi-custom\"\n[container.build]\ncommands = [\"echo hi\"]\n",
	}
	userConfig := "[limits.network]\negress = \"10Mbit\"\n"
	for alias, args := range map[string][]string{
		image.CoiAlias: {"build"},
		"coi-custom":   {"build", "--profile", "custom"},
	} {
		opts, _ := captureBuildOptions(t, profiles, userConfig, args...)
		if len(opts) != 1 || opts[0].AliasName != alias || opts[0].EgressRate.Rate != "10Mbit" {
			t.Errorf("coi %v built %+v, want only %s with egress 10Mbit", args, opts, alias)
		}
	}
}

// The launch auto-build caps its build container the same way.
func TestRunInlineBuild_CarriesEgressCap(t *testing.T) {
	cfg := loadOnDemandWithProfiles(t, "[limits.network]\negress = \"10Mbit\"\n", map[string]string{
		"custom": "[container]\nimage = \"coi-custom\"\n[container.build]\ncommands = [\"echo hi\"]\n",
	})
	for alias, profile := range map[string]string{image.CoiAlias: "", "coi-custom": "custom"} {
		opts, _, err := captureInlineBuild(t, cfg, profile, alias)
		if err != nil {
			t.Fatal(err)
		}
		if opts == nil || opts.AliasName != alias || opts.EgressRate.Rate != "10Mbit" {
			t.Errorf("auto-build of %s = %+v, want egress 10Mbit", alias, opts)
		}
	}
}
