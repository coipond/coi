package cli

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/spf13/cobra"
)

// configEnv splits what applyConfigEnv delivers: known values ([defaults.
// environment] entries with a value, forward_env names set on the host with
// their host values) and env_commands names only — a forward_env name unset
// on the host is not delivered and must not appear, and env_commands are
// never run just to list them.
func TestConfigEnv(t *testing.T) {
	t.Setenv("COI_TEST_FWD", "host")
	a := &App{cfg: &config.Config{Defaults: config.DefaultsConfig{
		Environment: map[string]string{"COI_TEST_STATIC": "v", "COI_TEST_EMPTY": ""},
		ForwardEnv:  []string{"COI_TEST_FWD", "COI_TEST_NOT_ON_HOST"},
		EnvCommands: map[string]string{"COI_TEST_MINTED": "printf x"},
	}}}

	values, names := a.configEnv()
	want := map[string]string{"COI_TEST_STATIC": "v", "COI_TEST_FWD": "host"}
	if !maps.Equal(values, want) {
		t.Errorf("values = %v, want %v", values, want)
	}
	if got := strings.Join(names, ","); got != "COI_TEST_MINTED" {
		t.Errorf("names = %q, want COI_TEST_MINTED", got)
	}
}

// The shell hands the env-config values and names to session.Setup, so the
// Bedrock check sees a sign-in delivered by coi's own config layers.
func TestConfigureSessionPhase_PassesConfigEnv(t *testing.T) {
	fakeIncusCases(t, "no-such", "", "", `*"version"*) printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *"info"*) exit 0 ;;
  *"image list"*) echo '[{"fingerprint":"aaa","aliases":[{"name":"coi-default"}]}]' ;;
`)
	t.Setenv("COI_TEST_FWD", "host")
	a := &App{cfg: loadOnDemandWithProfiles(t, "[defaults]\nforward_env = [\"COI_TEST_FWD\"]\n[defaults.environment]\nCOI_TEST_STATIC = \"v\"\n[defaults.env_commands]\nCOI_TEST_MINTED = \"printf x\"\n", nil)}
	cmd := &cobra.Command{Use: "shell"}
	cmd.Flags().StringVar(&a.profile, "profile", "", "")
	cmd.Flags().StringVar(&a.resume, "resume", "", "")
	cmd.Flags().StringVar(&a.continueSession, "continue", "", "")
	cmd.Flags().IntVar(&a.slot, "slot", 0, "")
	s := &shellState{absWorkspace: t.TempDir()}
	teardown, err := a.configureSessionPhase(cmd, s).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer teardown()
	wantValues := map[string]string{"COI_TEST_STATIC": "v", "COI_TEST_FWD": "host"}
	if got := s.setupOpts.ConfigEnv; !maps.Equal(got, wantValues) {
		t.Errorf("ConfigEnv = %v, want %v", got, wantValues)
	}
	if got := s.setupOpts.ConfigEnvNames; !slices.Equal(got, []string{"COI_TEST_MINTED"}) {
		t.Errorf("ConfigEnvNames = %v, want [COI_TEST_MINTED]", got)
	}
}

// applyConfigEnv reports each variable under the layer that actually set it:
// env_commands over forward_env over [defaults] environment. A forward_env name
// unset on the host is skipped, so a config value under the same name stays
// "set by config", and a name only present for another reason (TZ, HOME) is not
// claimed as forwarded.
func TestApplyConfigEnv_Sources(t *testing.T) {
	t.Setenv("COI_TEST_FWD", "host")
	t.Setenv("COI_TEST_BOTH", "host")
	a := &App{cfg: &config.Config{Defaults: config.DefaultsConfig{
		Environment: map[string]string{"STATIC": "v", "COI_TEST_UNSET": "cfg", "COI_TEST_BOTH": "cfg", "TOKEN": "cfg"},
		ForwardEnv:  []string{"COI_TEST_FWD", "COI_TEST_UNSET", "COI_TEST_BOTH", "COI_TEST_NOT_ON_HOST_TZ"},
		EnvCommands: map[string]string{"TOKEN": "printf minted"},
	}}}
	env := map[string]string{"HOME": "/home/code", "COI_TEST_NOT_ON_HOST_TZ": "Europe/Warsaw"}
	g, err := a.applyConfigEnv(env)
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(g.Minted, ","); got != "TOKEN" {
		t.Errorf("Minted = %q, want TOKEN", got)
	}
	if got := strings.Join(g.FromHost, ","); got != "COI_TEST_BOTH,COI_TEST_FWD" {
		t.Errorf("FromHost = %q, want COI_TEST_BOTH,COI_TEST_FWD", got)
	}
	if got := strings.Join(g.Configured, ","); got != "COI_TEST_UNSET,STATIC" {
		t.Errorf("Configured = %q, want COI_TEST_UNSET,STATIC", got)
	}
	if env["TOKEN"] != "minted" || env["COI_TEST_BOTH"] != "host" || env["COI_TEST_UNSET"] != "cfg" {
		t.Errorf("env values = %v", env)
	}
}
