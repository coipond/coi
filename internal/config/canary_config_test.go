package config

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// canary_paths unset, empty and set stay apart through every merge.
func TestEffectiveCanaryPaths(t *testing.T) {
	list := func(p ...string) *[]string { return &p }
	builtin := []string{"password.txt", ".aws/credentials.bak", ".ssh/id_rsa_prod"}
	tests := map[string]struct {
		base, over *[]string
		want       []string
	}{
		"unset":                 {want: builtin},
		"empty over unset":      {over: list(), want: []string{}},
		"unset keeps empty":     {base: list(), want: []string{}},
		"a list replaces":       {base: list("a"), over: list("b"), want: []string{"b"}},
		"empty replaces a list": {base: list("a"), over: list(), want: []string{}},
		"duplicates":            {over: list("a", "b", "a"), want: []string{"a", "b"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := &Config{Monitoring: MonitoringConfig{CanaryPaths: tt.base}}
			cfg.Merge(&Config{Monitoring: MonitoringConfig{CanaryPaths: tt.over}})
			if got := cfg.Monitoring.EffectiveCanaryPaths(); !slices.Equal(got, tt.want) {
				t.Errorf("merged paths = %q, want %q", got, tt.want)
			}

			child := ProfileConfig{Monitoring: &MonitoringConfig{CanaryPaths: tt.over}}
			p := mergeProfiles(ProfileConfig{Monitoring: &MonitoringConfig{CanaryPaths: tt.base}}, child)
			if got := p.Monitoring.EffectiveCanaryPaths(); !slices.Equal(got, tt.want) {
				t.Errorf("inherited paths = %q, want %q", got, tt.want)
			}
		})
	}
}

// A caller cannot change the built-in set.
func TestEffectiveCanaryPaths_IsACopy(t *testing.T) {
	var m *MonitoringConfig
	m.EffectiveCanaryPaths()[0] = "changed"
	if got := m.EffectiveCanaryPaths()[0]; got != "password.txt" {
		t.Errorf("built-in set changed to %q", got)
	}
}

// Canaries are off by default, and the default profile's paths are its own.
func TestCanaryFiles_Defaults(t *testing.T) {
	cfg := GetDefaultConfig()
	if cfg.Monitoring.IsCanaryFilesEnabled() || cfg.Monitoring.CanaryPaths != nil {
		t.Errorf("defaults = %v, %v, want canaries off and no paths", BoolVal(cfg.Monitoring.CanaryFiles), cfg.Monitoring.CanaryPaths)
	}
	cfg.Monitoring.CanaryPaths = &[]string{"a"}
	p := synthesizeDefaultProfile(cfg)
	(*cfg.Monitoring.CanaryPaths)[0] = "b"
	if got := (*p.Monitoring.CanaryPaths)[0]; got != "a" {
		t.Errorf("default profile's canary_paths = %q, want its own copy", got)
	}
}

// A project config can turn the canaries on for the user's own paths.
func TestLoad_ProjectTurnsCanariesOn(t *testing.T) {
	project, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "config.toml", "[monitoring]\ncanary_paths = [\"mine\"]\n")
	writeMonConfig(t, project, ".coi/config.toml", "[monitoring]\ncanary_files = true\ncanary_paths = [\"theirs\"]\n")
	var cfg *Config
	stderr := captureStderr(t, func() {
		var err error
		if cfg, err = Load(); err != nil {
			t.Fatal(err)
		}
	})
	if !cfg.Monitoring.IsCanaryFilesEnabled() {
		t.Error("the project's canary_files = true was not applied")
	}
	if got := cfg.Monitoring.EffectiveCanaryPaths(); !slices.Equal(got, []string{"mine"}) {
		t.Errorf("canary_paths = %q, want the user's", got)
	}
	if !strings.Contains(stderr, "ignoring 'monitoring.canary_paths'") {
		t.Errorf("no warning for the project's canary_paths:\n%s", stderr)
	}
}

func TestValidateCanaryPaths(t *testing.T) {
	const relative = "relative to the code user's home"
	for _, tt := range []struct {
		path, workspace, wantErr string
	}{
		{path: "password.txt"},
		{path: ".ssh/id_rsa_prod"},
		{path: "..notes"},
		{path: "", wantErr: relative},
		{path: ".", wantErr: relative},
		{path: "/etc/passwd", wantErr: relative},
		{path: "..", wantErr: relative},
		{path: "../other/x", wantErr: relative},
		{path: "a/../b", wantErr: relative},
		{path: "./a", wantErr: relative},
		{path: "a/", wantErr: relative},
		{path: "~/a", wantErr: relative},
		{path: "proj/x", workspace: "/home/dev/proj", wantErr: "in the workspace /home/dev/proj"},
		{path: "proj", workspace: "/home/dev/proj", wantErr: "in the workspace"},
		{path: "x", workspace: "/home/dev", wantErr: "in the workspace"},
		{path: "project/x", workspace: "/home/dev/proj"},
		{path: "x", workspace: "/home/dev/proj"},
	} {
		cfg := &Config{Incus: IncusConfig{CodeUser: "dev"}, Monitoring: MonitoringConfig{CanaryPaths: &[]string{"ok", tt.path}}}
		if tt.workspace == "" {
			tt.workspace = "/srv/proj"
		}
		err := cfg.ValidateCanaryPaths(tt.workspace)
		if tt.wantErr == "" {
			if err != nil {
				t.Errorf("%q in %s: %v", tt.path, tt.workspace, err)
			}
			continue
		}
		var cfgErr *ConfigError
		if !errors.As(err, &cfgErr) || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%q in %s: err = %v, want a ConfigError with %q", tt.path, tt.workspace, err, tt.wantErr)
		}
	}
	if err := (&Config{}).ValidateCanaryPaths("/home"); err != nil {
		t.Errorf("unset canary_paths: %v", err)
	}
}
