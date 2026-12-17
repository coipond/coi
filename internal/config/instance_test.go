package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/instance"
)

func writeInstanceConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// The backend is set once, in the embedded default config; no code supplies it.
func TestDefaultConfigSetsBackendExplicitly(t *testing.T) {
	if got := GetDefaultConfig().Container.Backend; got != "container" {
		t.Errorf("default [container] backend = %q, want container", got)
	}
	if !strings.Contains(string(EmbeddedDefaultConfig), `backend = "container"`) {
		t.Error("the embedded default config does not set backend")
	}
}

func TestInstanceType(t *testing.T) {
	for _, tc := range []struct {
		backend string
		want    instance.Kind
		wantErr string
	}{
		{"container", instance.KindContainer, ""},
		{"vm", instance.KindVM, ""},
		{"", "", `allowed values are "container" and "vm"`},
		{"qemu", "", `allowed values are "container" and "vm"`},
	} {
		cfg := &Config{Container: ContainerConfig{Backend: tc.backend}}
		got, err := cfg.InstanceType()
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("backend %q: err = %v, want containing %q", tc.backend, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got.Kind() != tc.want {
			t.Errorf("backend %q: got %v, %v", tc.backend, got, err)
		}
	}
}

func TestMerge_BackendOverrides(t *testing.T) {
	base := GetDefaultConfig()
	base.Merge(&Config{Container: ContainerConfig{Backend: "vm"}})
	if base.Container.Backend != "vm" {
		t.Errorf("backend = %q after merging vm", base.Container.Backend)
	}
	base.Merge(&Config{})
	if base.Container.Backend != "vm" {
		t.Errorf("an unset backend in the overlay cleared it: %q", base.Container.Backend)
	}
}

func TestLoad_BackendFromTrustedConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", writeInstanceConfig(t, "[container]\nbackend = \"vm\"\n"))
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Container.Backend != "vm" {
		t.Errorf("trusted backend = %q, want vm", cfg.Container.Backend)
	}
}

// An unknown backend fails the load, naming the value and the allowed ones.
func TestLoad_BackendUnknownOrEmptyIsError(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"qemu", `"qemu"`},
	} {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("COI_CONFIG", writeInstanceConfig(t, "[container]\nbackend = \""+tc.value+"\"\n"))
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), `allowed values are "container" and "vm"`) {
			t.Errorf("backend %q: Load err = %v", tc.value, err)
		}
	}
}

// A project config may choose "vm": it only adds isolation.
func TestLoadConfigFileScoped_UntrustedVMIsHonoured(t *testing.T) {
	path := writeInstanceConfig(t, "[container]\nbackend = \"vm\"\n")
	cfg := GetDefaultConfig()
	out := captureStderr(t, func() {
		if err := loadConfigFileScoped(cfg, path, false); err != nil {
			t.Fatal(err)
		}
	})
	if cfg.Container.Backend != "vm" || out != "" {
		t.Errorf("backend %q, stderr %q; want vm and no warning", cfg.Container.Backend, out)
	}
}

// A project "container" that would move a trusted "vm" back is stripped with a
// warning and recorded as a refusal.
func TestLoadConfigFileScoped_UntrustedContainerCannotDowngradeVM(t *testing.T) {
	cfg := GetDefaultConfig()
	cfg.Container.Backend = "vm"
	path := writeInstanceConfig(t, "[container]\nbackend = \"container\"\n")
	out := captureStderr(t, func() {
		if err := loadConfigFileScoped(cfg, path, false); err != nil {
			t.Fatal(err)
		}
	})
	if cfg.Container.Backend != "vm" {
		t.Errorf("backend = %q, want the trusted vm kept", cfg.Container.Backend)
	}
	if !strings.Contains(out, "WARNING") || !strings.Contains(out, "cannot downgrade") {
		t.Errorf("no downgrade warning: %q", out)
	}
	if len(cfg.UntrustedRefusals()) == 0 {
		t.Error("the downgrade was dropped without a recorded refusal")
	}
}

// A project "container" over a trusted "container" downgrades nothing: no
// warning, no refusal.
func TestLoadConfigFileScoped_UntrustedContainerOverContainerIsQuiet(t *testing.T) {
	cfg := GetDefaultConfig()
	path := writeInstanceConfig(t, "[container]\nbackend = \"container\"\n")
	out := captureStderr(t, func() {
		if err := loadConfigFileScoped(cfg, path, false); err != nil {
			t.Fatal(err)
		}
	})
	if cfg.Container.Backend != "container" || out != "" || len(cfg.UntrustedRefusals()) != 0 {
		t.Errorf("backend %q, stderr %q, refusals %v", cfg.Container.Backend, out, cfg.UntrustedRefusals())
	}
}

func TestLoadConfigFileScoped_TrustedBackendApplied(t *testing.T) {
	path := writeInstanceConfig(t, "[container]\nbackend = \"vm\"\n")
	cfg := GetDefaultConfig()
	if err := loadConfigFileScoped(cfg, path, true); err != nil {
		t.Fatal(err)
	}
	if cfg.Container.Backend != "vm" {
		t.Errorf("trusted backend = %q, want vm", cfg.Container.Backend)
	}
}

// With backend = "vm" the shipped container-only limit defaults are unset so
// the default VM config passes the limits refusal, cpu and memory limits stay,
// and a container-only limit a config file set stays and is refused.
func TestBackendVM_DropsShippedContainerOnlyLimits(t *testing.T) {
	cfg := loadWithConfigs(t, "[container]\nbackend = \"vm\"\n", "", nil)
	l := cfg.Limits
	if l.CPU.Allowance != "" || l.CPU.Priority != 0 || l.Memory.Enforce != "" || l.Memory.Swap != "" || IntVal(l.Runtime.MaxProcesses) != 0 {
		t.Errorf("container-only limits remain: %+v", l)
	}
	if l.Memory.Limit != "80%" {
		t.Errorf("memory limit = %q, want the default 80%% kept", l.Memory.Limit)
	}
	cfg = loadWithConfigs(t, "[container]\nbackend = \"vm\"\n[limits.cpu]\nallowance = \"25%\"\n", "", nil)
	if cfg.Limits.CPU.Allowance != "25%" {
		t.Errorf("a limit the user set was dropped: %q", cfg.Limits.CPU.Allowance)
	}
	cfg = loadWithConfigs(t, "", "", nil)
	if cfg.Limits.CPU.Allowance == "" {
		t.Error("a container config lost its shipped limits")
	}
}

// A profile may choose the backend; picking vm unsets the shipped limits, and
// the profile's own container-only limit stays (and is refused later).
func TestProfile_BackendVMDropsShippedLimitsKeepsOwn(t *testing.T) {
	cfg := loadWithConfigs(t, "", "", map[string]string{
		"vmp": "[container]\nbackend = \"vm\"\n",
		"vmx": "[container]\nbackend = \"vm\"\n[limits.cpu]\nallowance = \"25%\"\n",
	})
	if err := cfg.ApplyProfile("vmp"); err != nil {
		t.Fatal(err)
	}
	if cfg.Container.Backend != "vm" || cfg.Limits.CPU.Allowance != "" {
		t.Errorf("backend %q allowance %q; want vm and none", cfg.Container.Backend, cfg.Limits.CPU.Allowance)
	}
	cfg = loadWithConfigs(t, "", "", map[string]string{"vmx": "[container]\nbackend = \"vm\"\n[limits.cpu]\nallowance = \"25%\"\n"})
	if err := cfg.ApplyProfile("vmx"); err != nil {
		t.Fatal(err)
	}
	if cfg.Container.Backend != "vm" || cfg.Limits.CPU.Allowance != "25%" {
		t.Errorf("backend %q allowance %q; want vm and the profile's 25%%", cfg.Container.Backend, cfg.Limits.CPU.Allowance)
	}
}

// A profile with an unknown backend fails to load (the schema's enum).
func TestProfile_UnknownBackendFailsToLoad(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	t.Chdir(t.TempDir())
	dir := filepath.Join(home, ".coi", "profiles", "bad")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("[container]\nbackend = \"qemu\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), `profile "bad"`) {
		t.Errorf("Load err = %v, want the profile refused", err)
	}
}

// There is no built-in vm profile any more.
func TestNoBuiltinVMProfile(t *testing.T) {
	if IsBuiltinProfile("vm") {
		t.Error("vm is still a built-in profile")
	}
}

// The readiness window defaults per instance kind (30 s container, 300 s VM);
// a configured ready_timeout wins for either.
func TestReadyTimeoutFor(t *testing.T) {
	var c ContainerConfig
	if got := c.ReadyTimeoutFor(instance.Container()); got != 30 {
		t.Errorf("container default = %d, want 30", got)
	}
	if got := c.ReadyTimeoutFor(instance.VM()); got != 300 {
		t.Errorf("vm default = %d, want 300", got)
	}
	c.ReadyTimeout = 45
	for _, ty := range []instance.Type{instance.Container(), instance.VM()} {
		if got := c.ReadyTimeoutFor(ty); got != 45 {
			t.Errorf("%s configured = %d, want 45", ty.Kind(), got)
		}
	}
}

// A project profile's "container" cannot move a trusted "vm" session back to a
// container, whichever way the profile is read: all-profiles Load reads the
// profiles before the trusted config file is merged, so the rule is applied
// once the final backend is known.
func TestLoad_UntrustedProfileCannotDowngradeTrustedVM(t *testing.T) {
	for _, tc := range []struct {
		name string
		load func() (*Config, error)
	}{
		{"all profiles", Load},
		{"on demand", LoadOnDemand},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("COI_CONFIG", writeInstanceConfig(t, "[container]\nbackend = \"vm\"\n"))
			workspace := t.TempDir()
			profDir := filepath.Join(workspace, ".coi", "profiles", "p")
			if err := os.MkdirAll(profDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(profDir, "config.toml"), []byte("[container]\nbackend = \"container\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Chdir(workspace)

			var cfg *Config
			out := captureStderr(t, func() {
				var err error
				if cfg, err = tc.load(); err != nil {
					t.Fatal(err)
				}
				if err = cfg.ApplyProfile("p"); err != nil {
					t.Fatal(err)
				}
			})
			if cfg.Container.Backend != "vm" {
				t.Errorf("backend = %q after applying the project profile, want the trusted vm", cfg.Container.Backend)
			}
			if !strings.Contains(out, "WARNING") || !strings.Contains(out, "cannot downgrade") {
				t.Errorf("no downgrade warning: %q", out)
			}
			if len(cfg.UntrustedRefusals()) == 0 {
				t.Error("the downgrade was dropped without a recorded refusal")
			}
		})
	}
}
