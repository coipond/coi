package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeEgressConfig(t *testing.T, rate string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	body := "[limits.network]\negress = \"" + rate + "\"\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func cfgWithEgress(rate string) *Config {
	cfg := GetDefaultConfig()
	cfg.Limits.Network.Egress = rate
	return cfg
}

// An untrusted workspace config may only tighten limits.network.egress: it
// can lower a trusted cap or set one where none exists, never raise it.
func TestUntrustedEgress_OnlyTightens(t *testing.T) {
	for _, tc := range []struct {
		name, trusted, project, want string
	}{
		{"lowers", "10Mbit", "5Mbit", "5Mbit"},
		{"lowers across units", "1Gbit", "500Mbit", "500Mbit"},
		{"sets where none", "", "5Mbit", "5Mbit"},
		{"same value", "10Mbit", "10Mbit", "10Mbit"},
		{"equal across units", "1000kbit", "1Mbit", "1Mbit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := cfgWithEgress(tc.trusted)
			if err := loadConfigFileScoped(cfg, writeEgressConfig(t, tc.project), false); err != nil {
				t.Fatal(err)
			}
			got := cfg.Limits.Network.Egress
			if got != tc.want {
				t.Errorf("egress = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestUntrustedEgress_RaiseIsRefused(t *testing.T) {
	for _, tc := range []struct{ name, trusted, project string }{
		{"higher", "10Mbit", "100Gbit"},
		{"higher kbit to Mbit", "999kbit", "1Mbit"},
		{"invalid", "10Mbit", "fast"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := cfgWithEgress(tc.trusted)
			err := loadConfigFileScoped(cfg, writeEgressConfig(t, tc.project), false)
			if err == nil {
				t.Fatalf("want an error, egress = %q", cfg.Limits.Network.Egress)
			}
			if !strings.Contains(err.Error(), "limits.network.egress") {
				t.Errorf("error must name the key: %v", err)
			}
			if tc.name != "invalid" && (!strings.Contains(err.Error(), tc.trusted) || !strings.Contains(err.Error(), tc.project)) {
				t.Errorf("error must name both values: %v", err)
			}
			if cfg.Limits.Network.Egress != tc.trusted {
				t.Errorf("trusted cap changed to %q", cfg.Limits.Network.Egress)
			}
		})
	}
}

// A trusted config still sets the cap freely, either way.
func TestTrustedEgress_Raises(t *testing.T) {
	cfg := cfgWithEgress("10Mbit")
	if err := loadConfigFileScoped(cfg, writeEgressConfig(t, "1Gbit"), true); err != nil {
		t.Fatal(err)
	}
	if cfg.Limits.Network.Egress != "1Gbit" {
		t.Errorf("egress = %q", cfg.Limits.Network.Egress)
	}
}

// writeLoadTree builds a HOME with a trusted ~/.coi/config.toml (global egress
// cap, "" for none) and trusted profiles, and a workspace whose ./.coi/profiles
// holds the project profiles, then makes them the load environment. Profiles are
// name -> config.toml body.
func writeLoadTree(t *testing.T, globalEgress string, trusted, project map[string]string) {
	t.Helper()
	home, ws := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	body := "[network]\nmode = \"open\"\n"
	if globalEgress != "" {
		body += "[limits.network]\negress = \"" + globalEgress + "\"\n"
	}
	write := func(path, content string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".coi", "config.toml"), body)
	for n, c := range trusted {
		write(filepath.Join(home, ".coi", "profiles", n, "config.toml"), c)
	}
	for n, c := range project {
		write(filepath.Join(ws, ".coi", "profiles", n, "config.toml"), c)
	}
	t.Chdir(ws)
}

const egressProfile = "[limits.network]\negress = \"%s\"\n"

func egressBody(rate string) string { return strings.Replace(egressProfile, "%s", rate, 1) }

// A project-scoped profile is untrusted too: it may not raise the cap, in any
// load mode. Load() reads profiles before ~/.coi/config.toml is merged, so the
// check must run against the final trusted value.
func TestUntrustedProfileEgress_RaiseIsRefused(t *testing.T) {
	for name, load := range map[string]func() (*Config, error){
		"Load": Load,
		"LoadOnDemand": func() (*Config, error) {
			cfg, err := LoadOnDemand()
			if err == nil {
				err = cfg.loadProfile("dev")
			}
			return cfg, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			writeLoadTree(t, "10Mbit", nil, map[string]string{"dev": egressBody("100Gbit")})
			_, err := load()
			if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
				t.Fatalf("want a refusal naming limits.network.egress, got %v", err)
			}
		})
	}
}

func TestUntrustedProfileEgress_TightenIsAccepted(t *testing.T) {
	writeLoadTree(t, "10Mbit", nil, map[string]string{"dev": egressBody("5Mbit")})
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
}

// A project profile may not exceed the cap it inherits: the tightest of the
// global cap and every trusted parent in its chain.
func TestUntrustedProfileEgress_InheritedTrustedParentCap(t *testing.T) {
	trusted := map[string]string{"base": egressBody("1Mbit")}
	child := "inherits = \"base\"\n" + egressBody("5Mbit")
	for name, load := range map[string]func() (*Config, error){
		"Load": Load,
		"LoadOnDemand": func() (*Config, error) {
			cfg, err := LoadOnDemand()
			if err == nil {
				err = cfg.loadProfile("dev")
			}
			return cfg, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			writeLoadTree(t, "10Mbit", trusted, map[string]string{"dev": child})
			_, err := load()
			if err == nil || !strings.Contains(err.Error(), "limits.network.egress") || !strings.Contains(err.Error(), "1Mbit") {
				t.Fatalf("want a refusal naming limits.network.egress and 1Mbit, got %v", err)
			}
		})
	}
}

func TestUntrustedProfileEgress_InheritedParentCapAllowsTighter(t *testing.T) {
	trusted := map[string]string{"base": egressBody("5Mbit")}
	writeLoadTree(t, "10Mbit", trusted, map[string]string{"dev": "inherits = \"base\"\n" + egressBody("1Mbit")})
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
}

// loadBoth runs both load modes against the tree writeLoadTree made; the
// LoadOnDemand mode reads profile "dev" (and its chain) on demand.
func loadBoth(t *testing.T, fn func(t *testing.T, load func() (*Config, error))) {
	for name, load := range map[string]func() (*Config, error){
		"Load": Load,
		"LoadOnDemand": func() (*Config, error) {
			cfg, err := LoadOnDemand()
			if err == nil {
				err = cfg.loadProfile("dev")
			}
			return cfg, err
		},
	} {
		t.Run(name, func(t *testing.T) { fn(t, load) })
	}
}

// A project profile that sets no rate of its own but inherits a trusted
// profile's rate above the global cap is refused, naming the profile, the
// parent, the key and both values. A parent at or below the cap, or no global
// cap, is allowed; a trusted profile applied directly stays allowed; a
// two-level chain resolves to the nearest rate.
func TestUntrustedProfileEgress_InheritedRateAboveGlobalCap(t *testing.T) {
	fast := map[string]string{"fast": egressBody("100Mbit")}
	inherit := func(parent string) map[string]string {
		return map[string]string{"dev": "inherits = \"" + parent + "\"\n"}
	}
	t.Run("refused", func(t *testing.T) {
		loadBoth(t, func(t *testing.T, load func() (*Config, error)) {
			writeLoadTree(t, "10Mbit", fast, inherit("fast"))
			_, err := load()
			if err == nil {
				t.Fatal("want a refusal")
			}
			for _, s := range []string{"dev", "fast", "limits.network.egress", "100Mbit", "10Mbit"} {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("error lacks %q: %v", s, err)
				}
			}
		})
	})
	t.Run("two levels, untrusted middle without a rate", func(t *testing.T) {
		loadBoth(t, func(t *testing.T, load func() (*Config, error)) {
			project := map[string]string{"dev": "inherits = \"mid\"\n", "mid": "inherits = \"fast\"\n"}
			writeLoadTree(t, "10Mbit", fast, project)
			if _, err := load(); err == nil || !strings.Contains(err.Error(), "100Mbit") {
				t.Fatalf("want a refusal naming 100Mbit, got %v", err)
			}
		})
	})
	t.Run("trusted middle lowers the rate", func(t *testing.T) {
		loadBoth(t, func(t *testing.T, load func() (*Config, error)) {
			trusted := map[string]string{"fast": egressBody("100Mbit"), "slow": "inherits = \"fast\"\n" + egressBody("5Mbit")}
			writeLoadTree(t, "10Mbit", trusted, inherit("slow"))
			if _, err := load(); err != nil {
				t.Fatalf("the nearest rate is 5Mbit, got %v", err)
			}
		})
	})
	t.Run("parent at or below the cap", func(t *testing.T) {
		loadBoth(t, func(t *testing.T, load func() (*Config, error)) {
			writeLoadTree(t, "10Mbit", map[string]string{"fast": egressBody("10Mbit")}, inherit("fast"))
			if _, err := load(); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("no global cap", func(t *testing.T) {
		loadBoth(t, func(t *testing.T, load func() (*Config, error)) {
			writeLoadTree(t, "", fast, inherit("fast"))
			if _, err := load(); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("the trusted profile applied directly", func(t *testing.T) {
		writeLoadTree(t, "10Mbit", fast, nil)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.ApplyProfile("fast"); err != nil {
			t.Fatal(err)
		}
		if got := cfg.Limits.Network.Egress; got != "100Mbit" {
			t.Errorf("egress = %q", got)
		}
	})
}
