package config

import (
	"os"
	"path/filepath"
	"testing"
)

// markerTree writes a HOME with an optional user config and trusted profiles,
// a workspace with an optional project config and project profiles, and an
// optional COI_CONFIG file (bodies; "" = absent), and makes it the load
// environment.
type markerTree struct {
	user, project, coiConfig string
	trusted, projectProfiles map[string]string
}

func (m markerTree) load(t *testing.T) *Config {
	t.Helper()
	m.write(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// write makes the tree the load environment, without loading it.
func (m markerTree) write(t *testing.T) {
	t.Helper()
	home, ws := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	write := func(path, content string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	user := "[network]\nmode = \"open\"\n" + m.user
	write(filepath.Join(home, ".coi", "config.toml"), user)
	if m.project != "" {
		write(filepath.Join(ws, ".coi", "config.toml"), m.project)
	}
	if m.coiConfig != "" {
		p := filepath.Join(t.TempDir(), "extra.toml")
		write(p, m.coiConfig)
		t.Setenv("COI_CONFIG", p)
	}
	for n, c := range m.trusted {
		write(filepath.Join(home, ".coi", "profiles", n, "config.toml"), c)
	}
	for n, c := range m.projectProfiles {
		write(filepath.Join(ws, ".coi", "profiles", n, "config.toml"), c)
	}
	t.Chdir(ws)
}

func egressSection(rate string) string { return "[limits.network]\negress = \"" + rate + "\"\n" }

func wantEgress(t *testing.T, cfg *Config, rate string, fromProject bool) {
	t.Helper()
	n := cfg.Limits.Network
	if n.Egress != rate || n.EgressFromProject != fromProject {
		t.Errorf("egress = %q fromProject = %v, want %q %v", n.Egress, n.EgressFromProject, rate, fromProject)
	}
}

// Whichever source sets the rate sets the marker: a later trusted value clears
// it, a project value sets it, a project's empty value changes neither.
func TestEgressFromProject_FollowsTheSettingSource(t *testing.T) {
	t.Run("user only", func(t *testing.T) {
		wantEgress(t, markerTree{user: egressSection("10Mbit")}.load(t), "10Mbit", false)
	})
	t.Run("user then project lowers a trusted cap: trusted", func(t *testing.T) {
		wantEgress(t, markerTree{user: egressSection("10Mbit"), project: egressSection("5Mbit")}.load(t), "5Mbit", false)
	})
	t.Run("project sets one where none exists", func(t *testing.T) {
		wantEgress(t, markerTree{project: egressSection("5Mbit")}.load(t), "5Mbit", true)
	})
	t.Run("project then COI_CONFIG", func(t *testing.T) {
		wantEgress(t, markerTree{project: egressSection("5Mbit"), coiConfig: egressSection("20Mbit")}.load(t), "20Mbit", false)
	})
	t.Run("project empty keeps the trusted cap", func(t *testing.T) {
		wantEgress(t, markerTree{user: egressSection("10Mbit"), project: egressSection("")}.load(t), "10Mbit", false)
	})
	t.Run("no cap at all", func(t *testing.T) {
		wantEgress(t, markerTree{}.load(t), "", false)
	})
}

func TestEgressFromProject_Profiles(t *testing.T) {
	apply := func(t *testing.T, m markerTree, profile string) *Config {
		cfg := m.load(t)
		if err := cfg.ApplyProfile(profile); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	t.Run("project then trusted profile", func(t *testing.T) {
		m := markerTree{user: egressSection("20Mbit"), project: egressSection("5Mbit"), trusted: map[string]string{"fast": egressSection("15Mbit")}}
		wantEgress(t, apply(t, m, "fast"), "15Mbit", false)
	})
	t.Run("trusted then project profile", func(t *testing.T) {
		m := markerTree{user: egressSection("20Mbit"), projectProfiles: map[string]string{"dev": egressSection("5Mbit")}}
		wantEgress(t, apply(t, m, "dev"), "5Mbit", false)
	})
	t.Run("project profile without a rate keeps the config's marker", func(t *testing.T) {
		m := markerTree{project: egressSection("5Mbit"), projectProfiles: map[string]string{"dev": "[container]\npersistent = true\n"}}
		wantEgress(t, apply(t, m, "dev"), "5Mbit", true)
	})
	t.Run("project profile empty rate keeps the trusted cap", func(t *testing.T) {
		m := markerTree{user: egressSection("20Mbit"), projectProfiles: map[string]string{"dev": egressSection("")}}
		wantEgress(t, apply(t, m, "dev"), "20Mbit", false)
	})
	t.Run("project profile over a trusted parent, no trusted global cap", func(t *testing.T) {
		m := markerTree{
			trusted:         map[string]string{"base": egressSection("10Mbit")},
			projectProfiles: map[string]string{"dev": "inherits = \"base\"\n" + egressSection("5Mbit")},
		}
		wantEgress(t, apply(t, m, "dev"), "5Mbit", true)
	})
	t.Run("project profile over a trusted parent and a trusted global cap", func(t *testing.T) {
		m := markerTree{
			user: egressSection("20Mbit"), trusted: map[string]string{"base": egressSection("10Mbit")},
			projectProfiles: map[string]string{"dev": "inherits = \"base\"\n" + egressSection("5Mbit")},
		}
		wantEgress(t, apply(t, m, "dev"), "5Mbit", false)
	})
	t.Run("trusted profile over a project parent", func(t *testing.T) {
		m := markerTree{
			user: egressSection("20Mbit"), projectProfiles: map[string]string{"mid": egressSection("5Mbit")},
			trusted: map[string]string{"top": "inherits = \"mid\"\n" + egressSection("8Mbit")},
		}
		wantEgress(t, apply(t, m, "top"), "8Mbit", false)
	})
}

// A workspace overlay (coi from another directory) is a project config too.
func TestEgressFromProject_Overlay(t *testing.T) {
	cfg := markerTree{user: egressSection("10Mbit")}.load(t)
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".coi", "config.toml"), []byte(egressSection("5Mbit")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cfg.OverlayProjectConfig(ws); err != nil {
		t.Fatal(err)
	}
	wantEgress(t, cfg, "5Mbit", false) // it only lowered the trusted 10Mbit
}

// A project profile's resolved rate is the project's, whether it set it or
// inherited it, at any depth: it chose that profile and its parent. The
// trusted profile applied directly stays trusted. With a global cap it must
// also pass the cap check, so these have none (the case that check misses).
func TestEgressFromProject_InheritedRateIsTheProjects(t *testing.T) {
	fast := map[string]string{"fast": egressSection("100Mbit")}
	for name, tc := range map[string]struct {
		project map[string]string
		trusted map[string]string
	}{
		"one level":                  {map[string]string{"dev": "inherits = \"fast\"\n"}, fast},
		"two levels, project middle": {map[string]string{"dev": "inherits = \"mid\"\n", "mid": "inherits = \"fast\"\n"}, fast},
		"two levels, trusted middle": {
			map[string]string{"dev": "inherits = \"mid\"\n"},
			map[string]string{"fast": egressSection("100Mbit"), "mid": "inherits = \"fast\"\n"},
		},
	} {
		t.Run(name+"/Load", func(t *testing.T) {
			m := markerTree{trusted: tc.trusted, projectProfiles: tc.project}
			cfg := m.load(t)
			if err := cfg.ApplyProfile("dev"); err != nil {
				t.Fatal(err)
			}
			wantEgress(t, cfg, "100Mbit", true)
		})
		t.Run(name+"/LoadOnDemand", func(t *testing.T) {
			markerTree{trusted: tc.trusted, projectProfiles: tc.project}.write(t)
			cfg, err := LoadOnDemand()
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.loadProfile("dev"); err != nil {
				t.Fatal(err)
			}
			if err := cfg.ApplyProfile("dev"); err != nil {
				t.Fatal(err)
			}
			wantEgress(t, cfg, "100Mbit", true)
		})
	}
	t.Run("the trusted profile directly", func(t *testing.T) {
		cfg := markerTree{trusted: fast}.load(t)
		if err := cfg.ApplyProfile("fast"); err != nil {
			t.Fatal(err)
		}
		wantEgress(t, cfg, "100Mbit", false)
	})
}

// A plain project profile with its own rate and no inherits: the marker is on
// the profile as `coi build --all` reads it (GetProfile), in both load modes,
// and on the effective config after ApplyProfile. With no trusted global cap.
func TestEgressFromProject_PlainProjectProfile(t *testing.T) {
	m := markerTree{
		trusted:         map[string]string{"fast": egressSection("100Mbit")},
		projectProfiles: map[string]string{"dev": egressSection("5Mbit")},
	}
	check := func(t *testing.T, cfg *Config) {
		t.Helper()
		for name, want := range map[string]bool{"dev": true, "fast": false} {
			p := cfg.GetProfile(name)
			if p == nil || p.Limits == nil {
				t.Fatalf("profile %q has no limits", name)
			}
			if got := p.Limits.Network.EgressFromProject; got != want {
				t.Errorf("profile %q EgressFromProject = %v, want %v", name, got, want)
			}
		}
		if err := cfg.ApplyProfile("dev"); err != nil {
			t.Fatal(err)
		}
		wantEgress(t, cfg, "5Mbit", true)
	}
	t.Run("Load", func(t *testing.T) { check(t, m.load(t)) })
	t.Run("LoadOnDemand", func(t *testing.T) {
		m.write(t)
		cfg, err := LoadOnDemand()
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"dev", "fast"} {
			if err := cfg.loadProfile(n); err != nil {
				t.Fatal(err)
			}
		}
		check(t, cfg)
	})
}
