package config

import (
	"path/filepath"
	"slices"
	"testing"
)

// An untrusted source's allowed_domains is held as pending: no loader or merge
// puts it in the effective list. A launch adds it once approved.

func pendingFor(cfg *Config, source string) []string {
	for _, p := range cfg.Network.PendingDomains {
		if p.Source == source {
			return p.Domains
		}
	}
	return nil
}

func TestPendingDomains_ProjectConfigIsHeldNotApplied(t *testing.T) {
	cfg, work := scopedLoad{user: userAllowlist, project: projectDomains}.load(t)
	wantDomains(t, cfg, []string{"1.1.1.1:443"})
	source := filepath.Join(work, ".coi", "config.toml")
	if got := pendingFor(cfg, source); !slices.Equal(got, []string{"9.9.9.9:443"}) {
		t.Errorf("pending of %s = %v, want [9.9.9.9:443]; all: %+v", source, got, cfg.Network.PendingDomains)
	}
}

func TestPendingDomains_OverlayHoldsAndDedupesTheSameFile(t *testing.T) {
	cfg, work := scopedLoad{user: userAllowlist, project: projectDomains}.load(t)
	// The overlay reads the file Load already read.
	if err := cfg.OverlayProjectConfig(work); err != nil {
		t.Fatal(err)
	}
	if n := len(cfg.Network.PendingDomains); n != 1 {
		t.Errorf("pending sources = %d, want 1 (the same file twice): %+v", n, cfg.Network.PendingDomains)
	}
	wantDomains(t, cfg, []string{"1.1.1.1:443"})

	other := t.TempDir()
	writeProjectConfig(t, other, "[network]\nallowed_domains = [\"8.8.8.8:443\"]\n")
	if err := cfg.OverlayProjectConfig(other); err != nil {
		t.Fatal(err)
	}
	if n := len(cfg.Network.PendingDomains); n != 2 {
		t.Errorf("pending sources = %d, want 2: %+v", n, cfg.Network.PendingDomains)
	}
	wantDomains(t, cfg, []string{"1.1.1.1:443"})
}

func TestPendingDomains_ProjectProfileIsHeldNotApplied(t *testing.T) {
	for _, onDemand := range []bool{false, true} {
		cfg, work := scopedLoad{user: userAllowlist, onDemand: onDemand, projProfls: map[string]string{
			"dev": "[network]\nallowed_domains = [\"9.9.9.9:443\"]\n",
		}}.load(t)
		if err := cfg.ApplyProfile("dev"); err != nil {
			t.Fatal(err)
		}
		wantDomains(t, cfg, []string{"1.1.1.1:443"})
		source := filepath.Join(work, ".coi", "profiles", "dev", "config.toml")
		if got := pendingFor(cfg, source); !slices.Equal(got, []string{"9.9.9.9:443"}) {
			t.Errorf("onDemand=%v: pending of %s = %v; all: %+v", onDemand, source, got, cfg.Network.PendingDomains)
		}
	}
}

// A project profile inheriting a trusted profile (also hardened) keeps the
// parent's list and holds its own.
func TestPendingDomains_InheritedProfile(t *testing.T) {
	for _, onDemand := range []bool{false, true} {
		cfg, _ := scopedLoad{
			user: userAllowlist, onDemand: onDemand,
			userProfiles: map[string]string{"parent": "[network]\nmode = \"allowlist\"\nallowed_domains = [\"2.2.2.2:443\"]\n"},
			projProfls: map[string]string{
				"child":  "inherits = \"parent\"\n\n[network]\nallowed_domains = [\"9.9.9.9:443\"]\n",
				"hchild": "inherits = \"hardened\"\n\n[network]\nallowed_domains = [\"9.9.9.9:443\"]\n",
			},
		}.load(t)
		if err := cfg.ApplyProfile("child"); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(cfg.Network.AllowedDomains, "9.9.9.9:443") || !slices.Contains(cfg.Network.AllowedDomains, "2.2.2.2:443") {
			t.Errorf("onDemand=%v child: allowed_domains = %v", onDemand, cfg.Network.AllowedDomains)
		}
		if len(cfg.Network.PendingDomains) != 1 {
			t.Errorf("onDemand=%v child: pending = %+v", onDemand, cfg.Network.PendingDomains)
		}

		cfg2, _ := scopedLoad{user: userAllowlist, onDemand: onDemand, projProfls: map[string]string{
			"hchild": "inherits = \"hardened\"\n\n[network]\nallowed_domains = [\"9.9.9.9:443\"]\n",
		}}.load(t)
		if err := cfg2.ApplyProfile("hchild"); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(cfg2.Network.AllowedDomains, "9.9.9.9:443") {
			t.Errorf("onDemand=%v hchild: allowed_domains = %v", onDemand, cfg2.Network.AllowedDomains)
		}
		if len(cfg2.Network.PendingDomains) != 1 {
			t.Errorf("onDemand=%v hchild: pending = %+v", onDemand, cfg2.Network.PendingDomains)
		}
	}
}

// A trusted list that comes later replaces what earlier sources declared, as it
// replaced their lists before: COI_CONFIG, and an explicitly applied profile.
func TestPendingDomains_TrustedListClearsEarlierPending(t *testing.T) {
	t.Run("COI_CONFIG", func(t *testing.T) {
		cfg, _ := scopedLoad{
			project:   projectDomains,
			coiConfig: "[network]\nmode = \"allowlist\"\nallowed_domains = [\"3.3.3.3:443\"]\n",
		}.load(t)
		wantDomains(t, cfg, []string{"3.3.3.3:443"})
		if len(cfg.Network.PendingDomains) != 0 {
			t.Errorf("pending = %+v, want none", cfg.Network.PendingDomains)
		}
	})
	t.Run("trusted profile applied after the project config", func(t *testing.T) {
		cfg, _ := scopedLoad{project: projectDomains}.load(t)
		if len(cfg.Network.PendingDomains) != 1 {
			t.Fatalf("pending = %+v, want 1", cfg.Network.PendingDomains)
		}
		if err := cfg.ApplyProfile("hardened"); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Network.PendingDomains) != 0 {
			t.Errorf("pending = %+v, want none after hardened", cfg.Network.PendingDomains)
		}
	})
	t.Run("a trusted profile without a list keeps it", func(t *testing.T) {
		cfg, _ := scopedLoad{
			project:      projectDomains,
			userProfiles: map[string]string{"p": "[network]\nmode = \"allowlist\"\n"},
		}.load(t)
		if err := cfg.ApplyProfile("p"); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Network.PendingDomains) != 1 {
			t.Errorf("pending = %+v, want 1", cfg.Network.PendingDomains)
		}
	})
}

// The synthesized default profile is a copy of the config's network: applying
// or re-applying it must not drop what a workspace overlay added since.
func TestPendingDomains_DefaultProfileKeepsOverlay(t *testing.T) {
	for _, name := range []string{"default", "default-child"} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := scopedLoad{userProfiles: map[string]string{"default-child": "inherits = \"default\"\n"}}.load(t)
			ws := t.TempDir()
			writeProjectConfig(t, ws, projectDomains)
			if err := cfg.OverlayProjectConfig(ws); err != nil {
				t.Fatal(err)
			}
			if err := cfg.ApplyProfile(name); err != nil {
				t.Fatal(err)
			}
			if err := cfg.ReapplyProfileNetwork(name); err != nil {
				t.Fatal(err)
			}
			if got := pendingFor(cfg, filepath.Join(ws, ".coi", "config.toml")); !slices.Equal(got, []string{"9.9.9.9:443"}) {
				t.Errorf("pending = %+v, want the overlay's list", cfg.Network.PendingDomains)
			}
			if slices.Contains(cfg.Network.AllowedDomains, "9.9.9.9:443") {
				t.Errorf("allowed_domains = %v hold the pending entry", cfg.Network.AllowedDomains)
			}
		})
	}
}
