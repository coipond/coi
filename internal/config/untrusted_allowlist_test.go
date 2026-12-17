package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const (
	userAllowlist    = "[network]\nmode = \"allowlist\"\nallowed_domains = [\"1.1.1.1:443\"]\n"
	projectDomains   = "[network]\nallowed_domains = [\"9.9.9.9:443\"]\n"
	projectRestrict  = "[network]\nmode = \"restricted\"\n"
	projectAllowlist = "[network]\nmode = \"allowlist\"\nallowed_domains = [\"9.9.9.9:443\"]\n"
)

// scopedLoad is one Load of a user config (~/.coi/config.toml), a project
// config (./.coi/config.toml) and profiles in both scopes.
type scopedLoad struct {
	user, project            string
	coiConfig                string // the file $COI_CONFIG points at; none when empty
	userProfiles, projProfls map[string]string
	onDemand                 bool
}

func (l scopedLoad) load(t *testing.T) (*Config, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	work := t.TempDir()
	t.Chdir(work)
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".coi", "config.toml"), l.user)
	if l.coiConfig != "" {
		path := filepath.Join(t.TempDir(), "coi-config.toml")
		write(path, l.coiConfig)
		t.Setenv("COI_CONFIG", path)
	}
	if l.project != "" {
		write(filepath.Join(work, ".coi", "config.toml"), l.project)
	}
	for name, body := range l.userProfiles {
		write(filepath.Join(home, ".coi", "profiles", name, "config.toml"), body)
	}
	for name, body := range l.projProfls {
		write(filepath.Join(work, ".coi", "profiles", name, "config.toml"), body)
	}
	load := Load
	if l.onDemand {
		load = LoadOnDemand
	}
	cfg, err := load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return cfg, work
}

func wantRefusal(t *testing.T, cfg *Config, setting string) {
	t.Helper()
	if _, ok := refusedSettings(t, cfg)[setting]; !ok {
		t.Errorf("no refusal recorded for %s; got %+v", setting, cfg.UntrustedRefusals())
	}
}

// wantPending checks that one untrusted source holds exactly domains as
// pending, and that nothing was recorded as refused for them.
func wantPending(t *testing.T, cfg *Config, domains ...string) {
	t.Helper()
	if len(cfg.Network.PendingDomains) != 1 || !slices.Equal(cfg.Network.PendingDomains[0].Domains, domains) {
		t.Errorf("pending = %+v, want one source with %v", cfg.Network.PendingDomains, domains)
	}
	if _, ok := refusedSettings(t, cfg)["network.allowed_domains"]; ok {
		t.Errorf("allowed_domains recorded as refused, it is pending: %+v", cfg.UntrustedRefusals())
	}
}

func wantDomains(t *testing.T, cfg *Config, want []string) {
	t.Helper()
	if !slices.Equal(cfg.Network.AllowedDomains, want) {
		t.Errorf("allowed_domains = %v, want %v", cfg.Network.AllowedDomains, want)
	}
}

// Case B: a project allowed_domains must not replace the user's allowlist.
func TestUntrustedAllowedDomains_ProjectConfigDoesNotReplaceUserList(t *testing.T) {
	cfg, _ := scopedLoad{user: userAllowlist, project: projectDomains}.load(t)
	if cfg.Network.Mode != NetworkModeAllowlist {
		t.Errorf("mode = %q, want allowlist", cfg.Network.Mode)
	}
	wantDomains(t, cfg, []string{"1.1.1.1:443"})
	wantPending(t, cfg, "9.9.9.9:443")
}

// An explicit empty list would clear the user's list: it is not applied, and
// there is nothing to approve.
func TestUntrustedAllowedDomains_EmptyProjectListIgnored(t *testing.T) {
	cfg, _ := scopedLoad{user: userAllowlist, project: "[network]\nallowed_domains = []\n"}.load(t)
	wantDomains(t, cfg, []string{"1.1.1.1:443"})
	if len(cfg.Network.PendingDomains) != 0 {
		t.Errorf("pending = %+v, want none", cfg.Network.PendingDomains)
	}
}

// Case D: a project mode=allowlist applies, but its entry naming a host port
// does not reach the effective list; the default list stays.
func TestUntrustedAllowedDomains_ProjectAllowlistKeepsDefaultList(t *testing.T) {
	base, _ := scopedLoad{}.load(t)
	const hostEntry = "10.99.0.1:8080"
	cfg, _ := scopedLoad{project: "[network]\nmode = \"allowlist\"\nallowed_domains = [\"" + hostEntry + "\"]\n"}.load(t)
	if cfg.Network.Mode != NetworkModeAllowlist {
		t.Errorf("mode = %q, want allowlist (project mode applies)", cfg.Network.Mode)
	}
	if slices.Contains(cfg.Network.AllowedDomains, hostEntry) {
		t.Errorf("allowed_domains %v hold the project's host port %s", cfg.Network.AllowedDomains, hostEntry)
	}
	wantDomains(t, cfg, base.Network.AllowedDomains)
	wantPending(t, cfg, hostEntry)
}

func TestUntrustedAllowlist_ProjectAllowlistOverUserListKeepsUserList(t *testing.T) {
	cfg, _ := scopedLoad{user: userAllowlist, project: projectAllowlist}.load(t)
	if cfg.Network.Mode != NetworkModeAllowlist {
		t.Errorf("mode = %q, want allowlist", cfg.Network.Mode)
	}
	wantDomains(t, cfg, []string{"1.1.1.1:443"})
}

func TestUntrustedRefreshInterval_ProjectConfigIgnored(t *testing.T) {
	user := userAllowlist + "refresh_interval_minutes = 7\n"
	cfg, _ := scopedLoad{user: user, project: "[network]\nrefresh_interval_minutes = 0\n"}.load(t)
	if cfg.Network.RefreshIntervalMinutes == nil || *cfg.Network.RefreshIntervalMinutes != 7 {
		t.Errorf("refresh_interval_minutes = %v, want 7", cfg.Network.RefreshIntervalMinutes)
	}
	wantRefusal(t, cfg, "network.refresh_interval_minutes")
}

// use_sudo is refused in both values: true overrides a user who declined
// sudo, false stops the launch of a user who allows it.
func TestUntrustedUseSudo_ProjectConfigIgnored(t *testing.T) {
	tests := []struct {
		name, user, project string
		want                bool
	}{
		{"true over the user's false", "[network]\nuse_sudo = false\n", "[network]\nuse_sudo = true\n", false},
		{"false over the user's default", "", "[network]\nuse_sudo = false\n", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _ := scopedLoad{user: tt.user, project: tt.project}.load(t)
			if got := cfg.Network.SudoAllowed(); got != tt.want {
				t.Errorf("SudoAllowed() = %v, want %v", got, tt.want)
			}
			wantRefusal(t, cfg, "network.use_sudo")
		})
	}
}

func TestUntrustedRestricted_NotOverUserAllowlist(t *testing.T) {
	cfg, _ := scopedLoad{user: userAllowlist, project: projectRestrict}.load(t)
	if cfg.Network.Mode != NetworkModeAllowlist {
		t.Errorf("mode = %q, want allowlist", cfg.Network.Mode)
	}
	wantDomains(t, cfg, []string{"1.1.1.1:443"})
	wantRefusal(t, cfg, "network.mode=restricted")
}

func TestUntrustedRestricted_StillStrengthensOpen(t *testing.T) {
	cfg, _ := scopedLoad{user: "[network]\nmode = \"open\"\n", project: projectRestrict}.load(t)
	if cfg.Network.Mode != NetworkModeRestricted {
		t.Errorf("mode = %q, want restricted", cfg.Network.Mode)
	}
	if _, ok := refusedSettings(t, cfg)["network.mode=restricted"]; ok {
		t.Error("restricted over open was refused")
	}
}

// OverlayProjectConfig (alias launch from another directory) refuses the same.
func TestUntrustedOverlay_ProjectConfig(t *testing.T) {
	overlay := func(t *testing.T, cfg *Config, project string) {
		t.Helper()
		ws := t.TempDir()
		writeProjectConfig(t, ws, project)
		if err := cfg.OverlayProjectConfig(ws); err != nil {
			t.Fatalf("OverlayProjectConfig: %v", err)
		}
	}
	t.Run("domains, refresh and sudo", func(t *testing.T) {
		cfg, _ := scopedLoad{user: userAllowlist}.load(t)
		overlay(t, cfg, projectDomains+"refresh_interval_minutes = 1\nuse_sudo = false\n")
		wantDomains(t, cfg, []string{"1.1.1.1:443"})
		if projectRefreshApplied(cfg) || !cfg.Network.SudoAllowed() {
			t.Errorf("refresh/sudo of the project applied: %+v", cfg.Network)
		}
		wantPending(t, cfg, "9.9.9.9:443")
		for _, s := range []string{"network.refresh_interval_minutes", "network.use_sudo"} {
			wantRefusal(t, cfg, s)
		}
	})
	t.Run("restricted over the user's allowlist", func(t *testing.T) {
		cfg, _ := scopedLoad{user: userAllowlist}.load(t)
		overlay(t, cfg, projectRestrict)
		if cfg.Network.Mode != NetworkModeAllowlist {
			t.Errorf("mode = %q, want allowlist", cfg.Network.Mode)
		}
		wantRefusal(t, cfg, "network.mode=restricted")
	})
	t.Run("restricted over open", func(t *testing.T) {
		cfg, _ := scopedLoad{user: "[network]\nmode = \"open\"\n"}.load(t)
		overlay(t, cfg, projectRestrict)
		if cfg.Network.Mode != NetworkModeRestricted {
			t.Errorf("mode = %q, want restricted", cfg.Network.Mode)
		}
	})
	// A trusted profile's allowlist was applied with no ReapplyProfileNetwork:
	// the overlay must still not turn it into restricted.
	t.Run("restricted after a trusted profile allowlist", func(t *testing.T) {
		cfg, _ := scopedLoad{userProfiles: map[string]string{
			"strict": "[network]\nmode = \"allowlist\"\nallowed_domains = [\"1.1.1.1:443\"]\n",
		}}.load(t)
		if err := cfg.ApplyProfile("strict"); err != nil {
			t.Fatal(err)
		}
		overlay(t, cfg, projectRestrict+"allowed_domains = [\"9.9.9.9:443\"]\n")
		if cfg.Network.Mode != NetworkModeAllowlist {
			t.Errorf("mode = %q, want allowlist", cfg.Network.Mode)
		}
		wantDomains(t, cfg, []string{"1.1.1.1:443"})
		wantRefusal(t, cfg, "network.mode=restricted")
	})
}

// Project profiles are untrusted too, in both load modes.
func TestUntrustedProfile_Network(t *testing.T) {
	for _, onDemand := range []bool{false, true} {
		mode := map[bool]string{false: "Load", true: "LoadOnDemand"}[onDemand]
		t.Run(mode+"/allowed_domains stripped", func(t *testing.T) {
			cfg, _ := scopedLoad{user: userAllowlist, onDemand: onDemand, projProfls: map[string]string{
				"dev": "[network]\nallowed_domains = [\"9.9.9.9:443\"]\nrefresh_interval_minutes = 1\nuse_sudo = false\n",
			}}.load(t)
			if err := cfg.ApplyProfile("dev"); err != nil {
				t.Fatal(err)
			}
			wantDomains(t, cfg, []string{"1.1.1.1:443"})
			if projectRefreshApplied(cfg) || !cfg.Network.SudoAllowed() {
				t.Errorf("refresh/sudo of the profile applied: %+v", cfg.Network)
			}
			wantPending(t, cfg, "9.9.9.9:443")
			for _, s := range []string{"network.refresh_interval_minutes", "network.use_sudo"} {
				wantRefusal(t, cfg, s)
			}
		})
		t.Run(mode+"/restricted not over the user's allowlist", func(t *testing.T) {
			cfg, _ := scopedLoad{user: userAllowlist, onDemand: onDemand, projProfls: map[string]string{
				"dev": projectRestrict,
			}}.load(t)
			if err := cfg.ApplyProfile("dev"); err != nil {
				t.Fatal(err)
			}
			if cfg.Network.Mode != NetworkModeAllowlist {
				t.Errorf("mode = %q, want allowlist", cfg.Network.Mode)
			}
			wantDomains(t, cfg, []string{"1.1.1.1:443"})
			wantRefusal(t, cfg, "network.mode=restricted")
		})
		t.Run(mode+"/restricted over open still applies", func(t *testing.T) {
			cfg, _ := scopedLoad{user: "[network]\nmode = \"open\"\n", onDemand: onDemand, projProfls: map[string]string{
				"dev": projectRestrict,
			}}.load(t)
			if err := cfg.ApplyProfile("dev"); err != nil {
				t.Fatal(err)
			}
			if cfg.Network.Mode != NetworkModeRestricted {
				t.Errorf("mode = %q, want restricted", cfg.Network.Mode)
			}
		})
		t.Run(mode+"/allowlist applies with the user's domains", func(t *testing.T) {
			cfg, _ := scopedLoad{user: userAllowlist, onDemand: onDemand, projProfls: map[string]string{
				"dev": projectAllowlist,
			}}.load(t)
			if err := cfg.ApplyProfile("dev"); err != nil {
				t.Fatal(err)
			}
			if cfg.Network.Mode != NetworkModeAllowlist {
				t.Errorf("mode = %q, want allowlist", cfg.Network.Mode)
			}
			wantDomains(t, cfg, []string{"1.1.1.1:443"})
		})
		// The untrusted child of "hardened" stays allowlist.
		t.Run(mode+"/child of hardened stays allowlist", func(t *testing.T) {
			cfg, _ := scopedLoad{onDemand: onDemand, projProfls: map[string]string{
				"dev": "inherits = \"hardened\"\n\n" + projectRestrict,
			}}.load(t)
			if err := cfg.ApplyProfile("dev"); err != nil {
				t.Fatal(err)
			}
			if cfg.Network.Mode != NetworkModeAllowlist {
				t.Errorf("mode = %q, want allowlist", cfg.Network.Mode)
			}
			wantRefusal(t, cfg, "network.mode=restricted")
			// The same after a re-apply.
			if err := cfg.ReapplyProfileNetwork("dev"); err != nil {
				t.Fatal(err)
			}
			if cfg.Network.Mode != NetworkModeAllowlist {
				t.Errorf("mode after re-apply = %q, want allowlist", cfg.Network.Mode)
			}
		})
		// A trusted child of an untrusted parent carries the parent's marker.
		t.Run(mode+"/trusted child of an untrusted restricted parent", func(t *testing.T) {
			cfg, _ := scopedLoad{
				user: userAllowlist, onDemand: onDemand,
				projProfls:   map[string]string{"parent": projectRestrict},
				userProfiles: map[string]string{"child": "inherits = \"parent\"\n"},
			}.load(t)
			if err := cfg.ApplyProfile("child"); err != nil {
				t.Fatal(err)
			}
			if cfg.Network.Mode != NetworkModeAllowlist {
				t.Errorf("mode = %q, want allowlist", cfg.Network.Mode)
			}
		})
		// The merged profile keeps the untrusted marker of the child's mode,
		// whatever the parent's mode was.
		t.Run(mode+"/untrusted restricted child of a trusted open parent", func(t *testing.T) {
			cfg, _ := scopedLoad{
				user: userAllowlist, onDemand: onDemand,
				userProfiles: map[string]string{"parent": "[network]\nmode = \"open\"\n"},
				projProfls:   map[string]string{"child": "inherits = \"parent\"\n\n" + projectRestrict},
			}.load(t)
			if err := cfg.ApplyProfile("child"); err != nil {
				t.Fatal(err)
			}
			if cfg.Network.Mode != NetworkModeAllowlist {
				t.Errorf("mode = %q, want allowlist", cfg.Network.Mode)
			}
			wantDomains(t, cfg, []string{"1.1.1.1:443"})
			wantRefusal(t, cfg, "network.mode=restricted")
		})
		// A trusted child's own mode clears the untrusted marker of its parent.
		t.Run(mode+"/trusted restricted child of an untrusted allowlist parent", func(t *testing.T) {
			cfg, _ := scopedLoad{
				user: userAllowlist, onDemand: onDemand,
				projProfls:   map[string]string{"parent": projectAllowlist},
				userProfiles: map[string]string{"child": "inherits = \"parent\"\n\n" + projectRestrict},
			}.load(t)
			if err := cfg.ApplyProfile("child"); err != nil {
				t.Fatal(err)
			}
			if cfg.Network.Mode != NetworkModeRestricted {
				t.Errorf("mode = %q, want restricted", cfg.Network.Mode)
			}
		})
		// A trusted profile is not restricted by any of this.
		t.Run(mode+"/trusted restricted replaces the user's allowlist", func(t *testing.T) {
			cfg, _ := scopedLoad{
				user: userAllowlist, onDemand: onDemand,
				userProfiles: map[string]string{"open-web": projectRestrict},
			}.load(t)
			if err := cfg.ApplyProfile("open-web"); err != nil {
				t.Fatal(err)
			}
			if cfg.Network.Mode != NetworkModeRestricted {
				t.Errorf("mode = %q, want restricted", cfg.Network.Mode)
			}
		})
	}
}

// projectRefreshApplied reports whether the "refresh_interval_minutes = 1" of a
// test's project config reached cfg (the default is not 1).
func projectRefreshApplied(cfg *Config) bool {
	r := cfg.Network.RefreshIntervalMinutes
	return r != nil && *r == 1
}
