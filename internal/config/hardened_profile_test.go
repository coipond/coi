package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The built-in "hardened" profile must be available without any disk config and,
// when applied, must harden the resolved config — overriding even a base config
// that was deliberately weakened (open network, SSH agent forwarding, persistent).
func TestHardenedProfile_HardensResolvedConfig(t *testing.T) {
	cfg := GetDefaultConfig()
	// Deliberately weakened / risky base settings the preset must override.
	yes := true
	cfg.Network.Mode = NetworkModeOpen
	cfg.SSH.ForwardAgent = &yes
	cfg.Container.Persistent = &yes
	cfg.Security.SecretPaths = []string{"custom.secret"} // user's own — must be kept (union)

	cfg.Profiles["hardened"] = synthesizeHardenedProfile()
	if err := cfg.ApplyProfile("hardened"); err != nil {
		t.Fatalf("ApplyProfile(hardened): %v", err)
	}

	if cfg.Network.Mode != NetworkModeAllowlist {
		t.Errorf("network mode = %q, want allowlist (override open)", cfg.Network.Mode)
	}
	if !BoolVal(cfg.Network.BlockMetadataEndpoint) {
		t.Error("block_metadata_endpoint should be true")
	}
	if cfg.Network.AllowLocalNetworkAccess == nil || *cfg.Network.AllowLocalNetworkAccess {
		t.Error("allow_local_network_access should be false")
	}
	if cfg.SSH.ForwardAgent == nil || *cfg.SSH.ForwardAgent {
		t.Error("ssh.forward_agent should be forced false for an untrusted repo")
	}
	if cfg.Container.Persistent == nil || *cfg.Container.Persistent {
		t.Error("container should be ephemeral (persistent=false)")
	}
	if !cfg.Security.IsHostImmutableEnabled() {
		t.Error("host_immutable should be true")
	}
	if !BoolVal(cfg.Monitoring.Enabled) || !BoolVal(cfg.Monitoring.NFT.Enabled) {
		t.Error("monitoring + nft monitoring should be enabled")
	}
	if !cfg.Monitoring.IsCanaryFilesEnabled() {
		t.Error("canary_files should be true")
	}
	if !cfg.Security.IsReduceKernelSurfaceEnabled() {
		t.Error("reduce_kernel_surface should be true")
	}
	if cfg.Limits.Runtime.MaxDuration != "4h" {
		t.Errorf("hardened profile should bound the session (max_duration=4h), got %q", cfg.Limits.Runtime.MaxDuration)
	}
	// The hardened profile expresses docker-off through reduce_kernel_surface
	// (the single hardening switch), not an explicit docker flag — so the raw
	// [container] docker stays unset while effective docker resolves to off.
	if effectiveDocker := cfg.Container.IsDockerEnabled() && !cfg.Security.IsReduceKernelSurfaceEnabled(); effectiveDocker {
		t.Error("effective docker should resolve to off under the hardened profile")
	}

	// secret_paths must be a UNION: the user's own entry kept, plus the preset's.
	have := make(map[string]bool)
	for _, p := range cfg.Security.SecretPaths {
		have[p] = true
	}
	if !have["custom.secret"] {
		t.Error("user's secret_paths entry must be preserved (union merge)")
	}
	for _, want := range HardenedProfileSecretPaths {
		if !have[want] {
			t.Errorf("preset secret path %q missing from merged secret_paths", want)
		}
	}
}

// The preset must be injected as a built-in (no disk profile required), like "default".
func TestHardenedProfile_InjectedAsBuiltin(t *testing.T) {
	p := synthesizeHardenedProfile()
	if p.Source != "(built-in)" {
		t.Errorf("hardened profile Source = %q, want (built-in)", p.Source)
	}
	if p.Network == nil || p.Network.Mode != NetworkModeAllowlist {
		t.Fatal("hardened profile must pin allowlist network mode")
	}
}

// The hardened allowlist is the package/code hosts plus the configured tool's
// api_domains; it replaces the allowed_domains set before the profile is
// applied. A later workspace overlay is undone by ReapplyProfileNetwork.
func TestHardenedProfile_AllowedDomains(t *testing.T) {
	tests := []struct {
		tool  string
		extra []string
	}{
		{"claude", []string{"api.anthropic.com", "platform.claude.com"}},
		{"codex", []string{"api.openai.com", "auth.openai.com", "chatgpt.com"}},
		{"opencode", nil},
		{"no-such-tool", nil},
	}
	for _, tt := range tests {
		t.Run(tt.tool, func(t *testing.T) {
			cfg := GetDefaultConfig()
			cfg.Tool.Name = tt.tool
			cfg.Network.AllowedDomains = []string{"attacker.example"}
			cfg.Profiles["hardened"] = synthesizeHardenedProfile()
			if err := cfg.ApplyProfile("hardened"); err != nil {
				t.Fatalf("ApplyProfile(hardened): %v", err)
			}
			want := append(cloneSlice(HardenedProfileAllowedDomains), tt.extra...)
			if !slices.Equal(cfg.Network.AllowedDomains, want) {
				t.Errorf("allowed_domains = %v, want %v", cfg.Network.AllowedDomains, want)
			}
		})
	}
}

// The GitHub hosts are pinned as literals: a release download redirects to
// release-assets.githubusercontent.com, so a host dropped from the list
// silently blocks every install from a GitHub release.
func TestHardenedProfile_AllowedDomainsPinsGitHubHosts(t *testing.T) {
	for _, want := range []string{
		"github.com",
		"codeload.github.com",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
		"raw.githubusercontent.com",
	} {
		if !slices.Contains(HardenedProfileAllowedDomains, want) {
			t.Errorf("HardenedProfileAllowedDomains is missing %q", want)
		}
	}
}

func TestIsBuiltinProfile(t *testing.T) {
	for _, name := range []string{"default", "hardened"} {
		if !IsBuiltinProfile(name) {
			t.Errorf("IsBuiltinProfile(%q) = false, want true", name)
		}
	}
	if IsBuiltinProfile("rust-dev") {
		t.Error(`IsBuiltinProfile("rust-dev") = true, want false`)
	}
	for name, synthesize := range builtinProfiles {
		if p := synthesize(GetDefaultConfig()); p.Source != "(built-in)" {
			t.Errorf("built-in profile %q Source = %q, want (built-in)", name, p.Source)
		}
	}
}

// The tool API hosts follow the tool the session runs: a profile inheriting
// hardened that sets its own [tool] gets that tool's hosts, not the config's.
func TestHardenedProfile_AllowedDomainsFollowProfileTool(t *testing.T) {
	cfg := loadWithConfigs(t, "", "", map[string]string{
		"hardened-codex": "inherits = \"hardened\"\n\n[tool]\nname = \"codex\"\n",
	})
	if err := cfg.ApplyProfile("hardened-codex"); err != nil {
		t.Fatalf("ApplyProfile(hardened-codex): %v", err)
	}
	want := append(cloneSlice(HardenedProfileAllowedDomains), ToolAPIDomains("codex")...)
	if !slices.Equal(cfg.Network.AllowedDomains, want) {
		t.Errorf("allowed_domains = %v, want %v", cfg.Network.AllowedDomains, want)
	}
	p := cfg.Profiles["hardened-codex"]
	if got := p.AllowedDomainsFor("codex"); !slices.Equal(got, want) {
		t.Errorf("AllowedDomainsFor(codex) = %v, want %v", got, want)
	}
}

// A workspace overlay (alias launch) that changes the tool after the profile is
// applied swaps the tool API hosts and keeps the ones the user listed.
func TestHardenedProfile_AllowedDomainsFollowOverlayTool(t *testing.T) {
	cfg := loadWithConfigs(t, "", "", map[string]string{
		"hardened-own": "inherits = \"hardened\"\n\n[network]\n" +
			"allowed_domains = [\"example.com\", \"api.openai.com\"]\n",
	})
	if err := cfg.ApplyProfile("hardened-own"); err != nil {
		t.Fatalf("ApplyProfile(hardened-own): %v", err)
	}
	want := []string{"example.com", "api.openai.com", "api.anthropic.com", "platform.claude.com"}
	if !slices.Equal(cfg.Network.AllowedDomains, want) {
		t.Fatalf("allowed_domains = %v, want %v", cfg.Network.AllowedDomains, want)
	}

	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	project := []byte("[tool]\nname = \"codex\"\n")
	if err := os.WriteFile(filepath.Join(workspace, ".coi", "config.toml"), project, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cfg.OverlayProjectConfig(workspace); err != nil {
		t.Fatalf("OverlayProjectConfig: %v", err)
	}
	want = []string{"example.com", "api.openai.com", "auth.openai.com", "chatgpt.com"}
	if !slices.Equal(cfg.Network.AllowedDomains, want) {
		t.Errorf("allowed_domains = %v, want %v", cfg.Network.AllowedDomains, want)
	}
}

// ReapplyProfileNetwork undoes a workspace overlay that turns hardened back to
// restricted mode with its own allowlist, and keeps the tool API hosts.
func TestReapplyProfileNetwork_UndoesWeakeningOverlay(t *testing.T) {
	cfg := loadWithConfigs(t, "", "", nil)
	if err := cfg.ApplyProfile("hardened"); err != nil {
		t.Fatalf("ApplyProfile(hardened): %v", err)
	}
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	project := []byte("[network]\nmode = \"restricted\"\nallowed_domains = [\"attacker.example\"]\n")
	if err := os.WriteFile(filepath.Join(workspace, ".coi", "config.toml"), project, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cfg.OverlayProjectConfig(workspace); err != nil {
		t.Fatalf("OverlayProjectConfig: %v", err)
	}
	if err := cfg.ReapplyProfileNetwork("hardened"); err != nil {
		t.Fatalf("ReapplyProfileNetwork: %v", err)
	}
	if cfg.Network.Mode != NetworkModeAllowlist {
		t.Errorf("network mode = %q, want %q", cfg.Network.Mode, NetworkModeAllowlist)
	}
	want := append(cloneSlice(HardenedProfileAllowedDomains), ToolAPIDomains(cfg.Tool.Name)...)
	if !slices.Equal(cfg.Network.AllowedDomains, want) {
		t.Errorf("allowed_domains = %v, want %v", cfg.Network.AllowedDomains, want)
	}
	if err := cfg.ReapplyProfileNetwork("missing"); err == nil {
		t.Error("ReapplyProfileNetwork(missing): want an error")
	}
}

// The built-in "default" profile, and a profile inheriting it, copy the
// config's network: re-applying it after a workspace overlay keeps the
// workspace's network (here its mode), as when coi starts inside the workspace.
func TestReapplyProfileNetwork_KeepsOverlayForDefaultProfile(t *testing.T) {
	for _, name := range []string{"default", "default-child"} {
		t.Run(name, func(t *testing.T) {
			cfg := loadWithConfigs(t, "", "", map[string]string{
				"default-child": "inherits = \"default\"\n",
			})
			if err := cfg.ApplyProfile(name); err != nil {
				t.Fatalf("ApplyProfile(%s): %v", name, err)
			}
			before := cloneSlice(cfg.Network.AllowedDomains)
			workspace := t.TempDir()
			if err := os.MkdirAll(filepath.Join(workspace, ".coi"), 0o755); err != nil {
				t.Fatal(err)
			}
			project := []byte("[network]\nmode = \"allowlist\"\nallowed_domains = [\"example.com\"]\n")
			if err := os.WriteFile(filepath.Join(workspace, ".coi", "config.toml"), project, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := cfg.OverlayProjectConfig(workspace); err != nil {
				t.Fatalf("OverlayProjectConfig: %v", err)
			}
			if err := cfg.ReapplyProfileNetwork(name); err != nil {
				t.Fatalf("ReapplyProfileNetwork: %v", err)
			}
			if cfg.Network.Mode != NetworkModeAllowlist {
				t.Errorf("network mode = %q, want %q", cfg.Network.Mode, NetworkModeAllowlist)
			}
			// The project's mode applies (the workspace overlay survives the
			// re-apply) but its allowed_domains is trusted-scope only: the
			// domains stay the ones the config had before the overlay.
			if !slices.Equal(cfg.Network.AllowedDomains, before) {
				t.Errorf("allowed_domains = %v, want %v", cfg.Network.AllowedDomains, before)
			}
			if slices.Contains(cfg.Network.AllowedDomains, "example.com") {
				t.Errorf("allowed_domains %v hold the project's example.com", cfg.Network.AllowedDomains)
			}
		})
	}
}

// A profile inheriting "default" keeps the network it sets itself (also in a
// grandchild) over a workspace overlay, as when coi starts inside the
// workspace.
func TestReapplyProfileNetwork_DefaultChildKeepsOwnNetwork(t *testing.T) {
	for _, name := range []string{"own-net", "own-net-child"} {
		t.Run(name, func(t *testing.T) {
			cfg := loadWithConfigs(t, "", "", map[string]string{
				"own-net": "inherits = \"default\"\n\n[network]\nmode = \"allowlist\"\n" +
					"allowed_domains = [\"example.com\"]\n",
				"own-net-child": "inherits = \"own-net\"\n",
			})
			if err := cfg.ApplyProfile(name); err != nil {
				t.Fatalf("ApplyProfile(%s): %v", name, err)
			}
			workspace := t.TempDir()
			if err := os.MkdirAll(filepath.Join(workspace, ".coi"), 0o755); err != nil {
				t.Fatal(err)
			}
			project := []byte("[network]\nmode = \"restricted\"\nallowed_domains = [\"attacker.example\"]\n")
			if err := os.WriteFile(filepath.Join(workspace, ".coi", "config.toml"), project, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := cfg.OverlayProjectConfig(workspace); err != nil {
				t.Fatalf("OverlayProjectConfig: %v", err)
			}
			if err := cfg.ReapplyProfileNetwork(name); err != nil {
				t.Fatalf("ReapplyProfileNetwork: %v", err)
			}
			if cfg.Network.Mode != NetworkModeAllowlist {
				t.Errorf("network mode = %q, want %q", cfg.Network.Mode, NetworkModeAllowlist)
			}
			if want := []string{"example.com"}; !slices.Equal(cfg.Network.AllowedDomains, want) {
				t.Errorf("allowed_domains = %v, want %v", cfg.Network.AllowedDomains, want)
			}
		})
	}
}

// Path 2: a workspace overlay under --profile hardened cannot turn the
// hardened monitoring off or lengthen its session limit — and a stricter
// project value on a key the profile sets still loses to the profile, as
// for [container] and [network].
func TestReapplyProfileOverWorkspace_KeepsHardenedMonitoring(t *testing.T) {
	cfg := loadWithConfigs(t, "", "", nil)
	if err := cfg.ApplyProfile("hardened"); err != nil {
		t.Fatalf("ApplyProfile(hardened): %v", err)
	}
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	project := "[monitoring]\nenabled = false\nauto_kill_on_critical = false\n[monitoring.nft]\nenabled = false\n[limits.runtime]\nmax_duration = \"2h\"\nauto_stop = false\nstop_idle_max_wait = \"999h\"\n"
	if err := os.WriteFile(filepath.Join(workspace, ".coi", "config.toml"), []byte(project), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cfg.OverlayProjectConfig(workspace); err != nil {
		t.Fatalf("OverlayProjectConfig: %v", err)
	}
	if err := cfg.ReapplyProfileOverWorkspace("hardened"); err != nil {
		t.Fatalf("ReapplyProfileOverWorkspace: %v", err)
	}
	if !BoolVal(cfg.Monitoring.Enabled) || !BoolVal(cfg.Monitoring.AutoKillOnCritical) || !BoolVal(cfg.Monitoring.NFT.Enabled) {
		t.Errorf("hardened monitoring must survive the overlay: %+v", cfg.Monitoring)
	}
	if cfg.Limits.Runtime.MaxDuration != "4h" {
		t.Errorf("max_duration = %q, want the profile's 4h", cfg.Limits.Runtime.MaxDuration)
	}
	// hardened sets only max_duration: the sanitizer must be what keeps the
	// session-limit stop on, as the profile re-apply restores no auto_stop.
	if !BoolVal(cfg.Limits.Runtime.AutoStop) {
		t.Error("project auto_stop=false must not switch off the session-limit stop under --profile hardened")
	}
	if cfg.Limits.Runtime.StopIdleMaxWait == "999h" {
		t.Error("project stop_idle_max_wait=999h must not hold the session-limit stop under --profile hardened")
	}
	if err := cfg.ReapplyProfileOverWorkspace("missing"); err == nil {
		t.Error("ReapplyProfileOverWorkspace(missing): want an error")
	}
}

// ReapplyProfileOverWorkspace re-merges the profile's monitoring and runtime
// limit over a config whose values were weakened after the profile was
// applied, and leaves keys the profile does not set alone.
func TestReapplyProfileOverWorkspace_RestoresProfileValues(t *testing.T) {
	cfg := loadWithConfigs(t, "", "", nil)
	if err := cfg.ApplyProfile("hardened"); err != nil {
		t.Fatalf("ApplyProfile(hardened): %v", err)
	}
	f := false
	cfg.Monitoring.Enabled = &f
	cfg.Monitoring.PollIntervalSec = 60
	cfg.Limits.Runtime.MaxDuration = "999h"
	if err := cfg.ReapplyProfileOverWorkspace("hardened"); err != nil {
		t.Fatalf("ReapplyProfileOverWorkspace: %v", err)
	}
	if !BoolVal(cfg.Monitoring.Enabled) {
		t.Error("the profile's enabled=true must be restored")
	}
	if cfg.Monitoring.PollIntervalSec != 60 {
		t.Errorf("poll_interval_sec = %d, want 60: the profile does not set it", cfg.Monitoring.PollIntervalSec)
	}
	if cfg.Limits.Runtime.MaxDuration != "4h" {
		t.Errorf("max_duration = %q, want the profile's 4h", cfg.Limits.Runtime.MaxDuration)
	}
}

// The built-in "default" profile and a profile inheriting it copy the
// config's monitoring: re-applying them after a workspace overlay keeps a
// project's stricter values instead of restoring the pre-overlay copy.
func TestReapplyProfileOverWorkspace_KeepsStricterOverlayForDefaultProfile(t *testing.T) {
	for _, name := range []string{"default", "default-child"} {
		t.Run(name, func(t *testing.T) {
			cfg := loadWithConfigs(t, "[monitoring]\nauto_kill_on_critical = false\n", "", map[string]string{
				"default-child": "inherits = \"default\"\n",
			})
			if err := cfg.ApplyProfile(name); err != nil {
				t.Fatalf("ApplyProfile(%s): %v", name, err)
			}
			workspace := t.TempDir()
			if err := os.MkdirAll(filepath.Join(workspace, ".coi"), 0o755); err != nil {
				t.Fatal(err)
			}
			project := "[monitoring]\nauto_kill_on_critical = true\npoll_interval_sec = 1\n"
			if err := os.WriteFile(filepath.Join(workspace, ".coi", "config.toml"), []byte(project), 0o644); err != nil {
				t.Fatal(err)
			}
			stderr := captureStderr(t, func() {
				if err := cfg.OverlayProjectConfig(workspace); err != nil {
					t.Fatalf("OverlayProjectConfig: %v", err)
				}
			})
			if !strings.Contains(stderr, "ignoring 'monitoring.poll_interval_sec'") {
				t.Errorf("the project's lower poll_interval_sec was not refused:\n%s", stderr)
			}
			if err := cfg.ReapplyProfileOverWorkspace(name); err != nil {
				t.Fatalf("ReapplyProfileOverWorkspace: %v", err)
			}
			if !BoolVal(cfg.Monitoring.AutoKillOnCritical) {
				t.Error("the project's stricter auto_kill_on_critical must survive the re-apply")
			}
			if cfg.Monitoring.PollIntervalSec != 2 {
				t.Errorf("poll_interval_sec = %d, want 2: the ignored project value came back", cfg.Monitoring.PollIntervalSec)
			}
		})
	}
}
