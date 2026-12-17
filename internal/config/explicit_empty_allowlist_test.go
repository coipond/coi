package config

import "testing"

// An explicit allowed_domains = [] replaces the default list and stays an
// empty, non-nil list: allowlist mode accepts it as a list that opens no
// destination, and refuses only a nil (missing) one.
func TestAllowedDomains_ExplicitEmptyUserListKept(t *testing.T) {
	cfg, _ := scopedLoad{user: "[network]\nmode = \"allowlist\"\nallowed_domains = []\n"}.load(t)
	if cfg.Network.AllowedDomains == nil || len(cfg.Network.AllowedDomains) != 0 {
		t.Errorf("allowed_domains = %#v, want an empty non-nil list", cfg.Network.AllowedDomains)
	}
}

func TestAllowedDomains_ExplicitEmptyProfileListKept(t *testing.T) {
	cfg, _ := scopedLoad{
		user:         userAllowlist,
		userProfiles: map[string]string{"offline": "[network]\nmode = \"allowlist\"\nallowed_domains = []\n"},
	}.load(t)
	if err := cfg.ApplyProfile("offline"); err != nil {
		t.Fatalf("ApplyProfile(offline): %v", err)
	}
	if cfg.Network.AllowedDomains == nil || len(cfg.Network.AllowedDomains) != 0 {
		t.Errorf("allowed_domains = %#v, want an empty non-nil list", cfg.Network.AllowedDomains)
	}
}

// syncToolAPIDomains rebuilds the list: it must not turn a missing list into
// an explicit empty one, nor an explicit empty one into a missing one.
func TestSyncToolAPIDomains_KeepsMissingAndEmptyApart(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      []string
		wantNil bool
	}{
		{"missing", nil, true},
		{"explicit empty", []string{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{addsToolAPIDomains: true}
			c.Tool.Name = "no-such-tool"
			c.Network.AllowedDomains = tc.in
			c.syncToolAPIDomains()
			if got := c.Network.AllowedDomains; (got == nil) != tc.wantNil || len(got) != 0 {
				t.Errorf("allowed_domains = %#v, want nil=%v and empty", got, tc.wantNil)
			}
		})
	}
}

// None mode keeps no destination, whatever the merged config listed.
func TestApplyModeNone_ClearsEveryOpening(t *testing.T) {
	on := true
	n := &NetworkConfig{
		Mode:                    NetworkModeNone,
		AllowedDomains:          []string{"example.com"},
		PendingDomains:          []PendingDomains{{Source: "/p", Domains: []string{"x.org"}}},
		Hosts:                   []HostEntry{{IP: "10.0.0.5", Hostnames: []string{"svc"}}},
		AllowedPorts:            []int{443},
		DNSServers:              []string{"10.0.0.1"},
		AllowLocalNetworkAccess: &on,
		AllowHostAccess:         &on,
	}
	n.ApplyModeNone()
	if n.AllowedDomains == nil || len(n.AllowedDomains) != 0 {
		t.Errorf("allowed_domains = %#v, want an empty non-nil list", n.AllowedDomains)
	}
	if n.PendingDomains != nil || n.Hosts != nil || n.AllowedPorts != nil || n.DNSServers != nil {
		t.Errorf("none mode kept an opening: %+v", n)
	}
	if BoolVal(n.AllowLocalNetworkAccess) || BoolVal(n.AllowHostAccess) {
		t.Errorf("none mode kept LAN or host access: %+v", n)
	}

	a := &NetworkConfig{Mode: NetworkModeAllowlist, AllowedDomains: []string{"example.com"}}
	a.ApplyModeNone()
	if len(a.AllowedDomains) != 1 {
		t.Errorf("ApplyModeNone changed an allowlist config: %+v", a)
	}
}

func TestNetworkModeNone_IsAllowlistNotOpen(t *testing.T) {
	if !NetworkModeNone.IsAllowlist() || NetworkModeNone.IsOpen() {
		t.Error("none mode must be enforced by the allowlist firewall and not be open")
	}
}

// A project config cannot weaken the user's none mode.
func TestUntrustedMode_CannotWeakenNone(t *testing.T) {
	for _, mode := range []string{"allowlist", "restricted", "open", "learn"} {
		t.Run(mode, func(t *testing.T) {
			cfg, _ := scopedLoad{
				user:    "[network]\nmode = \"none\"\n",
				project: "[network]\nmode = \"" + mode + "\"\n",
			}.load(t)
			if cfg.Network.Mode != NetworkModeNone {
				t.Errorf("mode = %q, want none", cfg.Network.Mode)
			}
			wantRefusal(t, cfg, "network.mode="+mode)
		})
	}
}

// A project profile cannot weaken it either, and a project may set none.
func TestUntrustedMode_ProfileCannotWeakenNone(t *testing.T) {
	cfg, _ := scopedLoad{
		user:       "[network]\nmode = \"none\"\n",
		projProfls: map[string]string{"p": "[network]\nmode = \"allowlist\"\n"},
	}.load(t)
	if err := cfg.ApplyProfile("p"); err != nil {
		t.Fatalf("ApplyProfile(p): %v", err)
	}
	if cfg.Network.Mode != NetworkModeNone {
		t.Errorf("mode = %q, want none", cfg.Network.Mode)
	}

	cfg, _ = scopedLoad{user: userAllowlist, project: "[network]\nmode = \"none\"\n"}.load(t)
	if cfg.Network.Mode != NetworkModeNone {
		t.Errorf("mode = %q, want none (a project may strengthen)", cfg.Network.Mode)
	}
}

func TestValidateProfile_AcceptsModeNone(t *testing.T) {
	p := &ProfileConfig{Network: &NetworkConfig{Mode: NetworkModeNone}}
	if err := p.Validate("offline"); err != nil {
		t.Errorf("validateProfile: %v", err)
	}
}
