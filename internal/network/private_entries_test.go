package network

import (
	"reflect"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

func TestBlockedPrivateEntries(t *testing.T) {
	tuples := []staticTuple{
		{CIDR: "192.168.1.50/32", Ports: []portRange{{Lo: 5000, Hi: 5000}}}, // private IP
		{CIDR: "172.16.0.0/16"},      // private CIDR
		{CIDR: "10.0.0.0/7"},         // partly private
		{CIDR: "172.0.0.0/8"},        // starts outside 172.16.0.0/12
		{CIDR: "169.254.169.254/32"}, // link-local only
		{CIDR: "1.2.3.4/32"},         // public
		{CIDR: "11.0.0.0/8"},         // public, next to 10/8
		{CIDR: "100.101.1.2/32"},     // shared address space (Tailscale)
		{CIDR: "100.128.0.0/16"},     // public, next to 100.64.0.0/10
		{CIDR: "192.168.1.10/32", Ports: []portRange{{Lo: 8080, Hi: 8080}}}, // skipped
	}
	want := []blockedEntry{
		{Entry: "192.168.1.50", Private: true},
		{Entry: "172.16.0.0/16", Private: true},
		{Entry: "10.0.0.0/7", Private: true},
		{Entry: "172.0.0.0/8", Private: true},
		{Entry: "169.254.169.254", Metadata: true},
		{Entry: "100.101.1.2", Private: true},
	}
	if got := blockedPrivateEntries(tuples, map[string]bool{"192.168.1.10": true}); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v want %+v", got, want)
	}
}

func TestAllowlistPrivateWarnings(t *testing.T) {
	stubHostAddrs(t, "192.168.1.10")
	on := true
	cfg := func() *config.NetworkConfig {
		return &config.NetworkConfig{
			Mode: config.NetworkModeAllowlist,
			AllowedDomains: []string{
				"192.168.1.50:5000", "10.0.0.0/7", "169.254.169.254", "1.2.3.4:443", "github.com",
				"192.168.1.10:8080", // host address
				"192.168.1.60:5000", // opened by [[network.hosts]]
				"192.168.1.70:5000", // [[network.hosts]] opens other ports
				"192.168.1.80",      // all ports; [[network.hosts]] opens one
			},
			Hosts: []config.HostEntry{
				{IP: "192.168.1.60", Hostnames: []string{"svc"}, Ports: []int{5000}},
				{IP: "192.168.1.60", Hostnames: []string{"svc2"}, Ports: []int{22}},
				{IP: "192.168.1.70", Hostnames: []string{"other"}, Ports: []int{22}},
				{IP: "192.168.1.80", Hostnames: []string{"one"}, Ports: []int{443}},
			},
		}
	}

	got := allowlistPrivateWarnings(cfg())
	if len(got) != 5 {
		t.Fatalf("want 5 warnings, got %d: %q", len(got), got)
	}
	for i, entry := range []string{"192.168.1.50", "10.0.0.0/7", "", "192.168.1.70", "192.168.1.80"} {
		if entry == "" {
			continue
		}
		if !strings.Contains(got[i], "entry "+entry+" ") ||
			!strings.Contains(got[i], "allow_local_network_access = true") ||
			!strings.Contains(got[i], "[[network.hosts]]") {
			t.Errorf("warning %d: %q", i, got[i])
		}
	}
	// [[network.hosts]] refuses 169.254.0.0/16 in allowlist mode.
	if !strings.Contains(got[2], "entry 169.254.169.254 ") ||
		!strings.Contains(got[2], "allow_local_network_access = true") ||
		!strings.Contains(got[2], "block_metadata_endpoint = false") ||
		strings.Contains(got[2], "network.hosts") {
		t.Errorf("link-local warning: %q", got[2])
	}

	c := cfg()
	c.AllowLocalNetworkAccess = &on
	if got := allowlistPrivateWarnings(c); len(got) != 0 {
		t.Errorf("allow_local_network_access: want no warning, got %q", got)
	}
	// block_metadata_endpoint keeps link-local blocked under local access,
	// also in an entry that overlaps a private range too.
	c.BlockMetadataEndpoint = &on
	c.AllowedDomains = append(c.AllowedDomains, "160.0.0.0/3")
	got = allowlistPrivateWarnings(c)
	if len(got) != 2 {
		t.Fatalf("allow_local_network_access + block_metadata_endpoint: want 2 link-local warnings, got %q", got)
	}
	for i, entry := range []string{"169.254.169.254", "160.0.0.0/3"} {
		if !strings.Contains(got[i], "entry "+entry+" is in the link-local range") {
			t.Errorf("warning %d: %q", i, got[i])
		}
	}
	// allowed_ports is what both sides inherit when they name no ports.
	c = cfg()
	c.AllowedPorts = []int{443}
	c.AllowedDomains = []string{"192.168.1.80"}
	if got := allowlistPrivateWarnings(c); len(got) != 0 {
		t.Errorf("entry on allowed_ports opened by [[network.hosts]]: want no warning, got %q", got)
	}
	c.Hosts = []config.HostEntry{{IP: "192.168.1.80", Hostnames: []string{"one"}}}
	if got := allowlistPrivateWarnings(c); len(got) != 0 {
		t.Errorf("both on allowed_ports: want no warning, got %q", got)
	}

	c = cfg()
	c.Mode = config.NetworkModeRestricted
	if got := allowlistPrivateWarnings(c); len(got) != 0 {
		t.Errorf("restricted mode: want no warning, got %q", got)
	}
	c = cfg()
	c.AllowedDomains = append(c.AllowedDomains, "*.example.com")
	if got := allowlistPrivateWarnings(c); len(got) != 0 {
		t.Errorf("invalid allowed_domains: want no warning, got %q", got)
	}
}

// The private-range warnings come through EntryWarnings too.
func TestEntryWarnings_PrivateEntry(t *testing.T) {
	stubHostAddrs(t)
	got := EntryWarnings(&config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{"192.168.1.50"}})
	if len(got) != 1 || !strings.Contains(got[0], "entry 192.168.1.50 is in a private range") {
		t.Errorf("got %q", got)
	}
}

func TestPortsCover(t *testing.T) {
	have := []portRange{{Lo: 8000, Hi: 8100}, {Lo: 22, Hi: 22}, {Lo: 8101, Hi: 8200}}
	for _, tc := range []struct {
		want []portRange
		ok   bool
	}{
		{[]portRange{{Lo: 22, Hi: 22}}, true},
		{[]portRange{{Lo: 8050, Hi: 8150}}, true}, // spans two adjacent ranges
		{[]portRange{{Lo: 22, Hi: 23}}, false},
		{[]portRange{{Lo: 22, Hi: 22}, {Lo: 443, Hi: 443}}, false},
		{allPortsRange(), false},
	} {
		if got := portsCover(have, tc.want); got != tc.ok {
			t.Errorf("portsCover(%v) = %v, want %v", tc.want, got, tc.ok)
		}
	}
	// Out of order: 8101-8200 comes first, so only a second pass over have
	// reaches it.
	if !portsCover([]portRange{{Lo: 8101, Hi: 8200}, {Lo: 8000, Hi: 8100}}, []portRange{{Lo: 8050, Hi: 8150}}) {
		t.Error("ranges out of order cover 8050-8150")
	}
	if !portsCover(allPortsRange(), []portRange{{Lo: 65535, Hi: 65535}}) {
		t.Error("all ports cover 65535")
	}
}
