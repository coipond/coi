package network

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

func joinCmds(cmds [][]string) []string {
	out := make([]string, 0, len(cmds))
	for _, c := range cmds {
		out = append(out, strings.Join(c, " "))
	}
	return out
}

func TestHostInputRuleCmds_Restricted(t *testing.T) {
	got := joinCmds(hostInputRuleCmds("10.0.0.2", "10.0.0.1", config.NetworkModeRestricted,
		[]hostPortAccept{{IP: "192.168.1.5", Ports: []portRange{{Lo: 8080, Hi: 8080}, {Lo: 9000, Hi: 9100}}}}))
	want := []string{
		`add rule ip coi input ip saddr 10.0.0.2 ct state established,related accept comment "coi-10.0.0.2"`,
		`add rule ip coi input ip saddr 10.0.0.2 ip daddr { 10.0.0.1, 255.255.255.255 } udp dport 67 accept comment "coi-10.0.0.2"`,
		`add rule ip coi input ip saddr 10.0.0.2 ip daddr 10.0.0.1 icmp type echo-request limit rate 10/second accept comment "coi-10.0.0.2"`,
		`add rule ip coi input ip saddr 10.0.0.2 ip daddr 10.0.0.1 meta l4proto { tcp, udp } th dport 53 accept comment "coi-10.0.0.2"`,
		`add rule ip coi input ip saddr 10.0.0.2 ip daddr 192.168.1.5 meta l4proto { tcp, udp } th dport { 8080, 9000-9100 } accept comment "coi-10.0.0.2"`,
		`add rule ip coi input ip saddr 10.0.0.2 meta l4proto tcp reject with tcp reset comment "coi-10.0.0.2"`,
		`add rule ip coi input ip saddr 10.0.0.2 reject comment "coi-10.0.0.2"`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Allowlist mode adds no DNS accept: blockDNS rejects port 53 ahead of these rules.
func TestHostInputRuleCmds_AllowlistHasNoDNSAccept(t *testing.T) {
	got := joinCmds(hostInputRuleCmds("10.0.0.2", "10.0.0.1", config.NetworkModeAllowlist, nil))
	if len(got) != 5 {
		t.Fatalf("want established, DHCP, ping and the two rejects, got %v", got)
	}
	for _, r := range got {
		if strings.Contains(r, "dport 53") {
			t.Errorf("allowlist mode must not accept DNS to the host: %s", r)
		}
	}
	if !strings.HasSuffix(got[4], `reject comment "coi-10.0.0.2"`) {
		t.Errorf("last rule must be the reject, got %s", got[4])
	}
}

func TestHostInputRuleCmds_NoGateway(t *testing.T) {
	got := joinCmds(hostInputRuleCmds("10.0.0.2", "", config.NetworkModeRestricted, nil))
	want := []string{
		`add rule ip coi input ip saddr 10.0.0.2 ct state established,related accept comment "coi-10.0.0.2"`,
		`add rule ip coi input ip saddr 10.0.0.2 udp dport 67 accept comment "coi-10.0.0.2"`,
		`add rule ip coi input ip saddr 10.0.0.2 meta l4proto { tcp, udp } th dport 53 accept comment "coi-10.0.0.2"`,
		`add rule ip coi input ip saddr 10.0.0.2 meta l4proto tcp reject with tcp reset comment "coi-10.0.0.2"`,
		`add rule ip coi input ip saddr 10.0.0.2 reject comment "coi-10.0.0.2"`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestHostAcceptPorts(t *testing.T) {
	ports := []portRange{{Lo: 50, Hi: 60}, {Lo: 853, Hi: 853}, {Lo: 443, Hi: 443}}
	if got := hostAcceptPorts(config.NetworkModeRestricted, ports); !reflect.DeepEqual(got, ports) {
		t.Errorf("restricted keeps every port, got %v", got)
	}
	want := []portRange{{Lo: 50, Hi: 52}, {Lo: 54, Hi: 60}, {Lo: 443, Hi: 443}}
	if got := hostAcceptPorts(config.NetworkModeAllowlist, ports); !reflect.DeepEqual(got, want) {
		t.Errorf("allowlist drops the DNS ports: got %v want %v", got, want)
	}
	if got := hostAcceptPorts(config.NetworkModeAllowlist, []portRange{{Lo: 53, Hi: 53}}); len(got) != 0 {
		t.Errorf("port 53 alone leaves nothing, got %v", got)
	}
}

func TestAllowlistHostAccepts(t *testing.T) {
	host := map[string]bool{"10.0.0.1": true, "192.168.1.5": true}
	tuples := []staticTuple{
		{CIDR: "10.0.0.1/32", Ports: []portRange{{Lo: 8080, Hi: 8080}}},
		{CIDR: "192.168.1.5"}, // no ports: inherits the global ones
		{CIDR: "1.2.3.4", Ports: []portRange{{Lo: 443, Hi: 443}}},      // not a host address
		{CIDR: "192.168.1.0/24", Ports: []portRange{{Lo: 22, Hi: 22}}}, // a range is not a host address
	}
	got, closed := allowlistHostAccepts(tuples, []portRange{{Lo: 443, Hi: 443}}, host)
	want := []hostPortAccept{
		{IP: "10.0.0.1", Ports: []portRange{{Lo: 8080, Hi: 8080}}},
		{IP: "192.168.1.5", Ports: []portRange{{Lo: 443, Hi: 443}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v want %+v", got, want)
	}
	if len(closed) != 0 {
		t.Errorf("every entry has ports, got closed %q", closed)
	}
	got, closed = allowlistHostAccepts(tuples[1:], nil, host)
	if len(got) != 0 || !reflect.DeepEqual(closed, []string{"192.168.1.5"}) {
		t.Errorf("an entry without ports opens nothing on the host, got %+v, closed %q", got, closed)
	}
}

// EntryWarnings names each entry that is a host address and opens no port on
// it, once, and stays silent when the host is open or the entry has ports.
func TestEntryWarnings_ClosedHostAddress(t *testing.T) {
	const pub, priv = "203.0.113.9", "192.168.77.1"
	stubHostAddrs(t, pub, priv)
	domainWarning := func(ip string) string {
		return "Warning: allowed_domains entry " + ip + " is an address of this host and opens no port on it; " +
			"give it ports other than 53 and 853 (or set network.allowed_ports), or set network.allow_host_access = true"
	}
	hostsWarning := func(ip, ports string) string {
		return "Warning: [[network.hosts]] entry " + ip + " is an address of this host and opens no port on it; " +
			"give it " + ports + " (or set network.allowed_ports), or set network.allow_host_access = true"
	}
	on := true
	hosts := func(ip string, ports ...int) []config.HostEntry {
		return []config.HostEntry{{IP: ip, Hostnames: []string{"a"}, Ports: ports}, {IP: ip, Hostnames: []string{"b"}, Ports: ports}}
	}
	for _, tc := range []struct {
		name string
		cfg  config.NetworkConfig
		want []string
	}{
		{"restricted, hosts entry", config.NetworkConfig{Mode: config.NetworkModeRestricted, Hosts: hosts(priv)}, []string{hostsWarning(priv, "ports")}},
		{"restricted, hosts entry with ports", config.NetworkConfig{Mode: config.NetworkModeRestricted, Hosts: hosts(priv, 53)}, nil},
		{"restricted, allowed_ports", config.NetworkConfig{Mode: config.NetworkModeRestricted, Hosts: hosts(priv), AllowedPorts: []int{443}}, nil},
		{"restricted, not a host address", config.NetworkConfig{Mode: config.NetworkModeRestricted, Hosts: hosts("192.168.77.2")}, nil},
		{"restricted ignores allowed_domains", config.NetworkConfig{Mode: config.NetworkModeRestricted, AllowedDomains: []string{priv}}, nil},
		{"restricted, allow_host_access", config.NetworkConfig{Mode: config.NetworkModeRestricted, Hosts: hosts(priv), AllowHostAccess: &on}, nil},
		{
			"allowlist, both settings",
			config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{priv, pub + ":53", pub + ":853", "1.2.3.4"}, Hosts: hosts(pub)},
			[]string{domainWarning(priv), domainWarning(pub), hostsWarning(pub, "ports other than 53 and 853")},
		},
		{"allowlist, entries with ports", config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{priv + ":8080"}, Hosts: hosts(pub, 8080)}, nil},
		{"allowlist, allowed_ports", config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{priv}, AllowedPorts: []int{443}}, nil},
		{"allowlist, allow_host_access", config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{priv}, AllowHostAccess: &on}, nil},
		{"allowlist, invalid allowed_domains", config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{priv, "*.example.com"}}, nil},
		{"open", config.NetworkConfig{Mode: config.NetworkModeOpen, Hosts: hosts(priv)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := EntryWarnings(&tc.cfg); !slices.Equal(got, tc.want) {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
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

func TestAddHostInputRules(t *testing.T) {
	f := NewNftManager("10.0.0.2", "10.0.0.1")
	f.beginBatch(nil)
	if err := f.addHostInputRules(&config.NetworkConfig{}, config.NetworkModeRestricted, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.batch) != 6 || f.batch[0][4] != "input" {
		t.Errorf("batch = %v", f.batch)
	}

	on := true
	f.beginBatch(nil)
	if err := f.addHostInputRules(&config.NetworkConfig{AllowHostAccess: &on}, config.NetworkModeRestricted, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.batch) != 0 {
		t.Errorf("allow_host_access must add no input rules, got %v", f.batch)
	}
	f.abortBatch()

	// Outside a batch every rule is its own nft call.
	logPath := fakeNftSudo(t, "", "")
	if err := f.addHostInputRules(&config.NetworkConfig{}, config.NetworkModeRestricted, nil); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(readCalls(t, logPath), "add rule ip coi input"); n != 6 {
		t.Errorf("want 6 input rule adds, got %d", n)
	}
}

func TestParseInputRulesForDelete(t *testing.T) {
	listing := `table ip coi {
	chain input { # handle 3
		type filter hook input priority filter; policy accept;
		ip saddr 10.0.0.2 meta l4proto { tcp, udp } th dport 53 reject comment "coi-10.0.0.2" # handle 7
		ip saddr 10.0.0.2 reject comment "coi-10.0.0.2" # handle 8
		ip saddr 10.0.0.20 reject comment "coi-10.0.0.20" # handle 9
	}
}`
	rules := parseChainRules(listing, "coi-10.0.0.2")
	if len(rules) != 2 || rules[0].handle != "7" || rules[1].handle != "8" {
		t.Errorf("got %+v", rules)
	}
}
