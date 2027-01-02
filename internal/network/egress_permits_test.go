package network

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/coipond/coi/internal/config"
)

// Shapes captured from `nft -j list chain` / `nft -j list set` (nft 1.0.9).
const (
	saddrMatch   = `{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.1.2.3"}}`
	l4TCPUDP     = `{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": {"set": ["tcp", "udp"]}}}`
	rejectVerdct = `{"reject": {"type": "icmp", "expr": "port-unreachable"}}`
	// nft lists `meta l4proto tcp reject with tcp reset` without the l4proto match.
	tcpResetVerdct = `{"reject": {"type": "tcp reset"}}`
)

func chainJSON(rules ...string) []byte {
	out := `{"nftables": [{"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
 {"chain": {"family": "ip", "table": "coi", "name": "forward", "handle": 1}}`
	for _, r := range rules {
		out += ",\n" + r
	}
	return []byte(out + "]}")
}

func rule(comment string, exprs ...string) string {
	body := ""
	for i, e := range exprs {
		if i > 0 {
			body += ", "
		}
		body += e
	}
	return `{"rule": {"family": "ip", "table": "coi", "chain": "forward", "handle": 1, "comment": "` + comment + `", "expr": [` + body + `]}}`
}

func daddr(right string) string {
	return `{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": ` + right + `}}`
}

func dport(proto, right string) string {
	return `{"match": {"op": "==", "left": {"payload": {"protocol": "` + proto + `", "field": "dport"}}, "right": ` + right + `}}`
}

// A realistic allowlist chain: targeted LAN host accept (inserted first), DHCP
// (udp only) to the gateway, pinned DNS, port-scoped set lookup, ICMP set accept
// (unknown accept, skipped), RFC1918 rejects, default reject (each after its
// TCP reset) — plus another container's rule that must be ignored.
var allowlistChain = chainJSON(
	rule("coi-10.1.2.3", saddrMatch, daddr(`"192.168.1.20"`), l4TCPUDP,
		dport("th", `{"set": [443, {"range": [8000, 8010]}]}`), `{"accept": null}`),
	rule("coi-10.1.2.3", saddrMatch, daddr(`"10.1.2.1"`), dport("udp", `{"set": [67, 68]}`), `{"accept": null}`),
	rule("coi-10.1.2.3", saddrMatch, daddr(`"10.50.0.53"`), l4TCPUDP, dport("th", `53`), `{"accept": null}`),
	rule("coi-10.1.2.3", saddrMatch, l4TCPUDP, dport("th", `53`), tcpResetVerdct),
	rule("coi-10.1.2.3", saddrMatch, l4TCPUDP, dport("th", `53`), rejectVerdct),
	rule("coi-10.1.2.3", saddrMatch, l4TCPUDP,
		`{"match": {"op": "==", "left": {"concat": [{"payload": {"protocol": "ip", "field": "daddr"}}, {"payload": {"protocol": "th", "field": "dport"}}]}, "right": "@coi_sp_10_1_2_3"}}`,
		`{"accept": null}`),
	rule("coi-10.1.2.3", saddrMatch, daddr(`"@coi_s_10_1_2_3"`),
		`{"match": {"op": "==", "left": {"payload": {"protocol": "icmp", "field": "type"}}, "right": "echo-request"}}`,
		`{"limit": {"rate": 10, "per": "second"}}`, `{"accept": null}`),
	rule("coi-10.1.2.3", saddrMatch, daddr(`{"prefix": {"addr": "192.168.0.0", "len": 16}}`), tcpResetVerdct),
	rule("coi-10.1.2.3", saddrMatch, daddr(`{"prefix": {"addr": "192.168.0.0", "len": 16}}`), rejectVerdct),
	rule("coi-10.1.2.3", saddrMatch, daddr(`{"prefix": {"addr": "10.0.0.0", "len": 8}}`), tcpResetVerdct),
	rule("coi-10.1.2.3", saddrMatch, daddr(`{"prefix": {"addr": "10.0.0.0", "len": 8}}`), rejectVerdct),
	rule("coi-10.1.2.3", saddrMatch, tcpResetVerdct),
	rule("coi-10.1.2.3", saddrMatch, rejectVerdct),
	rule("coi-10.1.2.30", `{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.1.2.30"}}`,
		daddr(`{"prefix": {"addr": "192.168.0.0", "len": 16}}`), `{"accept": null}`),
)

const sampleTupleSet = `{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"set": {"family": "ip", "name": "coi_sp_10_1_2_3", "table": "coi",
 "elem": [{"concat": ["140.82.112.3", 443]},
          {"concat": [{"prefix": {"addr": "10.9.0.0", "len": 16}}, {"range": [8000, 8010]}]},
          {"elem": {"val": {"concat": ["1.2.3.4", 443]}, "timeout": 3600, "expires": 3599}}]}}]}`

type permitCase struct {
	proto string
	ip    string
	port  int
	want  bool
}

func checkPermits(t *testing.T, rules []egressRule, cases []permitCase) {
	t.Helper()
	for _, tc := range cases {
		if got := firstMatchPermits(rules, tc.proto, net.ParseIP(tc.ip).To4(), tc.port); got != tc.want {
			t.Errorf("%s %s:%d permitted=%v, want %v", tc.proto, tc.ip, tc.port, got, tc.want)
		}
	}
}

func TestParseContainerEgressRules_FirstMatch(t *testing.T) {
	rules, err := parseContainerEgressRules(allowlistChain, "10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 12 { // ICMP set rule skipped, other container ignored
		t.Fatalf("want 12 rules, got %d", len(rules))
	}
	tuples, err := parseNftTupleSet([]byte(sampleTupleSet))
	if err != nil {
		t.Fatal(err)
	}
	if len(tuples) != 3 {
		t.Fatalf("want 3 tuples, got %d", len(tuples))
	}
	rules[5].tuples = tuples
	checkPermits(t, rules, []permitCase{
		{"tcp", "192.168.1.20", 443, true},
		{"udp", "192.168.1.20", 8005, true},
		{"tcp", "192.168.1.20", 22, false}, // other port on the host: RFC1918 reject
		{"tcp", "192.168.1.21", 443, false},
		{"udp", "10.1.2.1", 67, true},
		{"tcp", "10.1.2.1", 67, false},  // DHCP rule is udp only
		{"udp", "10.50.0.53", 53, true}, // pinned LAN resolver
		{"udp", "10.50.0.54", 53, false},
		{"tcp", "140.82.112.3", 443, true}, // allowlist set tuple
		{"tcp", "140.82.112.3", 22, false},
		{"tcp", "10.9.4.4", 8001, true}, // CIDR . range tuple
		{"tcp", "1.2.3.4", 443, true},   // timeout-wrapped (runtime) element
		{"tcp", "8.8.8.8", 443, false},  // default reject
		{"icmp", "192.168.1.20", 0, false},
	})
}

// An unparsed reject ends evaluation as "not permitted", so a later broad accept
// can never exempt traffic the firewall rejects; an unparsed accept is skipped.
func TestParseContainerEgressRules_UnknownRules(t *testing.T) {
	chain := chainJSON(
		rule("coi-10.1.2.3", saddrMatch,
			`{"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"prefix": {"addr": "10.0.0.0", "len": 8}}}}`,
			rejectVerdct),
		rule("coi-10.1.2.3", saddrMatch, `{"accept": null}`),
	)
	rules, err := parseContainerEgressRules(chain, "10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	checkPermits(t, rules, []permitCase{{"tcp", "10.5.5.5", 22, false}, {"tcp", "8.8.8.8", 443, false}})

	chain = chainJSON(
		rule("coi-10.1.2.3", saddrMatch, `{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "established"}}`, `{"accept": null}`),
		rule("coi-10.1.2.3", saddrMatch, daddr(`{"prefix": {"addr": "10.0.0.0", "len": 8}}`), rejectVerdct),
		rule("coi-10.1.2.3", saddrMatch, `{"accept": null}`),
	)
	if rules, err = parseContainerEgressRules(chain, "10.1.2.3"); err != nil {
		t.Fatal(err)
	}
	checkPermits(t, rules, []permitCase{{"tcp", "10.5.5.5", 22, false}, {"tcp", "8.8.8.8", 443, true}})
}

func TestLocalAccessFromRules(t *testing.T) {
	for ip, want := range map[string]bool{"10.1.2.3": false, "10.1.2.30": true} {
		rules, err := parseContainerEgressRules(allowlistChain, ip)
		if err != nil {
			t.Fatal(err)
		}
		on, ok := localAccessFromRules(rules)
		if !ok || on != want {
			t.Errorf("%s: local access on=%v ok=%v, want on=%v", ip, on, ok, want)
		}
	}
	if _, ok := localAccessFromRules(nil); ok {
		t.Error("no rules must report unknown")
	}
}

// Live rules are authoritative once read: a configured host the running
// container's chain rejects is not permitted. Before a read, the configured
// hosts answer.
func TestEgressPermits_LiveRulesAuthoritative(t *testing.T) {
	hosts := []config.HostEntry{{IP: "10.0.0.5", Hostnames: []string{"stale"}}}
	p := NewEgressPermits("10.1.2.3", hosts, nil)
	if !p.Permits("TCP", "10.0.0.5", 22, false) {
		t.Fatal("before any read, the configured host should be permitted")
	}
	rules, err := parseContainerEgressRules(allowlistChain, "10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	p.rules = rules
	if p.Permits("tcp", "10.0.0.5", 22, false) {
		t.Error("a host the live chain rejects must not be permitted from config")
	}
	if !p.Permits("tcp6", "192.168.1.20", 443, false) {
		t.Error("tcp6 should be treated as tcp")
	}
}

// ownAddressChain is a coi forward chain with the single restricted-mode reject
// of the private range, for container 10.1.2.3.
var ownAddressChain = chainJSON(
	rule("coi-10.1.2.3", saddrMatch, daddr(`{"prefix": {"addr": "10.0.0.0", "len": 8}}`), rejectVerdct),
)

// Once the live rules have been read, the container's own address is permitted
// on every port and protocol: traffic to it never leaves the container (a
// Docker published port opened through the address `hostname -I` prints), and
// the rules prove it is the address the host set the firewall up for. Other
// private addresses keep the chain's verdict; before the first read, when the
// listing fails, or when the chain holds no rules for this address, nothing is
// permitted.
func TestEgressPermits_OwnAddress(t *testing.T) {
	chain := filepath.Join(t.TempDir(), "chain.json")
	if err := os.WriteFile(chain, ownAddressChain, 0o600); err != nil {
		t.Fatal(err)
	}
	fakeForwardHost(t, nftIptables, `"nft -j list chain ip coi forward") cat `+chain+` ;;
"nft -j list chain ip coi input") echo "No such file or directory (cannot find specified path)" >&2; exit 1 ;;`)

	p := NewEgressPermits("10.1.2.3", nil, nil)
	if p.Permits("tcp", "10.1.2.3", 3000, false) {
		t.Error("before the first read, the own address must not be permitted")
	}
	p.Refresh()
	for _, proto := range []string{"tcp", "udp", "tcp6"} {
		for _, port := range []int{3000, 22, 8080} {
			if !p.Permits(proto, "10.1.2.3", port, false) {
				t.Errorf("%s to 10.1.2.3:%d: want permitted", proto, port)
			}
		}
	}
	for _, ip := range []string{"10.1.2.4", "10.1.2.30", "10.1.2.1"} {
		if p.Permits("tcp", ip, 3000, false) {
			t.Errorf("tcp to %s:3000: want the chain's reject", ip)
		}
	}

	other := NewEgressPermits("10.1.2.4", nil, nil) // no rules for it in the chain
	other.Refresh()
	if other.Permits("tcp", "10.1.2.4", 3000, false) {
		t.Error("an address with no rules in the chain must not be permitted")
	}
}

// A failed rule listing keeps the own address flagged: only live rules prove
// the address is the host's own.
func TestEgressPermits_OwnAddressListingFails(t *testing.T) {
	fakeForwardHost(t, nftIptables, `"nft -j list chain ip coi forward") exit 1 ;;`)
	p := NewEgressPermits("10.1.2.3", nil, nil)
	p.Refresh()
	if p.Permits("tcp", "10.1.2.3", 3000, false) {
		t.Error("own address must not be permitted when the rules cannot be read")
	}
}

func TestHostEntriesPermit(t *testing.T) {
	hosts := []config.HostEntry{
		{IP: "10.50.0.100", Hostnames: []string{"git"}, Ports: []int{443}},
		{IP: "10.50.0.200", Hostnames: []string{"nas"}},
	}
	for _, tc := range []struct {
		proto   string
		ip      string
		port    int
		allowed []int
		want    bool
	}{
		{"tcp", "10.50.0.100", 443, nil, true},
		{"tcp", "10.50.0.100", 22, nil, false},
		{"tcp", "10.50.0.200", 22, nil, true},         // no ports anywhere: all ports
		{"tcp", "10.50.0.200", 22, []int{443}, false}, // inherits allowed_ports
		{"udp", "10.50.0.200", 443, []int{443}, true},
		{"icmp", "10.50.0.200", 0, nil, false},
		{"tcp", "10.50.0.1", 443, nil, false},
	} {
		if got := hostEntriesPermit(hosts, tc.allowed, tc.proto, net.ParseIP(tc.ip).To4(), tc.port); got != tc.want {
			t.Errorf("%s %s:%d allowed=%v permitted=%v, want %v", tc.proto, tc.ip, tc.port, tc.allowed, got, tc.want)
		}
	}
}

// Ready closes once the first refresh has finished, also when it read
// nothing, so a monitor waiting on it never waits for a failed read.
func TestEgressPermits_ReadyAfterFirstRefresh(t *testing.T) {
	fakeNftSudoFailing(t, nftFakeFailures{list: true})
	p := NewEgressPermits("10.1.2.3", nil, nil)
	select {
	case <-p.Ready():
		t.Fatal("ready before any refresh")
	default:
	}
	p.Refresh()
	select {
	case <-p.Ready():
	default:
		t.Fatal("not ready after a failed refresh")
	}
	p.Refresh() // a later refresh must not close it again
}

// restrictedInputChain is a restricted-mode coi input chain for container
// 10.1.2.3 on gateway 10.1.2.1, shaped as `nft -j list chain ip coi input`
// prints it (nft 1.1.6): ct-state, DHCP and ICMP accepts the parser skips,
// the DNS accept to the gateway, then the tcp reset and the reject that close
// the host path. The envelope chain name is ignored: the parser filters on the
// rule comment.
var restrictedInputChain = chainJSON(
	rule("coi-10.1.2.3", saddrMatch,
		`{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}`,
		`{"accept": null}`),
	rule("coi-10.1.2.3", saddrMatch, daddr(`{"set": ["10.1.2.1", "255.255.255.255"]}`),
		dport("udp", `67`), `{"accept": null}`),
	rule("coi-10.1.2.3", saddrMatch, daddr(`"10.1.2.1"`),
		`{"match": {"op": "==", "left": {"payload": {"protocol": "icmp", "field": "type"}}, "right": "echo-request"}}`,
		`{"limit": {"rate": 10, "burst": 5, "per": "second"}}`, `{"accept": null}`),
	rule("coi-10.1.2.3", saddrMatch, daddr(`"10.1.2.1"`), l4TCPUDP, dport("th", `53`), `{"accept": null}`),
	rule("coi-10.1.2.3", saddrMatch, tcpResetVerdct),
	rule("coi-10.1.2.3", saddrMatch, rejectVerdct),
)

// The input chain's own verdicts: DNS to the gateway is accepted, every other
// port on it is rejected (the tcp reset rule closes TCP, the reject the rest),
// and the accepts the parser cannot read are skipped, never mistaken for a
// permit of their whole match.
func TestParseContainerInputRules(t *testing.T) {
	rules, err := parseContainerEgressRules(restrictedInputChain, "10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 { // ct-state, DHCP and ICMP accepts skipped
		t.Fatalf("want 3 rules, got %d", len(rules))
	}
	checkPermits(t, rules, []permitCase{
		{"tcp", "10.1.2.1", 53, true},
		{"udp", "10.1.2.1", 53, true},
		{"tcp", "10.1.2.1", 8080, false},
		{"udp", "10.1.2.1", 8080, false},
		{"tcp", "10.1.2.1", 443, false},
		{"udp", "10.1.2.1", 67, false}, // the DHCP accept names a daddr set the parser skips
	})
}

// A missing input chain holds no rules and is not an error (a host that never
// set one up has no chain); any other failure is an error the refresh must not
// swallow.
func TestReadContainerInputRules(t *testing.T) {
	t.Run("missing chain", func(t *testing.T) {
		fakeForwardHost(t, nftIptables, `"nft -j list chain ip coi input") echo "Error: No such file or directory" >&2; exit 1 ;;`)
		rules, err := readContainerInputRules("10.1.2.3")
		if err != nil || rules != nil {
			t.Fatalf("rules=%v err=%v, want none and no error", rules, err)
		}
	})
	t.Run("failed listing", func(t *testing.T) {
		fakeForwardHost(t, nftIptables, `"nft -j list chain ip coi input") echo "Error: Operation failed." >&2; exit 1 ;;`)
		if _, err := readContainerInputRules("10.1.2.3"); err == nil {
			t.Fatal("want an error")
		}
	})
	t.Run("listing", func(t *testing.T) {
		fakeForwardHost(t, nftIptables, `"nft -j list chain ip coi input") cat `+writeChainFile(t, restrictedInputChain)+` ;;`)
		rules, err := readContainerInputRules("10.1.2.3")
		if err != nil {
			t.Fatal(err)
		}
		if len(rules) != 3 {
			t.Fatalf("want 3 rules, got %d", len(rules))
		}
	})
}

func writeChainFile(t *testing.T, listing []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "chain.json")
	if err := os.WriteFile(path, listing, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// fakePermitHost puts a `sudo` on PATH answering the two `-j list chain ip coi
// forward|input` listings a refresh reads; an empty listing is a missing
// chain. While the returned path exists, the input listing fails with a
// generic error.
func fakePermitHost(t *testing.T, forward, input string) string {
	t.Helper()
	dir := t.TempDir()
	failInput := filepath.Join(dir, "input.fail")
	arm := func(chain, listing string) string {
		if listing == "" {
			return fmt.Sprintf(`"nft -j list chain ip coi %s") echo "Error: No such file or directory" >&2; exit 1 ;;`, chain)
		}
		p := filepath.Join(dir, chain+".json")
		if err := os.WriteFile(p, []byte(listing), 0o600); err != nil {
			t.Fatal(err)
		}
		read := fmt.Sprintf("cat %q", p)
		if chain == "input" {
			read = fmt.Sprintf(`if [ -e %q ]; then echo "Error: Operation failed." >&2; exit 1; fi; cat %q`, failInput, p)
		}
		return fmt.Sprintf(`"nft -j list chain ip coi %s") %s ;;`, chain, read)
	}
	fakeForwardHost(t, nftIptables, arm("forward", forward)+"\n"+arm("input", input))
	return failInput
}

// restrictedForward is the restricted-mode forward chain of 10.1.2.3: the
// gateway is accepted on every port and public egress is open.
var restrictedForward = chainJSON(
	rule("coi-10.1.2.3", saddrMatch, daddr(`"10.1.2.1"`), `{"accept": null}`),
	rule("coi-10.1.2.3", saddrMatch, `{"accept": null}`),
)

// A destination the host itself owns is decided by the input chain, not the
// forward chain: the forward gateway accept must not exempt a rejected
// attempt to the host, and the input chain's DNS accept permits the gateway
// even though the forward verdict would too. Destinations outside the host
// keep the forward verdict.
func TestEgressPermits_HostAddressUsesInputChain(t *testing.T) {
	fakePermitHost(t, string(restrictedForward), string(restrictedInputChain))
	stubHostAddrs(t, "10.1.2.1", "192.168.5.5")
	p := NewEgressPermits("10.1.2.3", nil, nil)
	p.Refresh()
	checkPermitsVia(t, p, []permitCase{
		{"tcp", "10.1.2.1", 8080, false}, // the forward gateway accept must not exempt it
		{"udp", "10.1.2.1", 8080, false},
		{"tcp", "10.1.2.1", 443, false},
		{"tcp", "10.1.2.1", 53, true},
		{"tcp", "192.168.5.5", 8080, false}, // another host address: the input verdict too
		{"tcp", "8.8.8.8", 443, true},       // not a host address: the forward verdict stands
		{"tcp", "10.1.2.3", 8080, true},     // the own address stays exempt
	})
}

// An allowed_domains entry naming the host (the host-side proxy of the wiki):
// the input chain accepts it while the forward chain rejects the private
// range first, so the verdict for that host must come from the input chain;
// a port the entry does not open stays rejected.
func TestEgressPermits_HostProxyUsesInputChain(t *testing.T) {
	// allowlist-mode forward: the private range is rejected before the
	// default reject, so the gateway (a private address) reads as rejected.
	forward := chainJSON(
		rule("coi-10.1.2.3", saddrMatch, daddr(`{"prefix": {"addr": "10.0.0.0", "len": 8}}`), tcpResetVerdct),
		rule("coi-10.1.2.3", saddrMatch, daddr(`{"prefix": {"addr": "10.0.0.0", "len": 8}}`), rejectVerdct),
		rule("coi-10.1.2.3", saddrMatch, tcpResetVerdct),
		rule("coi-10.1.2.3", saddrMatch, rejectVerdct),
	)
	input := chainJSON(
		rule("coi-10.1.2.3", saddrMatch, daddr(`"10.1.2.1"`), l4TCPUDP, dport("th", `8080`), `{"accept": null}`),
		rule("coi-10.1.2.3", saddrMatch, tcpResetVerdct),
		rule("coi-10.1.2.3", saddrMatch, rejectVerdct),
	)
	fakePermitHost(t, string(forward), string(input))
	stubHostAddrs(t, "10.1.2.1")
	p := NewEgressPermits("10.1.2.3", nil, nil)
	p.Refresh()
	checkPermitsVia(t, p, []permitCase{
		{"tcp", "10.1.2.1", 8080, true}, // the forward chain would reject it as private
		{"tcp", "10.1.2.1", 443, false}, // another port on the host: rejected
		{"tcp", "10.9.9.9", 22, false},  // a private LAN host: the forward reject stands
	})
}

// restrictedForwardBlocksPrivate is restricted mode's forward chain with the
// RFC1918 block on (the default): every private destination, the host's own
// address included, is rejected there — the input chain is what decides host
// traffic.
var restrictedForwardBlocksPrivate = chainJSON(
	rule("coi-10.1.2.3", saddrMatch, daddr(`{"prefix": {"addr": "192.168.0.0", "len": 16}}`), rejectVerdct),
	rule("coi-10.1.2.3", saddrMatch, `{"accept": null}`),
)

// An address of the host is decided by the input chain even when the container
// has no rules there: no rules means coi does not block the input path (an old
// host with no coi input chain, or allow_host_access, which emits none), while
// the forward chain rejects the private range the host address sits in. An
// address the host does not own keeps the forward reject.
func TestEgressPermits_NoInputRulesAcceptsHost(t *testing.T) {
	otherContainer := rule("coi-10.9.9.9",
		`{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.9.9.9"}}`,
		rejectVerdct)
	for name, listing := range map[string]string{
		"missing chain": "",
		"foreign rules": string(chainJSON(otherContainer)),
	} {
		t.Run(name, func(t *testing.T) {
			fakePermitHost(t, string(restrictedForwardBlocksPrivate), listing)
			stubHostAddrs(t, "10.1.2.1", "192.168.5.5")
			p := NewEgressPermits("10.1.2.3", nil, nil)
			p.Refresh()
			checkPermitsVia(t, p, []permitCase{
				{"tcp", "192.168.5.5", 3000, true}, // the forward chain rejects it as private
				{"udp", "10.1.2.1", 8080, true},
				{"tcp", "192.168.5.9", 3000, false}, // not the host's own address: the forward reject
			})
		})
	}
}

// A failed input read keeps the last good snapshot whole: it must not drop the
// input rules and let the forward chain's gateway accept exempt a rejected
// attempt to the host ("failed is not empty").
func TestEgressPermits_FailedInputReadKeepsSnapshot(t *testing.T) {
	failInput := fakePermitHost(t, string(restrictedForward), string(restrictedInputChain))
	stubHostAddrs(t, "10.1.2.1")
	p := NewEgressPermits("10.1.2.3", nil, nil)
	p.Refresh()
	if p.Permits("tcp", "10.1.2.1", 8080, false) {
		t.Fatal("the rejected attempt must start out not permitted")
	}
	if err := os.WriteFile(failInput, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p.Refresh()
	if p.Permits("tcp", "10.1.2.1", 8080, false) {
		t.Error("a failed input read must keep the last verdict, not fall back to forward")
	}
	if !p.Permits("tcp", "8.8.8.8", 443, false) {
		t.Error("the forward verdict must survive too")
	}
}

func checkPermitsVia(t *testing.T, p *EgressPermits, cases []permitCase) {
	t.Helper()
	for _, tc := range cases {
		if got := p.Permits(tc.proto, tc.ip, tc.port, false); got != tc.want {
			t.Errorf("%s %s:%d permitted=%v, want %v", tc.proto, tc.ip, tc.port, got, tc.want)
		}
	}
}

// dnsRejectsOnly is the input chain of an allowlist-mode allow_host_access
// container: coi skips the host-input rules there, but blockDNS (allowlist
// mode only) still adds its two port-53 rejects, so those rules are not empty
// even though the host is open. A restricted allow_host_access container has
// no input rules at all.
var dnsRejectsOnly = chainJSON(
	rule("coi-10.1.2.3", saddrMatch, l4TCPUDP, dport("th", `53`), tcpResetVerdct),
	rule("coi-10.1.2.3", saddrMatch, l4TCPUDP, dport("th", `53`), rejectVerdct),
)

// The coi input chain's policy is accept: its rules only close ports, so a
// destination none of them matches is permitted. With allow_host_access the
// chain holds only the DNS rejects, and the forward chain's private-range
// reject must not make the host read as blocked: port 53 stays rejected.
func TestEgressPermits_InputPolicyAccept(t *testing.T) {
	// allowlist-mode forward: the private range (the gateway) is rejected.
	forward := chainJSON(
		rule("coi-10.1.2.3", saddrMatch, daddr(`{"prefix": {"addr": "10.0.0.0", "len": 8}}`), rejectVerdct),
		rule("coi-10.1.2.3", saddrMatch, rejectVerdct),
	)
	fakePermitHost(t, string(forward), string(dnsRejectsOnly))
	stubHostAddrs(t, "10.1.2.1")
	p := NewEgressPermits("10.1.2.3", nil, nil)
	p.Refresh()
	checkPermitsVia(t, p, []permitCase{
		{"tcp", "10.1.2.1", 3000, true}, // the host is open: no input rule closes it
		{"udp", "10.1.2.1", 8080, true},
		{"tcp", "10.1.2.1", 53, false}, // blockDNS still rejects DNS
		{"udp", "10.1.2.1", 53, false},
	})
}

// A TCP connection past its handshake got through the firewall: for a host
// address the input chain accepted it — its first rule accepts established
// traffic, which the parser skips — so the reject the parsed rules end with
// cannot be the verdict. This is a connection the host opened into the
// container: the remote address is the gateway on an ephemeral port.
func TestEgressPermits_InboundHostConnection(t *testing.T) {
	fakePermitHost(t, string(restrictedForward), string(restrictedInputChain))
	stubHostAddrs(t, "10.1.2.1")
	p := NewEgressPermits("10.1.2.3", nil, nil)
	p.Refresh()
	// established: the reply direction of a connection the host opened.
	for _, port := range []int{59322, 3000} {
		if !p.Permits("tcp", "10.1.2.1", port, true) {
			t.Errorf("an established connection to the host on :%d must read as permitted", port)
		}
	}
	// A fresh attempt (SYN_SENT) is still the input chain's own verdict.
	if p.Permits("tcp", "10.1.2.1", 8080, false) {
		t.Error("a new attempt to a rejected host port must stay not permitted")
	}
	// A non-host destination keeps the forward verdict whatever the state.
	if !p.Permits("tcp", "8.8.8.8", 443, true) {
		t.Error("the forward verdict must not change with the state")
	}
}

// A failed read of the host's addresses (an empty list) keeps the last good
// one: it must not read every host destination as a foreign address and let
// the forward chain's gateway accept exempt a rejected attempt to the host.
func TestEgressPermits_FailedHostAddrsKeepsSnapshot(t *testing.T) {
	fakePermitHost(t, string(restrictedForward), string(restrictedInputChain))
	stubHostAddrs(t, "10.1.2.1")
	p := NewEgressPermits("10.1.2.3", nil, nil)
	p.Refresh()
	if p.Permits("tcp", "10.1.2.1", 8080, false) {
		t.Fatal("the rejected attempt must start out not permitted")
	}
	hostIPv4Addrs = func() map[string]bool { return map[string]bool{} } // the read failed
	p.Refresh()
	if p.Permits("tcp", "10.1.2.1", 8080, false) {
		t.Error("a failed address read must keep the last verdict, not fall back to forward")
	}
}
