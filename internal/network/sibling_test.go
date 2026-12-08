package network

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

const (
	siblingTCPReset = `add rule ip coi forward ip saddr 10.0.0.2 oifname "incusbr0" meta l4proto tcp reject with tcp reset comment "coi-10.0.0.2"`
	siblingReject   = `add rule ip coi forward ip saddr 10.0.0.2 oifname "incusbr0" reject comment "coi-10.0.0.2"`
)

func TestSiblingRejectCmds(t *testing.T) {
	got := joinCmds(siblingRejectCmds("10.0.0.2", "incusbr0"))
	if want := []string{siblingTCPReset, siblingReject}; !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The listed form drops "add rule ip coi forward" and nft's implied l4proto.
	texts := siblingRejectTexts("10.0.0.2", "incusbr0")
	want := []string{
		`ip saddr 10.0.0.2 oifname "incusbr0" reject with tcp reset comment "coi-10.0.0.2"`,
		`ip saddr 10.0.0.2 oifname "incusbr0" reject comment "coi-10.0.0.2"`,
	}
	if !reflect.DeepEqual(texts, want) {
		t.Errorf("texts = %q, want %q", texts, want)
	}
	if siblingRejectCmds("10.0.0.2", "") != nil || siblingRejectTexts("10.0.0.2", "") != nil {
		t.Error("an unknown bridge must add no rules")
	}
}

// containerBridge returns eth0's network, and refuses a name that is not an
// interface name before it can reach an nft rule.
func TestContainerBridge(t *testing.T) {
	if !hostInterfaceExists("lo") {
		t.Skip("no /sys/class/net/lo")
	}
	for _, tc := range []struct {
		network string
		wantErr bool
	}{
		{"incusbr0", false},
		{"coi-net_1.x", false},
		{"", true},
		{`br" accept #`, true},
		{"averyveryverylongname", true},
	} {
		c := "coi-bridge-" + strings.NewReplacer(" ", "", `"`, "", "#", "").Replace(tc.network)
		instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", network: tc.network, at: time.Now()})
		got, err := containerBridge(c)
		instanceNetCache.Delete(c)
		if (err != nil) != tc.wantErr || (err == nil && got != tc.network) {
			t.Errorf("containerBridge(network %q) = %q, %v; want error %v", tc.network, got, err, tc.wantErr)
		}
	}
}

// Restricted mode's rules start with the sibling reject, ahead of the
// accepts a route via the gateway would otherwise meet: the LAN accept of
// allow_local_network_access and the catch-all accept when private networks
// are not blocked.
func TestRestrictedRulesStartWithSiblingReject(t *testing.T) {
	on, off := true, false
	for name, cfg := range map[string]*config.NetworkConfig{
		"local access":           {Mode: config.NetworkModeRestricted, AllowLocalNetworkAccess: &on, AllowHostAccess: &on},
		"private networks open":  {Mode: config.NetworkModeRestricted, BlockPrivateNetworks: &off, AllowHostAccess: &on},
		"private networks block": {Mode: config.NetworkModeRestricted, BlockPrivateNetworks: &on, AllowHostAccess: &on},
	} {
		t.Run(name, func(t *testing.T) {
			f := NewNftManager("10.0.0.2", "10.0.0.1")
			f.SetBridge("incusbr0")
			f.beginBatch(nil)
			if err := f.addRestrictedRules(cfg, nil, nil); err != nil {
				t.Fatal(err)
			}
			got := joinCmds(f.batch)
			if len(got) < 3 || got[0] != siblingTCPReset || got[1] != siblingReject {
				t.Fatalf("rules must start with the sibling reject, got:\n%s", strings.Join(got, "\n"))
			}
			for _, r := range got[2:] {
				if strings.Contains(r, "oifname") {
					t.Errorf("sibling reject added twice: %s", r)
				}
			}
		})
	}

	// Without a bridge (a test double, the health probe) nothing changes.
	f := NewNftManager("10.0.0.2", "10.0.0.1")
	f.beginBatch(nil)
	if err := f.addRestrictedRules(&config.NetworkConfig{Mode: config.NetworkModeRestricted, AllowHostAccess: &on}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(joinCmds(f.batch), "\n"); strings.Contains(got, "oifname") {
		t.Errorf("no bridge must add no sibling reject:\n%s", got)
	}
}

// Allowlist mode adds the sibling reject before any other forward rule, the
// DNS block included, so allow_local_network_access's LAN accept comes after it.
func TestApplyAllowlistStartsWithSiblingReject(t *testing.T) {
	logPath := fakeNftSudo(t, "", "")
	on := true
	f := NewNftManager("10.0.0.2", "10.0.0.1")
	f.SetBridge("incusbr0")
	cfg := &config.NetworkConfig{
		Mode:                    config.NetworkModeAllowlist,
		AllowedDomains:          []string{"203.0.113.10:443"},
		AllowLocalNetworkAccess: &on,
		AllowHostAccess:         &on,
	}
	if err := f.ApplyAllowlist(cfg, nil); err != nil {
		t.Fatal(err)
	}
	var forward []string
	for _, line := range strings.Split(readCalls(t, logPath), "\n") {
		if strings.HasPrefix(line, "add rule ip coi forward ip saddr 10.0.0.2 ") {
			forward = append(forward, line)
		}
	}
	if len(forward) < 3 || forward[0] != siblingTCPReset || forward[1] != siblingReject {
		t.Fatalf("forward rules must start with the sibling reject, got:\n%s", strings.Join(forward, "\n"))
	}
}

// Open and learn mode start with the sibling reject too: a route via the
// gateway from an open container would otherwise reach a restricted sibling,
// whose replies coi-base's conntrack accept lets out.
func TestOpenModeCmdsStartWithSiblingReject(t *testing.T) {
	for _, block := range []bool{true, false} {
		got := joinCmds(openModeCmds("10.0.0.2", "incusbr0", block))
		if len(got) < 3 || got[0] != siblingTCPReset || got[1] != siblingReject {
			t.Errorf("block=%v: open rules must start with the sibling reject, got:\n%s", block, strings.Join(got, "\n"))
		}
		texts := openModeRuleTexts("10.0.0.2", "incusbr0", block)
		if len(texts) != len(got) {
			t.Errorf("block=%v: %d texts for %d commands", block, len(texts), len(got))
		}
	}
	learn := joinCmds(withLearnCmds(openModeCmds("10.0.0.2", "incusbr0", true), "10.0.0.2"))
	if learn[0] != siblingTCPReset || learn[1] != siblingReject {
		t.Errorf("learn rules must start with the sibling reject, got:\n%s", strings.Join(learn, "\n"))
	}
}

// A reused open container whose rules already hold the sibling reject is left
// alone; one from before this change (no sibling reject) gets it.
func TestApplyOpenRules_SiblingReject(t *testing.T) {
	const ip = "10.0.0.2"
	off := false
	listing := func(texts []string) string {
		var b strings.Builder
		for i, text := range texts {
			fmt.Fprintf(&b, "\t\t%s # handle %d\n", text, 5+i)
		}
		return b.String()
	}
	for _, tc := range []struct {
		name    string
		listing string
		script  bool
	}{
		{"new", "", true},
		{"reused", listing(openModeRuleTexts(ip, "incusbr0", false)), false},
		{"reused, from before", listing(openModeRuleTexts(ip, "", false)), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeNftSudo(t, "table ip coi {\n\tchain forward { # handle 1\n"+tc.listing+"\t}\n}\n", "")
			fakeIncus(t)
			m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: &off}, logger.NewDiscard())
			if err := m.applyOpenRules(ip, "incusbr0"); err != nil {
				t.Fatal(err)
			}
			calls := readCalls(t, logPath)
			i := strings.Index(calls, "-f -\n")
			if !tc.script {
				if i >= 0 {
					t.Fatalf("reuse must not touch the rules, got:\n%s", calls)
				}
				return
			}
			if i < 0 || !strings.Contains(calls[i:], siblingTCPReset) || !strings.Contains(calls[i:], siblingReject) {
				t.Fatalf("script must add the sibling reject, got:\n%s", calls)
			}
		})
	}
}

// coi run's open-mode path (block_metadata_endpoint) installs the sibling
// reject too, and treats a table holding exactly those rules as in place.
func TestOpenMetadataCmds_SiblingReject(t *testing.T) {
	const ip = "10.0.0.2"
	cmds, inPlace := openMetadataCmds("", ip, "incusbr0")
	if inPlace {
		t.Fatal("an empty table cannot be in place")
	}
	got := strings.Join(joinCmds(cmds), "\n")
	if !strings.Contains(got, siblingTCPReset) || !strings.Contains(got, siblingReject) {
		t.Errorf("missing the sibling reject:\n%s", got)
	}

	var b strings.Builder
	b.WriteString("table ip coi { # handle 1\n\tchain forward { # handle 1\n\t\ttype filter hook forward priority filter + 10; policy accept;\n")
	b.WriteString("\t\tct state established,related accept comment \"coi-base\" # handle 4\n")
	for i, text := range openModeRuleTexts(ip, "incusbr0", true) {
		fmt.Fprintf(&b, "\t\t%s # handle %d\n", text, 5+i)
	}
	b.WriteString("\t}\n}\n")
	if _, inPlace := openMetadataCmds(b.String(), ip, "incusbr0"); !inPlace {
		t.Error("exactly the open rules with the sibling reject must be in place")
	}
}

// A [[network.hosts]] accept is inserted ahead of every rule, the sibling
// reject included, so it must not accept traffic routed back onto the bridge.
func TestContainerAcceptRuleArgs_ExcludesBridge(t *testing.T) {
	got := strings.Join(containerAcceptRuleArgs("10.0.0.2", "10.0.0.3", "incusbr0", []int{443}), " ")
	want := `insert rule ip coi forward ip saddr 10.0.0.2 ip daddr 10.0.0.3/32 oifname != "incusbr0" meta l4proto { tcp, udp } th dport { 443 } accept comment "coi-10.0.0.2"`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// The security monitor's view of the rules: the sibling reject only matches
// traffic routed back onto the bridge, so it must not read as "reject
// everything", and the oifname != guard on a hosts accept must not make that
// accept unreadable.
func TestParseContainerEgressRules_SiblingReject(t *testing.T) {
	oif := func(op string) string {
		return `{"match": {"op": "` + op + `", "left": {"meta": {"key": "oifname"}}, "right": "incusbr0"}}`
	}
	chain := chainJSON(
		rule("coi-10.1.2.3", saddrMatch, daddr(`"192.168.1.20"`), oif("!="), l4TCPUDP, dport("th", `443`), `{"accept": null}`),
		rule("coi-10.1.2.3", saddrMatch, oif("=="), tcpResetVerdct),
		rule("coi-10.1.2.3", saddrMatch, oif("=="), rejectVerdct),
		rule("coi-10.1.2.3", saddrMatch, daddr(`{"prefix": {"addr": "192.168.0.0", "len": 16}}`), rejectVerdct),
		rule("coi-10.1.2.3", saddrMatch, `{"accept": null}`),
	)
	rules, err := parseContainerEgressRules(chain, "10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	checkPermits(t, rules, []permitCase{
		{"tcp", "192.168.1.20", 443, true}, // hosts accept, despite oifname !=
		{"tcp", "192.168.1.20", 22, false}, // RFC1918 reject
		{"tcp", "8.8.8.8", 443, true},      // the sibling reject is not a catch-all
	})
	if on, ok := localAccessFromRules(rules); !ok || on {
		t.Errorf("localAccessFromRules = %v, %v; want false, true", on, ok)
	}

	// An oifname match with another operator is not understood: as a reject it
	// still stops evaluation, as any unreadable reject does.
	chain = chainJSON(
		rule("coi-10.1.2.3", saddrMatch, oif("in"), rejectVerdct),
		rule("coi-10.1.2.3", saddrMatch, `{"accept": null}`),
	)
	if rules, err = parseContainerEgressRules(chain, "10.1.2.3"); err != nil {
		t.Fatal(err)
	}
	checkPermits(t, rules, []permitCase{{"tcp", "8.8.8.8", 443, false}})
}
