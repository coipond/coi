package network

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// learnSetJSON is how `nft -j list set` prints a learn set (nft 1.0.9).
const learnSetJSON = `{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"set": {"family": "ip", "name": "coi_l_10_0_0_5", "table": "coi", "type": ["ipv4_addr", "inet_proto", "inet_service"], "size": 65535, "flags": ["dynamic"], "elem": [{"concat": ["8.8.8.8", "udp", 53]}, {"concat": ["140.82.112.3", "tcp", 443]}, {"concat": ["140.82.112.3", "tcp", 22]}, {"concat": ["192.168.1.10", "tcp", 80]}, {"concat": ["169.254.169.254", "tcp", 80]}, {"elem": {"val": {"concat": ["1.1.1.1", "tcp", 443]}, "timeout": 60}}]}}]}`

// fakeLearnNft puts a fake `sudo` on PATH that answers `nft -j list set`
// with setJSON (empty: the set does not exist) and logs every call.
func fakeLearnNft(t *testing.T, setJSON string) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	answer := `echo "Error: No such file or directory" >&2; exit 1`
	if setJSON != "" {
		setPath := filepath.Join(dir, "set.json")
		if err := os.WriteFile(setPath, []byte(setJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		answer = fmt.Sprintf("cat %q", setPath)
	}
	script := fmt.Sprintf(`#!/bin/sh
shift 2
echo "$*" >> %q
case "$*" in
"-j list set ip coi "*) %s ;;
esac
exit 0
`, logPath, answer)
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	prev := SudoEnabled()
	SetSudoAllowed(true)
	t.Cleanup(func() { SetSudoAllowed(prev) })
	return logPath
}

// The learn set's elements group by address, ports sorted, timeout-wrapped
// elements included.
func TestParseLearnSet(t *testing.T) {
	got, err := parseLearnSet([]byte(learnSetJSON))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"1.1.1.1":         "tcp/443",
		"140.82.112.3":    "tcp/22 tcp/443",
		"169.254.169.254": "tcp/80",
		"192.168.1.10":    "tcp/80",
		"8.8.8.8":         "udp/53",
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %d addresses", got, len(want))
	}
	for _, d := range got {
		if strings.Join(d.Ports, " ") != want[d.IP] {
			t.Errorf("%s ports = %v, want %s", d.IP, d.Ports, want[d.IP])
		}
	}
	if _, err := parseLearnSet([]byte("not json")); err == nil {
		t.Error("bad JSON must fail")
	}
}

// The suggestion lists named addresses by name, the rest by address, and
// drops what allowlist mode rejects anyway: private, metadata, loopback.
func TestSuggestAllowedDomains(t *testing.T) {
	dests := []LearnedDestination{
		{IP: "140.82.112.3", Ports: []string{"tcp/443"}},
		{IP: "140.82.112.4", Ports: []string{"tcp/443"}},
		{IP: "8.8.8.8", Ports: []string{"udp/53"}},
		{IP: "10.1.2.3", Ports: []string{"tcp/5432"}},
		{IP: "100.64.0.7", Ports: []string{"tcp/22"}},
		{IP: "169.254.169.254", Ports: []string{"tcp/80"}},
		{IP: "127.0.0.1", Ports: []string{"tcp/80"}},
	}
	names := map[string][]string{
		"140.82.112.3": {"github.com"},
		"140.82.112.4": {"github.com", "api.github.com"},
	}
	got := SuggestAllowedDomains(dests, names)
	want := `allowed_domains = [
  "8.8.8.8", # 8.8.8.8 udp/53
  "api.github.com", # 140.82.112.4 tcp/443
  "github.com", # 140.82.112.3 tcp/443, 140.82.112.4 tcp/443
]
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := SuggestAllowedDomains(dests[3:], nil); got != "" {
		t.Errorf("only blocked addresses: want no suggestion, got:\n%s", got)
	}
}

// Learn mode's rule goes after the metadata reject and before the accept,
// and learnRuleText is how nft lists it.
func TestWithLearnCmds(t *testing.T) {
	const ip = "10.0.0.5"
	cmds := withLearnCmds(openModeCmds(ip, "", true), ip)
	var lines []string
	for _, c := range cmds {
		lines = append(lines, strings.Join(c, " "))
	}
	if len(lines) != 6 {
		t.Fatalf("got %d commands:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	for i, w := range []string{"reject with tcp reset", "169.254.0.0/16 reject", "add set ip coi coi_l_10_0_0_5 { type ipv4_addr . inet_proto . inet_service ; flags dynamic ; size 65535 ; }", "flush set ip coi coi_l_10_0_0_5", "add @coi_l_10_0_0_5 { ip daddr . meta l4proto . th dport }", "ip saddr 10.0.0.5 accept"} {
		if !strings.Contains(lines[i], w) {
			t.Errorf("command %d = %q, want %q", i, lines[i], w)
		}
	}
	texts := withLearnText(openModeRuleTexts(ip, "", false), ip)
	want := []string{
		`ip saddr 10.0.0.5 meta l4proto { tcp, udp } ct state new add @coi_l_10_0_0_5 { ip daddr . meta l4proto . th dport } comment "coi-10.0.0.5"`,
		`ip saddr 10.0.0.5 accept comment "coi-10.0.0.5"`,
	}
	if strings.Join(texts, "\n") != strings.Join(want, "\n") {
		t.Errorf("texts = %q, want %q", texts, want)
	}
}

// Learn mode adds the recording rule; a reused container whose rules are in
// place keeps them and only clears the set.
func TestApplyOpenRules_Learn(t *testing.T) {
	const ip = "10.0.0.5"
	off := false
	t.Run("new", func(t *testing.T) {
		logPath := fakeNftSudo(t, "", "")
		m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeLearn, BlockMetadataEndpoint: &off}, logger.NewDiscard())
		if err := m.applyOpenRules(ip, ""); err != nil {
			t.Fatalf("applyOpenRules: %v", err)
		}
		calls := readCalls(t, logPath)
		learn := strings.Index(calls, "add @coi_l_10_0_0_5")
		accept := strings.Index(calls, "ip saddr 10.0.0.5 accept")
		if learn < 0 || accept < learn {
			t.Errorf("want the learn rule before the accept, got:\n%s", calls)
		}
	})
	t.Run("reused", func(t *testing.T) {
		var b strings.Builder
		for i, text := range withLearnText(openModeRuleTexts(ip, "", false), ip) {
			fmt.Fprintf(&b, "\t\t%s # handle %d\n", text, 5+i)
		}
		logPath := fakeNftSudo(t, "table ip coi {\n\tchain forward { # handle 1\n"+b.String()+"\t}\n}\n", "")
		m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeLearn, BlockMetadataEndpoint: &off}, logger.NewDiscard())
		if err := m.applyOpenRules(ip, ""); err != nil {
			t.Fatalf("applyOpenRules: %v", err)
		}
		calls := readCalls(t, logPath)
		if strings.Contains(calls, "-f -") || !strings.Contains(calls, "flush set ip coi coi_l_10_0_0_5") {
			t.Errorf("reuse must keep the rules and clear the set, got:\n%s", calls)
		}
	})
	t.Run("open mode adds no learn rule", func(t *testing.T) {
		logPath := fakeNftSudo(t, "", "")
		m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: &off}, logger.NewDiscard())
		m.applyOpenRules(ip, "")
		if calls := readCalls(t, logPath); strings.Contains(calls, "coi_l_") {
			t.Errorf("open mode must not record, got:\n%s", calls)
		}
	})
}

// ReportLearned writes the reviewed-before-use header and the suggestion;
// other modes, an empty set or a missing set report nothing.
func TestReportLearned(t *testing.T) {
	const ip = "10.0.0.5"
	t.Run("learn", func(t *testing.T) {
		fakeLearnNft(t, learnSetJSON)
		m := &Manager{config: &config.NetworkConfig{Mode: config.NetworkModeLearn}, containerIP: ip, logger: logger.NewDiscard()}
		path := filepath.Join(t.TempDir(), "c.allowed-domains.toml")
		text, err := m.ReportLearned(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range []string{"review every entry", `"1.1.1.1", # 1.1.1.1 tcp/443`, `"140.82.112.3", # 140.82.112.3 tcp/22, 140.82.112.3 tcp/443`, `"8.8.8.8"`} {
			if !strings.Contains(text, w) {
				t.Errorf("report missing %q:\n%s", w, text)
			}
		}
		for _, nw := range []string{"192.168.1.10", "169.254.169.254"} {
			if strings.Contains(text, nw) {
				t.Errorf("report must drop %s:\n%s", nw, text)
			}
		}
		saved, err := os.ReadFile(path)
		if err != nil || string(saved) != text {
			t.Errorf("saved %q (err %v), want the report", saved, err)
		}
	})
	for _, tc := range []struct {
		name string
		mode config.NetworkMode
		set  string
	}{
		{"open mode", config.NetworkModeOpen, learnSetJSON},
		{"no set", config.NetworkModeLearn, ""},
		{"empty set", config.NetworkModeLearn, `{"nftables": [{"set": {"name": "coi_l_10_0_0_5"}}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeLearnNft(t, tc.set)
			m := &Manager{config: &config.NetworkConfig{Mode: tc.mode}, containerIP: ip, logger: logger.NewDiscard()}
			path := filepath.Join(t.TempDir(), "c.allowed-domains.toml")
			text, err := m.ReportLearned(path)
			if err != nil || text != "" {
				t.Errorf("got %q, %v; want no report", text, err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("no report must write no file, stat err %v", err)
			}
		})
	}
}
