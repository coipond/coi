package nftmonitor

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeFilterForwardSudo puts a fake sudo on PATH that logs every nft call
// to a file and answers `-a list` calls with listText. Returns the log path.
func fakeFilterForwardSudo(t *testing.T, listText string) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	script := "#!/bin/sh\nshift 2\necho \"$*\" >> " + logPath + "\n"
	if listText != "" {
		listFile := filepath.Join(dir, "list")
		if err := os.WriteFile(listFile, []byte(listText), 0o600); err != nil {
			t.Fatal(err)
		}
		script += "if [ \"$1\" = \"-a\" ]; then cat " + listFile + "; fi\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// deletedHandles returns the handle numbers of the delete calls in an
// nft call log.
func deletedHandles(log string) map[string]bool {
	handles := map[string]bool{}
	for _, line := range strings.Split(log, "\n") {
		if rest, ok := strings.CutPrefix(line, "delete rule ip filter FORWARD handle "); ok {
			handles[strings.TrimSpace(rest)] = true
		}
	}
	return handles
}

// Each LOG rule must carry exactly its shared bracketed prefix token: the
// log readers and rule cleaners match rules on these tokens, and rules
// already installed on hosts use them. Every emitted call is checked, so a
// wrong token on one of the two suspicious rules cannot hide behind the
// other.
func TestAddRules_LogPrefixTokens(t *testing.T) {
	tests := []struct {
		name  string
		add   func(*RuleManager) error
		want  string
		calls int
	}{
		{"suspicious", (*RuleManager).addSuspiciousTrafficRule, `log prefix "NFT_SUSPICIOUS[10.0.0.5]: "`, 2},
		{"dns", (*RuleManager).addDNSRule, `log prefix "NFT_DNS[10.0.0.5]: "`, 1},
		{"general", (*RuleManager).addGeneralTrafficRule, `log prefix "NFT_COI[10.0.0.5]: "`, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logPath := fakeFilterForwardSudo(t, "")
			if err := tt.add(NewRuleManager(&Config{ContainerIP: "10.0.0.5"})); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) != tt.calls {
				t.Fatalf("logged %d calls, want %d:\n%s", len(lines), tt.calls, data)
			}
			for _, call := range lines {
				if !strings.Contains(call, tt.want) {
					t.Errorf("call %q lacks %q", call, tt.want)
				}
			}
		})
	}
}

// RemoveRules deletes exactly the LOG rules whose bracketed token carries
// this IP: rules older coi versions installed must keep being matched, and
// "10.0.0.5" must not match a rule for "10.0.0.50".
func TestRemoveRules_DeletesOnlyOwnIPRules(t *testing.T) {
	list := "ip saddr 10.0.0.5 ip daddr 169.254.169.254 log prefix \"NFT_SUSPICIOUS[10.0.0.5]: \" counter # handle 41\n" +
		"ip saddr 10.0.0.5 udp dport 53 log prefix \"NFT_DNS[10.0.0.5]: \" counter # handle 42\n" +
		"ip saddr 10.0.0.5 limit rate 10/second log prefix \"NFT_COI[10.0.0.5]: \" counter # handle 43\n" +
		"ip saddr 10.0.0.50 log prefix \"NFT_COI[10.0.0.50]: \" counter # handle 44\n" +
		"ip saddr 10.9.9.9 log prefix \"OTHER[10.9.9.9]: \" counter # handle 45\n"
	logPath := fakeFilterForwardSudo(t, list)
	if err := NewRuleManager(&Config{ContainerIP: "10.0.0.5"}).RemoveRules(); err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"41": true, "42": true, "43": true}
	if got := deletedHandles(string(calls)); !maps.Equal(got, want) {
		t.Errorf("deleted handles %v, want %v\ncalls:\n%s", got, want, calls)
	}
}

// The suspicious-traffic LOG rule covers every private range the firewall
// blocks, including the RFC 6598 shared address space (Tailscale peers).
func TestAddSuspiciousTrafficRule_PrivateRanges(t *testing.T) {
	logPath := fakeFilterForwardSudo(t, "")
	if err := NewRuleManager(&Config{ContainerIP: "10.0.0.5"}).addSuspiciousTrafficRule(); err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "ip daddr { 169.254.169.254 , 10.0.0.0/8 , 172.16.0.0/12 , 192.168.0.0/16 , 100.64.0.0/10 } log"
	if !strings.Contains(string(calls), want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}
}
