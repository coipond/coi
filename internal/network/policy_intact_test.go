package network

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/coipond/coi/internal/config"
)

// fakeChainSudo installs a fake `sudo` answering the nft lookups of
// PolicyIntact. Each present chain answers its listing with a trivially
// valid output; an absent chain answers nft's "No such file or directory".
func fakeChainSudo(t *testing.T, forward bool, forwardFails, boot, iso, ipv6 bool) {
	t.Helper()
	dir := t.TempDir()
	answer := func(present, fails bool, body string) string {
		switch {
		case fails:
			return `echo "Error: permission denied" >&2; exit 1`
		case present:
			p := filepath.Join(dir, fmt.Sprintf("c-%d-%d.txt", len(body), len(body)%3))
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			return "cat " + p
		default:
			return `echo "Error: No such file or directory" >&2; exit 1`
		}
	}
	forwardBody := "table ip coi {\n\tchain forward { # handle 1\n" +
		"\t\tip saddr 10.47.0.7 accept comment \"coi-10.47.0.7\" # handle 2\n\t}\n}\n"
	chainBody := "table bridge coi {\n\tchain x { # handle 1\n\t}\n}\n"
	script := fmt.Sprintf(`#!/bin/sh
shift 2
case "$*" in
"-a list chain ip coi forward") %s ;;
"list chain netdev coi coi-boot-coi-x1-1") %s ;;
"list chain bridge coi coi-iso-coi-x1-1") %s ;;
"list chain netdev coi coi6-coi-x1-1") %s ;;
esac
exit 0
`, answer(forward, forwardFails, forwardBody), answer(boot, false, chainBody),
		answer(iso, false, chainBody), answer(ipv6, false, chainBody))
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	prev := SudoEnabled()
	SetSudoAllowed(true)
	t.Cleanup(func() { SetSudoAllowed(prev) })
}

// stubPolicyIP pins the container IP PolicyIntact reads.
func stubPolicyIP(t *testing.T, ip string, err error) {
	t.Helper()
	prev := policyContainerIP
	policyContainerIP = func(string) (string, error) { return ip, err }
	t.Cleanup(func() { policyContainerIP = prev })
}

// PolicyIntact must see a complete policy for the mode: forward rules, no
// boot block left from an interrupted rebuild, and — in the enforcing modes
// — the bridge isolation chain and the IPv6 drop. Anything else is not
// intact; an unreadable ruleset is unknown, never intact.
func TestPolicyIntact(t *testing.T) {
	const name = "coi-x1-1"
	ipErr := fmt.Errorf("no IPv4 address found")
	for _, tc := range []struct {
		name         string
		mode         config.NetworkMode
		forward      bool
		forwardFails bool
		boot, iso    bool
		ipv6         bool
		noIP         bool
		wantIntact   bool
		wantKnown    bool
	}{
		{name: "restricted complete", mode: config.NetworkModeRestricted, forward: true, iso: true, ipv6: true, wantIntact: true, wantKnown: true},
		{name: "allowlist complete", mode: config.NetworkModeAllowlist, forward: true, iso: true, ipv6: true, wantIntact: true, wantKnown: true},
		{name: "open complete needs no chains", mode: config.NetworkModeOpen, forward: true, wantIntact: true, wantKnown: true},
		{name: "learn complete needs no chains", mode: config.NetworkModeLearn, forward: true, wantIntact: true, wantKnown: true},
		{name: "no forward rules", mode: config.NetworkModeRestricted, wantKnown: true},
		{name: "leftover boot block is not intact", mode: config.NetworkModeRestricted, forward: true, boot: true, iso: true, ipv6: true, wantKnown: true},
		{name: "open with leftover boot block is not intact", mode: config.NetworkModeOpen, forward: true, boot: true, wantKnown: true},
		{name: "missing bridge chain", mode: config.NetworkModeRestricted, forward: true, ipv6: true, wantKnown: true},
		{name: "missing ipv6 drop", mode: config.NetworkModeRestricted, forward: true, iso: true, wantKnown: true},
		{name: "unreadable ruleset is unknown", mode: config.NetworkModeRestricted, forwardFails: true},
		{name: "no IP is unknown", mode: config.NetworkModeRestricted, noIP: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeChainSudo(t, tc.forward, tc.forwardFails, tc.boot, tc.iso, tc.ipv6)
			if tc.noIP {
				stubPolicyIP(t, "", ipErr)
			} else {
				stubPolicyIP(t, "10.47.0.7", nil)
			}
			intact, known := PolicyIntact(name, tc.mode)
			if intact != tc.wantIntact || known != tc.wantKnown {
				t.Errorf("PolicyIntact(%s) = %v, %v, want %v, %v", tc.mode, intact, known, tc.wantIntact, tc.wantKnown)
			}
		})
	}
}
