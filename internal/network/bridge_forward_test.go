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

func TestCoiBridgeRulesListed(t *testing.T) {
	const in = "-A FORWARD -i incusbr0 -m comment --comment coi-bridge-forward -j ACCEPT\n"
	const out = "-A FORWARD -o incusbr0 -m comment --comment coi-bridge-forward -j ACCEPT\n"
	cases := []struct {
		name  string
		rules string
		want  bool
	}{
		{"both", "-P FORWARD DROP\n" + out + in, true},
		{"in only", "-P FORWARD DROP\n" + in, false},
		{"out only", "-P FORWARD DROP\n" + out, false},
		{"commented non-accept", "-P FORWARD DROP\n" + strings.ReplaceAll(in+out, "-j ACCEPT", "-j LOG"), false},
		{"none", "-P FORWARD ACCEPT\n", false},
		{"uncommented accepts", "-P FORWARD DROP\n-A FORWARD -i incusbr0 -j ACCEPT\n-A FORWARD -o incusbr0 -j ACCEPT\n", false},
		{"another bridge", "-P FORWARD DROP\n" + strings.ReplaceAll(in+out, "incusbr0", "lxdbr0"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := coiBridgeRulesListed(c.rules, "incusbr0"); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// Listings as `nft list chain ip filter FORWARD` prints iptables-nft's chain:
// no rule comments, two spaces before the counter.
func TestClassifyNftForward(t *testing.T) {
	chain := func(policy string, rules ...string) string {
		s := "table ip filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy " + policy + ";\n"
		for _, r := range rules {
			s += "\t\t" + r + "\n"
		}
		return s + "\t}\n}\n"
	}
	cases := []struct {
		name    string
		listing string
		want    bridgeForwardState
	}{
		{"policy accept", chain("accept"), bridgeForwardOK},
		{"policy drop", chain("drop", `counter packets 4 bytes 240 jump DOCKER-USER`), bridgeForwardNeedsRules},
		{"drop with bridge accepts", chain("drop",
			`oifname "incusbr0"  counter packets 0 bytes 0 accept`,
			`iifname "incusbr0"  counter packets 0 bytes 0 accept`), bridgeForwardOK},
		{"native rule comments", chain("drop",
			`iifname "incusbr0" accept comment "coi-bridge-forward"`,
			`oifname "incusbr0" accept comment "coi-bridge-forward"`), bridgeForwardOK},
		{"drop with one direction only", chain("drop", `iifname "incusbr0"  counter packets 0 bytes 0 accept`), bridgeForwardNeedsRules},
		{"accept then reject all", chain("accept", `counter packets 0 bytes 0 reject with icmp host-prohibited`), bridgeForwardNeedsRules},
		{"conditional drop only", chain("accept", `iifname "docker0" counter packets 0 bytes 0 drop`), bridgeForwardOK},
		{"no chain header", "", bridgeForwardUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := classifyNftForward(c.listing, "incusbr0"); got != c.want {
				t.Errorf("got %s, want %s", got, c.want)
			}
		})
	}
}

// fakeForwardHost puts fake `sudo` and `iptables` on PATH. sudoCase holds
// shell `case` arms on the command sudo runs (its `-n` dropped); unmatched
// commands exit 0. Every sudo call is logged. Returns the log path.
func fakeForwardHost(t *testing.T, iptablesVersion, sudoCase string) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sudo.log")
	sudo := fmt.Sprintf("#!/bin/sh\nshift\necho \"$*\" >> %q\ncase \"$*\" in\n%s\nesac\nexit 0\n", logPath, sudoCase)
	iptables := fmt.Sprintf("#!/bin/sh\necho %q\n", iptablesVersion)
	for name, script := range map[string]string{"sudo": sudo, "iptables": iptables} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil { //nolint:gosec // test fake must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	prevSudo := SudoEnabled()
	SetSudoAllowed(true)
	bridgeNameMu.Lock()
	prevBridge := bridgeName
	bridgeName = "incusbr0"
	bridgeNameMu.Unlock()
	ResetBridgeForwardMemo()
	t.Cleanup(func() {
		SetSudoAllowed(prevSudo)
		bridgeNameMu.Lock()
		bridgeName = prevBridge
		bridgeNameMu.Unlock()
		ResetBridgeForwardMemo()
	})
	return logPath
}

func sudoCalls(t *testing.T, logPath string) []string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

const (
	nftIptables    = "iptables v1.8.10 (nf_tables)"
	legacyIptables = "iptables v1.8.10 (legacy)"
	// sudoRefusesIptables is a sudoers rule that grants nft but not iptables.
	sudoRefusesIptables = `iptables*) echo "sudo: a password is required" >&2; exit 1 ;;`
)

// quietLog discards EnsureBridgeInTrustedZone's report lines in tests that
// assert the mechanism, not what the user is told.
func quietLog(string) {}

// addedRulesNotice is the user-visible line EnsureBridgeInTrustedZone reports
// when it put the rules in.
const addedRulesNotice = "Added iptables FORWARD rules for incusbr0 (was missing — containers could not get IPs)"

const coiRulesListed = `"iptables -S FORWARD") printf -- '-P FORWARD DROP\n-A FORWARD -o incusbr0 -m comment --comment coi-bridge-forward -j ACCEPT\n-A FORWARD -i incusbr0 -m comment --comment coi-bridge-forward -j ACCEPT\n' ;;`

// coi's rules already in place: one read, no change, no report.
func TestEnsureBridgeInTrustedZone_RulesListedAddsNothing(t *testing.T) {
	logPath := fakeForwardHost(t, nftIptables, coiRulesListed)

	var logged []string
	EnsureBridgeInTrustedZone(func(m string) { logged = append(logged, m) })
	if len(logged) != 0 {
		t.Errorf("nothing changed, want no report, got %q", logged)
	}
	if calls := sudoCalls(t, logPath); len(calls) != 1 || calls[0] != "iptables -S FORWARD" {
		t.Errorf("want only the FORWARD read, got %q", calls)
	}
}

// With sudo for iptables, the rules go in even on policy ACCEPT: a DROP set
// later by Docker or ufw must not cut running containers off.
func TestEnsureBridgeInTrustedZone_PolicyAcceptStillAddsRulesWithIptablesSudo(t *testing.T) {
	logPath := fakeForwardHost(t, nftIptables, `"iptables -S FORWARD") echo "-P FORWARD ACCEPT" ;;
"iptables -C"*) exit 1 ;;`)

	var logged []string
	EnsureBridgeInTrustedZone(func(m string) { logged = append(logged, m) })
	if len(logged) != 1 || logged[0] != addedRulesNotice {
		t.Errorf("want the added-rules notice, got %q", logged)
	}
	if n := insertedRules(t, logPath); n != 2 {
		t.Errorf("want both bridge rules inserted, got %d", n)
	}
}

// changed means a rule was inserted, not that the read missed one.
func TestEnsureBridgeInTrustedZone_NoInsertReportsNoChange(t *testing.T) {
	logPath := fakeForwardHost(t, nftIptables, `"iptables -S FORWARD") echo "-P FORWARD DROP" ;;`)

	var logged []string
	EnsureBridgeInTrustedZone(func(m string) { logged = append(logged, m) })
	if len(logged) != 0 {
		t.Errorf("no rule was inserted, want no report, got %q", logged)
	}
	if n := insertedRules(t, logPath); n != 0 {
		t.Errorf("want no insert, got %d", n)
	}
}

func insertedRules(t *testing.T, logPath string) int {
	t.Helper()
	n := 0
	for _, c := range sudoCalls(t, logPath) {
		if strings.HasPrefix(c, "iptables -I FORWARD") && strings.Contains(c, "coi-bridge-forward") {
			n++
		}
	}
	return n
}

// The reported host: sudo grants nft only, firewalld trusts the bridge, the
// FORWARD policy is ACCEPT. The chain is read through nft; nothing is changed.
func TestEnsureBridgeInTrustedZone_NftOnlySudoReadsChainThroughNft(t *testing.T) {
	logPath := fakeForwardHost(t, nftIptables, sudoRefusesIptables+`
"nft list chain ip filter FORWARD") printf 'table ip filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy accept;\n\t}\n}\n' ;;`)

	var logged []string
	EnsureBridgeInTrustedZone(func(m string) { logged = append(logged, m) })
	if len(logged) != 0 {
		t.Errorf("the chain accepts, want no report, got %q", logged)
	}
	for _, c := range sudoCalls(t, logPath) {
		if strings.HasPrefix(c, "iptables -I") || strings.HasPrefix(c, "iptables -C") {
			t.Errorf("must not probe or add iptables rules, ran %q", c)
		}
	}
}

// No iptables-nft FORWARD chain at all: nothing in iptables drops traffic.
func TestEnsureBridgeInTrustedZone_NftOnlySudoNoForwardChain(t *testing.T) {
	fakeForwardHost(t, nftIptables, sudoRefusesIptables+`
"nft list chain ip filter FORWARD") echo "Error: No such file or directory" >&2; exit 1 ;;`)

	var logged []string
	EnsureBridgeInTrustedZone(func(m string) { logged = append(logged, m) })
	if len(logged) != 0 {
		t.Errorf("no chain means nothing drops, want no report, got %q", logged)
	}
}

// A chain coi cannot read is not a missing rule: no privileged change is
// tried, and the one error says why.
func TestEnsureBridgeInTrustedZone_UnreadableChainIsNotMissingRules(t *testing.T) {
	logPath := fakeForwardHost(t, legacyIptables, sudoRefusesIptables)

	var logged []string
	EnsureBridgeInTrustedZone(func(m string) { logged = append(logged, m) })
	if len(logged) != 1 || !strings.HasPrefix(logged[0], "Warning: could not ensure bridge forwarding rules: ") {
		t.Fatalf("want one warning report, got %q", logged)
	}
	if !strings.Contains(logged[0], "could not inspect the FORWARD chain") {
		t.Errorf("warning must say the chain was unreadable, got %q", logged[0])
	}
	if !strings.Contains(logged[0], "a password is required") {
		t.Errorf("warning should name the sudo refusal, got %q", logged[0])
	}
	if calls := sudoCalls(t, logPath); len(calls) != 1 {
		t.Errorf("want only the failed read, got %q", calls)
	}
}

// Forwarding that really drops the bridge's traffic still gets coi's rules.
func TestEnsureBridgeInTrustedZone_PolicyDropAddsRules(t *testing.T) {
	logPath := fakeForwardHost(t, nftIptables, `"iptables -S FORWARD") echo "-P FORWARD DROP" ;;
"iptables -C"*) exit 1 ;;`)

	EnsureBridgeInTrustedZone(quietLog)
	if n := insertedRules(t, logPath); n != 2 {
		t.Errorf("want both bridge rules inserted, got %d", n)
	}
}

// nft-only sudo on a chain that drops: one error that says so, and no
// iptables change is tried (sudo would refuse it).
func TestEnsureBridgeInTrustedZone_NftOnlySudoDroppingChainReports(t *testing.T) {
	logPath := fakeForwardHost(t, nftIptables, sudoRefusesIptables+`
"nft list chain ip filter FORWARD") printf '\t\ttype filter hook forward priority filter; policy drop;\n' ;;`)

	var logged []string
	EnsureBridgeInTrustedZone(func(m string) { logged = append(logged, m) })
	if len(logged) != 1 || !strings.HasPrefix(logged[0], "Warning: could not ensure bridge forwarding rules: ") ||
		!strings.Contains(logged[0], "drops incusbr0's traffic") {
		t.Fatalf("want the dropping chain warned once, got %q", logged)
	}
	for _, c := range sudoCalls(t, logPath) {
		if strings.HasPrefix(c, "iptables -I") || strings.HasPrefix(c, "iptables -C") {
			t.Errorf("must not probe or add iptables rules, ran %q", c)
		}
	}
}

// One launch calls it from several phases: it acts and reports once.
func TestEnsureBridgeInTrustedZone_ReportsOncePerProcess(t *testing.T) {
	logPath := fakeForwardHost(t, legacyIptables, sudoRefusesIptables)

	var logged []string
	log := func(m string) { logged = append(logged, m) }
	EnsureBridgeInTrustedZone(log)
	EnsureBridgeInTrustedZone(log)
	if len(logged) != 1 || !strings.HasPrefix(logged[0], "Warning: could not ensure bridge forwarding rules: ") {
		t.Errorf("only the first call may report the unreadable chain, got %q", logged)
	}
	if calls := sudoCalls(t, logPath); len(calls) != 1 {
		t.Errorf("second call must not run sudo again, got %q", calls)
	}
}

// A host whose Incus default profile cannot be read: the one warning says
// the bridge name could not be determined.
func TestEnsureBridgeInTrustedZone_NoBridgeNameWarns(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	bridgeNameMu.Lock()
	prev := bridgeName
	bridgeName = ""
	bridgeNameMu.Unlock()
	t.Cleanup(func() {
		bridgeNameMu.Lock()
		bridgeName = prev
		bridgeNameMu.Unlock()
	})

	var logged []string
	EnsureBridgeInTrustedZone(func(m string) { logged = append(logged, m) })
	const want = "Warning: could not ensure bridge forwarding rules: could not determine bridge name: "
	if len(logged) != 1 || !strings.HasPrefix(logged[0], want) {
		t.Errorf("want the bridge-name warning, got %q", logged)
	}
}

func TestEnsureBridgeInTrustedZone_SudoDisabledRunsNoSudo(t *testing.T) {
	logPath := fakeForwardHost(t, nftIptables, "")
	SetSudoAllowed(false)

	var logged []string
	EnsureBridgeInTrustedZone(func(m string) { logged = append(logged, m) })
	if len(logged) != 0 {
		t.Errorf("use_sudo=false must report nothing, got %q", logged)
	}
	if calls := sudoCalls(t, logPath); calls != nil {
		t.Errorf("use_sudo=false must not invoke sudo, ran %q", calls)
	}
}

// containerNetIncus puts a fake `incus` on PATH whose container c's eth0 is
// on network. Every call is logged. Returns the log path.
func containerNetIncus(t *testing.T, c, network string) string {
	t.Helper()
	return containerNICIncus(t, c, `{"type":"nic","network":"`+network+`"}`)
}

// containerNICIncus is containerNetIncus for any eth0 device (JSON object).
// extra arms are shell `case` arms matched before the built-in ones, e.g. to
// answer `incus list --format=json` with a custom inventory.
func containerNICIncus(t *testing.T, c, eth0 string, extra ...string) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "incus.log")
	script := "#!/bin/sh\necho \"$*\" >> " + logPath + "\ncase \"$*\" in\n"
	for _, arm := range extra {
		script += "  " + arm + "\n"
	}
	script += "  'query /1.0/instances/" + c + "?recursion=1&project=default') echo '{\"name\":\"" + c + "\",\"expanded_devices\":{\"eth0\":" + eth0 + "},\"state\":{\"network\":{}}}' ;;\n" +
		"  *profile*) echo 'eth0:'; echo '  network: incusbr0' ;;\n" +
		"  *list\\ --format=json) echo '[]' ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o700); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	instanceNetCache.Delete(c)
	return logPath
}

func insertedRulesFor(t *testing.T, logPath, bridge string) int {
	t.Helper()
	n := 0
	for _, c := range sudoCalls(t, logPath) {
		if strings.HasPrefix(c, "iptables -I FORWARD") && strings.Contains(c, " "+bridge+" ") {
			n++
		}
	}
	return n
}

// The rules go on the bridge of the container's own network, also after the
// default profile's bridge was ensured, and the default profile is not read.
func TestEnsureContainerBridgeInTrustedZone_ContainerNetwork(t *testing.T) {
	for _, network := range []string{"incusbr0", "coinet1"} {
		t.Run(network, func(t *testing.T) {
			sudoLog := fakeForwardHost(t, nftIptables, `"iptables -S FORWARD") echo "-P FORWARD DROP" ;;
"iptables -C"*) exit 1 ;;`)
			incusLog := containerNetIncus(t, "cb1", network)
			EnsureBridgeInTrustedZone(quietLog)

			var logged []string
			EnsureContainerBridgeInTrustedZone("cb1", func(m string) { logged = append(logged, m) })
			if network == "incusbr0" {
				if len(logged) != 0 {
					t.Errorf("the bridge the default ensure covered must report nothing, got %q", logged)
				}
			} else if want := "Added iptables FORWARD rules for coinet1"; len(logged) != 1 || logged[0] != want {
				t.Errorf("want %q, got %q", want, logged)
			}
			if n := insertedRulesFor(t, sudoLog, network); n != 2 {
				t.Errorf("want both rules for %s inserted once, got %d", network, n)
			}
			if b, _ := os.ReadFile(incusLog); strings.Contains(string(b), "profile") {
				t.Errorf("must not read the default profile:\n%s", b)
			}
		})
	}
}

// A container whose eth0 names no network gets no rules and a warning on
// every call.
func TestEnsureContainerBridgeInTrustedZone_NoNetwork(t *testing.T) {
	sudoLog := fakeForwardHost(t, nftIptables, `"iptables -S FORWARD") echo "-P FORWARD DROP" ;;
"iptables -C"*) exit 1 ;;`)
	containerNetIncus(t, "cb2", "")

	var logged []string
	warn := func(m string) { logged = append(logged, m) }
	EnsureContainerBridgeInTrustedZone("cb2", warn)
	const want = "Warning: could not ensure bridge forwarding rules: " +
		"could not determine bridge name: no eth0 network found for container cb2"
	if len(logged) != 1 || logged[0] != want {
		t.Errorf("want %q, got %q", want, logged)
	}
	EnsureContainerBridgeInTrustedZone("cb2", warn)
	if len(logged) != 2 || logged[1] != want {
		t.Errorf("an undetermined network warns on every call, got %q", logged)
	}
	if calls := sudoCalls(t, sudoLog); len(calls) != 0 {
		t.Errorf("want no sudo calls, got %q", calls)
	}
}

// A container on a network whose FORWARD chain coi cannot read gets one
// warning naming the cause.
func TestEnsureContainerBridgeInTrustedZone_UnreadableChainWarns(t *testing.T) {
	fakeForwardHost(t, legacyIptables, sudoRefusesIptables)
	containerNetIncus(t, "cb7", "coinet7")

	var logged []string
	EnsureContainerBridgeInTrustedZone("cb7", func(m string) { logged = append(logged, m) })
	if len(logged) != 1 || !strings.HasPrefix(logged[0], "Warning: could not ensure bridge forwarding rules: ") {
		t.Fatalf("want one warning report, got %q", logged)
	}
	if !strings.Contains(logged[0], "could not inspect the FORWARD chain") {
		t.Errorf("warning must say the chain was unreadable, got %q", logged[0])
	}
	if !strings.Contains(logged[0], "a password is required") {
		t.Errorf("warning should name the sudo refusal, got %q", logged[0])
	}
}

// A bridged NIC without a managed network gets the rules on its parent
// bridge. Any other NIC's parent is a host NIC: no rules, in either path.
func TestEnsureContainerBridgeInTrustedZone_NICParent(t *testing.T) {
	sudoLog := fakeForwardHost(t, nftIptables, `"iptables -S FORWARD") echo "-P FORWARD DROP" ;;
"iptables -C"*) exit 1 ;;`)
	containerNICIncus(t, "cb5", `{"type":"nic","nictype":"bridged","parent":"br5"}`)
	var logged []string
	EnsureContainerBridgeInTrustedZone("cb5", func(m string) { logged = append(logged, m) })
	if want := "Added iptables FORWARD rules for br5"; len(logged) != 1 || logged[0] != want {
		t.Errorf("want %q, got %q", want, logged)
	}
	if n := insertedRulesFor(t, sudoLog, "br5"); n != 2 {
		t.Errorf("want both rules for br5, got %d", n)
	}

	for _, nictype := range []string{"macvlan", "ipvlan", "routed", "physical"} {
		t.Run(nictype, func(t *testing.T) {
			sudoLog := fakeForwardHost(t, nftIptables, `"iptables -S FORWARD") echo "-P FORWARD DROP" ;;
"iptables -C"*) exit 1 ;;`+"\n"+openFallbackHost)
			eth0 := `{"type":"nic","nictype":"` + nictype + `","parent":"enp1s0"}`
			containerNICIncus(t, "cb6", eth0)
			var logged []string
			EnsureContainerBridgeInTrustedZone("cb6", func(m string) { logged = append(logged, m) })
			if len(logged) != 1 || !strings.HasPrefix(logged[0], "Warning: could not ensure bridge forwarding rules: ") {
				t.Errorf("EnsureContainerBridgeInTrustedZone: want one warning, got %q", logged)
			}
			containerNICIncus(t, "cb6", eth0)
			m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen}, logger.NewDiscard())
			if err := m.SetupForContainer(t.Context(), "cb6"); err != nil {
				t.Fatal(err)
			}
			for _, c := range sudoCalls(t, sudoLog) {
				if strings.HasPrefix(c, "iptables -I") {
					t.Errorf("must not add rules, ran %q", c)
				}
			}
		})
	}
}

// openFallbackHost is a host without nft, with FORWARD policy DROP and no
// coi rules: open mode takes the iptables fallback.
const openFallbackHost = `"nft list tables") exit 1 ;;
"iptables -L FORWARD -n") echo "Chain FORWARD (policy DROP)" ;;
"iptables -C"*) exit 1 ;;`

// The open-mode iptables fallback adds its rules for the container's own
// network and remembers that bridge for teardown.
func TestSetupForContainer_OpenIptablesFallbackUsesContainerNetwork(t *testing.T) {
	for _, network := range []string{"incusbr0", "coinet1"} {
		t.Run(network, func(t *testing.T) {
			sudoLog := fakeForwardHost(t, nftIptables, openFallbackHost)
			incusLog := containerNetIncus(t, "cb3", network)
			m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen}, logger.NewDiscard())

			if err := m.SetupForContainer(t.Context(), "cb3"); err != nil {
				t.Fatal(err)
			}
			if m.iptablesBridgeName != network {
				t.Errorf("iptablesBridgeName = %q, want %q", m.iptablesBridgeName, network)
			}
			if n := insertedRulesFor(t, sudoLog, network); n != 2 {
				t.Errorf("want both rules for %s, got %d:\n%q", network, n, sudoCalls(t, sudoLog))
			}
			if b, _ := os.ReadFile(incusLog); strings.Contains(string(b), "profile") {
				t.Errorf("must not read the default profile:\n%s", b)
			}
		})
	}
}

// Without a network for the container, the fallback adds no rules.
func TestSetupForContainer_OpenIptablesFallbackNoNetwork(t *testing.T) {
	sudoLog := fakeForwardHost(t, nftIptables, openFallbackHost)
	containerNetIncus(t, "cb4", "")
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen}, logger.NewDiscard())

	if err := m.SetupForContainer(t.Context(), "cb4"); err != nil {
		t.Fatal(err)
	}
	if m.iptablesBridgeName != "" {
		t.Errorf("iptablesBridgeName = %q, want none", m.iptablesBridgeName)
	}
	for _, c := range sudoCalls(t, sudoLog) {
		if strings.HasPrefix(c, "iptables -I") {
			t.Errorf("must not add rules, ran %q", c)
		}
	}
}
