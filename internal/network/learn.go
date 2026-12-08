package network

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/coipond/coi/internal/config"
)

// learnSetSize caps the destinations one learn-mode session records; the
// kernel adds no element past it.
const learnSetSize = 65535

// learnSetName is the set where learn mode's forward rule records each
// destination address, protocol and port the container opens a flow to.
func learnSetName(containerIP string) string { return "coi_l_" + nftIdent(containerIP) }

// learnCmds returns the nft commands that create learnSetName and record
// every new TCP/UDP flow from ip in it. They run before open mode's accept.
func learnCmds(ip string) [][]string {
	set := learnSetName(ip)
	return [][]string{
		{
			"add", "set", "ip", "coi", set, "{", "type", "ipv4_addr", ".", "inet_proto", ".", "inet_service", ";",
			"flags", "dynamic", ";", "size", strconv.Itoa(learnSetSize), ";", "}",
		},
		// A set left by an earlier session or container on this IP.
		{"flush", "set", "ip", "coi", set},
		{
			"add", "rule", "ip", "coi", "forward", "ip", "saddr", ip, "meta", "l4proto", "{", "tcp", ",", "udp", "}",
			"ct", "state", "new", "add", "@" + set, "{", "ip", "daddr", ".", "meta", "l4proto", ".", "th", "dport", "}",
			"comment", fmt.Sprintf(`"coi-%s"`, ip),
		},
	}
}

// learnRuleText is how nft lists learnCmds' rule.
func learnRuleText(ip string) string {
	return fmt.Sprintf(`ip saddr %s meta l4proto { tcp, udp } ct state new add @%s { ip daddr . meta l4proto . th dport } comment "coi-%s"`,
		ip, learnSetName(ip), ip)
}

// LearnedDestination is one address a learn-mode container reached, with the
// ports it used per protocol.
type LearnedDestination struct {
	IP    string
	Ports []string // "tcp/443", sorted
}

// LearnedDestinations reads the destinations recorded for containerIP. A
// missing set (not learn mode, or rules already removed) yields none.
func LearnedDestinations(containerIP string) ([]LearnedDestination, error) {
	if containerIP == "" {
		return nil, nil
	}
	output, err := runNFTCommand("-j", "list", "set", "ip", "coi", learnSetName(containerIP))
	if err != nil {
		if isNftNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read learn set: %w", err)
	}
	return parseLearnSet(output)
}

// parseLearnSet groups the (address . protocol . port) elements of
// `nft -j list set` output by address.
func parseLearnSet(jsonOutput []byte) ([]LearnedDestination, error) {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(jsonOutput, &doc); err != nil {
		return nil, err
	}
	ports := map[string]map[string]bool{}
	for _, obj := range doc.Nftables {
		if obj.Set == nil {
			continue
		}
		for _, raw := range obj.Set.Elem {
			ip, port, ok := learnElem(raw)
			if !ok {
				continue
			}
			if ports[ip] == nil {
				ports[ip] = map[string]bool{}
			}
			ports[ip][port] = true
		}
	}
	out := make([]LearnedDestination, 0, len(ports))
	for ip, set := range ports {
		d := LearnedDestination{IP: ip}
		for p := range set {
			d.Ports = append(d.Ports, p)
		}
		sort.Strings(d.Ports)
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out, nil
}

// learnElem decodes one concat element, bare or timeout-wrapped, into its
// address and "proto/port".
func learnElem(raw json.RawMessage) (string, string, bool) {
	var e struct {
		Concat []json.RawMessage `json:"concat"`
		Elem   *struct {
			Val json.RawMessage `json:"val"`
		} `json:"elem"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return "", "", false
	}
	if e.Elem != nil {
		return learnElem(e.Elem.Val)
	}
	if len(e.Concat) != 3 {
		return "", "", false
	}
	var ip, proto string
	var port int
	if json.Unmarshal(e.Concat[0], &ip) != nil || json.Unmarshal(e.Concat[1], &proto) != nil ||
		json.Unmarshal(e.Concat[2], &port) != nil || net.ParseIP(ip) == nil {
		return "", "", false
	}
	return ip, fmt.Sprintf("%s/%d", proto, port), true
}

// suggestable reports whether ip belongs in a suggested allowlist: allowlist
// mode rejects private, link-local (metadata) and loopback addresses, so
// listing them would only fail validation.
func suggestable(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsUnspecified() ||
		parsed.IsMulticast() || config.IsPrivateNetworkIP(ip) {
		return false
	}
	return true
}

// SuggestAllowedDomains renders dests as an allowed_domains block to paste
// into a profile's [network] table. names maps an address to the DNS names
// that resolved to it; a named address is listed by its names, the others by
// address. Each entry's comment shows the addresses and ports seen.
// Returns "" when nothing is left to suggest.
func SuggestAllowedDomains(dests []LearnedDestination, names map[string][]string) string {
	type entry struct{ seen []string }
	entries := map[string]*entry{}
	for _, d := range dests {
		if !suggestable(d.IP) {
			continue
		}
		keys := names[d.IP]
		if len(keys) == 0 {
			keys = []string{d.IP}
		}
		for _, k := range keys {
			if entries[k] == nil {
				entries[k] = &entry{}
			}
			for _, p := range d.Ports {
				entries[k].seen = append(entries[k].seen, d.IP+" "+p)
			}
		}
	}
	if len(entries) == 0 {
		return ""
	}
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("allowed_domains = [\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "  %q, # %s\n", k, strings.Join(entries[k].seen, ", "))
	}
	b.WriteString("]\n")
	return b.String()
}

// learnSuggestionHeader introduces the suggestion: the agent chose what to
// reach, so a person must review the list before using it.
const learnSuggestionHeader = `# Suggested by coi network learn mode from the destinations this session
# reached. The agent in the container chose them: review every entry before
# you use it. Paste under [network] with mode = "allowlist".
`

// ReportLearned writes the allowed_domains suggestion for a learn-mode
// container to path (when path is not empty) and returns the text to show
// the user. Not learn mode, or nothing recorded: "".
func (m *Manager) ReportLearned(path string) (string, error) {
	if m.config.Mode != config.NetworkModeLearn || m.containerIP == "" {
		return "", nil
	}
	dests, err := LearnedDestinations(m.containerIP)
	if err != nil {
		return "", err
	}
	block := SuggestAllowedDomains(dests, nil)
	if block == "" {
		return "", nil
	}
	text := learnSuggestionHeader + block
	if path != "" {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			return text, fmt.Errorf("failed to write %s: %w", path, err)
		}
	}
	return text, nil
}

// removeLearnSet deletes containerIP's learn set once its rule is gone. A
// missing set (not learn mode) is not an error.
func removeLearnSet(containerIP string) {
	if containerIP == "" {
		return
	}
	if _, err := runNFTCommand("delete", "set", "ip", "coi", learnSetName(containerIP)); err != nil && !isNftNotFound(err) {
		logWarnf("Warning: failed to delete nft set %s: %v", learnSetName(containerIP), err)
	}
}

// withLearnCmds puts learnCmds into open mode's commands cmds, after any
// metadata reject and before the accept, so only accepted flows are recorded.
func withLearnCmds(cmds [][]string, ip string) [][]string {
	n := len(cmds) - 1
	out := append(append([][]string{}, cmds[:n]...), learnCmds(ip)...)
	return append(out, cmds[n])
}

// withLearnText is withLearnCmds for the listed rule texts.
func withLearnText(texts []string, ip string) []string {
	n := len(texts) - 1
	out := append(append([]string{}, texts[:n]...), learnRuleText(ip))
	return append(out, texts[n])
}
