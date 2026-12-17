package network

import (
	"net"
)

// WideRangePrefix is the prefix length below which a CIDR entry is a wide
// range: a /15 or shorter holds 131,072 addresses or more.
const WideRangePrefix = 16

// EntryNote tells a person approving an allowed_domains entry what it opens,
// as far as its text shows.
type EntryNote struct {
	Entry       string
	HostAddress bool // a literal address or CIDR holding an address of this host
	Private     bool // overlaps a private range (RFC 1918, 100.64.0.0/10)
	LinkLocal   bool // overlaps 169.254.0.0/16 (cloud metadata)
	Hostname    bool // a name: where it points is not known from its text
	// WideAddresses is the number of addresses of a CIDR entry shorter than
	// WideRangePrefix, 0 for any other entry.
	WideAddresses uint64
}

// DescribeAllowedEntries classifies each entry with the same rules the
// allowlist setup uses. It returns the error NewAllowPolicy gives for an entry
// the allowlist rejects.
func DescribeAllowedEntries(entries []string) ([]EntryNote, error) {
	if _, err := NewAllowPolicy(entries); err != nil {
		return nil, err
	}
	hostAddrs := hostIPv4Addrs()
	notes := make([]EntryNote, 0, len(entries))
	for _, e := range entries {
		note := EntryNote{Entry: e}
		policy, err := NewAllowPolicy([]string{e})
		if err != nil {
			return nil, err
		}
		note.Hostname = len(policy.Names()) > 0
		tuples := policy.staticTuples()
		for _, b := range blockedPrivateEntries(tuples, nil) {
			note.Private = note.Private || b.Private
			note.LinkLocal = note.LinkLocal || b.Metadata
		}
		for _, t := range tuples {
			_, entryNet, err := net.ParseCIDR(t.CIDR)
			if err != nil {
				continue
			}
			if ones, bits := entryNet.Mask.Size(); bits == 32 && ones < WideRangePrefix {
				note.WideAddresses = max(note.WideAddresses, uint64(1)<<(bits-ones))
			}
			for addr := range hostAddrs {
				if ip := net.ParseIP(addr); ip != nil && entryNet.Contains(ip) {
					note.HostAddress = true
				}
			}
		}
		notes = append(notes, note)
	}
	return notes, nil
}
