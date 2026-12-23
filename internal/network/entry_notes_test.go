package network

import "testing"

func TestDescribeAllowedEntries(t *testing.T) {
	old := hostIPv4Addrs
	hostIPv4Addrs = func() map[string]bool { return map[string]bool{"203.0.113.7": true} }
	t.Cleanup(func() { hostIPv4Addrs = old })

	notes, err := DescribeAllowedEntries([]string{
		"1.1.1.1:443", "10.0.0.5:80", "172.16.0.0/16", "169.254.169.254", "203.0.113.7:8080", "203.0.113.0/24", "github.com:443",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []EntryNote{
		{Entry: "1.1.1.1:443"},
		{Entry: "10.0.0.5:80", Private: true},
		{Entry: "172.16.0.0/16", Private: true},
		{Entry: "169.254.169.254", LinkLocal: true},
		{Entry: "203.0.113.7:8080", HostAddress: true},
		{Entry: "203.0.113.0/24", HostAddress: true},
		{Entry: "github.com:443", Hostname: true},
	}
	for i := range want {
		if notes[i] != want[i] {
			t.Errorf("entry %q: %+v, want %+v", want[i].Entry, notes[i], want[i])
		}
	}
}

// A CIDR shorter than /16 is marked with its address count; /16 and longer, a
// single address and a hostname are not. The mark sits beside the others.
func TestDescribeAllowedEntries_WideRange(t *testing.T) {
	old := hostIPv4Addrs
	hostIPv4Addrs = func() map[string]bool { return map[string]bool{} }
	t.Cleanup(func() { hostIPv4Addrs = old })

	notes, err := DescribeAllowedEntries([]string{
		"1.0.0.0/8", "2.0.0.0/15:443", "3.0.0.0/16", "4.4.4.0/24", "5.5.5.5", "github.com", "10.0.0.0/8",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint64{"1.0.0.0/8": 1 << 24, "2.0.0.0/15:443": 1 << 17, "10.0.0.0/8": 1 << 24}
	for _, n := range notes {
		if n.WideAddresses != want[n.Entry] {
			t.Errorf("entry %q: WideAddresses = %d, want %d", n.Entry, n.WideAddresses, want[n.Entry])
		}
		if n.Entry == "10.0.0.0/8" && !n.Private {
			t.Error("a wide private range lost its private mark")
		}
	}
}

func TestDescribeAllowedEntries_RejectsWhatThePolicyRejects(t *testing.T) {
	if _, err := DescribeAllowedEntries([]string{"1.1.1.1", "*.example.com"}); err == nil {
		t.Error("a wildcard entry was accepted")
	}
}
