package network

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/policyaudit"
)

// boolPtr returns a pointer to b.
func boolPtr(b bool) *bool { return &b }

func TestPolicyDecision(t *testing.T) {
	tests := []struct {
		name            string
		cfg             config.NetworkConfig
		metadataBlocked bool
		want            policyaudit.Network
	}{
		{
			name:            "open with metadata rule",
			cfg:             config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: boolPtr(true), BlockPrivateNetworks: boolPtr(true), AllowedPorts: []int{443}},
			metadataBlocked: true,
			want:            policyaudit.Network{Mode: "open", AllowLocalNetworkAccess: true, AllowHostAccess: true, BlockMetadataEndpoint: true},
		},
		{
			name: "open, metadata rule not in place",
			cfg:  config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: boolPtr(true)},
			want: policyaudit.Network{Mode: "open", AllowLocalNetworkAccess: true, AllowHostAccess: true},
		},
		{
			name: "restricted",
			cfg:  config.NetworkConfig{Mode: config.NetworkModeRestricted, BlockPrivateNetworks: boolPtr(true), BlockMetadataEndpoint: boolPtr(true), AllowedPorts: []int{80, 443}},
			want: policyaudit.Network{Mode: "restricted", AllowedPorts: []int{80, 443}, BlockPrivateNetworks: true, BlockMetadataEndpoint: true},
		},
		{
			name: "restricted with local and host access",
			cfg:  config.NetworkConfig{Mode: config.NetworkModeRestricted, BlockPrivateNetworks: boolPtr(true), AllowLocalNetworkAccess: boolPtr(true), AllowHostAccess: boolPtr(true)},
			want: policyaudit.Network{Mode: "restricted", AllowLocalNetworkAccess: true, AllowHostAccess: true},
		},
		{
			name: "allowlist",
			cfg:  config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{"github.com", "1.2.3.4:443"}, BlockMetadataEndpoint: boolPtr(true)},
			want: policyaudit.Network{Mode: "allowlist", AllowedDomains: []string{"github.com", "1.2.3.4:443"}, BlockPrivateNetworks: true, BlockMetadataEndpoint: true},
		},
		{
			// allowlistPrivateCIDRs rejects metadataCIDR without local access,
			// whatever block_metadata_endpoint says.
			name: "allowlist, block_metadata_endpoint off",
			cfg:  config.NetworkConfig{Mode: config.NetworkModeAllowlist, BlockMetadataEndpoint: boolPtr(false)},
			want: policyaudit.Network{Mode: "allowlist", BlockPrivateNetworks: true, BlockMetadataEndpoint: true},
		},
		{
			name: "allowlist with local access",
			cfg:  config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowLocalNetworkAccess: boolPtr(true), BlockMetadataEndpoint: boolPtr(false)},
			want: policyaudit.Network{Mode: "allowlist", AllowLocalNetworkAccess: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := policyDecision(&tt.cfg, tt.metadataBlocked)
			if d.Point != policyaudit.PointNetworkPolicy || d.Action != policyaudit.ActionApplied || d.Resource != string(tt.cfg.Mode) || d.Reason == "" {
				t.Errorf("decision = %+v", d)
			}
			got := *d.Network
			if got.Mode != tt.want.Mode || got.AllowLocalNetworkAccess != tt.want.AllowLocalNetworkAccess || got.AllowHostAccess != tt.want.AllowHostAccess ||
				got.BlockPrivateNetworks != tt.want.BlockPrivateNetworks || got.BlockMetadataEndpoint != tt.want.BlockMetadataEndpoint ||
				!slices.Equal(got.AllowedDomains, tt.want.AllowedDomains) || !slices.Equal(got.AllowedPorts, tt.want.AllowedPorts) {
				t.Errorf("network = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// readPolicyRecords returns the records in home's audit log for c: its
// legacy file and its day files, in read order.
func readPolicyRecords(t *testing.T, home, c string) []policyaudit.Record {
	t.Helper()
	paths, err := auditfile.Files(filepath.Join(home, ".coi", "audit", c+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []policyaudit.Record
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			var r policyaudit.Record
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			out = append(out, r)
		}
	}
	return out
}

func TestRecordPolicy_WritesAuditRecord(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	RecordPolicy(func(msg string) { t.Error(msg) }, "coi-test-1", &config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{"github.com"}}, false)
	records := readPolicyRecords(t, home, "coi-test-1")
	if len(records) != 1 || records[0].Category != "policy" || records[0].Title != "Network policy applied" ||
		records[0].Evidence.Policy.Network == nil || records[0].Evidence.Policy.Network.AllowedDomains[0] != "github.com" {
		t.Errorf("records = %+v", records)
	}
}

// SetupForContainer records the policy it applied, once.
func TestSetupForContainer_RecordsPolicy(t *testing.T) {
	fakeForwardHost(t, nftIptables, openFallbackHost)
	containerNetIncus(t, "cb7", "incusbr0")
	home := t.TempDir()
	t.Setenv("HOME", home)

	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen}, logger.NewDiscard())
	if err := m.SetupForContainer(t.Context(), "cb7"); err != nil {
		t.Fatal(err)
	}
	records := readPolicyRecords(t, home, "cb7")
	if len(records) != 1 || records[0].Evidence.Policy.Point != policyaudit.PointNetworkPolicy || records[0].Evidence.Policy.Network.Mode != "open" {
		t.Errorf("records = %+v, want one open network_policy record", records)
	}
}

// A setup that fails applied no policy, so it records none.
func TestSetupForContainer_FailureRecordsNothing(t *testing.T) {
	fakeForwardHost(t, nftIptables, openFallbackHost)
	containerNetIncus(t, "cb8", "incusbr0")
	home := t.TempDir()
	t.Setenv("HOME", home)

	m := NewManager(&config.NetworkConfig{Mode: "bogus"}, logger.NewDiscard())
	if err := m.SetupForContainer(t.Context(), "cb8"); err == nil {
		t.Fatal("want an error for an unknown mode")
	}
	if records := readPolicyRecords(t, home, "cb8"); len(records) != 0 {
		t.Errorf("failed setup recorded %+v", records)
	}
}
