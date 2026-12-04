package network

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/coipond/coi/internal/config"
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
			want:            policyaudit.Network{Mode: "open", AllowLocalNetworkAccess: true, BlockMetadataEndpoint: true},
		},
		{
			name: "open, metadata rule not in place",
			cfg:  config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: boolPtr(true)},
			want: policyaudit.Network{Mode: "open", AllowLocalNetworkAccess: true},
		},
		{
			name: "restricted",
			cfg:  config.NetworkConfig{Mode: config.NetworkModeRestricted, BlockPrivateNetworks: boolPtr(true), BlockMetadataEndpoint: boolPtr(true), AllowedPorts: []int{80, 443}},
			want: policyaudit.Network{Mode: "restricted", AllowedPorts: []int{80, 443}, BlockPrivateNetworks: true, BlockMetadataEndpoint: true},
		},
		{
			name: "restricted with local access",
			cfg:  config.NetworkConfig{Mode: config.NetworkModeRestricted, BlockPrivateNetworks: boolPtr(true), AllowLocalNetworkAccess: boolPtr(true)},
			want: policyaudit.Network{Mode: "restricted", AllowLocalNetworkAccess: true},
		},
		{
			name: "allowlist",
			cfg:  config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{"github.com", "1.2.3.4:443"}, BlockMetadataEndpoint: boolPtr(true)},
			want: policyaudit.Network{Mode: "allowlist", AllowedDomains: []string{"github.com", "1.2.3.4:443"}, BlockPrivateNetworks: true, BlockMetadataEndpoint: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &Manager{config: &tt.cfg, metadataBlocked: tt.metadataBlocked}
			d := m.policyDecision()
			if d.Point != policyaudit.PointNetworkPolicy || d.Action != policyaudit.ActionApplied || d.Resource != string(tt.cfg.Mode) || d.Reason == "" {
				t.Errorf("decision = %+v", d)
			}
			got := *d.Network
			if got.Mode != tt.want.Mode || got.AllowLocalNetworkAccess != tt.want.AllowLocalNetworkAccess ||
				got.BlockPrivateNetworks != tt.want.BlockPrivateNetworks || got.BlockMetadataEndpoint != tt.want.BlockMetadataEndpoint ||
				!slices.Equal(got.AllowedDomains, tt.want.AllowedDomains) || !slices.Equal(got.AllowedPorts, tt.want.AllowedPorts) {
				t.Errorf("network = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestRecordPolicy_WritesAuditRecord(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	m := &Manager{config: &config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{"github.com"}}}
	m.recordPolicy("coi-test-1")

	data, err := os.ReadFile(filepath.Join(home, ".coi", "audit", "coi-test-1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var r policyaudit.Record
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatalf("%s: %v", data, err)
	}
	if r.Category != "policy" || r.Title != "Network policy applied" || r.Evidence.Policy.Network == nil || r.Evidence.Policy.Network.AllowedDomains[0] != "github.com" {
		t.Errorf("record = %s", data)
	}
}
