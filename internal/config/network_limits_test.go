package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetworkEgressLimit_Default(t *testing.T) {
	cfg := loadWithConfigs(t, "", "", nil)
	if cfg.Limits.Network.Egress != "" {
		t.Errorf("default limits.network.egress = %q, want empty (no cap)", cfg.Limits.Network.Egress)
	}
}

func TestNetworkEgressLimit_ProfileSetsAndInherits(t *testing.T) {
	cfg := loadWithConfigs(t, "", "", map[string]string{
		"capped": "[limits.network]\negress = \"10Mbit\"\n",
		"child":  "inherits = \"capped\"\n",
	})
	if err := cfg.ApplyProfile("child"); err != nil {
		t.Fatalf("ApplyProfile: %v", err)
	}
	if cfg.Limits.Network.Egress != "10Mbit" {
		t.Errorf("egress = %q, want 10Mbit", cfg.Limits.Network.Egress)
	}
}

func TestNetworkEgressLimit_UnknownKeyRejected(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	t.Chdir(t.TempDir())
	cfgDir := home + "/.coi"
	if err := mkWrite(cfgDir+"/config.toml", "[limits.network]\negres = \"1Mbit\"\n"); err != nil {
		t.Fatal(err)
	}
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "egres") {
		t.Fatalf("want a load error naming the unknown key egres, got %v", err)
	}
}

func TestLimitsHasAny_NetworkEgressOnly(t *testing.T) {
	c := &LimitsConfig{}
	c.Network.Egress = "10Mbit"
	if !c.HasAny() {
		t.Error("an egress-only [limits.network] must make HasAny() true, or it is never validated on create")
	}
}

func mkWrite(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}
