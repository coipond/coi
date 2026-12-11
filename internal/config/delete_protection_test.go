package config

import (
	"testing"

	"github.com/BurntSushi/toml"

	coischema "github.com/coipond/coi/schema"
)

func TestDeleteProtection_DefaultsOff(t *testing.T) {
	cfg := GetDefaultConfig()
	if cfg.Container.IsDeleteProtectionEnabled() {
		t.Error("delete_protection should default to off")
	}
	if cfg.Container.Persistent != nil {
		t.Error("the embedded default must leave persistent unset")
	}
}

func TestDeleteProtection_ParsesFromTOML(t *testing.T) {
	var c Config
	if _, err := toml.Decode("[container]\ndelete_protection = true\n", &c); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !c.Container.IsDeleteProtectionEnabled() {
		t.Error("delete_protection = true not parsed")
	}
}

func TestDeleteProtection_ImpliesPersistent(t *testing.T) {
	on, off := true, false
	if !(&ContainerConfig{DeleteProtection: &on}).IsPersistentEnabled() {
		t.Error("delete_protection = true with persistent unset must imply persistent")
	}
	if (&ContainerConfig{DeleteProtection: &on, Persistent: &off}).IsPersistentEnabled() {
		t.Error("an explicit persistent = false must win over the implication")
	}
	if (&ContainerConfig{}).IsPersistentEnabled() {
		t.Error("persistent unset without delete_protection stays false")
	}
}

func TestValidateDeleteProtection(t *testing.T) {
	on, off := true, false
	if err := validateDeleteProtection(&ContainerConfig{DeleteProtection: &on, Persistent: &off}); err == nil {
		t.Error("delete_protection = true with explicit persistent = false must be refused")
	}
	if err := validateDeleteProtection(&ContainerConfig{DeleteProtection: &on}); err != nil {
		t.Errorf("delete_protection = true with persistent unset must be accepted: %v", err)
	}
	if err := validateDeleteProtection(&ContainerConfig{DeleteProtection: &on, Persistent: &on}); err != nil {
		t.Errorf("delete_protection = true with persistent = true must be accepted: %v", err)
	}
	if err := validateDeleteProtection(&ContainerConfig{Persistent: &off}); err != nil {
		t.Errorf("persistent = false without delete_protection must be accepted: %v", err)
	}
}

func TestDeleteProtection_ProfileSchemaAccepts(t *testing.T) {
	if err := coischema.ValidateProfileMap(map[string]any{
		"container": map[string]any{"delete_protection": true},
	}); err != nil {
		t.Errorf("profile with delete_protection rejected: %v", err)
	}
}
