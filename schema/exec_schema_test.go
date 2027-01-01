package schema_test

import (
	"testing"

	"github.com/coipond/coi/schema"
)

// A [exec] block must validate against the bundled schema — otherwise
// `coi validate profile` would reject a config the runtime fully supports.
func TestValidateProfileMap_AcceptsExec(t *testing.T) {
	profile := map[string]any{
		"exec": map[string]any{"timeout": "30s", "max_output": 1000},
	}
	if err := schema.ValidateProfileMap(profile); err != nil {
		t.Fatalf("profile with [exec] should validate, got: %v", err)
	}
}

// max_output carries a minimum of 0 in the schema, so a negative budget must
// be rejected at validation time.
func TestValidateProfileMap_RejectsNegativeMaxOutput(t *testing.T) {
	profile := map[string]any{
		"exec": map[string]any{"max_output": -1},
	}
	if err := schema.ValidateProfileMap(profile); err == nil {
		t.Fatal("max_output = -1 should be rejected (below minimum 0)")
	}
}

// max_output is a byte count, not a string.
func TestValidateProfileMap_RejectsStringMaxOutput(t *testing.T) {
	profile := map[string]any{
		"exec": map[string]any{"max_output": "1000"},
	}
	if err := schema.ValidateProfileMap(profile); err == nil {
		t.Fatal("max_output with a string should be rejected")
	}
}

// additionalProperties:false on ExecConfig must reject unknown keys — the
// key is timeout, not a _sec-suffixed twin.
func TestValidateProfileMap_RejectsUnknownExecKey(t *testing.T) {
	profile := map[string]any{
		"exec": map[string]any{"timeout_sec": 30},
	}
	if err := schema.ValidateProfileMap(profile); err == nil {
		t.Fatal("unknown exec key should be rejected by additionalProperties:false")
	}
}
