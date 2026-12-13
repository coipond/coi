package config

import (
	"testing"

	"github.com/BurntSushi/toml"
)

// A config file's rejected_burst_* keys override the earlier layer; an unset
// key keeps it.
func TestMergeMonitoring_RejectedBurst(t *testing.T) {
	base := &Config{Monitoring: MonitoringConfig{RejectedBurstThreshold: 10, RejectedBurstWindowSec: 60}}
	var other Config
	if _, err := toml.Decode("[monitoring]\nrejected_burst_threshold = 4\nrejected_burst_window_sec = 15\n", &other); err != nil {
		t.Fatal(err)
	}
	base.Merge(&other)
	if base.Monitoring.RejectedBurstThreshold != 4 || base.Monitoring.RejectedBurstWindowSec != 15 {
		t.Errorf("want 4 / 15, got %d / %d", base.Monitoring.RejectedBurstThreshold, base.Monitoring.RejectedBurstWindowSec)
	}
	base.Merge(&Config{})
	if base.Monitoring.RejectedBurstThreshold != 4 || base.Monitoring.RejectedBurstWindowSec != 15 {
		t.Errorf("unset keys must keep 4 / 15, got %d / %d", base.Monitoring.RejectedBurstThreshold, base.Monitoring.RejectedBurstWindowSec)
	}
}

// audit_log_retention_days = 0 means "keep everything" and must override the
// shipped default of 30; an unset key keeps the earlier layer (nil =
// inherit). A plain int could not express the difference.
func TestMergeMonitoring_AuditLogRetention(t *testing.T) {
	thirty := 30
	base := &Config{Monitoring: MonitoringConfig{AuditLogRetentionDays: &thirty}}
	var other Config
	if _, err := toml.Decode("[monitoring]\naudit_log_retention_days = 0\n", &other); err != nil {
		t.Fatal(err)
	}
	if other.Monitoring.AuditLogRetentionDays == nil {
		t.Fatal("toml did not decode an explicit 0 into the *int")
	}
	base.Merge(&other)
	if v := IntVal(base.Monitoring.AuditLogRetentionDays); v != 0 {
		t.Errorf("explicit 0 must survive the merge, got %d", v)
	}
	base.Merge(&Config{})
	if v := IntVal(base.Monitoring.AuditLogRetentionDays); v != 0 {
		t.Errorf("unset keys must keep 0, got %d", v)
	}
	var seven Config
	if _, err := toml.Decode("[monitoring]\naudit_log_retention_days = 7\n", &seven); err != nil {
		t.Fatal(err)
	}
	base.Merge(&seven)
	if v := IntVal(base.Monitoring.AuditLogRetentionDays); v != 7 {
		t.Errorf("want 7, got %d", v)
	}
}
