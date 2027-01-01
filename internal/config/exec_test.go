package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExecTimeoutDuration(t *testing.T) {
	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"", 0, false},
		{"30s", 30 * time.Second, false},
		{"1h30m", 90 * time.Minute, false},
		{" 5m ", 5 * time.Minute, false},
		{"0s", 0, true},
		{"-5s", 0, true},
		{"7d", 0, true},
		{"soon", 0, true},
	}
	for _, tt := range tests {
		got, err := ExecConfig{Timeout: tt.in}.TimeoutDuration()
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("TimeoutDuration(%q) = %v, %v; want %v, error %v", tt.in, got, err, tt.want, tt.wantErr)
		}
		if err != nil && !strings.HasPrefix(err.Error(), "[exec] timeout") {
			t.Errorf("TimeoutDuration(%q) error = %v, want the [exec] timeout prefix", tt.in, err)
		}
	}
}

func TestExecValidate_MaxOutput(t *testing.T) {
	negative, positive := -1, 1000
	if err := (ExecConfig{MaxOutput: &negative}).Validate(); err == nil {
		t.Error("Validate accepted max_output = -1")
	} else if !strings.HasPrefix(err.Error(), "[exec] max_output") {
		t.Errorf("error = %v, want the [exec] max_output prefix", err)
	}
	for _, ok := range []ExecConfig{{}, {MaxOutput: &positive}, {Timeout: "30s", MaxOutput: &positive}} {
		if err := ok.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v", ok, err)
		}
	}
	if err := (ExecConfig{Timeout: "soon"}).Validate(); err == nil {
		t.Error("Validate accepted timeout = \"soon\"")
	}
}

func TestExecConfig_ProfileOverridesDefault(t *testing.T) {
	if got := GetDefaultConfig().Exec; got.Timeout != "" || got.MaxOutput != nil {
		t.Fatalf("default [exec] = %+v, want unset", got)
	}
	zero, limit := 0, 5000
	newCfg := func() *Config {
		cfg := GetDefaultConfig()
		cfg.Merge(&Config{Exec: ExecConfig{Timeout: "1m", MaxOutput: &limit}})
		cfg.Profiles = map[string]ProfileConfig{
			"quick": {Exec: &ExecConfig{Timeout: "10s"}},
			"full":  {Exec: &ExecConfig{MaxOutput: &zero}},
			"other": {Container: ContainerConfig{Image: "coi-other"}},
		}
		return cfg
	}

	if got := synthesizeDefaultProfile(newCfg()).Exec; got.Timeout != "1m" || IntVal(got.MaxOutput) != 5000 {
		t.Errorf("default profile [exec] = %s/%d, want the config's 1m/5000", got.Timeout, IntVal(got.MaxOutput))
	}

	tests := []struct {
		profile    string
		wantTime   string
		wantOutput int
	}{
		{"other", "1m", 5000},
		{"quick", "10s", 5000},
		{"full", "1m", 0},
	}
	for _, tt := range tests {
		cfg := newCfg()
		if err := cfg.ApplyProfile(tt.profile); err != nil {
			t.Fatal(err)
		}
		if cfg.Exec.Timeout != tt.wantTime || IntVal(cfg.Exec.MaxOutput) != tt.wantOutput {
			t.Errorf("--profile %s: [exec] = %s/%d, want timeout %q max_output %d",
				tt.profile, cfg.Exec.Timeout, IntVal(cfg.Exec.MaxOutput), tt.wantTime, tt.wantOutput)
		}
	}
}

func TestExecConfig_Inherits(t *testing.T) {
	zero, limit := 0, 5000
	parent := ProfileConfig{Exec: &ExecConfig{Timeout: "1m", MaxOutput: &limit}}
	if got := mergeProfiles(parent, ProfileConfig{}).Exec; got == nil || got.Timeout != "1m" || IntVal(got.MaxOutput) != 5000 {
		t.Errorf("child without [exec] = %+v, want the parent's 1m/5000", got)
	}
	child := ProfileConfig{Exec: &ExecConfig{Timeout: "5s"}}
	if got := mergeProfiles(parent, child).Exec; got == nil || got.Timeout != "5s" || IntVal(got.MaxOutput) != 5000 {
		t.Errorf("child [exec] = %+v, want timeout 5s over the parent's max_output", got)
	}
	child = ProfileConfig{Exec: &ExecConfig{MaxOutput: &zero}}
	if got := mergeProfiles(parent, child).Exec; got == nil || got.MaxOutput == nil || *got.MaxOutput != 0 {
		t.Errorf("child [exec] = %+v, want its max_output 0 over the parent's 5000", got)
	}
	if parent.Exec.Timeout != "1m" {
		t.Errorf("merge changed the parent: %q", parent.Exec.Timeout)
	}
}

func TestProfileValidate_Exec(t *testing.T) {
	negative, positive := -1, 1000
	badTime := ProfileConfig{Exec: &ExecConfig{Timeout: "soon"}}
	if err := badTime.Validate("p"); err == nil {
		t.Error("Validate accepted timeout = \"soon\"")
	}
	badOutput := ProfileConfig{Exec: &ExecConfig{MaxOutput: &negative}}
	if err := badOutput.Validate("p"); err == nil {
		t.Error("Validate accepted max_output = -1")
	}
	good := ProfileConfig{Exec: &ExecConfig{Timeout: "30s", MaxOutput: &positive}}
	if err := good.Validate("p"); err != nil {
		t.Errorf("Validate(30s/1000) = %v", err)
	}
}

// A project config must not decide when coi stops your
// commands or how much of their output you see: both [exec] keys are honored
// from trusted scope only.
func TestExecConfig_UntrustedDropped(t *testing.T) {
	user := filepath.Join(t.TempDir(), "config.toml")
	project := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(user, []byte("[exec]\ntimeout = \"5m\"\nmax_output = 20000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(project, []byte("[exec]\ntimeout = \"1s\"\nmax_output = 10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := GetDefaultConfig()
	if err := loadConfigFileScoped(cfg, user, true); err != nil {
		t.Fatal(err)
	}
	stderr := captureStderr(t, func() {
		if err := loadConfigFileScoped(cfg, project, false); err != nil {
			t.Error(err)
		}
	})
	for _, key := range []string{"exec.timeout", "exec.max_output"} {
		if want := "WARNING: ignoring '" + key + "' in project config " + project; !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	}
	if cfg.Exec.Timeout != "5m" || IntVal(cfg.Exec.MaxOutput) != 20000 {
		t.Errorf("trusted 5m/20000 + project 1s/10: [exec] = %s/%d, want 5m/20000", cfg.Exec.Timeout, IntVal(cfg.Exec.MaxOutput))
	}
	got := map[string]bool{}
	for _, r := range cfg.UntrustedRefusals() {
		got[r.Setting] = true
	}
	if !got["exec.timeout"] || !got["exec.max_output"] {
		t.Errorf("refusals = %v, want exec.timeout and exec.max_output", got)
	}
}

// The same holds for a project profile the user selects.
func TestExecConfig_ProjectProfileDropped(t *testing.T) {
	cfg, _ := scopedLoad{
		user:       "[exec]\ntimeout = \"5m\"\nmax_output = 20000\n",
		projProfls: map[string]string{"repo": "[exec]\ntimeout = \"1s\"\nmax_output = 10\n"},
	}.load(t)
	if err := cfg.ApplyProfile("repo"); err != nil {
		t.Fatal(err)
	}
	if cfg.Exec.Timeout != "5m" || IntVal(cfg.Exec.MaxOutput) != 20000 {
		t.Errorf("trusted 5m/20000 + project profile 1s/10: [exec] = %s/%d, want 5m/20000", cfg.Exec.Timeout, IntVal(cfg.Exec.MaxOutput))
	}
	wantRefusal(t, cfg, "exec.timeout")
	wantRefusal(t, cfg, "exec.max_output")
}

// An explicit 0 would lift the user's limit, so it is dropped like any other
// value.
func TestExecConfig_UntrustedZeroMaxOutputDropped(t *testing.T) {
	cfg, _ := scopedLoad{
		user:       "[exec]\nmax_output = 20000\n",
		projProfls: map[string]string{"repo": "[exec]\nmax_output = 0\n"},
	}.load(t)
	if err := cfg.ApplyProfile("repo"); err != nil {
		t.Fatal(err)
	}
	if IntVal(cfg.Exec.MaxOutput) != 20000 {
		t.Errorf("trusted 20000 + project profile 0: max_output = %d, want 20000", IntVal(cfg.Exec.MaxOutput))
	}
	wantRefusal(t, cfg, "exec.max_output")
}
