package bedrock

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestLoadSettings(t *testing.T) {
	tests := []struct {
		name         string
		settingsJSON string // "" means the file does not exist
		expectOn     bool
		expectError  bool
	}{
		{
			name: "legacy anthropic.apiProvider",
			settingsJSON: `{
				"anthropic": {
					"apiProvider": "bedrock",
					"bedrock": {
						"region": "us-west-2"
					}
				}
			}`,
			expectOn: true,
		},
		{
			name:         "env CLAUDE_CODE_USE_BEDROCK=1",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "1", "AWS_REGION": "us-east-1"}}`,
			expectOn:     true,
		},
		{
			name:         "env CLAUDE_CODE_USE_BEDROCK=true",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "true"}}`,
			expectOn:     true,
		},
		{
			name: "both switches",
			settingsJSON: `{
				"anthropic": {"apiProvider": "bedrock"},
				"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}
			}`,
			expectOn: true,
		},
		{
			name:         "neither switch",
			settingsJSON: `{"env": {"AWS_PROFILE": "bedrock-users"}, "anthropic": {"apiKey": "test"}}`,
			expectOn:     false,
		},
		{
			name:         "env switch off: 0",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "0"}}`,
			expectOn:     false,
		},
		{
			name:         "env switch off: false",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "false"}}`,
			expectOn:     false,
		},
		{
			name:         "env switch off: empty",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": ""}}`,
			expectOn:     false,
		},
		{
			name:         "env switch off: t",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "t"}}`,
			expectOn:     false,
		},
		{
			name:         "env switch on: yes",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "yes"}}`,
			expectOn:     true,
		},
		{
			name:         "env switch on: mixed case TRUE",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "TRUE"}}`,
			expectOn:     true,
		},
		{
			name:         "env switch on: mixed case Yes",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "Yes"}}`,
			expectOn:     true,
		},
		{
			name:         "env switch on: mixed case ON",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "ON"}}`,
			expectOn:     true,
		},
		{
			name:         "env switch on: on",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "on"}}`,
			expectOn:     true,
		},
		{
			name:         "env switch on: padded 1",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": " 1 "}}`,
			expectOn:     true,
		},
		{
			name:         "env switch on: JSON number 1",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": 1}}`,
			expectOn:     true,
		},
		{
			name:         "env switch on: JSON boolean true",
			settingsJSON: `{"env": {"CLAUDE_CODE_USE_BEDROCK": true}}`,
			expectOn:     true,
		},
		{
			name:         "File doesn't exist",
			settingsJSON: "",
			expectOn:     false,
		},
		{
			name:         "Invalid JSON",
			settingsJSON: `{invalid}`,
			expectError:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			settingsPath := filepath.Join(t.TempDir(), "settings.json")

			if tt.settingsJSON != "" {
				if err := os.WriteFile(settingsPath, []byte(tt.settingsJSON), 0o644); err != nil {
					t.Fatalf("Failed to write test file: %v", err)
				}
			}

			settings, err := LoadSettings(settingsPath)

			if tt.expectError {
				if err == nil {
					t.Fatal("Expected error but got none")
				}
				return
			}
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}
			if settings.UsesBedrock() != tt.expectOn {
				t.Errorf("UsesBedrock() = %v, want %v", settings.UsesBedrock(), tt.expectOn)
			}
		})
	}
}

// The env block carries the sign-in variables the setup checks read, so they
// must survive parsing; Claude Code also accepts JSON numbers and booleans,
// kept as their text.
func TestLoadSettings_CapturesEnvBlock(t *testing.T) {
	settingsPath := filepath.Join(t.TempDir(), "settings.json")
	content := `{"env": {"AWS_PROFILE": "bedrock-users", "CLAUDE_CODE_USE_BEDROCK": "1", "count": 3, "nothing": null}}`
	if err := os.WriteFile(settingsPath, []byte(content), 0o644); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	settings, err := LoadSettings(settingsPath)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if settings.env["AWS_PROFILE"] != "bedrock-users" {
		t.Errorf("env[AWS_PROFILE] = %q, want bedrock-users", settings.env["AWS_PROFILE"])
	}
	if settings.env["count"] != "3" {
		t.Errorf("env[count] = %q, want 3 (number converted)", settings.env["count"])
	}
	if _, ok := settings.env["nothing"]; ok {
		t.Error("null env value must be dropped")
	}
}

func TestSettingsNeedsAWSHome(t *testing.T) {
	tests := []struct {
		name       string
		env        map[string]string
		cfgValues  map[string]string
		cfgNames   []string
		credExport bool
		expect     bool
	}{
		{"no sign-in vars", map[string]string{}, nil, nil, false, true},
		{"SSO profile", map[string]string{"AWS_PROFILE": "p"}, nil, nil, false, true},
		{"empty bearer token", map[string]string{"AWS_BEARER_TOKEN_BEDROCK": ""}, nil, nil, false, true},
		{"bearer token", map[string]string{"AWS_BEARER_TOKEN_BEDROCK": "tok"}, nil, nil, false, false},
		{"access key pair", map[string]string{"AWS_ACCESS_KEY_ID": "id", "AWS_SECRET_ACCESS_KEY": "secret"}, nil, nil, false, false},
		{"access key id only", map[string]string{"AWS_ACCESS_KEY_ID": "id"}, nil, nil, false, true},
		{"secret only", map[string]string{"AWS_SECRET_ACCESS_KEY": "secret"}, nil, nil, false, true},
		{"bearer token from config values", map[string]string{}, map[string]string{"AWS_BEARER_TOKEN_BEDROCK": "tok"}, nil, false, false},
		{"empty config value is no sign-in", map[string]string{}, map[string]string{"AWS_BEARER_TOKEN_BEDROCK": ""}, nil, false, true},
		{"bearer token from env_commands name", map[string]string{}, nil, []string{"AWS_BEARER_TOKEN_BEDROCK"}, false, false},
		{"access key pair from config names", map[string]string{}, nil, []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}, false, false},
		{"access key half settings half config name", map[string]string{"AWS_ACCESS_KEY_ID": "id"}, nil, []string{"AWS_SECRET_ACCESS_KEY"}, false, false},
		{"access key id from config name only", map[string]string{}, nil, []string{"AWS_ACCESS_KEY_ID"}, false, true},
		{"gateway sign-in in settings env", map[string]string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH": "1"}, nil, nil, false, false},
		{"gateway sign-in mixed case", map[string]string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH": "TRUE"}, nil, nil, false, false},
		{"gateway sign-in off", map[string]string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH": "0"}, nil, nil, false, true},
		{"gateway sign-in value from config", map[string]string{}, map[string]string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH": "Yes"}, nil, false, false},
		{"gateway sign-in off in config", map[string]string{}, map[string]string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH": "0"}, nil, false, true},
		{"settings env wins over config value", map[string]string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH": "0"}, map[string]string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH": "1"}, nil, false, true},
		{"gateway sign-in from env_commands name", map[string]string{}, nil, []string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH"}, false, false},
		{"env_commands wins over config value", map[string]string{}, map[string]string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH": "0"}, []string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH"}, false, false},
		{"credential export command", map[string]string{}, nil, nil, true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Settings{env: tt.env, credentialExport: tt.credExport}
			cfg := ConfigEnv{Values: tt.cfgValues, Names: tt.cfgNames}
			if got := s.NeedsAWSHome(cfg); got != tt.expect {
				t.Errorf("NeedsAWSHome() = %v, want %v", got, tt.expect)
			}
		})
	}
}

// awsCredentialExport is a top-level settings key: a non-empty command means
// the file prints credentials at start and reads no ~/.aws; an empty one is
// no command.
func TestLoadSettings_AWSCredentialExport(t *testing.T) {
	tests := []struct {
		content string
		expect  bool
	}{
		{`{"awsCredentialExport": "/usr/local/bin/mint-creds --json"}`, true},
		{`{"awsCredentialExport": ""}`, false},
		{`{"awsCredentialExport": 42}`, false},
		{`{}`, false},
	}
	for _, tt := range tests {
		settingsPath := filepath.Join(t.TempDir(), "settings.json")
		if err := os.WriteFile(settingsPath, []byte(tt.content), 0o644); err != nil {
			t.Fatal(err)
		}
		settings, err := LoadSettings(settingsPath)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tt.content, err)
		}
		if got := settings.NeedsAWSHome(ConfigEnv{}); got == tt.expect {
			t.Errorf("%s: NeedsAWSHome() = %v, want needs=%v", tt.content, got, !tt.expect)
		}
	}
}

// fakeAWSCli puts an `aws` stub on PATH that exits with the given code, so the
// AWS CLI checks run without a real AWS CLI.
func fakeAWSCli(t *testing.T, exitCode int) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "aws")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit "+strconv.Itoa(exitCode)+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
}

// withHomeRoots points the dual-location check's home roots at temp dirs.
func withHomeRoots(t *testing.T, limaRoot, macRoot string) {
	t.Helper()
	oldLima, oldMac := limaHomeRoot, macUsersRoot
	limaHomeRoot, macUsersRoot = limaRoot, macRoot
	t.Cleanup(func() { limaHomeRoot, macUsersRoot = oldLima, oldMac })
}

// A Bedrock API key or an access key pair signs in without ~/.aws, so the
// setup checks must not refuse the start even with no ~/.aws anywhere. The
// sign-in may also arrive through coi's own config layers, by value or by
// env_commands name.
func TestValidateColimaBedrockSetup_TokenSignInNeedsNoAWSHome(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeAWSCli(t, 1)

	cases := []struct {
		env  map[string]string
		cfg  ConfigEnv
		desc string
	}{
		{map[string]string{"AWS_BEARER_TOKEN_BEDROCK": "tok"}, ConfigEnv{}, "settings env"},
		{map[string]string{"AWS_ACCESS_KEY_ID": "id", "AWS_SECRET_ACCESS_KEY": "secret"}, ConfigEnv{}, "settings key pair"},
		{map[string]string{}, ConfigEnv{Names: []string{"AWS_BEARER_TOKEN_BEDROCK"}}, "env_commands name"},
		{map[string]string{}, ConfigEnv{Names: []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}}, "env_commands key pair"},
		{map[string]string{}, ConfigEnv{Values: map[string]string{"AWS_BEARER_TOKEN_BEDROCK": "tok"}}, "config value"},
	}
	for _, tc := range cases {
		result := ValidateColimaBedrockSetup(&Settings{env: tc.env}, tc.cfg)
		if len(result.Issues) != 0 {
			t.Errorf("%s: want no issues, got %+v", tc.desc, result.Issues)
		}
	}
}

// profileStubAWSCli puts an `aws` stub on PATH that succeeds only for the
// work profile, and clears AWS_PROFILE from the process environment.
func profileStubAWSCli(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "aws")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n[ \"$AWS_PROFILE\" = work ] && exit 0\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("AWS_PROFILE", "")
}

// The STS check tests the profile resolved from these layers: the settings
// env wins, then coi's config values, and with neither naming one the
// process environment's profile applies. A profile named in any one of them
// is the profile tested; with none named the unsigned default profile is
// refused.
func TestValidateColimaBedrockSetup_STSProfileFromEveryLayer(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	profileStubAWSCli(t)

	// Named in the settings env: the sign-in /setup-bedrock saves.
	result := ValidateColimaBedrockSetup(&Settings{env: map[string]string{"AWS_PROFILE": "work"}}, ConfigEnv{})
	if result.HasErrors() {
		t.Errorf("settings-env profile must pass, got: %s", result.FormatError())
	}

	// Named only in coi's config values ([defaults.environment], forward_env).
	result = ValidateColimaBedrockSetup(&Settings{}, ConfigEnv{Values: map[string]string{"AWS_PROFILE": "work"}})
	if result.HasErrors() {
		t.Errorf("config-value profile must pass, got: %s", result.FormatError())
	}

	// Named only in the process environment (exported to coi).
	t.Setenv("AWS_PROFILE", "work")
	result = ValidateColimaBedrockSetup(&Settings{}, ConfigEnv{})
	if result.HasErrors() {
		t.Errorf("process-env profile must pass, got: %s", result.FormatError())
	}
	t.Setenv("AWS_PROFILE", "")

	// The settings env wins over a config value, as Claude Code applies it.
	result = ValidateColimaBedrockSetup(&Settings{env: map[string]string{"AWS_PROFILE": "work"}}, ConfigEnv{Values: map[string]string{"AWS_PROFILE": "other"}})
	if result.HasErrors() {
		t.Errorf("settings env must win over the config value, got: %s", result.FormatError())
	}

	// No layer names the work profile: the default profile is refused.
	result = ValidateColimaBedrockSetup(&Settings{}, ConfigEnv{})
	if !result.HasErrors() {
		t.Error("want the unsigned default profile refused")
	}
}

// The sts call runs in the VM, so only AWS_PROFILE may travel to it: the
// other config values belong to the container and may name paths that do not
// exist here — AWS_SHARED_CREDENTIALS_FILE pointing at a container path must
// not break a sign-in that works in the VM.
func TestValidateColimaBedrockSetup_STSOnlyTakesProfile(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	// The stub fails exactly when handed a credentials file that is not
	// there: proof the container-only variable did not reach the call.
	dir := t.TempDir()
	script := filepath.Join(dir, "aws")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nif [ -n \"$AWS_SHARED_CREDENTIALS_FILE\" ] && [ ! -f \"$AWS_SHARED_CREDENTIALS_FILE\" ]; then exit 1; fi\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	missing := filepath.Join(t.TempDir(), "container-only", "credentials")
	result := ValidateColimaBedrockSetup(
		&Settings{env: map[string]string{"AWS_SHARED_CREDENTIALS_FILE": missing}},
		ConfigEnv{Values: map[string]string{"AWS_SHARED_CREDENTIALS_FILE": missing, "AWS_REGION": "eu-central-1"}},
	)
	if result.HasErrors() {
		t.Errorf("container-only paths must not reach the VM sts call, got: %s", result.FormatError())
	}
}

// A profile minted by an env_commands is unknown to the check: the sts
// result must not refuse the start, even when the default profile is
// unsigned. A profile the settings env names is known and still tested, even
// when an env_commands also carries the name.
func TestValidateColimaBedrockSetup_STSUnknownProfileSkipped(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("AWS_PROFILE", "")
	fakeAWSCli(t, 1)

	result := ValidateColimaBedrockSetup(&Settings{}, ConfigEnv{Names: []string{"AWS_PROFILE"}})
	if result.HasErrors() {
		t.Errorf("an env_commands profile is unknown, the sts result must not refuse: %s", result.FormatError())
	}

	// The same name in the config values is known: still tested, still refused.
	result = ValidateColimaBedrockSetup(&Settings{}, ConfigEnv{Values: map[string]string{"AWS_PROFILE": "work"}})
	if !result.HasErrors() {
		t.Error("a config-value profile must still be tested and refused when broken")
	}

	// The settings env names the profile: it wins over the env_commands name
	// and is tested — this is the profile /setup-bedrock saves.
	result = ValidateColimaBedrockSetup(&Settings{env: map[string]string{"AWS_PROFILE": "work"}}, ConfigEnv{Names: []string{"AWS_PROFILE"}})
	if !result.HasErrors() {
		t.Error("a settings-env profile must be tested and refused when broken, even with an env_commands name")
	}
}

// Bedrock on with no sign-in and no ~/.aws in the VM must be refused.
func TestValidateColimaBedrockSetup_MissingAWSHomeIsRefused(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeAWSCli(t, 0)

	result := ValidateColimaBedrockSetup(&Settings{}, ConfigEnv{})
	if !result.HasErrors() {
		t.Fatal("want an error when ~/.aws is missing")
	}
	want := "~/.aws directory not found at " + filepath.Join(home, ".aws")
	if !contains(result.FormatError(), want) {
		t.Errorf("want %q in:\n%s", want, result.FormatError())
	}
}

// A present ~/.aws whose credentials fail STS is refused.
func TestValidateColimaBedrockSetup_FailedCredentials(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	fakeAWSCli(t, 1)

	result := ValidateColimaBedrockSetup(&Settings{}, ConfigEnv{})
	if !result.HasErrors() {
		t.Fatal("want an error when the credentials fail")
	}
	if !contains(result.FormatError(), "AWS credentials not working") {
		t.Errorf("want the credentials error in:\n%s", result.FormatError())
	}
}

// With .aws in both the VM home and the mounted macOS home, the warning must
// recommend the VM path: that is the one the checks accept, and pointing at
// the Mac path sends the user to a location the checks do not read.
func TestValidateColimaBedrockSetup_DualLocationRecommendsVMPath(t *testing.T) {
	limaRoot := filepath.Join(t.TempDir(), "home", "lima")
	macRoot := filepath.Join(t.TempDir(), "Users")
	withHomeRoots(t, limaRoot, macRoot)

	home := filepath.Join(limaRoot, "u1")
	vmAWS := filepath.Join(home, ".aws")
	macAWS := filepath.Join(macRoot, "bob", ".aws")
	for _, dir := range []string{vmAWS, macAWS} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	fakeAWSCli(t, 0)

	result := ValidateColimaBedrockSetup(&Settings{}, ConfigEnv{})

	var warning string
	for _, issue := range result.Issues {
		switch issue.Severity {
		case "error":
			t.Errorf("the VM path the warning recommends must pass the checks, got error: %s", issue.Message)
		case "warning":
			warning = issue.Message
		}
	}
	if warning == "" {
		t.Fatal("want a dual-location warning")
	}
	if !contains(warning, "Use VM path: "+vmAWS) {
		t.Errorf("warning must recommend the VM path %s:\n%s", vmAWS, warning)
	}
	if contains(warning, "Use macOS path") {
		t.Errorf("warning must not recommend the macOS path:\n%s", warning)
	}
}

func TestValidationResult_HasErrors(t *testing.T) {
	tests := []struct {
		name   string
		result *ValidationResult
		expect bool
	}{
		{
			name: "Has errors",
			result: &ValidationResult{
				Issues: []ValidationIssue{
					{Severity: "error", Message: "test"},
				},
			},
			expect: true,
		},
		{
			name: "Only warnings",
			result: &ValidationResult{
				Issues: []ValidationIssue{
					{Severity: "warning", Message: "test"},
				},
			},
			expect: false,
		},
		{
			name: "No issues",
			result: &ValidationResult{
				Issues: []ValidationIssue{},
			},
			expect: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.result.HasErrors(); got != tt.expect {
				t.Errorf("Expected HasErrors()=%v, got %v", tt.expect, got)
			}
		})
	}
}

func TestValidationResult_FormatError(t *testing.T) {
	result := &ValidationResult{
		Issues: []ValidationIssue{
			{
				Severity: "error",
				Message:  "Test error",
				Fix:      "Fix it",
			},
			{
				Severity: "warning",
				Message:  "Test warning",
				Fix:      "",
			},
		},
	}

	formatted := result.FormatError()

	// Check that output contains expected elements
	expectedElements := []string{
		"AWS Bedrock configuration detected",
		"❌",
		"⚠️",
		"Test error",
		"Fix: Fix it",
		"Test warning",
	}

	for _, elem := range expectedElements {
		if !contains(formatted, elem) {
			t.Errorf("Expected formatted output to contain %q, got:\n%s", elem, formatted)
		}
	}
}

func TestCheckMountConfiguration(t *testing.T) {
	tests := []struct {
		name        string
		mounts      []string
		expectIssue bool
	}{
		{
			name:        ".aws mounted",
			mounts:      []string{"/home/user/.aws", "/workspace"},
			expectIssue: false,
		},
		{
			name:        ".aws not mounted",
			mounts:      []string{"/workspace"},
			expectIssue: true,
		},
		{
			name:        "No mounts",
			mounts:      []string{},
			expectIssue: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issue := CheckMountConfiguration(tt.mounts)
			hasIssue := issue != nil

			if hasIssue != tt.expectIssue {
				t.Errorf("Expected issue=%v, got %v (issue: %v)", tt.expectIssue, hasIssue, issue)
			}

			if hasIssue && issue.Severity != "error" {
				t.Errorf("Expected error severity, got %s", issue.Severity)
			}
		})
	}
}

// Helper function
func contains(s, substr string) bool {
	return len(s) > 0 && len(substr) > 0 && (s == substr || len(s) > len(substr) && findSubstring(s, substr))
}

func findSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
