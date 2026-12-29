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
		name        string
		env         map[string]string
		launcherEnv []string
		credExport  bool
		expect      bool
	}{
		{"no sign-in vars", map[string]string{}, nil, false, true},
		{"SSO profile", map[string]string{"AWS_PROFILE": "p"}, nil, false, true},
		{"empty bearer token", map[string]string{"AWS_BEARER_TOKEN_BEDROCK": ""}, nil, false, true},
		{"bearer token", map[string]string{"AWS_BEARER_TOKEN_BEDROCK": "tok"}, nil, false, false},
		{"access key pair", map[string]string{"AWS_ACCESS_KEY_ID": "id", "AWS_SECRET_ACCESS_KEY": "secret"}, nil, false, false},
		{"access key id only", map[string]string{"AWS_ACCESS_KEY_ID": "id"}, nil, false, true},
		{"secret only", map[string]string{"AWS_SECRET_ACCESS_KEY": "secret"}, nil, false, true},
		{"bearer token from launcher env", map[string]string{}, []string{"AWS_BEARER_TOKEN_BEDROCK"}, false, false},
		{"access key pair from launcher env", map[string]string{}, []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}, false, false},
		{"access key half settings half launcher", map[string]string{"AWS_ACCESS_KEY_ID": "id"}, []string{"AWS_SECRET_ACCESS_KEY"}, false, false},
		{"access key id from launcher only", map[string]string{}, []string{"AWS_ACCESS_KEY_ID"}, false, true},
		{"gateway sign-in in settings env", map[string]string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH": "1"}, nil, false, false},
		{"gateway sign-in off", map[string]string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH": "0"}, nil, false, true},
		{"gateway sign-in from launcher env", map[string]string{}, []string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH"}, false, false},
		{"credential export command", map[string]string{}, nil, true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Settings{env: tt.env, credentialExport: tt.credExport}
			if got := s.NeedsAWSHome(tt.launcherEnv); got != tt.expect {
				t.Errorf("NeedsAWSHome() = %v, want %v", got, tt.expect)
			}
		})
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
// sign-in may also arrive through the launcher's own config layers, by name.
func TestValidateColimaBedrockSetup_TokenSignInNeedsNoAWSHome(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeAWSCli(t, 1)

	cases := []struct {
		env         map[string]string
		launcherEnv []string
	}{
		{map[string]string{"AWS_BEARER_TOKEN_BEDROCK": "tok"}, nil},
		{map[string]string{"AWS_ACCESS_KEY_ID": "id", "AWS_SECRET_ACCESS_KEY": "secret"}, nil},
		{map[string]string{}, []string{"AWS_BEARER_TOKEN_BEDROCK"}},
		{map[string]string{}, []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}},
	}
	for _, tc := range cases {
		result := ValidateColimaBedrockSetup(&Settings{env: tc.env}, tc.launcherEnv)
		if len(result.Issues) != 0 {
			t.Errorf("env %v launcher %v: want no issues, got %+v", tc.env, tc.launcherEnv, result.Issues)
		}
	}
}

// A named profile in the settings env is the sign-in /setup-bedrock saves:
// the STS check must run with that env applied, or it tests the wrong profile.
func TestValidateColimaBedrockSetup_STSUsesSettingsEnv(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	// The stub succeeds only for the work profile.
	dir := t.TempDir()
	script := filepath.Join(dir, "aws")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n[ \"$AWS_PROFILE\" = work ] && exit 0\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("AWS_PROFILE", "")

	result := ValidateColimaBedrockSetup(&Settings{env: map[string]string{"AWS_PROFILE": "work"}}, nil)
	if result.HasErrors() {
		t.Errorf("the work profile sign-in must pass, got: %s", result.FormatError())
	}

	// Without the settings env the same stub fails: proof the env is applied.
	result = ValidateColimaBedrockSetup(&Settings{}, nil)
	if !result.HasErrors() {
		t.Error("want the unsigned default profile refused")
	}
}

// Bedrock on with no sign-in and no ~/.aws in the VM must be refused.
func TestValidateColimaBedrockSetup_MissingAWSHomeIsRefused(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeAWSCli(t, 0)

	result := ValidateColimaBedrockSetup(&Settings{}, nil)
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

	result := ValidateColimaBedrockSetup(&Settings{}, nil)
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

	result := ValidateColimaBedrockSetup(&Settings{}, nil)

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
