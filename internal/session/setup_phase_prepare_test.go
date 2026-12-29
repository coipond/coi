package session

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeBedrockSettings puts a settings.json with the given content into a temp
// CLI config dir and returns the dir.
func writeBedrockSettings(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// emptyPATH removes every executable from PATH, so the AWS CLI check finds no
// aws and a Bedrock session without a token sign-in is refused.
func emptyPATH(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
}

// newBedrockPhaseState builds the setup state phaseValidateBedrock reads.
func newBedrockPhaseState(cliConfigPath string, mounts *MountConfig) (*setupState, *[]string) {
	var logged []string
	st := &setupState{opts: SetupOptions{
		Logger:        func(msg string) { logged = append(logged, msg) },
		CLIConfigPath: cliConfigPath,
		MountConfig:   mounts,
	}}
	return st, &logged
}

// USER=lima makes vmhost.Detect report the Colima/Lima host the phase gates on.
func limaVMHost(t *testing.T) {
	t.Helper()
	t.Setenv("USER", "lima")
}

// The phase refuses a Bedrock-on session without a sign-in when the settings
// file turns Bedrock on through either the documented env switch or the
// legacy anthropic.apiProvider.
func TestPhaseValidateBedrock_Triggers(t *testing.T) {
	limaVMHost(t)

	tests := []struct {
		name     string
		settings string
		wantErr  bool
	}{
		{
			name:     "env switch on",
			settings: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}`,
			wantErr:  true,
		},
		{
			name:     "legacy apiProvider",
			settings: `{"anthropic": {"apiProvider": "bedrock"}}`,
			wantErr:  true,
		},
		{
			name:     "both switches",
			settings: `{"anthropic": {"apiProvider": "bedrock"}, "env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}`,
			wantErr:  true,
		},
		{
			name:     "neither switch",
			settings: `{"env": {"AWS_PROFILE": "p"}}`,
			wantErr:  false,
		},
		{
			name:     "env switch off",
			settings: `{"env": {"CLAUDE_CODE_USE_BEDROCK": "0"}}`,
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emptyPATH(t)
			st, logged := newBedrockPhaseState(writeBedrockSettings(t, tt.settings), nil)
			_, err := st.phaseValidateBedrock(context.Background())
			if tt.wantErr {
				if err == nil {
					t.Fatal("want the start refused")
				}
				if !loggedHas(*logged, "Detected AWS Bedrock configuration, validating setup...") {
					t.Errorf("want the detection log line, logged: %v", *logged)
				}
			} else if err != nil {
				t.Fatalf("want no error, got: %v", err)
			}
		})
	}
}

// A Bedrock API key in the settings env signs in without ~/.aws: the session
// must start even with no AWS CLI and no .aws mount.
func TestPhaseValidateBedrock_BearerTokenStartsWithoutAWSHome(t *testing.T) {
	limaVMHost(t)
	emptyPATH(t)

	settings := `{"env": {"CLAUDE_CODE_USE_BEDROCK": "1", "AWS_BEARER_TOKEN_BEDROCK": "tok"}}`
	mounts := &MountConfig{Mounts: []MountEntry{{HostPath: "/workspace"}}}
	st, _ := newBedrockPhaseState(writeBedrockSettings(t, settings), mounts)
	if _, err := st.phaseValidateBedrock(context.Background()); err != nil {
		t.Fatalf("a token sign-in must start without ~/.aws, got: %v", err)
	}
}

// A token delivered by coi's own config layers (forward_env, environment,
// env_commands) signs in without ~/.aws too: the phase sees the values and
// the names. coi shell always carries a MountConfig, so the mount gate must
// be the one the launcher env skips.
func TestPhaseValidateBedrock_LauncherEnvTokenStarts(t *testing.T) {
	limaVMHost(t)
	emptyPATH(t)

	settings := `{"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}`
	noAWSMounts := &MountConfig{Mounts: []MountEntry{{HostPath: "/workspace"}}}

	st, _ := newBedrockPhaseState(writeBedrockSettings(t, settings), noAWSMounts)
	st.opts.ConfigEnvNames = []string{"AWS_BEARER_TOKEN_BEDROCK"}
	if _, err := st.phaseValidateBedrock(context.Background()); err != nil {
		t.Fatalf("a token name from env_commands must start, got: %v", err)
	}

	st, _ = newBedrockPhaseState(writeBedrockSettings(t, settings), noAWSMounts)
	st.opts.ConfigEnv = map[string]string{"AWS_BEARER_TOKEN_BEDROCK": "tok"}
	if _, err := st.phaseValidateBedrock(context.Background()); err != nil {
		t.Fatalf("a token value from the config layers must start, got: %v", err)
	}
}

// A gateway flag delivered by coi's config is read by value: "0" is off, so
// the no-sign-in setup is still refused.
func TestPhaseValidateBedrock_GatewayFlagOffByValue(t *testing.T) {
	limaVMHost(t)
	emptyPATH(t)

	st, _ := newBedrockPhaseState(writeBedrockSettings(t, `{"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}`), &MountConfig{Mounts: []MountEntry{{HostPath: "/workspace"}}})
	st.opts.ConfigEnv = map[string]string{"CLAUDE_CODE_SKIP_BEDROCK_AUTH": "0"}
	if _, err := st.phaseValidateBedrock(context.Background()); err == nil {
		t.Fatal("a gateway flag set to 0 must not skip the check")
	}
}

// signedInVM puts a working aws stub on PATH and a ~/.aws in the VM home.
func signedInVM(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "aws"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return home
}

// With a signed-in ~/.aws in the VM, the session still needs it delivered to
// the container: a mount or a [[credentials]] entry under .aws starts it,
// neither refuses.
func TestPhaseValidateBedrock_AWSHomeDelivery(t *testing.T) {
	limaVMHost(t)
	home := signedInVM(t)
	settings := `{"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}`
	awsHome := filepath.Join(home, ".aws")

	st, _ := newBedrockPhaseState(writeBedrockSettings(t, settings), &MountConfig{Mounts: []MountEntry{{HostPath: "/workspace"}}})
	_, err := st.phaseValidateBedrock(context.Background())
	if err == nil {
		t.Fatal("want the start refused when nothing delivers .aws")
	}
	if !strings.Contains(err.Error(), "~/.aws not mounted to container") {
		t.Errorf("want the mount error, got: %v", err)
	}

	st, _ = newBedrockPhaseState(writeBedrockSettings(t, settings), &MountConfig{Mounts: []MountEntry{{HostPath: "/workspace"}, {HostPath: awsHome}}})
	if _, err := st.phaseValidateBedrock(context.Background()); err != nil {
		t.Fatalf("a .aws mount must start the session, got: %v", err)
	}

	st, _ = newBedrockPhaseState(writeBedrockSettings(t, settings), &MountConfig{Mounts: []MountEntry{{HostPath: "/workspace"}}})
	st.opts.CredentialConfig = &CredentialConfig{Entries: []CredentialEntry{{HostPath: filepath.Join(awsHome, "credentials")}}}
	if _, err := st.phaseValidateBedrock(context.Background()); err != nil {
		t.Fatalf("a [[credentials]] entry under .aws must start the session, got: %v", err)
	}
}

// An unreadable settings.json only warns: the session still starts.
func TestPhaseValidateBedrock_InvalidSettingsWarns(t *testing.T) {
	limaVMHost(t)
	st, logged := newBedrockPhaseState(writeBedrockSettings(t, `{invalid`), nil)
	if _, err := st.phaseValidateBedrock(context.Background()); err != nil {
		t.Fatalf("want no error, got: %v", err)
	}
	if !loggedHas(*logged, "Warning: Failed to check Bedrock configuration") {
		t.Errorf("want the warning line, logged: %v", *logged)
	}
}

// loggedHas reports whether any logged line contains want.
func loggedHas(lines []string, want string) bool {
	for _, line := range lines {
		if strings.Contains(line, want) {
			return true
		}
	}
	return false
}
