// Package bedrock detects AWS Bedrock configuration in Claude settings and
// validates that a Colima environment is set up correctly to use it.
package bedrock

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// ValidationIssue represents a problem found during validation
type ValidationIssue struct {
	Severity string // "error" or "warning"
	Message  string
	Fix      string
}

// ValidationResult contains all issues found
type ValidationResult struct {
	Issues []ValidationIssue
}

// HasErrors returns true if there are any error-level issues
func (vr *ValidationResult) HasErrors() bool {
	for _, issue := range vr.Issues {
		if issue.Severity == "error" {
			return true
		}
	}
	return false
}

// FormatError returns a formatted error message with all issues
func (vr *ValidationResult) FormatError() string {
	if len(vr.Issues) == 0 {
		return ""
	}

	var sb strings.Builder
	sb.WriteString("AWS Bedrock configuration detected but setup incomplete\n\n")
	sb.WriteString("You're running in Colima with Bedrock configured in settings.json.\n")
	sb.WriteString("Detected issues:\n\n")

	for _, issue := range vr.Issues {
		if issue.Severity == "error" {
			sb.WriteString("❌ ")
		} else {
			sb.WriteString("⚠️  ")
		}
		sb.WriteString(issue.Message)
		sb.WriteString("\n")
		if issue.Fix != "" {
			sb.WriteString("   Fix: ")
			sb.WriteString(issue.Fix)
			sb.WriteString("\n")
		}
		sb.WriteString("\n")
	}

	sb.WriteString("After fixing these issues, try again.\n")
	return sb.String()
}

// Settings holds the parts of a Claude Code settings file that decide whether
// the tool runs on Amazon Bedrock and how it signs in to AWS.
type Settings struct {
	// env is the file's env block: the variables Claude Code applies to every
	// session, including those that turn Bedrock on and carry its sign-in.
	// Boolean and number values are kept as their text; other types are dropped.
	env map[string]string

	// credentialExport is set when the file defines awsCredentialExport, a
	// command that prints credentials at session start, so no ~/.aws is read.
	credentialExport bool

	// bedrockOn is set by either Bedrock switch in the file: the legacy
	// anthropic.apiProvider or the documented CLAUDE_CODE_USE_BEDROCK.
	bedrockOn bool
}

// LoadSettings parses the Bedrock-relevant parts of the Claude Code settings
// file at settingsPath. A missing file is not an error: it turns no Bedrock on.
func LoadSettings(settingsPath string) (*Settings, error) {
	s := &Settings{}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}

	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, err
	}

	if anthropic, ok := settings["anthropic"].(map[string]interface{}); ok {
		if provider, ok := anthropic["apiProvider"].(string); ok && provider == "bedrock" {
			s.bedrockOn = true
		}
	}

	if exp, ok := settings["awsCredentialExport"].(string); ok && exp != "" {
		s.credentialExport = true
	}

	if env, ok := settings["env"].(map[string]interface{}); ok {
		s.env = make(map[string]string, len(env))
		for k, v := range env {
			switch tv := v.(type) {
			case string:
				s.env[k] = tv
			case bool:
				s.env[k] = strconv.FormatBool(tv)
			case float64:
				s.env[k] = strconv.FormatFloat(tv, 'f', -1, 64)
			}
		}
	}

	if envFlagOn(s.env["CLAUDE_CODE_USE_BEDROCK"]) {
		s.bedrockOn = true
	}

	return s, nil
}

// UsesBedrock reports whether the settings file turns Bedrock on: the legacy
// anthropic.apiProvider = "bedrock", or CLAUDE_CODE_USE_BEDROCK set to a
// truthy value in the env block, the switch Claude Code documents.
func (s *Settings) UsesBedrock() bool {
	return s.bedrockOn
}

// ConfigEnv describes the variables coi's own config layers deliver to the
// container, as far as the Bedrock check may look without running anything.
// Values are the known ones: [defaults.environment] entries and forward_env
// names set on the host, with the values the container will get. Names lists
// env_commands names: their values exist only after a shell command runs at
// start, and the check never runs one, so a name alone marks "a value will
// arrive".
type ConfigEnv struct {
	Values map[string]string
	Names  []string
}

// NeedsAWSHome reports whether the sign-in the file configures reads ~/.aws.
// A Bedrock API key, an access key pair, a gateway that signs requests
// (CLAUDE_CODE_SKIP_BEDROCK_AUTH) or an awsCredentialExport command
// authenticate without it, so the AWS CLI, sign-in and mount checks do not
// apply. A variable counts from the file's env block, from cfg.Values with a
// non-empty value, or from cfg.Names: an env_commands name alone counts as a
// sign-in, because its value is written only at start.
func (s *Settings) NeedsAWSHome(cfg ConfigEnv) bool {
	if s.credentialExport {
		return false
	}
	has := func(name string) bool {
		return s.env[name] != "" || cfg.Values[name] != "" || slices.Contains(cfg.Names, name)
	}
	if has("AWS_BEARER_TOKEN_BEDROCK") {
		return false
	}
	if has("AWS_ACCESS_KEY_ID") && has("AWS_SECRET_ACCESS_KEY") {
		return false
	}
	// The gateway flag is read by value where a value is known, in the order
	// the container ends up applying it: the settings env last, as Claude
	// Code applies it there, then env_commands over the config values, as
	// applyConfigEnv layers them. An env_commands name wins even though its
	// value is unknown: it counts as on.
	if flag, ok := s.env["CLAUDE_CODE_SKIP_BEDROCK_AUTH"]; ok {
		return !envFlagOn(flag)
	}
	if slices.Contains(cfg.Names, "CLAUDE_CODE_SKIP_BEDROCK_AUTH") {
		return false
	}
	if flag, ok := cfg.Values["CLAUDE_CODE_SKIP_BEDROCK_AUTH"]; ok {
		return !envFlagOn(flag)
	}
	return true
}

// envFlagOn reports whether a value turns a Claude Code flag on: 1, true, yes
// or on, trimmed and case-insensitive; anything else leaves the flag off.
func envFlagOn(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Home roots the dual-location check compares. Tests point them at temp dirs:
// /home/lima and /Users cannot be created in a test environment.
var (
	limaHomeRoot = "/home/lima"
	macUsersRoot = "/Users"
)

// ValidateColimaBedrockSetup validates AWS Bedrock setup in Colima environment
// for the sign-in the settings configure. cfg describes what coi's own config
// layers deliver to the container; see ConfigEnv.
func ValidateColimaBedrockSetup(settings *Settings, cfg ConfigEnv) *ValidationResult {
	result := &ValidationResult{
		Issues: []ValidationIssue{},
	}

	// A Bedrock API key, an access key pair, a gateway sign-in or an
	// awsCredentialExport command authenticates without ~/.aws, so none of
	// the sign-in checks below apply.
	if !settings.NeedsAWSHome(cfg) {
		return result
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		result.Issues = append(result.Issues, ValidationIssue{
			Severity: "error",
			Message:  "Failed to determine home directory",
			Fix:      "",
		})
		return result
	}

	// Check 1: AWS CLI installed
	if !isAWSCLIInstalled() {
		result.Issues = append(result.Issues, ValidationIssue{
			Severity: "error",
			Message:  "AWS CLI not found",
			Fix:      "Install AWS CLI: https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html",
		})
		return result // Can't continue without AWS CLI
	}

	// Check 2: Detect dual .aws paths
	limaPath := filepath.Join(homeDir, ".aws")
	macPath := macUsersRoot

	// Check if we're in Lima (homeDir would be /home/lima)
	isLima := strings.HasPrefix(homeDir, limaHomeRoot)

	if isLima {
		// Try to detect macOS username by looking at /Users
		entries, err := os.ReadDir(macPath)
		macHomeFound := false
		var macAWSPath string

		if err == nil {
			for _, entry := range entries {
				if entry.IsDir() && entry.Name() != "Shared" {
					testPath := filepath.Join(macPath, entry.Name(), ".aws")
					if _, err := os.Stat(testPath); err == nil {
						macHomeFound = true
						macAWSPath = testPath
						break
					}
				}
			}
		}

		// Check if both paths exist
		limaExists := false
		if _, err := os.Stat(limaPath); err == nil {
			limaExists = true
		}

		if limaExists && macHomeFound {
			result.Issues = append(result.Issues, ValidationIssue{
				Severity: "warning",
				Message:  fmt.Sprintf("Found .aws directories in TWO locations:\n   • %s (Lima VM home)\n   • %s (macOS home)\n   \n   These can get out of sync! Recommendation:\n   - Use VM path: %s\n   - Run \"aws sso login\" inside the VM (not on macOS)\n   - Ensure it's mounted to container", limaPath, macAWSPath, limaPath),
				Fix:      "",
			})
		}
	}

	// Check 3: Check .aws directory exists somewhere
	awsPath := limaPath
	if _, err := os.Stat(awsPath); err != nil {
		result.Issues = append(result.Issues, ValidationIssue{
			Severity: "error",
			Message:  fmt.Sprintf("~/.aws directory not found at %s", awsPath),
			Fix:      "Run: aws configure sso",
		})
		return result
	}

	// Check 4: Check SSO cache file permissions
	ssoCache := filepath.Join(awsPath, "sso", "cache")
	if entries, err := os.ReadDir(ssoCache); err == nil {
		hasRestrictivePerms := false
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
				filePath := filepath.Join(ssoCache, entry.Name())
				if info, err := os.Stat(filePath); err == nil {
					mode := info.Mode().Perm()
					// Check if permissions are too restrictive (only owner can read)
					if mode&0o044 == 0 { // No group or other read permissions
						hasRestrictivePerms = true
						break
					}
				}
			}
		}

		if hasRestrictivePerms {
			result.Issues = append(result.Issues, ValidationIssue{
				Severity: "error",
				Message:  "AWS SSO cache files have restrictive permissions",
				Fix:      fmt.Sprintf("chmod 644 %s/*.json", ssoCache),
			})
		}
	}

	// Check 5: Validate AWS credentials work. Only the profile travels to
	// the call; a profile minted by an env_commands is unknown here, so the
	// call cannot judge the sign-in and is skipped rather than refusing it.
	if profile, test := settings.stsProfile(cfg); test && !testAWSCredentials(profile) {
		result.Issues = append(result.Issues, ValidationIssue{
			Severity: "error",
			Message:  "AWS credentials not working",
			Fix:      "Run: aws sso login",
		})
	}

	return result
}

// isAWSCLIInstalled checks if AWS CLI is available
func isAWSCLIInstalled() bool {
	_, err := exec.LookPath("aws")
	return err == nil
}

// stsProfile resolves the profile the sts check can test in the VM. The
// settings env wins, as Claude Code applies it last; an env_commands name
// wins over the config values, as applyConfigEnv layers them, but its value
// is minted only at start, so no profile is known and test is false; else a
// profile in the config values, else the default profile.
func (s *Settings) stsProfile(cfg ConfigEnv) (profile string, test bool) {
	if p, ok := s.env["AWS_PROFILE"]; ok {
		return p, true
	}
	if slices.Contains(cfg.Names, "AWS_PROFILE") {
		return "", false
	}
	return cfg.Values["AWS_PROFILE"], true
}

// testAWSCredentials tests if AWS credentials are valid, for the profile the
// sign-in names (empty: the default profile). The call runs in the VM with
// the process environment plus that profile: the other config values belong
// to the container and may name paths that do not exist here, such as
// AWS_SHARED_CREDENTIALS_FILE, so they must not reach the call.
func testAWSCredentials(profile string) bool {
	cmd := exec.Command("aws", "sts", "get-caller-identity")
	cmd.Env = os.Environ()
	if profile != "" {
		cmd.Env = append(cmd.Env, "AWS_PROFILE="+profile)
	}
	err := cmd.Run()
	return err == nil
}

// CheckMountConfiguration checks if .aws is properly mounted
func CheckMountConfiguration(mounts []string) *ValidationIssue {
	// Check if any mount includes .aws
	for _, mount := range mounts {
		if strings.Contains(mount, ".aws") {
			return nil // Found .aws mount
		}
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return &ValidationIssue{
			Severity: "error",
			Message:  "Failed to determine home directory for mount check",
			Fix:      "",
		}
	}

	return &ValidationIssue{
		Severity: "error",
		Message:  "~/.aws not mounted to container",
		Fix:      fmt.Sprintf("Add to your ~/.coi/config.toml:\n\n   [[mounts.default]]\n   host = \"%s/.aws\"\n   container = \"/home/code/.aws\"", homeDir),
	}
}
