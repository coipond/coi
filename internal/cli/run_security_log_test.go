package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

// coi run counts the protected paths on stderr instead of listing them.
func TestApplySecurityMounts_LogsProtectedPathCounts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	for _, d := range []string{".vscode", ".husky"} {
		if err := os.Mkdir(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	common := t.TempDir()
	if err := os.Mkdir(filepath.Join(common, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := config.GetDefaultConfig()
	off := false
	cfg.Security.HostImmutable = &off
	cfg.Security.ProtectedPaths = []string{".vscode", ".husky"}

	var err error
	stderr := captureOutput(t, &os.Stderr, func() {
		err = (&App{cfg: cfg}).applySecurityMounts(&mountRecorder{}, ws, "/workspace", "c1", false, &session.GitWorktreeLayout{CommonDir: common}, session.NestedGitScan{})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, "Protected paths (mounted read-only): 2\n") {
		t.Errorf("no protected path count in %q", stderr)
	}
	if !regexp.MustCompile(`(?m)^Protected git common-dir paths \(read-only\): \d+$`).MatchString(stderr) {
		t.Errorf("no common-dir path count in %q", stderr)
	}
	if strings.Contains(stderr, ".vscode") || strings.Contains(stderr, common) {
		t.Errorf("stderr lists a path: %q", stderr)
	}
}
