package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// incusCallsOf returns the logged incus execs and file pushes, without the
// leading --project flags.
func incusCallsOf(t *testing.T, logPath string) []string {
	t.Helper()
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("incus never ran: %v", err)
	}
	var calls []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		for _, op := range []string{"exec ", "file push "} {
			if i := strings.Index(line, op); i >= 0 {
				calls = append(calls, line[i:])
			}
		}
	}
	return calls
}

// TestSetupCLIConfig_Claude_IncusCalls: claude seeded from a host with
// settings.json, CLAUDE.md and ~/.claude.json costs one exec (config dir and
// its ownership) and one push per file, each pushed with the code user as
// owner. The merged settings.json and .claude.json are pushed only as merged.
func TestSetupCLIConfig_Claude_IncusCalls(t *testing.T) {
	host := t.TempDir()
	hostDir := filepath.Join(host, ".claude")
	if err := os.Mkdir(hostDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{
		filepath.Join(hostDir, "settings.json"): `{"theme": "dark"}`,
		filepath.Join(hostDir, "CLAUDE.md"):     "# notes\n",
		filepath.Join(host, ".claude.json"):     `{"numStartups": 3}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const name = "coi-test-cli-config-1"
	logPath := fakeLimitsIncus(t, name, "")

	copied, err := setupCLIConfig(container.NewManager(name), hostDir, "/home/code", toolWithConfigDirFiles(t, "claude"), func(string) {})
	if err != nil {
		t.Fatalf("setupCLIConfig: %v", err)
	}
	if len(copied) != 3 {
		t.Errorf("copied = %+v, want settings.json, CLAUDE.md and .claude.json", copied)
	}

	calls := incusCallsOf(t, logPath)
	if len(calls) != 4 {
		t.Fatalf("incus calls = %d, want 4:\n%s", len(calls), strings.Join(calls, "\n"))
	}
	chown := fmt.Sprintf("chown -R %[1]d:%[1]d '/home/code/.claude'", container.CodeUID)
	if !strings.HasPrefix(calls[0], "exec "+name+" ") || !strings.Contains(calls[0], chown) {
		t.Errorf("first call = %q, want the config dir exec with its chown -R", calls[0])
	}
	owner := fmt.Sprintf("--uid %[1]d --gid %[1]d ", container.CodeUID)
	pushed := map[string]bool{}
	for _, c := range calls[1:] {
		if !strings.HasPrefix(c, "file push "+owner) {
			t.Errorf("call %q is not a push owned by the code user", c)
		}
		pushed[c[strings.LastIndex(c, " ")+1:]] = true
	}
	for _, dest := range []string{"/home/code/.claude/settings.json", "/home/code/.claude/CLAUDE.md", "/home/code/.claude.json"} {
		if !pushed[name+dest] {
			t.Errorf("%s not pushed once; calls:\n%s", dest, strings.Join(calls, "\n"))
		}
	}
}
