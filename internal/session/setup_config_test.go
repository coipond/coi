package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// fakePushIncus is fakeLimitsIncus that also keeps a copy of each pushed
// file (pushedContent reads it): a merged file is pushed from a temp file
// removed right after.
func fakePushIncus(t *testing.T, name string) (logPath string) {
	t.Helper()
	return fakeLimitsIncusCases(t, name, "", "", `  *"file push "*) for a; do src=$dst; dst=$a; done; mkdir -p "$d/pushed/$(dirname "${dst#*/}")" && cp "$src" "$d/pushed/${dst#*/}" ;;
`)
}

// pushedContent returns what fakePushIncus received for containerPath.
func pushedContent(t *testing.T, logPath, containerPath string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(logPath), "pushed", containerPath))
	if err != nil {
		t.Fatalf("%s not pushed: %v", containerPath, err)
	}
	return string(b)
}

// incusCallsOf returns the logged incus execs and file pushes, without the
// leading --project flags. A multi-line argument (a guest script) spans log
// lines: each call starts with --project.
func incusCallsOf(t *testing.T, logPath string) []string {
	t.Helper()
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("incus never ran: %v", err)
	}
	var logged []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(line, "--project ") || len(logged) == 0 {
			logged = append(logged, line)
		} else {
			logged[len(logged)-1] += "\n" + line
		}
	}
	var calls []string
	for _, call := range logged {
		for _, op := range []string{"exec ", "file push "} {
			if i := strings.Index(call, op); i >= 0 {
				calls = append(calls, call[i:])
				break
			}
		}
	}
	return calls
}

// writeClaudeHostFiles writes settings.json and CLAUDE.md into a host
// ~/.claude and ~/.claude.json beside it, all mode 0644, and returns the
// ~/.claude path.
func writeClaudeHostFiles(t *testing.T) string {
	t.Helper()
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
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return hostDir
}

// assertClaudePushes checks that calls hold exactly one push of each claude
// file, owned by owner: CLAUDE.md with the host mode, settings.json and
// .claude.json with mode 0600 and merged with the sandbox settings.
func assertClaudePushes(t *testing.T, logPath, name, home string, owner int, calls []string) {
	t.Helper()
	modes := map[string]string{
		home + "/.claude/CLAUDE.md":     "0644",
		home + "/.claude/settings.json": "0600",
		home + "/.claude.json":          "0600",
	}
	pushes := 0
	for _, c := range calls {
		if !strings.HasPrefix(c, "file push ") {
			continue
		}
		pushes++
		dest := strings.TrimPrefix(c[strings.LastIndex(c, " ")+1:], name)
		mode, ok := modes[dest]
		if !ok {
			t.Errorf("unexpected push %q", c)
			continue
		}
		delete(modes, dest)
		if want := fmt.Sprintf("file push --uid %[1]d --gid %[1]d --mode %[2]s ", owner, mode); !strings.HasPrefix(c, want) {
			t.Errorf("push %q, want it to start with %q", c, want)
		}
	}
	if len(modes) != 0 || pushes != 3 {
		t.Errorf("want one push per file, missing %v; calls:\n%s", modes, strings.Join(calls, "\n"))
	}
	for path, hostKey := range map[string]string{
		home + "/.claude/settings.json": `"theme"`,
		home + "/.claude.json":          `"numStartups"`,
	} {
		got := pushedContent(t, logPath, path)
		if !strings.Contains(got, hostKey) || !strings.Contains(got, "\n") {
			t.Errorf("%s = %q, want the host file merged with the sandbox settings", path, got)
		}
	}
}

// TestSetupCLIConfig_Claude_IncusCalls: claude seeded from a host with
// settings.json, CLAUDE.md and ~/.claude.json costs one exec (config dir and
// ownership of what exists) and one push per file, each pushed with the code
// user as owner. The merged settings.json and .claude.json are pushed only as
// merged.
func TestSetupCLIConfig_Claude_IncusCalls(t *testing.T) {
	hostDir := writeClaudeHostFiles(t)
	const name = "coi-test-cli-config-1"
	logPath := fakePushIncus(t, name)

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
	for _, want := range []string{
		healFragment("/home/code/.claude", ""),
		healFragment("/home/code/.claude.json", ""),
	} {
		if !strings.HasPrefix(calls[0], "exec "+name+" ") || !strings.Contains(calls[0], want) {
			t.Errorf("first call = %q, want the config dir exec with %q", calls[0], want)
		}
	}
	assertClaudePushes(t, logPath, name, "/home/code", container.CodeUID, calls[1:])
}

// TestSetupCLIConfig_Claude_RootHome: with a /root home the pushes give the
// files to root, not to the host file's uid, and no chown runs.
func TestSetupCLIConfig_Claude_RootHome(t *testing.T) {
	hostDir := writeClaudeHostFiles(t)
	const name = "coi-test-cli-config-root"
	logPath := fakePushIncus(t, name)

	if _, err := setupCLIConfig(container.NewManager(name), hostDir, "/root", toolWithConfigDirFiles(t, "claude"), func(string) {}); err != nil {
		t.Fatalf("setupCLIConfig: %v", err)
	}
	calls := incusCallsOf(t, logPath)
	if len(calls) != 4 || strings.Contains(calls[0], "chown -h") {
		t.Fatalf("want one exec without chown, then 3 pushes:\n%s", strings.Join(calls, "\n"))
	}
	assertClaudePushes(t, logPath, name, "/root", 0, calls[1:])
}

// TestInjectCredentials_Claude_IncusCalls: on resume claude's host files cost
// one push each (settings.json and .claude.json only as merged, never the host
// copy first), then one exec that fixes the owner of the config dir and of an
// existing ~/.claude.json, which a push onto an existing file does not change.
func TestInjectCredentials_Claude_IncusCalls(t *testing.T) {
	hostDir := writeClaudeHostFiles(t)
	const name = "coi-test-inject-1"
	logPath := fakePushIncus(t, name)

	copied, err := injectCredentials(container.NewManager(name), hostDir, "/home/code", toolWithConfigDirFiles(t, "claude"), func(string) {})
	if err != nil {
		t.Fatalf("injectCredentials: %v", err)
	}
	if len(copied) != 3 {
		t.Errorf("copied = %+v, want settings.json, CLAUDE.md and .claude.json", copied)
	}

	calls := incusCallsOf(t, logPath)
	if len(calls) != 4 {
		t.Fatalf("incus calls = %d, want 4:\n%s", len(calls), strings.Join(calls, "\n"))
	}
	assertClaudePushes(t, logPath, name, "/home/code", container.CodeUID, calls[:3])
	last := calls[3]
	if dir, file := healFragment("/home/code/.claude", ""), healFragment("/home/code/.claude.json", ""); !strings.HasPrefix(last, "exec "+name+" ") ||
		!strings.Contains(last, dir) || !strings.Contains(last, file) {
		t.Errorf("last call = %q, want the config dir heal %q and %q", last, dir, file)
	}
}

// TestInjectCredentials_Claude_RootHome: with a /root home the resume pushes
// give the files to root, not to the host file's uid, and no chown runs.
func TestInjectCredentials_Claude_RootHome(t *testing.T) {
	hostDir := writeClaudeHostFiles(t)
	const name = "coi-test-inject-root"
	logPath := fakePushIncus(t, name)

	if _, err := injectCredentials(container.NewManager(name), hostDir, "/root", toolWithConfigDirFiles(t, "claude"), func(string) {}); err != nil {
		t.Fatalf("injectCredentials: %v", err)
	}
	calls := incusCallsOf(t, logPath)
	if len(calls) != 3 {
		t.Fatalf("want 3 pushes and no exec:\n%s", strings.Join(calls, "\n"))
	}
	assertClaudePushes(t, logPath, name, "/root", 0, calls)
}

// failChownOnPath puts a `chown` on PATH that fails for arguments matching
// the shell pattern and succeeds (doing nothing) otherwise.
func failChownOnPath(t *testing.T, pattern string) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\ncase \"$*\" in " + pattern + ") echo denied >&2; exit 1;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "chown"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// writeHostCredentials writes a host ~/.claude holding .credentials.json and
// returns its path.
func writeHostCredentials(t *testing.T) string {
	t.Helper()
	hostDir := filepath.Join(t.TempDir(), ".claude")
	if err := os.Mkdir(hostDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostDir, ".credentials.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return hostDir
}

// TestSetupCLIConfig_StateFileChownFails: an existing ~/.claude.json whose
// owner cannot be fixed (a read-only mount, an immutable file) is a warning,
// and the login file is still copied in (#1232).
func TestSetupCLIConfig_StateFileChownFails(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	failChownOnPath(t, "*-h*.claude.json*")

	var logs []string
	copied, err := setupCLIConfig(fakeShellManager{}, writeHostCredentials(t), home, toolWithConfigDirFiles(t, "claude"), func(s string) { logs = append(logs, s) })
	if err != nil {
		t.Fatalf("setupCLIConfig: %v", err)
	}
	if want := "Warning: Failed to set the owner of existing " + filepath.Join(home, ".claude.json"); !strings.Contains(strings.Join(logs, "\n"), want) {
		t.Errorf("logs = %q, want %q", logs, want)
	}
	if len(copied) == 0 || filepath.Base(copied[0].ContainerPath) != ".credentials.json" {
		t.Errorf("copied = %+v, want .credentials.json copied in", copied)
	}
}

// TestInjectCredentials_StateFileChownFails: on resume a failed chown of an
// existing ~/.claude.json is a warning, not an ignored step.
func TestInjectCredentials_StateFileChownFails(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	failChownOnPath(t, "*-h*.claude.json*")

	var logs []string
	if _, err := injectCredentials(fakeShellManager{}, writeHostCredentials(t), home, toolWithConfigDirFiles(t, "claude"), func(s string) { logs = append(logs, s) }); err != nil {
		t.Fatalf("injectCredentials: %v", err)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "Warning: Failed to set the owner of existing "+filepath.Join(home, ".claude.json")) {
		t.Errorf("logs = %q, want the ownership warning", logs)
	}
}

// healFragment is the part of healExistingCmd/healOrWarnCmd(path, "/home/code",
// mode) that holds no backslash, which the fake incus's call log drops.
func healFragment(path, mode string) string {
	f := fmt.Sprintf(`find %s "${__coi_prune[@]}" -exec chown -h %d:%d {} +`, container.ShellQuote(path), container.CodeUID, container.CodeUID)
	if mode != "" {
		f += fmt.Sprintf(" && chmod %s %s", container.ShellQuote(mode), container.ShellQuote(path))
	}
	return f
}
