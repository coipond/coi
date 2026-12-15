package session

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// The rendered script must really work in bash: write exact bytes (quotes,
// newlines, shell metacharacters), apply the mode, replace a symlink at the
// target instead of writing through it, and run plain commands in order.
func TestRenderGuestScript_RunsInBash(t *testing.T) {
	if _, err := exec.LookPath("base64"); err != nil {
		t.Skip("base64 not available")
	}
	dir := t.TempDir()
	uid, gid := os.Getuid(), os.Getgid()

	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "sub", "linked")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}

	tricky := "a'b\"c $(touch " + filepath.Join(dir, "pwned") + ") `x`\n\\n end\n"
	script := renderGuestScript([]guestOp{
		guestCmd("mkdir -p " + container.ShellQuote(filepath.Join(dir, "new"))),
		guestFile(filepath.Join(dir, "new", "f"), tricky, uid, gid, "0751"),
		guestFile(link, "replaced", uid, gid, "0644"),
		guestCmd("ln -sf f " + container.ShellQuote(filepath.Join(dir, "new", "g"))),
	})
	if out, err := exec.Command("bash", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("script failed: %v\n%s\n--- script ---\n%s", err, out, script)
	}

	got, err := os.ReadFile(filepath.Join(dir, "new", "f"))
	if err != nil || string(got) != tricky {
		t.Fatalf("content mismatch: %q, %v", got, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "new", "f")); fi.Mode().Perm() != 0o751 {
		t.Errorf("mode = %v, want 0751", fi.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
		t.Error("file content was executed by the shell")
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Error("write followed the symlink at the target")
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink != 0 {
		t.Error("symlink at the target was not replaced by a regular file")
	}
	if target, err := os.Readlink(filepath.Join(dir, "new", "g")); err != nil || target != "f" {
		t.Errorf("command op not run: %q, %v", target, err)
	}
}

// A failing step stops the script — including a failure in the MIDDLE of an
// `a && b` chain, which plain `set -e` ignores — so a later step that succeeds
// can never mask it (a hook reported installed that was never written).
func TestRenderGuestScript_StopsOnError(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "after")
	for name, failing := range map[string]guestOp{
		"plain command":       guestCmd("false"),
		"mid-chain command":   guestCmd("true && false && true"),
		"write, chown fails":  guestFile(filepath.Join(dir, "f"), "x", 0, 0, "0644"),
		"write, bad dest dir": guestFile(filepath.Join(dir, "no", "such", "f"), "x", os.Getuid(), os.Getgid(), "0644"),
	} {
		if name == "write, chown fails" && os.Getuid() == 0 {
			continue // root can chown to 0
		}
		_ = os.Remove(marker)
		script := renderGuestScript([]guestOp{failing, guestCmd("touch " + container.ShellQuote(marker))})
		if err := exec.Command("bash", "-c", script).Run(); err == nil {
			t.Errorf("%s: script should fail", name)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Errorf("%s: steps after a failure must not run", name)
		}
	}
}

type guestOpsRecorder struct {
	container.ContainerManager
	execs   []string // per-command ExecCommand calls (argv `bash -c`)
	scripts []string // ExecScript calls: scripts fed to bash on stdin
	creates []string
	execErr error
}

func (r *guestOpsRecorder) ExecScript(script string, opts container.ExecCommandOptions) (string, error) {
	r.scripts = append(r.scripts, script)
	return "", r.execErr
}

func (r *guestOpsRecorder) ExecCommand(cmd string, _ container.ExecCommandOptions) (string, error) {
	r.execs = append(r.execs, cmd)
	return "", r.execErr
}

func (r *guestOpsRecorder) CreateFileWithOwner(path, _ string, _, _ int, _ string) error {
	r.creates = append(r.creates, path)
	return nil
}

func TestRunGuestOps_OneExec(t *testing.T) {
	r := &guestOpsRecorder{}
	err := runGuestOps(r, []guestOp{guestCmd("true"), guestFile("/x", "y", 0, 0, "0644")}, container.ExecCommandOptions{})
	if err != nil || len(r.scripts) != 1 || len(r.execs) != 0 || len(r.creates) != 0 {
		t.Fatalf("want one script exec, got err=%v scripts=%d execs=%d creates=%d", err, len(r.scripts), len(r.execs), len(r.creates))
	}
	r.execErr = errors.New("boom")
	if err := runGuestOps(r, []guestOp{guestCmd("true")}, container.ExecCommandOptions{}); err == nil {
		t.Error("exec failure must be returned")
	}
}

// A batch of any size is ONE script exec carrying every op: the script is on
// stdin, so the argv limit does not apply and nothing is split per op.
func TestRunGuestOps_LargeScriptIsOneExec(t *testing.T) {
	r := &guestOpsRecorder{}
	big := strings.Repeat("x", 97*1024)
	ops := []guestOp{guestCmd("mkdir -p /d"), guestFile("/d/big", big, 1000, 1000, "0644"), guestCmd("true")}
	if want := renderGuestScript(ops); len(want) <= 97*1024 {
		t.Fatalf("test script is only %d bytes", len(want))
	}
	if err := runGuestOps(r, ops, container.ExecCommandOptions{}); err != nil {
		t.Fatal(err)
	}
	if len(r.scripts) != 1 || len(r.execs) != 0 || len(r.creates) != 0 {
		t.Fatalf("want exactly one script exec, got scripts=%d execs=%v creates=%v", len(r.scripts), r.execs, r.creates)
	}
	if r.scripts[0] != renderGuestScript(ops) {
		t.Error("the exec'd script is not the full rendered batch")
	}
}

func runBashStdin(t *testing.T, script string) string {
	t.Helper()
	cmd := exec.Command("bash", "-s")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash -s: %v\n%s", err, out)
	}
	return string(out)
}

// An op that reads stdin must not eat the rest of the script (`bash -s` reads
// the script from stdin): every later op still runs.
func TestRenderGuestScript_OpsNeverReadTheScript(t *testing.T) {
	if _, err := exec.LookPath("base64"); err != nil {
		t.Skip("base64 not available")
	}
	target := filepath.Join(t.TempDir(), "f")
	script := renderGuestScript([]guestOp{
		guestCmd("cat"),
		guestFile(target, "hello", os.Getuid(), os.Getgid(), "0644"),
		guestCmd("read -r x || true"),
		guestCmd("echo AFTER-MARKER"),
	})
	if out := runBashStdin(t, script); !strings.Contains(out, "AFTER-MARKER") {
		t.Fatalf("later op did not run, output: %q", out)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "hello" {
		t.Fatalf("file not written: %q %v", got, err)
	}
}

// A script far over any argv limit runs from stdin and writes exact content.
func TestRenderGuestScript_HugeScriptViaStdin(t *testing.T) {
	if _, err := exec.LookPath("base64"); err != nil {
		t.Skip("base64 not available")
	}
	target := filepath.Join(t.TempDir(), "big")
	content := strings.Repeat("0123456789abcdef", 200*1024/16)
	script := renderGuestScript([]guestOp{guestFile(target, content, os.Getuid(), os.Getgid(), "0644")})
	if len(script) <= 128*1024 {
		t.Fatalf("script only %d bytes", len(script))
	}
	runBashStdin(t, script)
	if got, err := os.ReadFile(target); err != nil || string(got) != content {
		t.Fatalf("content mismatch (len %d) %v", len(got), err)
	}
}
