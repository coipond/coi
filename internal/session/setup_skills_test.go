package session

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

// skillPushManager is fakeShellManager whose multi-root push runs the prepare
// command and copies each host folder into the temp dir standing in for the
// container, regular files read-only like the real push sends them.
type skillPushManager struct {
	fakeShellManager
	pushed []string
}

// PushDirectoriesWithOwner stands in for the container push: it runs prepare,
// copies each folder to <base>/<Name> with read-only files, and reports a
// failure with the command's stderr only, like the real push.
func (m *skillPushManager) PushDirectoriesWithOwner(dirs []container.PushedDir, base, prepare string, uid, gid int) error {
	if _, err := exec.Command("bash", "-c", prepare).Output(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf("prepare failed: %v: %s", err, ee.Stderr)
		}
		return err
	}
	for _, d := range dirs {
		dest := filepath.Join(base, d.Name)
		m.pushed = append(m.pushed, fmt.Sprintf("%s -> %s %d:%d", d.Local, dest, uid, gid))
		if d.Local == "/" {
			continue
		}
		if err := os.MkdirAll(dest, 0o755); err != nil {
			return err
		}
		if err := exec.Command("cp", "-a", d.Local+"/.", dest).Run(); err != nil {
			return err
		}
		err := filepath.WalkDir(dest, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			info, err := e.Info()
			if err != nil {
				return err
			}
			return os.Chmod(p, info.Mode().Perm()&^0o222)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// writeSkill creates a skill folder named name holding a SKILL.md with body.
func writeSkill(t *testing.T, parent, name, body string) string {
	t.Helper()
	dir := filepath.Join(parent, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// noSkillsTool is a tool without a skills directory.
type noSkillsTool struct{ tool.Tool }

// Name reports the fake tool's name.
func (noSkillsTool) Name() string { return "noskills" }

// emptySkillsDirTool implements ToolWithSkillsDir without a dir.
type emptySkillsDirTool struct{ noSkillsTool }

// SkillsDir reports no skills directory.
func (emptySkillsDirTool) SkillsDir() string { return "" }

// Each skill folder lands under the tool's skills dir by its own name, its
// files read-only and its dirs writable; a copy left by an earlier launch is
// replaced, so a file the host removed is gone.
func TestInstallSkills_CopiesIntoToolSkillsDir(t *testing.T) {
	home := t.TempDir()
	hostSkills := t.TempDir()
	release := writeSkill(t, hostSkills, "release", "release v2")
	review := writeSkill(t, hostSkills, "review", "review")
	fakeChownOnPath(t)

	stale := filepath.Join(home, ".claude/skills/release/old.md")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stale, 0o444); err != nil {
		t.Fatal(err)
	}

	m := &skillPushManager{}
	var logs []string
	installSkills(m, home, tool.NewClaude(), []string{release, review + "/"}, func(s string) { logs = append(logs, s) })

	want := []string{
		release + " -> " + filepath.Join(home, ".claude/skills/release") + " 1000:1000",
		review + " -> " + filepath.Join(home, ".claude/skills/review") + " 1000:1000",
	}
	if !reflect.DeepEqual(m.pushed, want) {
		t.Errorf("pushed %q, want %q", m.pushed, want)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale file from an earlier copy kept: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(home, ".claude/skills/release/SKILL.md"))
	if err != nil || string(got) != "release v2" {
		t.Errorf("SKILL.md = %q, %v", got, err)
	}
	for _, p := range []string{"release/SKILL.md", "review/SKILL.md"} {
		info, err := os.Stat(filepath.Join(home, ".claude/skills", p))
		if err != nil || info.Mode().Perm()&0o222 != 0 {
			t.Errorf("%s must be read-only: %v", p, err)
		}
	}
	for _, p := range []string{"", "release"} {
		info, err := os.Stat(filepath.Join(home, ".claude/skills", p))
		if err != nil || info.Mode().Perm()&0o200 == 0 {
			t.Errorf("dir %q must stay writable: %v", p, err)
		}
	}
	wantLogs := []string{
		"Installing skill " + release + " -> " + filepath.Join(home, ".claude/skills/release"),
		"Installing skill " + review + " -> " + filepath.Join(home, ".claude/skills/review"),
	}
	if !reflect.DeepEqual(logs, wantLogs) {
		t.Errorf("logs %q, want %q", logs, wantLogs)
	}
}

// Every built-in tool installs into its own skills dir; each dir coi creates
// on the way goes to the session user.
func TestInstallSkills_PerToolDir(t *testing.T) {
	cases := map[string]string{
		"claude":    ".claude/skills",
		"opencode":  ".config/opencode/skills",
		"opencode2": ".config/opencode/skills",
		"pi":        ".pi/agent/skills",
		"codex":     ".codex/skills",
		"omp":       ".agents/skills",
		"goose":     ".agents/skills",
	}
	if names := tool.ListSupported(); len(names) != len(cases) {
		t.Fatalf("registry has %q; add the new tool here", names)
	}
	skill := writeSkill(t, t.TempDir(), "s", "x")
	for name, dir := range cases {
		t.Run(name, func(t *testing.T) {
			tl, err := tool.Get(name)
			if err != nil {
				t.Fatal(err)
			}
			home := t.TempDir()
			logPath := fakeChownOnPath(t)
			m := &skillPushManager{}
			installSkills(m, home, tl, []string{skill}, func(string) {})
			want := []string{skill + " -> " + filepath.Join(home, dir, "s") + " 1000:1000"}
			if !reflect.DeepEqual(m.pushed, want) {
				t.Errorf("pushed %q, want %q", m.pushed, want)
			}
			var created []string
			for d := filepath.Join(home, dir); d != home; d = filepath.Dir(d) {
				created = append([]string{d}, created...)
			}
			assertChownCalls(t, logPath, created...)
		})
	}
}

// Entries that cannot be installed are skipped with a warning naming them;
// the rest still install.
func TestInstallSkills_SkipsBadEntries(t *testing.T) {
	home := t.TempDir()
	a := t.TempDir()
	b := t.TempDir()
	good := writeSkill(t, a, "deploy", "a")
	dup := writeSkill(t, b, "deploy", "b")
	file := filepath.Join(a, "notes.md")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeChownOnPath(t)

	m := &skillPushManager{}
	var logs []string
	installSkills(m, home, tool.NewClaude(),
		[]string{"skills/rel", "/", filepath.Join(a, "missing"), file, good, dup},
		func(s string) { logs = append(logs, s) })

	if want := []string{good + " -> " + filepath.Join(home, ".claude/skills/deploy") + " 1000:1000"}; !reflect.DeepEqual(m.pushed, want) {
		t.Errorf("pushed %q, want %q", m.pushed, want)
	}
	wantWarnings := []string{
		"Warning: Skipping skill skills/rel: not an absolute path",
		"Warning: Skipping skill /: not a skill folder",
		"Warning: Skipping skill " + filepath.Join(a, "missing") + ": not a directory",
		"Warning: Skipping skill " + file + ": not a directory",
		"Warning: Skipping skill " + dup + ": " + good + " already installs a skill named deploy",
	}
	var warnings []string
	for _, l := range logs {
		if strings.HasPrefix(l, "Warning") {
			warnings = append(warnings, l)
		}
	}
	if !reflect.DeepEqual(warnings, wantWarnings) {
		t.Errorf("warnings %q, want %q", warnings, wantWarnings)
	}
}

// A tool without a skills dir installs nothing and says why; no skills
// configured, or no tool at all, runs nothing.
func TestInstallSkills_NoSkillsDirOrNoSkills(t *testing.T) {
	skill := writeSkill(t, t.TempDir(), "s", "x")
	m := &skillPushManager{}
	var logs []string
	installSkills(m, t.TempDir(), noSkillsTool{}, []string{skill}, func(s string) { logs = append(logs, s) })
	if len(m.pushed) != 0 {
		t.Errorf("pushed %q for a tool without a skills dir", m.pushed)
	}
	if want := []string{"Warning: [tool] skills ignored: noskills has no skills directory"}; !reflect.DeepEqual(logs, want) {
		t.Errorf("logs %q, want %q", logs, want)
	}

	logs = nil
	installSkills(m, t.TempDir(), emptySkillsDirTool{}, []string{skill}, func(s string) { logs = append(logs, s) })
	if len(m.pushed) != 0 || len(logs) != 1 {
		t.Errorf("empty skills dir: logs %q, pushed %q", logs, m.pushed)
	}

	logs = nil
	installSkills(m, t.TempDir(), noSkillsTool{}, nil, func(s string) { logs = append(logs, s) })
	if len(logs) != 0 || len(m.pushed) != 0 {
		t.Errorf("no skills: logs %q, pushed %q", logs, m.pushed)
	}

	logs = nil
	installSkills(m, t.TempDir(), nil, []string{skill}, func(s string) { logs = append(logs, s) })
	if len(logs) != 0 || len(m.pushed) != 0 {
		t.Errorf("nil tool: logs %q, pushed %q", logs, m.pushed)
	}
}

// A mount at the skills dir, below home on the way to it, or under it stops
// the install with a warning: rm or tar there would touch the host's own
// files through the mount. A mount at home, at /, or elsewhere changes
// nothing.
func TestInstallSkills_SkipsMountedSkillsDir(t *testing.T) {
	skill := writeSkill(t, t.TempDir(), "s", "x")
	home := t.TempDir()
	base := filepath.Join(home, ".claude/skills")
	cases := []struct {
		name    string
		mount   string
		skipped bool
	}{
		{"at the skills dir", base, true},
		{"at the config dir", filepath.Join(home, ".claude"), true},
		{"under the skills dir", filepath.Join(base, "x"), true},
		{"at home", home, false},
		{"at the root", "/", false},
		{"elsewhere", "/workspace", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mi := filepath.Join(t.TempDir(), "mountinfo")
			line := fmt.Sprintf("36 35 8:1 / %s rw,relatime shared:2 - ext4 /dev/sda1 rw\n", c.mount)
			if err := os.WriteFile(mi, []byte(line), 0o644); err != nil {
				t.Fatal(err)
			}
			mountInfoPath = mi
			t.Cleanup(func() { mountInfoPath = "/proc/self/mountinfo" })
			fakeChownOnPath(t)
			m := &skillPushManager{}
			var logs []string
			installSkills(m, home, tool.NewClaude(), []string{skill}, func(s string) { logs = append(logs, s) })
			if c.skipped {
				if len(m.pushed) != 0 {
					t.Errorf("pushed %q through a mount", m.pushed)
				}
				want := "Warning: [tool] skills skipped: a mount overlaps " + base
				if len(logs) != 1 || logs[0] != want {
					t.Errorf("logs %q, want [%q]", logs, want)
				}
				return
			}
			if len(m.pushed) != 1 {
				t.Errorf("pushed %q, want the skill installed", m.pushed)
			}
		})
	}
}

// The coi shell setup phase and the coi run --prompt seed both install the
// configured skills.
func TestInstallSkills_Wiring(t *testing.T) {
	skill := writeSkill(t, t.TempDir(), "s", "x")
	fakeChownOnPath(t)

	t.Run("setup phase", func(t *testing.T) {
		home := t.TempDir()
		m := &skillPushManager{}
		st := &setupState{
			opts:   SetupOptions{Tool: tool.NewClaude(), Skills: []string{skill}, Logger: func(string) {}},
			result: &SetupResult{Manager: m, HomeDir: home},
		}
		var found bool
		for _, p := range st.phases() {
			if p.Name() == "install-skills" {
				found = true
				if _, err := p.Run(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
		}
		if !found {
			t.Fatal("no install-skills phase")
		}
		if len(m.pushed) != 1 {
			t.Errorf("pushed %q", m.pushed)
		}
	})

	t.Run("run seed", func(t *testing.T) {
		home := t.TempDir()
		m := &skillPushManager{}
		opts := SetupOptions{Tool: tool.NewClaude(), Skills: []string{skill}, Logger: func(string) {}}
		_ = SeedToolConfigForRun(context.Background(), &SetupResult{Manager: m, HomeDir: home, ContainerName: "c"}, opts)
		if want := skill + " -> " + filepath.Join(home, ".claude/skills/s") + " 1000:1000"; len(m.pushed) != 1 || m.pushed[0] != want {
			t.Errorf("pushed %q, want [%q]", m.pushed, want)
		}
	})
}
