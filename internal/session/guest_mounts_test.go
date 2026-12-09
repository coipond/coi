package session

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

const sampleMountinfo = `22 1 0:21 / / rw,relatime - zfs pool/c rw
30 22 0:40 /ws /workspace rw,relatime - zfs pool/ws rw
31 22 0:41 /skills /home/code/.claude/skills ro,relatime - ext4 /dev/sda1 ro
32 22 0:41 /s.sh /home/code/.claude/statusline-command.sh ro,relatime - ext4 /dev/sda1 ro
33 22 0:41 /x /home/code/.claude/my\040agents ro,relatime - ext4 /dev/sda1 ro
34 22 0:41 /y /home/code/.claude-other ro,relatime - ext4 /dev/sda1 ro
`

// The mount points at or below a dir, with mountinfo's octal escapes
// decoded; a sibling sharing the prefix is not below it.
func TestMountPointsUnder(t *testing.T) {
	got := mountPointsUnder(sampleMountinfo, "/home/code/.claude")
	want := []string{
		"/home/code/.claude/skills",
		"/home/code/.claude/statusline-command.sh",
		"/home/code/.claude/my agents",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := mountPointsUnder(sampleMountinfo, "/workspace"); !reflect.DeepEqual(got, []string{"/workspace"}) {
		t.Errorf("the dir itself: got %q", got)
	}
	if got := unescapeMountinfo(`a\134b\040c\0`); got != `a\b c\0` {
		t.Errorf("unescape = %q", got)
	}
}

// pushRecordingManager records the pushes of pushSkippingMounts.
type pushRecordingManager struct {
	fakeShellManager
	pushed []string
}

func (m *pushRecordingManager) PushDirectoryWithOwner(_, dest string, uid, gid int, skip []string) error {
	m.pushed = append(m.pushed, fmt.Sprintf("dir %s %d:%d skip %q", dest, uid, gid, skip))
	return nil
}

// A saved config dir is one push owned by the session user that leaves the
// mounts out; a mount at the dir itself pushes nothing (#1232).
func TestPushSkippingMounts(t *testing.T) {
	src := t.TempDir()
	const dest = "/home/code/.claude"
	mounts := []string{dest + "/skills", dest + "/statusline-command.sh"}

	m := &pushRecordingManager{}
	if err := pushSkippingMounts(m, src, dest, "/home/code", nil); err != nil {
		t.Fatal(err)
	}
	if err := pushSkippingMounts(m, src, dest, "/home/code", mounts); err != nil {
		t.Fatal(err)
	}
	if err := pushSkippingMounts(m, src, "/root/.claude", "/root", []string{"/root/.claude/skills"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`dir /home/code/.claude 1000:1000 skip []`,
		`dir /home/code/.claude 1000:1000 skip ["/home/code/.claude/skills" "/home/code/.claude/statusline-command.sh"]`,
		`dir /root/.claude 0:0 skip ["/root/.claude/skills"]`,
	}
	if !reflect.DeepEqual(m.pushed, want) {
		t.Errorf("pushed %q, want %q", m.pushed, want)
	}

	m = &pushRecordingManager{}
	if err := pushSkippingMounts(m, src, dest, "/home/code", []string{dest}); err != nil || len(m.pushed) != 0 {
		t.Errorf("dir itself mounted: pushed %q, err %v", m.pushed, err)
	}
}

// Restoring a saved config dir with many files next to the container's
// mounts is one incus call: the mounts read from mountinfo stay out of the
// pushed stream, every other file is in it.
func TestRestoreSessionData_OneTarPushAroundMounts(t *testing.T) {
	claude, err := tool.Get("claude")
	if err != nil {
		t.Fatal(err)
	}
	sessions := t.TempDir()
	saved := filepath.Join(sessions, "abc", ".claude")
	if err := os.MkdirAll(filepath.Join(saved, "skills", "demo"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := []string{"statusline-command.sh", "skills/demo/SKILL.md"}
	for i := range 100 {
		files = append(files, fmt.Sprintf("f%03d.json", i))
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(saved, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logPath := fakeLimitsIncusCases(t, "c-restore", "", "", `  *"cat /proc/self/mountinfo"*) printf '%s' '`+sampleMountinfo+`' ;;
  *"coi-tar-push"*) tar -tf - > "$d/pushed" ;;
`)

	if _, err := restoreSessionData(container.NewManager("c-restore"), "abc", "/home/code", sessions, claude, func(string) {}); err != nil {
		t.Fatal(err)
	}
	log, _ := os.ReadFile(logPath)
	if n := strings.Count(string(log), "coi-tar-push"); n != 1 || strings.Contains(string(log), "file push") {
		t.Errorf("want one tar push and no file push, got %d tar pushes:\n%s", n, log)
	}
	listed, err := os.ReadFile(filepath.Join(filepath.Dir(logPath), "pushed"))
	if err != nil {
		t.Fatal(err)
	}
	pushed := strings.Fields(string(listed))
	if len(pushed) != 101 || !slices.Contains(pushed, "./f099.json") {
		t.Errorf("pushed %d entries %q, want ./ and the 100 files", len(pushed), pushed)
	}
	for _, p := range pushed {
		if strings.Contains(p, "skills") || strings.Contains(p, "statusline") {
			t.Errorf("mounted path %s was pushed", p)
		}
	}
}
