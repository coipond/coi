package session

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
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

func (m *pushRecordingManager) PushDirectory(_, dest string) error {
	m.pushed = append(m.pushed, "dir "+dest)
	return nil
}

func (m *pushRecordingManager) PushFile(_, dest string) error {
	m.pushed = append(m.pushed, "file "+dest)
	return nil
}

// A saved config dir is pushed whole when nothing below it is mounted, and
// around the mounts otherwise: a mounted dir or file is left alone, its
// siblings are pushed, and a mount at the dir itself pushes nothing (#1232).
func TestPushSkippingMounts(t *testing.T) {
	src := t.TempDir()
	for _, d := range []string{"projects/p", "skills/demo", "plugins/a", "plugins/b"} {
		if err := os.MkdirAll(filepath.Join(src, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"history.jsonl", "statusline-command.sh", "skills/demo/SKILL.md"} {
		if err := os.WriteFile(filepath.Join(src, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const dest = "/home/code/.claude"

	m := &pushRecordingManager{}
	if err := pushSkippingMounts(m, src, dest, nil); err != nil {
		t.Fatal(err)
	}
	if want := []string{"dir " + dest}; !reflect.DeepEqual(m.pushed, want) {
		t.Errorf("no mounts: pushed %q, want %q", m.pushed, want)
	}

	m = &pushRecordingManager{}
	mounts := []string{dest + "/skills", dest + "/statusline-command.sh", dest + "/plugins/b"}
	if err := pushSkippingMounts(m, src, dest, mounts); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"file " + dest + "/history.jsonl",
		"dir " + dest + "/plugins/a",
		"dir " + dest + "/projects",
	}
	if !reflect.DeepEqual(m.pushed, want) {
		t.Errorf("with mounts: pushed %q, want %q", m.pushed, want)
	}

	m = &pushRecordingManager{}
	if err := pushSkippingMounts(m, src, dest, []string{dest}); err != nil || len(m.pushed) != 0 {
		t.Errorf("dir itself mounted: pushed %q, err %v", m.pushed, err)
	}
}
