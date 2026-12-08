package container

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// PushDirectoryWithOwner streams a tar into `tar -x` in the container, every
// entry owned by uid:gid whatever the client version or the source owner,
// with each entry's mode; FIFOs are left out. A failed extract is an error.
func TestPushDirectoryWithOwner_StreamsOwnedTar(t *testing.T) {
	stubPushFlags(t, false, false)
	dir := t.TempDir()
	saved := filepath.Join(dir, "stdin.tar")
	log := fakeIncusScript(t, "cat > "+saved)
	src := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(filepath.Join(src, "projects"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "projects", "a.jsonl"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("projects/a.jsonl", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(src, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := NewManager("c1").PushDirectoryWithOwner(src, "home/code/.claude/", 1000, 1000); err != nil {
		t.Fatalf("PushDirectoryWithOwner() error = %v", err)
	}
	want := "--project " + IncusProject + ` exec c1 -- sh -c mkdir -p "$1" && exec tar -xpf - --numeric-owner -C "$1" coi-tar-push /home/code/.claude`
	if logged := calls(t, log); len(logged) != 1 || logged[0] != want {
		t.Errorf("incus calls = %q, want [%q]", logged, want)
	}
	f, err := os.Open(saved)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got := map[string]string{}
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tr)
		got[h.Name] = fmt.Sprintf("%c %d:%d %04o %s%s", h.Typeflag, h.Uid, h.Gid, h.Mode, h.Linkname, body)
	}
	wantEntries := map[string]string{
		"./":                 fmt.Sprintf("%c 1000:1000 0750 ", tar.TypeDir),
		"./projects/":        fmt.Sprintf("%c 1000:1000 0750 ", tar.TypeDir),
		"./projects/a.jsonl": fmt.Sprintf("%c 1000:1000 0600 hello", tar.TypeReg),
		"./link":             fmt.Sprintf("%c 1000:1000 0777 projects/a.jsonl", tar.TypeSymlink),
	}
	if fmt.Sprint(got) != fmt.Sprint(wantEntries) {
		t.Errorf("tar entries = %v, want %v", got, wantEntries)
	}

	fakeIncusScript(t, "cat >/dev/null; echo 'tar: Cannot open' >&2; exit 2")
	if err := NewManager("c1").PushDirectoryWithOwner(src, "/x", 0, 0); err == nil || !strings.Contains(err.Error(), "tar: Cannot open") {
		t.Errorf("failed extract: err = %v, want the tar error", err)
	}
}

// A source the walk cannot read fails the push, even when the extract side
// exits 0 on the archive cut at an entry boundary.
func TestPushDirectoryWithOwner_UnreadableSourceFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-0000 file")
	}
	fakeIncusScript(t, "cat >/dev/null; exit 0")
	src := filepath.Join(t.TempDir(), "src")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "secret"), []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	err := NewManager("c1").PushDirectoryWithOwner(src, "/x", 0, 0)
	if err == nil || !strings.Contains(err.Error(), "tar push of "+src) {
		t.Errorf("err = %v, want a tar push of %s error", err, src)
	}
}
