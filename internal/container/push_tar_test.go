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

	if err := NewManager("c1").PushDirectoryWithOwner(src, "home/code/.claude/", 1000, 1000, nil); err != nil {
		t.Fatalf("PushDirectoryWithOwner() error = %v", err)
	}
	want := "--project " + IncusProject + ` exec c1 -- sh -c mkdir -p "$1" && exec tar -xpf - --numeric-owner -C "$1" coi-tar-push /home/code/.claude`
	if logged := calls(t, log); len(logged) != 1 || logged[0] != want {
		t.Errorf("incus calls = %q, want [%q]", logged, want)
	}
	got := pushedTarEntries(t, saved)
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
	if err := NewManager("c1").PushDirectoryWithOwner(src, "/x", 0, 0, nil); err == nil || !strings.Contains(err.Error(), "tar: Cannot open") {
		t.Errorf("failed extract: err = %v, want the tar error", err)
	}
}

// PushDirectoriesWithOwner streams every root as ONE tar in ONE exec:
// entries ./<Name>/..., owned by uid:gid, regular files without their write
// bits, directories keeping their mode; prepare runs in the same exec
// before the extract. An empty list runs nothing.
func TestPushDirectoriesWithOwner_StreamsOneOwnedTar(t *testing.T) {
	stubPushFlags(t, false, false)
	dir := t.TempDir()
	saved := filepath.Join(dir, "stdin.tar")
	log := fakeIncusScript(t, "cat > "+saved)
	a := filepath.Join(t.TempDir(), "release")
	if err := os.MkdirAll(filepath.Join(a, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(a, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a, "SKILL.md"), []byte("rel"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a, "sub", "run.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("SKILL.md", filepath.Join(a, "link")); err != nil {
		t.Fatal(err)
	}
	b := filepath.Join(t.TempDir(), "review")
	if err := os.MkdirAll(b, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b, "SKILL.md"), []byte("rev"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := "/home/code/.claude/skills"
	dirs := []PushedDir{{Local: a, Name: "release"}, {Local: b, Name: "review"}}

	if err := NewManager("c1").PushDirectoriesWithOwner(dirs, base, "rm -rf -- x", 1000, 1000); err != nil {
		t.Fatalf("PushDirectoriesWithOwner() error = %v", err)
	}
	want := "--project " + IncusProject + ` exec c1 -- sh -c rm -rf -- x; exec tar -xpf - --numeric-owner -C "$1" coi-tar-push ` + base
	if logged := calls(t, log); len(logged) != 1 || logged[0] != want {
		t.Errorf("incus calls = %q, want [%q]", logged, want)
	}
	got := pushedTarEntries(t, saved)
	wantEntries := map[string]string{
		"./release/":           fmt.Sprintf("%c 1000:1000 0755 ", tar.TypeDir),
		"./release/SKILL.md":   fmt.Sprintf("%c 1000:1000 0444 rel", tar.TypeReg),
		"./release/sub/":       fmt.Sprintf("%c 1000:1000 0750 ", tar.TypeDir),
		"./release/sub/run.sh": fmt.Sprintf("%c 1000:1000 0555 #!/bin/sh\n", tar.TypeReg),
		"./release/link":       fmt.Sprintf("%c 1000:1000 0777 SKILL.md", tar.TypeSymlink),
		"./review/":            fmt.Sprintf("%c 1000:1000 0755 ", tar.TypeDir),
		"./review/SKILL.md":    fmt.Sprintf("%c 1000:1000 0400 rev", tar.TypeReg),
	}
	if fmt.Sprint(got) != fmt.Sprint(wantEntries) {
		t.Errorf("tar entries = %v, want %v", got, wantEntries)
	}

	if err := NewManager("c1").PushDirectoriesWithOwner(dirs, base, "", 1000, 1000); err != nil {
		t.Fatalf("empty prepare: error = %v", err)
	}
	want = "--project " + IncusProject + ` exec c1 -- sh -c exec tar -xpf - --numeric-owner -C "$1" coi-tar-push ` + base
	if logged := calls(t, log); len(logged) != 2 || logged[1] != want {
		t.Errorf("empty prepare: incus calls = %q, want [%q]", logged, want)
	}

	if err := NewManager("c1").PushDirectoriesWithOwner(nil, base, "", 1000, 1000); err != nil {
		t.Fatalf("empty list: error = %v", err)
	}
	if logged := calls(t, log); len(logged) != 2 {
		t.Errorf("empty list: incus calls = %q, want the two earlier pushes", logged)
	}

	fakeIncusScript(t, "cat >/dev/null; echo 'tar: Cannot open' >&2; exit 2")
	if err := NewManager("c1").PushDirectoriesWithOwner(dirs, base, "", 0, 0); err == nil || !strings.Contains(err.Error(), "tar: Cannot open") {
		t.Errorf("failed extract: err = %v, want the tar error", err)
	}
}

// pushedTarEntries reads the tar archive at p into a map from entry name to
// "<type> <uid>:<gid> <mode> <link target><content>".
func pushedTarEntries(t *testing.T, p string) map[string]string {
	t.Helper()
	f, err := os.Open(p)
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
	return got
}

// The skipped container paths at or below the destination are left out of
// the one stream with everything below them, and so is a non-directory on
// the way to one; paths elsewhere, or sharing only a name prefix, change
// nothing, also when the destination is /. A skip at the destination itself
// sends an empty archive.
func TestPushDirectoryWithOwner_LeavesOutSkippedPaths(t *testing.T) {
	saved := filepath.Join(t.TempDir(), "stdin.tar")
	log := fakeIncusScript(t, "cat > "+saved)
	src := t.TempDir()
	if err := os.Chmod(src, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"skills/demo", "plugins/a", "plugins/b"} {
		if err := os.MkdirAll(filepath.Join(src, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"history.jsonl", "statusline.sh", "skills/demo/SKILL.md", "plugins/a/x", "plugins/b/y"} {
		if err := os.WriteFile(filepath.Join(src, f), []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"hooks": "plugins", "link": "history.jsonl"} {
		if err := os.Symlink(target, filepath.Join(src, link)); err != nil {
			t.Fatal(err)
		}
	}
	const dest = "/home/code/.claude"
	skip := []string{
		dest + "/skills", dest + "/statusline.sh", dest + "/plugins/b/", dest + "/hooks/h",
		"/workspace", "/home/code/.claude-other", dest + "/plugins/a/x2",
	}

	if err := NewManager("c1").PushDirectoryWithOwner(src, dest, 1000, 1000, skip); err != nil {
		t.Fatal(err)
	}
	if logged := calls(t, log); len(logged) != 1 || !strings.Contains(logged[0], "coi-tar-push "+dest) {
		t.Errorf("incus calls = %q, want one tar push", logged)
	}
	want := map[string]string{
		"./":              fmt.Sprintf("%c 1000:1000 0750 ", tar.TypeDir),
		"./history.jsonl": fmt.Sprintf("%c 1000:1000 0600 history.jsonl", tar.TypeReg),
		"./link":          fmt.Sprintf("%c 1000:1000 0777 history.jsonl", tar.TypeSymlink),
		"./plugins/":      fmt.Sprintf("%c 1000:1000 0700 ", tar.TypeDir),
		"./plugins/a/":    fmt.Sprintf("%c 1000:1000 0700 ", tar.TypeDir),
		"./plugins/a/x":   fmt.Sprintf("%c 1000:1000 0600 plugins/a/x", tar.TypeReg),
	}
	if got := pushedTarEntries(t, saved); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("tar entries = %v, want %v", got, want)
	}

	if err := NewManager("c1").PushDirectoryWithOwner(src, "/", 0, 0, []string{"/skills", "/plugins"}); err != nil {
		t.Fatal(err)
	}
	if got := pushedTarEntries(t, saved); got["./history.jsonl"] == "" || got["./skills/"] != "" || got["./plugins/"] != "" {
		t.Errorf("destination /: tar entries = %v, want skills and plugins left out", got)
	}

	if err := NewManager("c1").PushDirectoryWithOwner(src, dest, 0, 0, []string{dest}); err != nil {
		t.Fatal(err)
	}
	if got := pushedTarEntries(t, saved); len(got) != 0 {
		t.Errorf("skip at the destination: tar entries = %v, want none", got)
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
	err := NewManager("c1").PushDirectoryWithOwner(src, "/x", 0, 0, nil)
	if err == nil || !strings.Contains(err.Error(), "tar push of "+src) {
		t.Errorf("err = %v, want a tar push of %s error", err, src)
	}
}
