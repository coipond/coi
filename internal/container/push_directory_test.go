package container

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// fakeIncusScript puts an `incus` script on PATH that logs its argv (one call per
// line) and runs body, and returns the log path.
func fakeIncusScript(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"$*\" >> " + log + "\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

// stubPushFlags fixes pushArchiveSupported and pushFollowSupported for one
// test.
func stubPushFlags(t *testing.T, archive, follow bool) {
	t.Helper()
	origArchive, origFollow := pushArchiveSupported, pushFollowSupported
	pushArchiveSupported = func() bool { return archive }
	pushFollowSupported = func() bool { return follow }
	t.Cleanup(func() { pushArchiveSupported, pushFollowSupported = origArchive, origFollow })
}

// resetPushFlags gives one test fresh, unprobed push flag checks.
func resetPushFlags(t *testing.T) {
	t.Helper()
	origArchive, origFollow := pushArchiveSupported, pushFollowSupported
	pushArchiveSupported, pushFollowSupported = newPushFlagChecks()
	t.Cleanup(func() { pushArchiveSupported, pushFollowSupported = origArchive, origFollow })
}

func TestPushDirectory_SameNamePushesToParent(t *testing.T) {
	stubPushFlags(t, false, false)
	log := fakeIncusScript(t, "exit 0")
	src := filepath.Join(t.TempDir(), "src")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := NewManager("c1").PushDirectory(src, "/tmp/src"); err != nil {
		t.Fatalf("PushDirectory() error = %v", err)
	}
	logged := calls(t, log)
	want := "--project " + IncusProject + " file push -r " + src + " c1/tmp/"
	if len(logged) != 1 || logged[0] != want {
		t.Errorf("incus calls = %q, want [%q]", logged, want)
	}
}

// An Incus 7.5+ client, and an LTS client with the backport (7.0.2), makes a
// recursively pushed tree root-owned with umask-masked modes unless the push
// passes --archive, which older clients do not have. Every push form gets the
// flag when the client's help lists it. A rename pushes a staged link with
// -H when the help lists that (7.0+). The help is read once.
func TestPushDirectory_ArchiveAndFollowByClientHelp(t *testing.T) {
	const (
		archiveHelp = "  -a, --archive  Preserve ownership, timestamps and mode (implies --recursive)"
		followHelp  = "  -H, --follow   Follow command-line symbolic links in source path"
	)
	tests := []struct {
		name    string
		help    string
		archive bool
		follow  bool
	}{
		{"6.x without either flag", "  -p, --create-dirs   Create any directories necessary", false, false},
		{"7.0.1 and 7.4 with -H only", followHelp, false, true},
		{"7.0.2 and 7.5+ with both flags", archiveHelp + " " + followHelp, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetPushFlags(t)
			log := fakeIncusScript(t, `case "$*" in *"push --help") echo "`+tt.help+`";; esac`)
			src := filepath.Join(t.TempDir(), "src")
			if err := os.Mkdir(src, 0o755); err != nil {
				t.Fatal(err)
			}

			mgr := NewManager("c1")
			for _, target := range []string{"/tmp/src", "/", "/tmp/renamed"} {
				if err := mgr.PushDirectory(src, target); err != nil {
					t.Fatalf("PushDirectory(%q) error = %v", target, err)
				}
			}
			push := "--project " + IncusProject + " file push -r "
			if tt.archive {
				push += "--archive "
			}
			logged := calls(t, log)
			want := []string{"--project " + IncusProject + " file push --help", push + src + " c1/tmp/", push + src + " c1/"}
			if len(logged) != 4 || !slices.Equal(logged[:3], want) {
				t.Fatalf("incus calls = %q, want %q + a staged push", logged, want)
			}
			if tt.follow {
				push += "-H "
			}
			if staged := logged[3]; !strings.HasPrefix(staged, push) || !strings.HasSuffix(staged, "/renamed c1/tmp/") {
				t.Errorf("staged push = %q, want %q<stage>/renamed c1/tmp/", staged, push)
			}
		})
	}
}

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

// The networkd config is root's, never the host user's.
func TestConfigureNetworkdIPv4Only_RootOwned(t *testing.T) {
	log := fakeIncusScript(t, "exit 0")
	if err := ConfigureNetworkdIPv4Only("c1"); err != nil {
		t.Fatalf("ConfigureNetworkdIPv4Only() error = %v", err)
	}
	logged := calls(t, log)
	prefix := "--project " + IncusProject + " file push --create-dirs --uid 0 --gid 0 --mode=0644 "
	if len(logged) != 1 || !strings.HasPrefix(logged[0], prefix) ||
		!strings.HasSuffix(logged[0], " c1/etc/systemd/network/"+networkdConfigFilename) {
		t.Errorf("incus calls = %q, want %q<tmp> c1/etc/systemd/network/%s", logged, prefix, networkdConfigFilename)
	}
}

// CreateFile pushes as root, never as the host user running coi.
func TestCreateFile_RootOwned(t *testing.T) {
	log := fakeIncusScript(t, "exit 0")
	if err := NewManager("c1").CreateFile("/etc/x", "y"); err != nil {
		t.Fatalf("CreateFile() error = %v", err)
	}
	logged := calls(t, log)
	if len(logged) != 1 || !strings.HasPrefix(logged[0], "--project "+IncusProject+" file push --uid 0 --gid 0 --mode 0600 ") ||
		!strings.HasSuffix(logged[0], " c1/etc/x") {
		t.Errorf("incus calls = %q, want a root-owned 0600 push to c1/etc/x", logged)
	}
}

// A failed help probe keeps the push that works on every client.
func TestPushDirectory_HelpProbeFailurePushesWithoutArchive(t *testing.T) {
	resetPushFlags(t)
	log := fakeIncusScript(t, `case "$*" in *"push --help") exit 1;; esac`)
	src := filepath.Join(t.TempDir(), "src")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := NewManager("c1").PushDirectory(src, "/"); err != nil {
		t.Fatalf("PushDirectory() error = %v", err)
	}
	want := "--project " + IncusProject + " file push -r " + src + " c1/"
	if logged := calls(t, log); len(logged) != 2 || logged[1] != want {
		t.Errorf("incus calls = %q, want [help probe, %q]", logged, want)
	}
}

// Without -H, a rename stages a copy on the host under the target name and
// only uses `incus file push`, so it also works on a stopped container (no
// exec).
func TestPushDirectory_RenameStagesOnHost(t *testing.T) {
	stubPushFlags(t, false, false)
	log := fakeIncusScript(t, `case "$*" in *"file push"*) ls -R "$6" > "$(dirname "$0")/staged.txt";; esac`)
	src := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "b.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := NewManager("c1").PushDirectory(src, "/tmp/renamed/"); err != nil {
		t.Fatalf("PushDirectory() error = %v", err)
	}
	logged := calls(t, log)
	if len(logged) != 1 || !strings.Contains(logged[0], " file push -r ") || !strings.HasSuffix(logged[0], "/renamed c1/tmp/") {
		t.Fatalf("incus calls = %q, want one push of a staged .../renamed to c1/tmp/", logged)
	}
	staged, err := os.ReadFile(filepath.Join(filepath.Dir(log), "staged.txt"))
	if err != nil || !strings.Contains(string(staged), "b.txt") {
		t.Errorf("staged copy = %q, %v; want the source tree", staged, err)
	}
	stage := strings.Fields(logged[0])[5]
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Errorf("staged copy %s should be removed after the push", stage)
	}
}

// The push sends each entry's owner as the client sees it.
// A copy staged by a non-root coi would carry coi's UID wherever the source
// has another (e.g. root) owner, and a hard link fails across filesystems.
// So a rename pushes the source tree itself through a staged link, with -H.
func TestPushDirectory_RenameWithFollowPushesSourceTree(t *testing.T) {
	stubPushFlags(t, true, true)
	log := fakeIncusScript(t, `for a; do prev=$cur; cur=$a; done
readlink "$prev" > "$(dirname "$0")/link.txt"`)
	source := filepath.Join(t.TempDir(), "src")
	if err := os.Mkdir(source, 0o755); err != nil {
		t.Fatal(err)
	}
	// A symlink in the tree is pushed as a link, so it keeps the -H push.
	if err := os.Symlink("missing", filepath.Join(source, "link")); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "via-link")
	if err := os.Symlink(source, src); err != nil {
		t.Fatal(err)
	}

	if err := NewManager("c1").PushDirectory(src, "/tmp/renamed"); err != nil {
		t.Fatalf("PushDirectory() error = %v", err)
	}
	logged := calls(t, log)
	push := "--project " + IncusProject + " file push -r --archive -H "
	if len(logged) != 1 || !strings.HasPrefix(logged[0], push) || !strings.HasSuffix(logged[0], "/renamed c1/tmp/") {
		t.Fatalf("incus calls = %q, want [%q<stage>/renamed c1/tmp/]", logged, push)
	}
	want, err := filepath.EvalSymlinks(source)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(log), "link.txt")); err != nil || strings.TrimSpace(string(b)) != want {
		t.Errorf("staged link points to %q, %v; want the real source %q", b, err, want)
	}
	stage := filepath.Dir(strings.Fields(logged[0])[7])
	if _, err := os.Lstat(stage); !os.IsNotExist(err) {
		t.Errorf("stage %s should be removed after the push", stage)
	}
	if _, err := os.Stat(source); err != nil {
		t.Errorf("source %s should be kept: %v", source, err)
	}
}

// The client refuses a FIFO, socket or device in a pushed tree, so such a
// tree is still pushed from a staged copy, which skips them. A symlinked
// source is checked through the link.
func TestPushDirectory_RenameWithFIFOStagesCopy(t *testing.T) {
	for _, viaLink := range []bool{false, true} {
		t.Run(fmt.Sprintf("via link %v", viaLink), func(t *testing.T) {
			stubPushFlags(t, true, true)
			log := fakeIncusScript(t, `for a; do prev=$cur; cur=$a; done
ls -A "$prev" > "$(dirname "$0")/staged.txt"`)
			src := filepath.Join(t.TempDir(), "src")
			if err := os.MkdirAll(filepath.Join(src, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("a"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(filepath.Join(src, "sub", "fifo"), 0o644); err != nil {
				t.Fatal(err)
			}
			if viaLink {
				link := filepath.Join(t.TempDir(), "via-link")
				if err := os.Symlink(src, link); err != nil {
					t.Fatal(err)
				}
				src = link
			}

			if err := NewManager("c1").PushDirectory(src, "/tmp/renamed"); err != nil {
				t.Fatalf("PushDirectory() error = %v", err)
			}
			logged := calls(t, log)
			push := "--project " + IncusProject + " file push -r --archive /"
			if len(logged) != 1 || !strings.HasPrefix(logged[0], push) || !strings.HasSuffix(logged[0], "/renamed c1/tmp/") {
				t.Fatalf("incus calls = %q, want [%q...<stage>/renamed c1/tmp/] (no -H)", logged, push)
			}
			if b, err := os.ReadFile(filepath.Join(filepath.Dir(log), "staged.txt")); err != nil || string(b) != "a.txt\nsub\n" {
				t.Errorf("staged copy holds %q, %v; want a.txt and sub", b, err)
			}
		})
	}
}

func TestPathKind(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    PathKind
		wantErr error
	}{
		{"directory lists its entries", `echo '["a.txt", "sub"]'`, PathDir, nil},
		{"empty directory", `echo '[]'`, PathDir, nil},
		{"file answers with content", `echo 'hello'`, PathOther, nil},
		{"missing path", `echo 'Error: Not Found' >&2; exit 1`, PathNone, nil},
		{"missing container", `echo 'Error: Instance not found' >&2; exit 1`, "", ErrContainerNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeIncusScript(t, tt.body)
			got, err := NewManager("c1").PathKind("/tmp/x y")
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("PathKind() error = %v, want %v", err, tt.wantErr)
				}
			} else if err != nil || got != tt.want {
				t.Fatalf("PathKind() = %q, %v; want %q", got, err, tt.want)
			}
			logged := calls(t, log)
			want := "query /1.0/instances/c1/files?path=%2Ftmp%2Fx+y&project=" + IncusProject
			if len(logged) != 1 || logged[0] != want {
				t.Errorf("incus calls = %q, want [%q] (no --project: query rejects it)", logged, want)
			}
		})
	}
}

// TestPathKindOtherFailure checks that a failure whose stderr does not say
// "not found" is returned with that stderr, not read as a missing path.
func TestPathKindOtherFailure(t *testing.T) {
	fakeIncusScript(t, `echo 'Error: Forbidden' >&2; exit 1`)
	got, err := NewManager("c1").PathKind("/root/x")
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Stderr != "Error: Forbidden" {
		t.Fatalf("PathKind() = %q, %v; want an *ExitError with the stderr", got, err)
	}
}
