package monitor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestOpenInContainer checks the lookup stays inside the fake container
// root: symlinks land on the target the root sees, absolute and ".." links
// are clamped to it, and a target that exists only beside the root is not
// found.
func TestOpenInContainer(t *testing.T) {
	root := fakeProcRoot(t)
	dir := filepath.Dir(root)

	for _, d := range []string{filepath.Join(root, "data"), filepath.Join(dir, "outside")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{
		filepath.Join(root, "etc", "real"),
		filepath.Join(root, "etc", "passwd"),
		filepath.Join(root, "data", "target"),
		filepath.Join(dir, "outside", "passwd"),
	} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for l, target := range map[string]string{
		"etc/abs":     "/etc/passwd",
		"etc/rel":     "../data/target",
		"etc/clamp":   "../../../../etc/passwd",
		"etc/dirlink": "/data",
		"etc/beside":  filepath.Join(dir, "outside", "passwd"),
		"etc/loop":    "loop",
	} {
		if err := os.Symlink(target, filepath.Join(root, l)); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		rel     string
		want    string // path of the expected target; "" with wantErr
		wantErr error  // expected errno, nil for success
	}{
		{"etc/real", filepath.Join(root, "etc", "real"), nil},
		{"etc/abs", filepath.Join(root, "etc", "passwd"), nil},
		{"etc/rel", filepath.Join(root, "data", "target"), nil},
		{"etc/clamp", filepath.Join(root, "etc", "passwd"), nil},
		{"etc/dirlink/target", filepath.Join(root, "data", "target"), nil},
		{"etc/missing", "", unix.ENOENT},
		{"etc/beside", "", unix.ENOENT},
		{"etc/loop", "", unix.ELOOP},
	} {
		fd, err := openInContainer(1, tc.rel)
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("openInContainer(%q): err %v, want %v", tc.rel, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("openInContainer(%q): %v", tc.rel, err)
			continue
		}
		var st unix.Stat_t
		if ferr := unix.Fstat(fd, &st); ferr != nil {
			unix.Close(fd)
			t.Fatalf("Fstat(%q): %v", tc.rel, ferr)
		}
		unix.Close(fd)
		if want := inodeOf(t, tc.want); st.Dev != want.dev || st.Ino != want.ino {
			t.Errorf("openInContainer(%q) opened dev %d ino %d, want %s", tc.rel, st.Dev, st.Ino, tc.want)
		}
	}

	if _, err := openInContainer(999999, "etc/real"); err == nil {
		t.Error("an unknown PID resolved")
	}
}

// TestOpenInContainer_OtherFilesystem checks a target on a different
// filesystem than the container root is refused and its fd closed: its st_dev
// differs from the root's. /proc is such a filesystem for the calling process
// itself.
func TestOpenInContainer_OtherFilesystem(t *testing.T) {
	before := countOpenFds(t)
	if _, err := openInContainer(os.Getpid(), "proc/version"); !errors.Is(err, unix.EXDEV) {
		t.Fatalf("err %v, want EXDEV", err)
	}
	if after := countOpenFds(t); after != before {
		t.Errorf("the other-filesystem refusal left fds behind: %d before, %d after", before, after)
	}
}

// TestOpenInContainer_MagicLink checks magic links inside the lookup are
// refused. Pointing the pattern at /proc/<pid> makes the lookup walk through
// /proc/<pid>/root, itself a magic link: RESOLVE_NO_MAGICLINKS refuses it, so
// the lookup stays inside the fake root.
func TestOpenInContainer_MagicLink(t *testing.T) {
	old := procRootPattern
	procRootPattern = "/proc/%d"
	t.Cleanup(func() { procRootPattern = old })
	if _, err := openInContainer(os.Getpid(), "root/etc/passwd"); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("err %v, want ELOOP", err)
	}
}

// TestOpenInContainer_Retries checks the retry paths of the openat2 call:
// EINTR and EAGAIN are retried, endless EAGAIN gives up at the bound, and
// any other error is returned at once.
func TestOpenInContainer_Retries(t *testing.T) {
	root := fakeProcRoot(t)
	if err := os.WriteFile(filepath.Join(root, "etc", "real"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := openat2
	t.Cleanup(func() { openat2 = old })

	for _, tc := range []struct {
		name      string
		err       error
		failFor   int
		wantErr   error
		wantCalls int
	}{
		{"EINTR then success", unix.EINTR, 1, nil, 2},
		{"EAGAIN then success", unix.EAGAIN, 1, nil, 2},
		{"endless EAGAIN gives up", unix.EAGAIN, 100, unix.EAGAIN, openatRetries + 1},
		{"ENOSYS returns at once", unix.ENOSYS, 100, unix.ENOSYS, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			openat2 = func(int, string, *unix.OpenHow) (int, error) {
				calls++
				if calls <= tc.failFor {
					return -1, tc.err
				}
				return unix.Open(filepath.Join(root, "etc", "real"), unix.O_PATH|unix.O_CLOEXEC, 0)
			}
			fd, err := openInContainer(1, "etc/real")
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("err %v, want success", err)
				}
				unix.Close(fd)
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err %v, want %v", err, tc.wantErr)
			}
			if calls != tc.wantCalls {
				t.Errorf("openat2 called %d times, want %d", calls, tc.wantCalls)
			}
		})
	}
}

// countOpenFds counts this process's open descriptors.
func countOpenFds(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// TestOpenInContainer_ClosesFds checks openInContainer leaves no fd behind:
// the root fd is closed on every path and the caller owns the returned one.
func TestOpenInContainer_ClosesFds(t *testing.T) {
	root := fakeProcRoot(t)
	if err := os.WriteFile(filepath.Join(root, "etc", "real"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := countOpenFds(t)
	fd, err := openInContainer(1, "etc/real")
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(fd)
	if after := countOpenFds(t); after != before {
		t.Errorf("a successful open left fds behind: %d before, %d after", before, after)
	}
	if _, err := openInContainer(1, "etc/missing"); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("err %v, want ENOENT", err)
	}
	if after := countOpenFds(t); after != before {
		t.Errorf("a failed open left fds behind: %d before, %d after", before, after)
	}
}

// ownMountDir returns a fresh directory on a mount of its own (a tmpfs), for
// checks that a lookup or a watch crosses mounts. The test skips when no such
// mount is available; the directory is removed on cleanup.
func ownMountDir(t *testing.T, prefix string) string {
	t.Helper()
	var rootSt, shmSt unix.Stat_t
	if err := unix.Stat("/", &rootSt); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat("/dev/shm", &shmSt); err != nil || shmSt.Dev == rootSt.Dev {
		t.Skip("/dev/shm is not its own mount")
	}
	dir := filepath.Join("/dev/shm", fmt.Sprintf("%s-%d", prefix, os.Getpid()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// TestOpenLogInContainer checks the log lookup: a target on its own mount is
// opened (a bind-mounted /var/log), procfs and sysfs targets are refused,
// and the lookup still stays inside the container root and refuses magic
// links.
func TestOpenLogInContainer(t *testing.T) {
	if _, err := openLogInContainer(os.Getpid(), "proc/version"); !errors.Is(err, errPseudoFS) {
		t.Errorf("procfs: err %v, want errPseudoFS", err)
	}
	var sf unix.Statfs_t
	if err := unix.Statfs("/sys", &sf); err == nil && sf.Type == unix.SYSFS_MAGIC {
		if _, err := openLogInContainer(os.Getpid(), "sys"); !errors.Is(err, errPseudoFS) {
			t.Errorf("sysfs: err %v, want errPseudoFS", err)
		}
	}

	// A target on its own mount opens.
	dir := ownMountDir(t, "coi-opentest")
	target := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := openLogInContainer(os.Getpid(), "dev/shm/"+filepath.Base(dir)+"/auth.log")
	if err != nil {
		t.Fatalf("own-mount log: %v", err)
	}
	var st unix.Stat_t
	ferr := unix.Fstat(fd, &st)
	unix.Close(fd)
	if ferr != nil {
		t.Fatal(ferr)
	}
	if want := inodeOf(t, target); st.Dev != want.dev || st.Ino != want.ino {
		t.Errorf("own-mount log opened dev %d ino %d, want %s", st.Dev, st.Ino, target)
	}

	// Crossing mounts is allowed, leaving the root is not: RESOLVE_IN_ROOT
	// clamps the lookup, so a target that exists only beside the root is not
	// found.
	root := fakeProcRoot(t)
	dir2 := filepath.Dir(root)
	if err := os.WriteFile(filepath.Join(dir2, "outside"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir2, "outside"), filepath.Join(root, "etc", "beside")); err != nil {
		t.Fatal(err)
	}
	if _, err := openLogInContainer(1, "etc/beside"); !errors.Is(err, unix.ENOENT) {
		t.Errorf("beside: err %v, want ENOENT", err)
	}

	old := procRootPattern
	procRootPattern = "/proc/%d"
	t.Cleanup(func() { procRootPattern = old })
	if _, err := openLogInContainer(os.Getpid(), "root/etc/passwd"); !errors.Is(err, unix.ELOOP) {
		t.Errorf("magic link: err %v, want ELOOP", err)
	}
}

// TestOpenInContainer_BindMount checks a file reached through a bind mount
// of the container root's own filesystem is still opened: the bind shares
// the root's st_dev. The test skips when it may not mount.
func TestOpenInContainer_BindMount(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "shadow"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	mnt := filepath.Join(base, "1", "etc")
	if err := os.MkdirAll(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(src, mnt, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind mount: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(mnt, 0) })

	old := procRootPattern
	procRootPattern = base + "/%d"
	t.Cleanup(func() { procRootPattern = old })

	fd, err := openInContainer(1, "etc/shadow")
	if err != nil {
		t.Fatalf("a file behind a bind mount of the root's filesystem: %v", err)
	}
	unix.Close(fd)
}

// TestOpenLogInContainer_ClosesFds checks the log lookup closes its fd on the
// pseudo-filesystem refusal, not only on success.
func TestOpenLogInContainer_ClosesFds(t *testing.T) {
	before := countOpenFds(t)
	if _, err := openLogInContainer(os.Getpid(), "proc/version"); !errors.Is(err, errPseudoFS) {
		t.Fatalf("err %v, want errPseudoFS", err)
	}
	if after := countOpenFds(t); after != before {
		t.Errorf("the pseudo-filesystem refusal left fds behind: %d before, %d after", before, after)
	}
}
