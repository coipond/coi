package monitor

import (
	"errors"
	"fmt"
	"strconv"

	"golang.org/x/sys/unix"
)

// openat2 is the openat2(2) syscall. Same-package tests replace it.
var openat2 = unix.Openat2

// openatRetries bounds the EINTR and EAGAIN retries of openInContainer.
const openatRetries = 4

// openInContainer opens the container-root-relative path rel inside the root
// of the process pid and returns an O_PATH fd for the result; the caller
// closes it. The lookup never leaves that root: absolute symlinks and ".."
// resolve inside it and magic links are refused. A target on a different
// filesystem than the container root is refused with EXDEV, so a watched
// file stays on the root's own filesystem; a bind mount of the root's files
// shares its st_dev and stays watched. An O_PATH open raises no FAN_OPEN or
// FAN_OPEN_PERM event, so coi never waits on itself when the target is a
// marked file. openat2 needs Linux 5.6; a kernel without it gets ENOSYS,
// never a lookup by path instead.
func openInContainer(pid int, rel string) (int, error) {
	fd, err := openInContainerResolve(pid, rel,
		unix.RESOLVE_IN_ROOT|unix.RESOLVE_NO_MAGICLINKS)
	if err != nil {
		return -1, err
	}
	var target, root unix.Stat_t
	if err := unix.Fstat(fd, &target); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if err := unix.Stat(fmt.Sprintf(procRootPattern, pid), &root); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if target.Dev != root.Dev {
		unix.Close(fd)
		return -1, unix.EXDEV
	}
	return fd, nil
}

// openLogInContainer opens rel inside the container root of pid for the log
// watcher. A log may live on its own mount (a bind-mounted /var/log), so the
// lookup may cross mounts; it still never leaves the container root and magic
// links are refused. A target on procfs or sysfs is refused with errPseudoFS:
// reading such a file (for example /proc/kmsg) can block the poll.
func openLogInContainer(pid int, rel string) (int, error) {
	fd, err := openInContainerResolve(pid, rel,
		unix.RESOLVE_IN_ROOT|unix.RESOLVE_NO_MAGICLINKS)
	if err != nil {
		return -1, err
	}
	var sf unix.Statfs_t
	if err := unix.Fstatfs(fd, &sf); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if sf.Type == unix.PROC_SUPER_MAGIC || sf.Type == unix.SYSFS_MAGIC {
		unix.Close(fd)
		return -1, errPseudoFS
	}
	return fd, nil
}

// errPseudoFS marks a log path that resolved onto procfs or sysfs, where a
// read can block and never yields log lines.
var errPseudoFS = errors.New("pseudo-filesystem target")

// openInContainerResolve opens rel as an O_PATH fd inside the container root
// of pid; resolve carries the openat2 RESOLVE_* flags of the lookup.
func openInContainerResolve(pid int, rel string, resolve uint64) (int, error) {
	rootFd, err := unix.Open(fmt.Sprintf(procRootPattern, pid),
		unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(rootFd)

	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: resolve,
	}
	for attempt := 0; ; attempt++ {
		fd, err := openat2(rootFd, rel, how)
		switch {
		case err == nil:
			return fd, nil
		case !errors.Is(err, unix.EINTR) && !errors.Is(err, unix.EAGAIN), attempt >= openatRetries:
			return -1, err
		}
	}
}

// fdPath is the path that reopens fd's target by name. fanotify_mark and
// inotify_add_watch refuse an O_PATH fd passed directly, and a reader needs
// a name, but resolving /proc/self/fd/N lands on the very inode the fd
// refers to: it cannot point elsewhere.
func fdPath(fd int) string {
	return "/proc/self/fd/" + strconv.Itoa(fd)
}
