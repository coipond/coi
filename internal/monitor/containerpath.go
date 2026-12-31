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
	fd, err := openInContainerResolve(pid, rel)
	if err != nil {
		return -1, err
	}
	if err := checkRootFilesystem(fd, pid); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// checkRootFilesystem returns EXDEV when fd is on a different filesystem than
// the container root of pid.
func checkRootFilesystem(fd, pid int) error {
	var target, root unix.Stat_t
	if err := unix.Fstat(fd, &target); err != nil {
		return err
	}
	if err := unix.Stat(fmt.Sprintf(procRootPattern, pid), &root); err != nil {
		return err
	}
	if target.Dev != root.Dev {
		return unix.EXDEV
	}
	return nil
}

// openLogInContainer opens rel inside the container root of pid for the log
// watcher. A log may live on its own mount (a bind-mounted /var/log), so the
// lookup may cross mounts; it still never leaves the container root and magic
// links are refused. A target on procfs or sysfs is refused with errPseudoFS:
// reading such a file (for example /proc/kmsg) can block the poll.
func openLogInContainer(pid int, rel string) (int, error) {
	fd, err := openInContainerResolve(pid, rel)
	if err != nil {
		return -1, err
	}
	if err := checkNotPseudoFS(fd); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// checkNotPseudoFS returns errPseudoFS when fd is on procfs or sysfs.
func checkNotPseudoFS(fd int) error {
	var sf unix.Statfs_t
	if err := unix.Fstatfs(fd, &sf); err != nil {
		return err
	}
	if sf.Type == unix.PROC_SUPER_MAGIC || sf.Type == unix.SYSFS_MAGIC {
		return errPseudoFS
	}
	return nil
}

// errPseudoFS marks a log path that resolved onto procfs or sysfs, where a
// read can block and never yields log lines.
var errPseudoFS = errors.New("pseudo-filesystem target")

// openContainerRoot opens the root of pid as an O_PATH directory fd; the
// caller closes it.
func openContainerRoot(pid int) (int, error) {
	return unix.Open(fmt.Sprintf(procRootPattern, pid),
		unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// openInRoot opens rel inside the root fd as an O_PATH fd, with extraFlags
// added to the open. The lookup never leaves the root and refuses magic links;
// mount crossings are allowed, the callers check the target.
func openInRoot(rootFd int, rel string, extraFlags uint64) (int, error) {
	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC | extraFlags,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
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

// openInContainerResolve opens rel as an O_PATH fd inside the container root
// of pid. Mount crossings are allowed; the callers check the target.
func openInContainerResolve(pid int, rel string) (int, error) {
	rootFd, err := openContainerRoot(pid)
	if err != nil {
		return -1, err
	}
	defer unix.Close(rootFd)
	return openInRoot(rootFd, rel, 0)
}

// errNoContainerRoot marks a container root the host cannot open: a non-root
// coi cannot read it, or the init process is already gone. Nothing looked up
// under it says anything about the container, so a caller must not read its
// failure as a path that is absent.
var errNoContainerRoot = errors.New("container root not readable")

// openInContainerNoFollow is openInContainerResolve with a final symlink left
// as itself: the caller asks what the link is, which a resolving lookup cannot
// answer. A root it cannot open comes back as errNoContainerRoot, so the
// caller tells it apart from a path that is not there.
func openInContainerNoFollow(pid int, rel string) (int, error) {
	rootFd, err := openContainerRoot(pid)
	if err != nil {
		return -1, fmt.Errorf("%w: %w", errNoContainerRoot, err)
	}
	defer unix.Close(rootFd)
	return openInRoot(rootFd, rel, unix.O_NOFOLLOW)
}

// fdPath is the path that reopens fd's target by name. fanotify_mark refuses
// an O_PATH fd passed directly, and inotify_add_watch and a reader need a
// name; /proc/self/fd/N resolves to the very inode the fd refers to.
func fdPath(fd int) string {
	return "/proc/self/fd/" + strconv.Itoa(fd)
}
