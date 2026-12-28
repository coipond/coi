package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/policyaudit"
	"golang.org/x/sys/unix"
)

// secretWatchPoll is how often SecretMaskWatcher checks the paths without a
// file event: inotify does not report every change (network and virtiofs
// workspaces) and can be unavailable.
var secretWatchPoll = 2 * time.Second

// Setting masks again is tried secretMaskAttempts times, secretMaskRetryWait
// apart after an error.
const secretMaskAttempts = 5

var secretMaskRetryWait = 500 * time.Millisecond

// errSecretKeepsChanging reports a path that was replaced again during every
// attempt to mask it.
var errSecretKeepsChanging = errors.New("the file is replaced again and again")

// fileID tells a file from another one at the same path. The birth time is
// part of it because some filesystems give a new file the inode number of
// the one just deleted.
type fileID struct {
	devMajor, devMinor uint32
	ino                uint64
	birth              unix.StatxTimestamp
}

// maskedFile is what a masked path resolves to on the host. The zero value
// means that nothing is there.
type maskedFile struct {
	secretMask
	id fileID
}

// secretMaskSet is the secret masks of one container, read from its devices,
// and the host files they were last seen to cover.
type secretMaskSet struct {
	mgr                *container.Manager
	workspace          string // host path
	workspaceResolved  string
	containerWorkspace string
	shift              bool
	paths              []string              // workspace-relative
	covered            map[string]maskedFile // by path; an entry that differs from the host is stale
}

// HasSecretMasks reports whether the container has secret mask devices. A
// container whose devices cannot be read counts as having some.
func HasSecretMasks(containerName string) bool {
	disks, err := container.NewManager(containerName).DiskDevices()
	if err != nil {
		return true
	}
	for name := range disks {
		if strings.HasPrefix(name, maskDevicePrefix) {
			return true
		}
	}
	return false
}

// loadSecretMasks reads the container's secret masks. Every path is stale.
func loadSecretMasks(containerName string) (*secretMaskSet, error) {
	mgr := container.NewManager(containerName)
	disks, err := mgr.DiskDevices()
	if err != nil {
		return nil, fmt.Errorf("read the devices of %s: %w", containerName, err)
	}
	ws, ok := disks["workspace"]
	if !ok {
		return nil, fmt.Errorf("%s has no workspace device", containerName)
	}
	resolved, err := filepath.EvalSymlinks(ws.Source)
	if err != nil {
		return nil, err
	}
	s := &secretMaskSet{
		mgr: mgr, workspace: ws.Source, workspaceResolved: resolved,
		containerWorkspace: ws.Path, covered: map[string]maskedFile{},
	}
	for name, d := range disks {
		if !strings.HasPrefix(name, maskDevicePrefix) {
			continue
		}
		rel, err := filepath.Rel(ws.Path, d.Path)
		if err != nil {
			return nil, err
		}
		s.shift = d.Shift
		s.paths = append(s.paths, rel)
	}
	sort.Strings(s.paths)
	return s, nil
}

// lookup returns the file that path names on the host now.
func (s *secretMaskSet) lookup(path string) (maskedFile, error) {
	m, err := resolveSecretPath(s.workspace, s.workspaceResolved, path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, errSecretOutsideWorkspace) {
		return maskedFile{}, nil
	}
	if err != nil {
		return maskedFile{}, err
	}
	st, err := statx(filepath.Join(s.workspaceResolved, m.relPath))
	if errors.Is(err, fs.ErrNotExist) {
		return maskedFile{}, nil
	}
	if err != nil {
		return maskedFile{}, err
	}
	return maskedFile{m, fileID{st.Dev_major, st.Dev_minor, st.Ino, st.Btime}}, nil
}

// statx reads a file's identity and change time without following a symlink.
func statx(path string) (unix.Statx_t, error) {
	var st unix.Statx_t
	err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_INO|unix.STATX_BTIME|unix.STATX_CTIME, &st)
	return st, err
}

// coverUnchangedSince records the files that were not replaced after since as
// covered. Renaming a file or directory into place sets its change time, so
// one whose own change time and that of its parents is older is still the one
// that was masked.
func (s *secretMaskSet) coverUnchangedSince(since time.Time) {
	for _, path := range s.paths {
		cur, err := s.lookup(path)
		if err != nil || cur == (maskedFile{}) || s.changedAfter(path, since) {
			continue
		}
		s.covered[path] = cur
	}
}

// changedAfter reports whether path or a directory above it in the workspace
// has a change time after since.
func (s *secretMaskSet) changedAfter(path string, since time.Time) bool {
	for p := path; p != "."; p = filepath.Dir(p) {
		st, err := statx(filepath.Join(s.workspace, p))
		if err != nil || time.Unix(st.Ctime.Sec, int64(st.Ctime.Nsec)).After(since) {
			return true
		}
	}
	return false
}

// stale returns the paths whose file is not the covered one, with the file
// there now. A path with no file has nothing to hide: it is not stale, and
// any file that appears there later is.
func (s *secretMaskSet) stale() map[string]maskedFile {
	out := map[string]maskedFile{}
	for _, path := range s.paths {
		cur, err := s.lookup(path)
		switch {
		case err != nil:
			// Unknown, not replaced: looked up again at the next check.
		case cur == (maskedFile{}):
			delete(s.covered, path)
		case cur != s.covered[path]:
			out[path] = cur
		}
	}
	return out
}

// maskStale masks every stale path and returns the paths it masked. It ends
// only once no path is stale, so a file replaced during the change is masked
// too. The caller has frozen the container.
func (s *secretMaskSet) maskStale() (masked []string, err error) {
	for attempt := 0; ; attempt++ {
		stale := s.stale()
		if len(stale) == 0 {
			sort.Strings(masked)
			return slices.Compact(masked), nil
		}
		if attempt == secretMaskAttempts {
			if err == nil {
				err = errSecretKeepsChanging
			}
			return nil, err
		}
		if err = s.mask(stale); err != nil {
			time.Sleep(secretMaskRetryWait)
			continue
		}
		for path := range stale {
			masked = append(masked, path)
		}
	}
}

// mask makes Incus mount the masks of the files in stale again, in one update
// of their devices: the devices never leave the container's config, where
// RehideSecrets and the next start find them.
func (s *secretMaskSet) mask(stale map[string]maskedFile) error {
	emptyFile, emptyDir, err := ensureMaskSources()
	if err != nil {
		return err
	}
	// Read now, not remembered: another process may have set the masks again.
	current, err := s.mgr.DiskDevices()
	if err != nil {
		return fmt.Errorf("read the devices of %s: %w", s.mgr.ContainerName, err)
	}
	var devices []container.DiskMount
	for path, f := range stale {
		s.covered[path] = f
	}
	for _, f := range stale {
		// Incus cannot mount on a path inside the empty directory.
		if s.belowMaskedDir(f.relPath) {
			continue
		}
		d := container.DiskMount{
			Name: maskDeviceName(f.relPath), Source: emptyFile,
			Path: filepath.Join(s.containerWorkspace, f.relPath), Shift: s.shift, Readonly: true,
		}
		if f.isDir {
			d.Source = emptyDir
		}
		// Incus mounts a device again only when its config changes, so
		// switch between two spellings of the source.
		if current[d.Name].Source == d.Source {
			d.Source = filepath.Dir(d.Source) + "/./" + filepath.Base(d.Source)
		}
		devices = append(devices, d)
	}
	if err := s.mgr.MountDisks(devices); err != nil {
		for path := range stale {
			delete(s.covered, path)
		}
		return err
	}
	return nil
}

// belowMaskedDir reports whether rel is inside a directory that is masked.
func (s *secretMaskSet) belowMaskedDir(rel string) bool {
	for _, c := range s.covered {
		if c.isDir && c.relPath != rel && underAny(rel, []string{c.relPath}) {
			return true
		}
	}
	return false
}

// RehideSecrets sets every secret mask of the container again. Its caller
// resumes a container that stayed frozen because this failed before.
func RehideSecrets(containerName string) error {
	masks, err := loadSecretMasks(containerName)
	if err != nil {
		return err
	}
	_, err = masks.maskStale()
	return err
}

// SecretMaskWatcher keeps the secret_paths files of a running container
// hidden: the kernel detaches a mask when the host replaces the file under
// it, by a rename or by deleting and creating it. The watcher then freezes
// the container, sets the mask again and unfreezes it.
type SecretMaskWatcher struct {
	ContainerName string
	// Since is when the container was about to start with its masks set.
	Since time.Time
	// OnRehidden is called after masks were set again, from any goroutine.
	OnRehidden func(paths []string)
	// OnFailed is called when a mask could not be set again; frozen reports
	// whether the container is frozen.
	OnFailed func(err error, frozen bool)
	// Warn receives problems that do not end the watch.
	Warn func(string)

	masks *secretMaskSet
	// gaveUp is set when a mask could not be set again. The container is
	// left frozen, so nothing is tried until someone resumes it.
	gaveUp  bool
	reports sync.WaitGroup // of OnRehidden calls
}

// Start runs the watcher until the returned stop is called. stop waits for a
// change in progress, so it never leaves the container frozen halfway.
func (w *SecretMaskWatcher) Start(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.run(ctx)
		w.reports.Wait()
	}()
	return func() {
		cancel()
		<-done
	}
}

// run takes the container's watch lock, reads its masks and checks them on
// every file event and every secretWatchPoll until ctx ends. Of two
// watchers of one container the second waits for the lock.
func (w *SecretMaskWatcher) run(ctx context.Context) {
	ticker := time.NewTicker(secretWatchPoll)
	defer ticker.Stop()
	next := func(events <-chan struct{}) bool {
		select {
		case <-ctx.Done():
			return false
		case <-events:
		case <-ticker.C:
		}
		return ctx.Err() == nil
	}

	lock, err := lockSecretWatch(w.ContainerName)
	for ; err != nil; lock, err = lockSecretWatch(w.ContainerName) {
		if !errors.Is(err, flock.ErrBusy) {
			w.Warn(fmt.Sprintf("Warning: secret_paths watch runs without its lock: %v", err))
			break
		}
		if !next(nil) {
			return
		}
	}
	if lock != nil {
		defer lock.Close()
	}

	warned := false
	for {
		if w.masks, err = loadSecretMasks(w.ContainerName); err == nil {
			break
		}
		if !warned {
			warned = true
			w.Warn(fmt.Sprintf("Warning: secret_paths files are not watched yet: %v", err))
		}
		if !next(nil) {
			return
		}
	}

	dirs, err := newDirWatch()
	if err != nil {
		w.Warn(fmt.Sprintf("Warning: no file events for secret_paths, checking every %s: %v", secretWatchPoll, err))
	} else {
		defer dirs.Close()
	}
	// Before the lookups: a change after them must raise an event.
	dirs.add(w.masks)
	w.masks.coverUnchangedSince(w.Since)
	for {
		w.check(ctx)
		// The check can cover a symlink's target in another directory.
		dirs.add(w.masks)
		if !next(dirs.events()) {
			return
		}
		dirs.add(w.masks)
	}
}

// lockSecretWatch takes the lock that keeps a container to one watcher.
func lockSecretWatch(containerName string) (*os.File, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(home, ".coi", "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return flock.TryLock(filepath.Join(dir, containerName+".secrets.lock"))
}

// check masks the replaced files, if any, with the container frozen.
func (w *SecretMaskWatcher) check(ctx context.Context) {
	if len(w.masks.stale()) == 0 {
		return
	}
	if w.gaveUp {
		if status, listed, err := container.ListedStatusContext(ctx, w.ContainerName); err != nil || !listed || !container.StatusIsRunning(status) {
			return
		}
		w.gaveUp = false
	}
	// A stop of the watcher must not interrupt the change: it would leave
	// the container frozen.
	ctx = context.WithoutCancel(ctx)
	defer container.LockFreeze(ctx, w.ContainerName)()

	alreadyFrozen, freezeErr := container.Freeze(ctx, w.ContainerName)
	if freezeErr != nil && w.stopped(ctx) {
		return
	}
	// Not frozen, the masks are still set again: that ends the exposure.
	masked, err := w.masks.maskStale()
	if err == nil && freezeErr == nil && !alreadyFrozen {
		err = w.unfreeze(ctx)
	}
	if err != nil {
		w.giveUp(ctx, err, freezeErr == nil)
		return
	}
	if len(masked) == 0 {
		return // deleted again meanwhile
	}
	// In the background: the next replacement must not wait for it.
	w.reports.Go(func() {
		if err := container.SetSecretsRehiddenAt(ctx, w.ContainerName); err != nil {
			w.Warn(fmt.Sprintf("Warning: failed to record that secret_paths files were hidden again: %v", err))
		}
		policyaudit.WriteOrWarn(w.Warn, w.ContainerName, secretMaskDecision(masked, policyaudit.ActionApplied, "the host replaced the file; it is hidden again and may have been readable for a moment"))
		w.OnRehidden(masked)
	})
}

// unfreeze resumes the container after a change. A container that is not
// frozen any more needs nothing.
func (w *SecretMaskWatcher) unfreeze(ctx context.Context) error {
	err := container.Unfreeze(w.ContainerName)
	if err == nil {
		return nil
	}
	status, listed, statusErr := container.ListedStatusContext(ctx, w.ContainerName)
	if statusErr == nil && (!listed || !container.StatusIsFrozen(status)) {
		return nil
	}
	return fmt.Errorf("unfreeze: %w", err)
}

// giveUp leaves the container frozen and reports cause.
func (w *SecretMaskWatcher) giveUp(ctx context.Context, cause error, frozen bool) {
	if w.stopped(ctx) {
		return
	}
	w.gaveUp = true
	if !frozen {
		_, err := container.Freeze(ctx, w.ContainerName)
		frozen = err == nil
	}
	if err := container.SetStateReason(ctx, w.ContainerName, container.StateReasonSecretPaths); err != nil {
		w.Warn(fmt.Sprintf("Warning: failed to record why %s is frozen: %v", w.ContainerName, err))
	}
	policyaudit.WriteOrWarn(w.Warn, w.ContainerName, secretMaskDecision(w.masks.paths, policyaudit.ActionRefused, fmt.Sprintf("a replaced file could not be hidden again: %v", cause)))
	w.OnFailed(cause, frozen)
}

// stopped reports whether the container is known to be stopped or deleted.
func (w *SecretMaskWatcher) stopped(ctx context.Context) bool {
	status, listed, err := container.ListedStatusContext(ctx, w.ContainerName)
	return err == nil && (!listed || container.StatusIsStopped(status))
}

// secretMaskDecision is the audit record of a change to the masks of paths.
func secretMaskDecision(paths []string, action policyaudit.Action, reason string) policyaudit.Decision {
	return policyaudit.Decision{
		Point: policyaudit.PointSecretMask, Action: action,
		Title: "secret_paths file replaced on the host", Reason: reason, Resource: strings.Join(paths, ", "),
	}
}

// dirWatch reports changes to the entries of directories that lie on the way
// to a masked path. Other files in these directories can change all the time,
// and a check looks at every mask. A nil dirWatch reports nothing.
type dirWatch struct {
	fd    int // f.Fd() would make reads blocking, so Close could not end them
	f     *os.File
	names atomic.Pointer[map[string]bool] // entry names on the way to a mask
	wake  chan struct{}
}

// newDirWatch is startDirWatch; tests replace it.
var newDirWatch = startDirWatch

// startDirWatch starts an inotify watch without directories.
func startDirWatch() (*dirWatch, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify: %w", err)
	}
	d := &dirWatch{fd: fd, f: os.NewFile(uintptr(fd), "inotify"), wake: make(chan struct{}, 1)}
	d.names.Store(&map[string]bool{})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := d.f.Read(buf)
			if err != nil {
				return
			}
			if namesAny(buf[:n], *d.names.Load()) {
				d.notify()
			}
		}
	}()
	return d, nil
}

// namesAny reports whether one of the inotify events in buf is about an entry
// in names, or about none: lost events and an ended watch carry no name.
func namesAny(buf []byte, names map[string]bool) bool {
	for len(buf) >= unix.SizeofInotifyEvent {
		// The name's length is the last field of the header.
		end := unix.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(buf[unix.SizeofInotifyEvent-4:]))
		if end > len(buf) {
			return true
		}
		name, _, _ := bytes.Cut(buf[unix.SizeofInotifyEvent:end], []byte{0})
		if len(name) == 0 || names[string(name)] {
			return true
		}
		buf = buf[end:]
	}
	return false
}

// notify makes events receive, once for all changes since the last time.
func (d *dirWatch) notify() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// events receives after a change.
func (d *dirWatch) events() <-chan struct{} {
	if d == nil {
		return nil
	}
	return d.wake
}

// Close ends the watch.
func (d *dirWatch) Close() { _ = d.f.Close() }

// add watches the directories between the workspace and each masked path and
// the file it resolves to. Adding a watched directory again does nothing, so
// it also picks up a directory that was replaced. A symlink between a masked
// path and its file is left to the poll.
func (d *dirWatch) add(s *secretMaskSet) {
	if d == nil {
		return
	}
	names, seen := map[string]bool{}, map[string]bool{}
	for _, path := range s.paths {
		for _, p := range []string{path, s.covered[path].relPath} {
			for p != "" && p != "." {
				names[filepath.Base(p)] = true
				p = filepath.Dir(p)
				if seen[p] {
					break
				}
				seen[p] = true
				// A directory that cannot be watched is left to the poll.
				_, _ = unix.InotifyAddWatch(d.fd, filepath.Join(s.workspace, p),
					unix.IN_CREATE|unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_ONLYDIR)
			}
		}
	}
	old := *d.names.Swap(&names)
	for name := range names {
		if !old[name] {
			// Its events were dropped until now, so check once more.
			d.notify()
			return
		}
	}
}
