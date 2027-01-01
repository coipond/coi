package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/policyaudit"
	"golang.org/x/sys/unix"
)

// secretWatchPoll is how often SecretMaskWatcher checks the paths without a
// file event: inotify does not report every change (network and virtiofs
// workspaces) and can be unavailable. The check compares file identities, so
// it alone cannot see a file that was deleted and linked back with the same
// inode: only the events tell that.
var secretWatchPoll = 2 * time.Second

// Setting masks again is tried secretMaskAttempts times, secretMaskRetryWait
// apart after an error. The files can be read until then, so the wait is short.
const secretMaskAttempts = 5

var secretMaskRetryWait = 200 * time.Millisecond

// errSecretKeepsChanging reports a path that was replaced again during every
// attempt to mask it.
var errSecretKeepsChanging = errors.New("the file is replaced again and again")

// stopGrace is how long a container that is already stopping may take to end
// before its stop is forced, when a mask cannot be set again.
var stopGrace = 5 * time.Second

// forceStopWait bounds that forced stop.
const forceStopWait = time.Minute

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
	// unsure holds the paths that may have lost their mask although their file
	// looks the same. To set a mask again, Incus first removes the one that is
	// there, so dropHidden looks at the container's mounts before that.
	unsure map[string]bool
	dirs   *dirWatch // nil without file events
}

// RefuseFrozenWithMasks refuses a launch on a frozen container that has
// secret masks. A start would resume it, although the host may have replaced a
// file: only `coi unfreeze` and `coi container start` set the masks first. And
// it is no leftover to delete: coi itself leaves a container frozen when a
// mask cannot be set again.
func RefuseFrozenWithMasks(containerName string) error {
	if !container.HasSecretMasks(containerName) {
		return nil
	}
	status, _, err := container.ListedStatus(containerName)
	if err != nil {
		return fmt.Errorf("failed to check if container is frozen: %w", err)
	}
	if !container.StatusIsFrozen(status) {
		return nil
	}
	return fmt.Errorf("container %[1]s is frozen: run 'coi unfreeze %[1]s' to hide its secret_paths files again and resume it, or 'coi kill %[1]s' to remove it", containerName)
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
		containerWorkspace: ws.Path, covered: map[string]maskedFile{}, unsure: map[string]bool{},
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

// stale returns the paths that may not be masked, with the file there now: a
// path whose file is not the covered one, one that was never looked at, and
// one that is unsure. A path that had a file event is unsure even when its
// file is the same: deleting it dropped the mask, and the same inode can be
// linked back. A path with no file has nothing to hide, but a file that comes
// back there is unsure too: a renamed file keeps its mask.
func (s *secretMaskSet) stale() map[string]maskedFile {
	touched, lost := s.dirs.take()
	out := map[string]maskedFile{}
	for _, path := range s.paths {
		old, known := s.covered[path]
		masked := path
		if known {
			masked = old.relPath // a new symlink to the same file keeps its mask
		}
		if lost || underAny(masked, touched) {
			s.unsure[path] = true
		}
		cur, err := s.lookup(path)
		switch {
		case err != nil:
			// Unknown, not replaced: looked up again at the next check.
		case cur == (maskedFile{}):
			s.unsure[path] = true
		case known && cur.id != old.id:
			delete(s.unsure, path) // another file: the mask is gone for sure
			out[path] = cur
		case s.unsure[path] || cur != old:
			s.unsure[path] = true
			out[path] = cur
		}
	}
	return out
}

// dropHidden removes the paths from stale whose mask is still in place. It
// looks only at the unsure ones, or at every one when all is set.
func (s *secretMaskSet) dropHidden(ctx context.Context, stale map[string]maskedFile, all bool) error {
	check := maps.Clone(stale)
	if !all {
		maps.DeleteFunc(check, func(path string, _ maskedFile) bool { return !s.unsure[path] })
	}
	if len(check) == 0 {
		return nil
	}
	mounts, err := container.MountPoints(ctx, s.mgr.ContainerName)
	if err != nil {
		return err
	}
	drop := func(hidden func(relPath string) bool) {
		for path, f := range check {
			if hidden(f.relPath) {
				s.covered[path] = f
				delete(s.unsure, path)
				delete(stale, path)
			}
		}
	}
	drop(func(rel string) bool { return mounts[filepath.Join(s.containerWorkspace, rel)] })
	drop(s.belowMaskedDir) // now that the masked directories are known
	return nil
}

// maskStale masks every stale path and returns the paths it masked. It ends
// only once no path is stale, so a file replaced during the change is masked
// too. all makes it set every stale mask without looking whether it is in
// place, for a container that is frozen: nothing can read a file while its
// mask is replaced. Otherwise verify makes it look for each of them, not only
// for the unsure ones, and the update also sets SecretsRehiddenAtConfigKey.
func (s *secretMaskSet) maskStale(ctx context.Context, all, verify bool, warn func(string)) (masked []string, err error) {
	for attempt := 0; ; attempt++ {
		stale := s.stale()
		if !all && len(stale) > 0 {
			// A failed or overtaken update can have set some of the masks.
			if mountErr := s.dropHidden(ctx, stale, verify || attempt > 0); mountErr != nil {
				warn(fmt.Sprintf("Warning: cannot tell which secret_paths masks are in place, setting them again: %v", mountErr))
			}
		}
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
		if err = s.mask(stale, !all); err != nil {
			if isStoppingErr(err) {
				return nil, err // no update works until the container has stopped
			}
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
// RehideSecrets and the next start find them. report also records the time.
func (s *secretMaskSet) mask(stale map[string]maskedFile, report bool) error {
	emptyFile, emptyDir, err := ensureMaskSources()
	if err != nil {
		return err
	}
	// Read now, not remembered: another process may have set the masks again.
	current, err := s.mgr.FreshDiskDevices()
	if err != nil {
		return fmt.Errorf("read the devices of %s: %w", s.mgr.ContainerName, err)
	}
	before := maps.Clone(s.covered)
	maps.Copy(s.covered, stale)
	var devices []container.DiskMount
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
	var config map[string]string
	if report {
		// A write of its own would hold up the next replacement, or a stop.
		config = map[string]string{container.SecretsRehiddenAtConfigKey: time.Now().UTC().Format(time.RFC3339)}
	}
	if err := s.mgr.MountDisksWithConfig(devices, config); err != nil {
		s.covered = before
		return err
	}
	for path := range stale {
		delete(s.unsure, path)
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

// RehideSecrets sets every secret mask of the container again. The container
// must be frozen: its caller resumes it after this.
func RehideSecrets(containerName string) error {
	masks, err := loadSecretMasks(containerName)
	if err != nil {
		return err
	}
	_, err = masks.maskStale(context.Background(), true, false, nil)
	return err
}

// SecretMaskWatcher keeps the secret_paths files of a running container
// hidden: the kernel detaches a mask when the host replaces the file under
// it, by a rename or by deleting and creating it. The watcher then sets the
// mask again while the container runs. A freeze would only shorten the time in
// which the new file can be read, not prevent it, and every other command would
// have to tell it from a real one. Only a container whose mask cannot be set
// again is frozen, and it stays so until someone resumes it.
type SecretMaskWatcher struct {
	ContainerName string
	// OnRehidden is called after masks were set again, from any goroutine.
	OnRehidden func(paths []string)
	// OnFailed is called when a mask could not be set again; frozen reports
	// whether the container is frozen.
	OnFailed func(err error, frozen bool)
	// OnStopForced is called when a mask could not be set again because the
	// container was stopping, and the watcher had to force that stop.
	OnStopForced func()
	// Warn receives problems that do not end the watch.
	Warn func(string)

	masks *secretMaskSet
	// gaveUp is set when a mask could not be set again. The container is
	// left frozen, so nothing is tried until someone resumes it.
	gaveUp  bool
	reports sync.WaitGroup // of OnRehidden calls
}

// Start runs the watcher until the returned stop is called. stop waits for a
// change in progress.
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
	w.masks.dirs = dirs
	// Before the first check, which looks at every mask: a change after it must
	// raise an event.
	dirs.add(w.masks)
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

// check masks the replaced files, if any.
func (w *SecretMaskWatcher) check(ctx context.Context) {
	if len(w.masks.stale()) == 0 {
		return
	}
	resumed := false
	if w.gaveUp {
		if !w.running(ctx) {
			return
		}
		// Whoever resumed it may have set the masks (coi unfreeze does).
		w.gaveUp, resumed = false, true
	}
	// A stop of the watcher must not interrupt the change.
	ctx = context.WithoutCancel(ctx)
	masked, err := w.masks.maskStale(ctx, false, resumed, w.Warn)
	if err != nil {
		w.giveUp(ctx, err)
		return
	}
	if len(masked) == 0 {
		return
	}
	// In the background: the next replacement must not wait for it.
	w.reports.Go(func() {
		policyaudit.WriteOrWarn(w.Warn, w.ContainerName, secretMaskDecision(masked, policyaudit.ActionApplied, "the host replaced the file; it is hidden again and may have been readable for a moment"))
		w.OnRehidden(masked)
	})
}

// giveUp freezes the container after cause kept a mask from being set again,
// and reports it. A container that is stopping is stopped instead: Incus
// changes no device then, and a freeze would make the stop hang.
func (w *SecretMaskWatcher) giveUp(ctx context.Context, cause error) {
	if w.stopped(ctx) {
		return
	}
	frozen := false
	if !isStoppingErr(cause) {
		_, err := container.Freeze(ctx, w.ContainerName)
		frozen = err == nil
	}
	// Incus lists a container that got a stop before the freeze as running.
	if isStoppingErr(cause) || frozen && w.running(ctx) {
		err := w.finishStop(ctx)
		if err == nil {
			return
		}
		cause = fmt.Errorf("%w; the container is stopping, and forcing the stop failed: %v", cause, err)
		frozen = false
	}
	if !frozen && w.stopped(ctx) {
		return
	}
	w.gaveUp = true
	if frozen {
		if err := container.SetStateReason(ctx, w.ContainerName, container.StateReasonSecretPaths); err != nil {
			w.Warn(fmt.Sprintf("Warning: failed to record why %s is frozen: %v", w.ContainerName, err))
		}
	}
	policyaudit.WriteOrWarn(w.Warn, w.ContainerName, secretMaskDecision(w.masks.paths, policyaudit.ActionRefused, fmt.Sprintf("a mask could not be set again: %v", cause)))
	w.OnFailed(cause, frozen)
}

// isStoppingErr reports whether Incus refused a change because the container
// is being stopped.
func isStoppingErr(err error) bool {
	return strings.Contains(err.Error(), `busy running a "stop" operation`)
}

// finishStop waits for a stop in progress and forces it after stopGrace: the
// new file can be read until the container has stopped.
func (w *SecretMaskWatcher) finishStop(ctx context.Context) error {
	for deadline := time.Now().Add(stopGrace); time.Now().Before(deadline); time.Sleep(secretMaskRetryWait) {
		if w.stopped(ctx) {
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, forceStopWait)
	defer cancel()
	if _, err := container.IncusOutputContext(ctx, "stop", w.ContainerName, "--force"); err != nil && !w.stopped(ctx) {
		return err
	}
	policyaudit.WriteOrWarn(w.Warn, w.ContainerName, secretMaskDecision(w.masks.paths, policyaudit.ActionApplied, "a mask could not be set again while the container was stopping; the stop was forced"))
	w.OnStopForced()
	return nil
}

// running reports whether the container is known to be listed as running.
func (w *SecretMaskWatcher) running(ctx context.Context) bool {
	status, listed, err := container.ListedStatusContext(ctx, w.ContainerName)
	return err == nil && listed && container.StatusIsRunning(status)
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
	fd   int // f.Fd() would make reads blocking, so Close could not end them
	f    *os.File
	wake chan struct{}

	mu      sync.Mutex
	dirs    map[int32][]string // by watch: the directories it covers, workspace-relative
	onWay   map[string]bool    // the masked paths, their files and all directories above
	touched map[string]bool    // entries of onWay that had an event since take
	lost    bool               // the kernel dropped events since take
}

// newDirWatch is startDirWatch; tests replace it.
var newDirWatch = startDirWatch

// startDirWatch starts an inotify watch without directories.
func startDirWatch() (*dirWatch, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify: %w", err)
	}
	d := &dirWatch{
		fd: fd, f: os.NewFile(uintptr(fd), "inotify"), wake: make(chan struct{}, 1),
		touched: map[string]bool{},
	}
	conn, err := d.f.SyscallConn()
	if err != nil {
		_ = d.f.Close()
		return nil, fmt.Errorf("inotify: %w", err)
	}
	go func() {
		for {
			relevant := false
			// Read waits for more events when its function returns false.
			err := conn.Read(func(uintptr) bool {
				relevant = d.drain()
				return relevant
			})
			if err != nil {
				return
			}
			d.notify()
		}
	}()
	return d, nil
}

// drain reads all queued events and reports whether one of them matters.
func (d *dirWatch) drain() (relevant bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	buf := make([]byte, 4096)
	for {
		n, err := unix.Read(d.fd, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n <= 0 {
			return relevant
		}
		if d.record(buf[:n]) {
			relevant = true
		}
	}
}

// record notes the inotify events in buf and reports whether one matters: it
// is about an entry in onWay, or about none (lost events, an ended watch). The
// caller holds mu.
func (d *dirWatch) record(buf []byte) (relevant bool) {
	for len(buf) >= unix.SizeofInotifyEvent {
		// The header: watch, mask, cookie, length of the name.
		wd := int32(binary.NativeEndian.Uint32(buf)) //nolint:gosec // G115: the kernel's field is signed
		mask := binary.NativeEndian.Uint32(buf[4:])
		end := min(unix.SizeofInotifyEvent+int(binary.NativeEndian.Uint32(buf[unix.SizeofInotifyEvent-4:])), len(buf))
		name, _, _ := bytes.Cut(buf[unix.SizeofInotifyEvent:end], []byte{0})
		buf = buf[end:]
		if len(name) == 0 {
			d.lost = d.lost || mask&unix.IN_Q_OVERFLOW != 0
			relevant = true
			continue
		}
		for _, dir := range d.dirs[wd] {
			if p := filepath.Join(dir, string(name)); d.onWay[p] {
				d.touched[p] = true
				relevant = true
			}
		}
	}
	return relevant
}

// take returns the entries that had an event until now and forgets them. lost
// reports that there may have been more.
func (d *dirWatch) take() (touched []string, lost bool) {
	if d == nil {
		return nil, false
	}
	d.drain()
	d.mu.Lock()
	defer d.mu.Unlock()
	for p := range d.touched {
		touched = append(touched, p)
	}
	lost = d.lost
	d.touched, d.lost = map[string]bool{}, false
	return touched, lost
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
	// Until the new watches are known, no event may be read.
	d.mu.Lock()
	defer d.mu.Unlock()
	dirs, onWay, seen := map[int32][]string{}, map[string]bool{}, map[string]bool{}
	for _, path := range s.paths {
		for _, p := range []string{path, s.covered[path].relPath} {
			for p != "" && p != "." {
				onWay[p] = true
				p = filepath.Dir(p)
				if seen[p] {
					break
				}
				seen[p] = true
				wd, err := unix.InotifyAddWatch(d.fd, filepath.Join(s.workspace, p),
					unix.IN_CREATE|unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_ONLYDIR)
				if err != nil {
					continue // left to the poll
				}
				dirs[int32(wd)] = append(dirs[int32(wd)], p) //nolint:gosec // G115: the kernel returns an int32
			}
		}
	}
	old := d.onWay
	d.dirs, d.onWay = dirs, onWay
	for p := range onWay {
		if !old[p] {
			// Its events were dropped until now, so check once more.
			d.notify()
			return
		}
	}
}
