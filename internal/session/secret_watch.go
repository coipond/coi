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
// apart after an error.
const secretMaskAttempts = 5

var secretMaskRetryWait = 500 * time.Millisecond

// errSecretKeepsChanging reports a path that was replaced again during every
// attempt to mask it.
var errSecretKeepsChanging = errors.New("the file is replaced again and again")

// ErrStopPending is OnFailed's error for a container that got a stop while it
// was frozen: Incus then refuses to resume it, so only a forced stop helps.
var ErrStopPending = errors.New("the container is stopping")

// forceStopWait bounds the forced stop of such a container.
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
	// unsure holds the paths whose file may have been replaced, but it is not
	// known: they are masked again without reporting a replacement.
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
	status, _, err := container.SettledStatus(containerName)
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

// coverUnchangedSince records the files that were not replaced after since as
// covered. Renaming a file or directory into place sets its change time, so
// one whose own change time and that of its parents is older is still the one
// that was masked. A newer change time alone does not prove a replacement: a
// write into the file and a new file next to it set one too. A file or
// directory that was created after since does prove it. A zero since means
// that the start is not known, so nothing is.
func (s *secretMaskSet) coverUnchangedSince(since time.Time) {
	for _, path := range s.paths {
		cur, err := s.lookup(path)
		if err == nil && cur == (maskedFile{}) {
			continue
		}
		changed, created := s.changedAfter(path, since)
		if err != nil || changed {
			s.unsure[path] = !created || since.IsZero()
			continue
		}
		s.covered[path] = cur
	}
}

// changedAfter reports whether path or a directory above it in the workspace
// has a change time after since, and whether one was created after it.
func (s *secretMaskSet) changedAfter(path string, since time.Time) (changed, created bool) {
	after := func(t unix.StatxTimestamp) bool { return time.Unix(t.Sec, int64(t.Nsec)).After(since) }
	for p := path; p != "."; p = filepath.Dir(p) {
		st, err := statx(filepath.Join(s.workspace, p))
		changed = changed || err != nil || after(st.Ctime)
		created = created || err == nil && after(st.Btime)
	}
	return changed, created
}

// stale returns the paths whose file is not the covered one, with the file
// there now. A path with no file has nothing to hide: it is not stale, and
// any file that appears there later is. A path that had a file event is stale
// whatever its file is: deleting the file dropped the mask, and the same inode
// can be linked back.
func (s *secretMaskSet) stale() map[string]maskedFile {
	touched, lost := s.dirs.take()
	out := map[string]maskedFile{}
	for _, path := range s.paths {
		old, covered := s.covered[path]
		masked := path
		if covered {
			masked = old.relPath // a new symlink to the same file keeps its mask
		}
		if underAny(masked, touched) {
			delete(s.covered, path)
			delete(s.unsure, path)
			covered = false
		}
		cur, err := s.lookup(path)
		switch {
		case err != nil:
			// Unknown, not replaced: looked up again at the next check.
		case cur == (maskedFile{}):
			delete(s.covered, path)
			delete(s.unsure, path)
		case covered && cur != old:
			delete(s.unsure, path)
			out[path] = cur
		case covered && lost:
			delete(s.covered, path)
			s.unsure[path] = true
			out[path] = cur
		case !covered:
			out[path] = cur
		}
	}
	return out
}

// splitUnsure returns the paths in masked whose file was replaced for sure,
// and the others.
func (s *secretMaskSet) splitUnsure(masked []string) (replaced, unsure []string) {
	for _, path := range masked {
		if s.unsure[path] {
			unsure = append(unsure, path)
		} else {
			replaced = append(replaced, path)
		}
	}
	return replaced, unsure
}

// maskStale masks every stale path and returns the paths it masked. It ends
// only once no path is stale, so a file replaced during the change is masked
// too. The caller has frozen the container. report is for a container that ran
// until then: the update of a path that was replaced for sure then also sets
// SecretsRehiddenAtConfigKey.
func (s *secretMaskSet) maskStale(report bool) (masked []string, err error) {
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
		if err = s.mask(stale, report); err != nil {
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
// RehideSecrets and the next start find them. See maskStale for report.
func (s *secretMaskSet) mask(stale map[string]maskedFile, report bool) error {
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
	var config map[string]string
	for path, f := range stale {
		s.covered[path] = f
		if report && !s.unsure[path] {
			// A write of its own would hold up the next replacement, or a stop.
			config = map[string]string{container.SecretsRehiddenAtConfigKey: time.Now().UTC().Format(time.RFC3339)}
		}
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
	if err := s.mgr.MountDisksWithConfig(devices, config); err != nil {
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
	_, err = masks.maskStale(false)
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
	// OnStopForced is called when the container got a stop during a change and
	// the watcher had to force it.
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
	w.masks.dirs = dirs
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
		if !w.running(ctx) {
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
	masked, err := w.masks.maskStale(true)
	switch {
	case freezeErr != nil:
	case err == nil && !alreadyFrozen:
		err = w.unfreeze(ctx)
	case err != nil && w.stopPending(ctx):
		err = ErrStopPending
	}
	if errors.Is(err, ErrStopPending) {
		if err = w.finishStop(ctx); err == nil {
			return
		}
	}
	if err != nil {
		w.giveUp(ctx, err, freezeErr == nil)
		return
	}
	replaced, unsure := w.masks.splitUnsure(masked)
	if len(unsure) > 0 {
		w.Warn(fmt.Sprintf("Set the secret_paths masks again to be safe, the files or directories may have changed since the container started: %s", strings.Join(unsure, ", ")))
	}
	if len(replaced) == 0 {
		return
	}
	// In the background and without the freeze lock: the next replacement must
	// not wait for it.
	w.reports.Go(func() {
		policyaudit.WriteOrWarn(w.Warn, w.ContainerName, secretMaskDecision(replaced, policyaudit.ActionApplied, "the host replaced the file; it is hidden again and may have been readable for a moment"))
		w.OnRehidden(replaced)
	})
}

// unfreeze resumes the container after a change. A container that is not
// frozen any more needs nothing. It fails with ErrStopPending when the
// container got a stop meanwhile.
func (w *SecretMaskWatcher) unfreeze(ctx context.Context) error {
	err := container.Unfreeze(w.ContainerName)
	if err == nil {
		return nil
	}
	status, listed, statusErr := container.ListedStatusContext(ctx, w.ContainerName)
	switch {
	case statusErr != nil || listed && container.StatusIsFrozen(status):
		return fmt.Errorf("unfreeze: %w", err)
	case w.stopPending(ctx):
		return ErrStopPending
	}
	// Someone resumed the container, and stopPending may have frozen it.
	if err := container.Unfreeze(w.ContainerName); err != nil && w.stopPending(ctx) {
		return ErrStopPending
	}
	return nil
}

// stopPending reports whether the container is frozen and has a stop pending:
// Incus lists it as running then, and refuses to resume it. The question
// freezes a container that does run, which is then listed as frozen.
func (w *SecretMaskWatcher) stopPending(ctx context.Context) bool {
	if !w.running(ctx) {
		return false
	}
	_, err := container.Freeze(ctx, w.ContainerName)
	return err == nil && w.running(ctx)
}

// finishStop forces the stop that a frozen container got: its processes
// cannot run, so it would never end.
func (w *SecretMaskWatcher) finishStop(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, forceStopWait)
	defer cancel()
	if _, err := container.IncusOutputContext(ctx, "stop", w.ContainerName, "--force"); err != nil && !w.stopped(ctx) {
		return fmt.Errorf("%w, and forcing the stop failed: %v", ErrStopPending, err)
	}
	policyaudit.WriteOrWarn(w.Warn, w.ContainerName, secretMaskDecision(w.masks.paths, policyaudit.ActionApplied, "a mask was being set again when the container got a stop; the stop was forced"))
	w.OnStopForced()
	return nil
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
	policyaudit.WriteOrWarn(w.Warn, w.ContainerName, secretMaskDecision(w.masks.paths, policyaudit.ActionRefused, fmt.Sprintf("a mask could not be set again: %v", cause)))
	w.OnFailed(cause, frozen)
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
