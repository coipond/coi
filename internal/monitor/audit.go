package monitor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/flock"
)

// auditPruneInterval is how often a running daemon re-prunes its audit log.
// Entries age a day at a time, so a more frequent pass would only re-read the
// file. A package var so tests shorten it.
var auditPruneInterval = 24 * time.Hour

// auditPruneTempStale is how old a prune temp file must be before a later
// prune sweeps it. A live prune of even a 30-day log copies for well under a
// minute; anything older is the corpse of a process that died mid-prune.
// A package var so tests shorten it.
var auditPruneTempStale = time.Hour

// auditLockRetry is the pause between lock attempts in lockAuditLog. A
// package var so tests shorten it.
var auditLockRetry = 100 * time.Millisecond

// auditLockNotice is how long lockAuditLog waits before it says so: a
// session start that blocks on the lock must not look hung. A package var
// so tests shorten it.
var auditLockNotice = 2 * time.Second

// auditLockTimeout is how long lockAuditLog waits before it gives up. It
// outlasts a prune of a full 30-day log (coi clean holds the lock for the
// whole rewrite); a lock held longer is another live monitor for the same
// container or a stuck process, and waiting on would hang the session
// start. A package var so tests shorten it.
var auditLockTimeout = 5 * time.Minute

// errAuditLogClosed reports a Prune on an AuditLog that was closed: its lock
// is released, so the file may already belong to another process.
var errAuditLogClosed = errors.New("audit log closed")

// auditPruneHook, when set, runs between the legacy prune's tail copy and
// its copy of the entries appended during that copy. A test seam for racing
// an unlocked writer (policyaudit.Write) against PruneAuditFile.
var auditPruneHook func()

// auditNow is the clock that names the day file a write lands in. A package
// var so tests can move it across a day boundary.
var auditNow = time.Now

// ErrAuditLogBusy reports that another process holds an audit log: its
// monitor daemon is appending to it, or a prune is rewriting it.
var ErrAuditLogBusy = errors.New("audit log in use by another process")

// AuditLockPath is the sidecar lock file guarding path. A daemon holds an
// advisory flock on it for its whole life: the audit log itself gets replaced
// by renames during a prune, so the lock must live on a file that never
// moves. coi clean skips every log whose lock it cannot take, which covers
// containers its own listing does not see (another Incus project, another
// prefix).
func AuditLockPath(path string) string {
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".lock")
}

// TryLockAuditLog takes the advisory lock guarding the audit log at path,
// without waiting. It returns ErrAuditLogBusy (wrapped) if another process
// holds it. Close the returned file to release the lock.
func TryLockAuditLog(path string) (*os.File, error) {
	f, err := flock.TryLock(AuditLockPath(path))
	if err != nil {
		if errors.Is(err, flock.ErrBusy) {
			return nil, fmt.Errorf("%w: %s", ErrAuditLogBusy, path)
		}
		return nil, fmt.Errorf("lock audit log: %w", err)
	}
	return f, nil
}

// lockAuditLog waits for the log at path to be free: a session must not
// start unmonitored because coi clean happened to be pruning its log. After
// auditLockNotice it calls onWait (if set) once so the caller can say it is
// waiting - this package never writes to the terminal itself (see
// internal/sinkguard) - and after auditLockTimeout
// (or when ctx ends) it gives up with an error, so a lock held by another
// live monitor for the same container or a stuck process never hangs the
// session start silently.
func lockAuditLog(ctx context.Context, path string, onWait func(path string)) (*os.File, error) {
	start := time.Now()
	noticed := false
	for {
		f, err := TryLockAuditLog(path)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, ErrAuditLogBusy) {
			return nil, err
		}
		waited := time.Since(start)
		if waited >= auditLockTimeout {
			return nil, fmt.Errorf("%w (still held after %s: another monitor for this container, or a stuck coi process)", err, auditLockTimeout)
		}
		if !noticed && waited >= auditLockNotice {
			if onWait != nil {
				onWait(path)
			}
			noticed = true
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("lock audit log %s: %w", path, ctx.Err())
		case <-time.After(auditLockRetry):
		}
	}
}

// RemoveStaleAuditPruneTemps deletes legacy-prune temp files (see
// newAuditPruneTemp) in dir that have not been touched for
// auditPruneTempStale: a process killed mid-prune leaves one behind, and
// nothing else ever removes it. It returns how many it removed.
func RemoveStaleAuditPruneTemps(dir string) int {
	matches, err := filepath.Glob(filepath.Join(dir, ".*.prune-*"))
	if err != nil {
		return 0
	}
	removed := 0
	for _, m := range matches {
		info, err := os.Stat(m)
		if err != nil || time.Since(info.ModTime()) < auditPruneTempStale {
			continue
		}
		if os.Remove(m) == nil {
			removed++
		}
	}
	return removed
}

// AuditLog manages persistent logging of monitoring events. Records go to
// one file per UTC day beside the base path (see auditfile); the base path
// itself is the legacy single-file log, read and pruned but never written.
type AuditLog struct {
	base     string   // <dir>/<container>.jsonl: the lock's anchor and the legacy log
	file     *os.File // the open day file
	day      [3]int   // UTC y/m/d of the open day file, from auditNow
	lockFile *os.File // flock held for the AuditLog's life; see AuditLockPath
	mu       sync.Mutex
	pruneMu  sync.Mutex // held by Prune for its whole pass; Close waits on it
	closed   bool       // set by Close; a Prune still running must not touch the file after it
	// pruneAbort is closed by Close: a legacy rewrite still running sees it
	// between chunks and abandons the rename, so Close waits for one chunk,
	// never for the whole rewrite of a multi-gigabyte log.
	pruneAbort chan struct{}
}

// NewAuditLog creates a new audit log. It waits until the log is not held
// by another process (a running monitor or a prune) before opening it; see
// NewAuditLogContext.
func NewAuditLog(path string) (*AuditLog, error) {
	return NewAuditLogContext(context.Background(), path, nil)
}

// NewAuditLogContext is NewAuditLog with a context that bounds the wait for
// the log's lock, and onWait (may be nil), called once if the wait drags on
// (see lockAuditLog).
func NewAuditLogContext(ctx context.Context, path string, onWait func(path string)) (*AuditLog, error) {
	// Ensure directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("failed to create audit log directory: %w", err)
	}

	lockFile, err := lockAuditLog(ctx, path, onWait)
	if err != nil {
		return nil, err
	}

	now := auditNow()
	file, err := os.OpenFile(auditfile.DayPath(path, now), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		lockFile.Close()
		return nil, fmt.Errorf("failed to open audit log: %w", err)
	}
	y, m, d := now.UTC().Date()

	return &AuditLog{
		base:       path,
		file:       file,
		day:        [3]int{y, int(m), d},
		lockFile:   lockFile,
		pruneAbort: make(chan struct{}),
	}, nil
}

// writeLine appends data as one line to the day file of the current UTC day,
// opening it and closing the previous one when the day has turned. A new day
// file that cannot be opened is reported, but the line still goes to the
// still-open old file: evidence is never dropped, and the next write tries
// the new day again.
func (a *AuditLog) writeLine(data []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := auditNow()
	y, mo, d := now.UTC().Date()
	m := int(mo)
	if y != a.day[0] || m != a.day[1] || d != a.day[2] {
		f, err := os.OpenFile(auditfile.DayPath(a.base, now), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			if werr := a.writeOpen(append(data, '\n')); werr != nil {
				return werr
			}
			return fmt.Errorf("open audit log for %s: %w", now.UTC().Format("2006-01-02"), err)
		}
		old := a.file
		a.file, a.day = f, [3]int{y, m, d}
		old.Close()
	}
	return a.writeOpen(append(data, '\n'))
}

// writeOpen appends one line to the open file and syncs it. The caller holds
// a.mu.
func (a *AuditLog) writeOpen(line []byte) error {
	if _, err := a.file.Write(line); err != nil {
		return err
	}
	return a.file.Sync()
}

// WriteSnapshot writes a monitoring snapshot to the audit log
func (a *AuditLog) WriteSnapshot(snapshot MonitorSnapshot) error {
	data, err := json.Marshal(snapshot)
	if err != nil {
		return fmt.Errorf("failed to marshal snapshot: %w", err)
	}
	if err := a.writeLine(data); err != nil {
		return fmt.Errorf("failed to write snapshot: %w", err)
	}
	return nil
}

// WriteThreat writes a threat event to the audit log
func (a *AuditLog) WriteThreat(threat ThreatEvent) error {
	data, err := json.Marshal(threat)
	if err != nil {
		return fmt.Errorf("failed to marshal threat: %w", err)
	}
	if err := a.writeLine(data); err != nil {
		return fmt.Errorf("failed to write threat: %w", err)
	}
	return nil
}

// Close closes the audit log file and releases its lock. It first tells a
// Prune still running to abandon its rewrite, then waits for it to stop:
// once the lock is released the paths may already belong to another process,
// so the rename must not land after that. The wait is bounded by one copy
// chunk, not by the whole rewrite - a multi-gigabyte legacy log must not
// delay a session's teardown. Closing twice is a no-op.
func (a *AuditLog) Close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	close(a.pruneAbort)
	a.mu.Unlock()

	a.pruneMu.Lock()
	defer a.pruneMu.Unlock()

	a.mu.Lock()
	defer a.mu.Unlock()

	var err error
	if a.file != nil {
		err = a.file.Close()
	}
	if a.lockFile != nil {
		if lerr := a.lockFile.Close(); err == nil {
			err = lerr
		}
	}
	return err
}

// Prune bounds the log: it deletes the day files whose whole day has aged
// past the retention and prunes aged entries out of the legacy single-file
// log (see PruneAuditFile). A day file is deleted whole, so a prune never
// rewrites the kept tail; entries can therefore live up to one day past the
// retention. The file this log holds open is never deleted, even when its
// day has aged (a daemon suspended across the retention keeps writing to
// it). pruneMu serializes Prune with Close: a Close that arrives while the
// legacy rewrite runs makes it abandon the rename (see pruneAbort), so
// Close waits for a chunk, not the rewrite. a.mu is taken only to read the
// closed flag and the open day, so a poll-loop write is never queued behind
// a prune.
func (a *AuditLog) Prune(olderThan time.Duration, now time.Time) error {
	a.pruneMu.Lock()
	defer a.pruneMu.Unlock()

	a.mu.Lock()
	closed, openDay := a.closed, a.day
	a.mu.Unlock()
	if closed {
		return errAuditLogClosed
	}

	RemoveStaleAuditPruneTemps(filepath.Dir(a.base))
	cutoff := now.Add(-olderThan)
	paths, err := auditfile.Files(a.base)
	if err != nil {
		return err
	}
	for _, p := range paths {
		_, day, ok := auditfile.ParseDayName(filepath.Base(p))
		if !ok || !auditfile.Aged(day, cutoff) {
			continue
		}
		oy, omo, od := day.UTC().Date()
		if oy == openDay[0] && int(omo) == openDay[1] && od == openDay[2] {
			continue // this log's own open file: writes would go to a ghost
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("delete aged audit day %s: %w", p, err)
		}
	}
	if _, err := pruneAuditFile(a.base, olderThan, now, false, a.pruneAbort); err != nil {
		return err
	}
	return nil
}

// StartPruning bounds the log at once and then every auditPruneInterval
// until ctx ends: day files whose whole day is older than retentionDays go,
// and aged entries go from the legacy single-file log; retentionDays <= 0
// keeps everything. It returns immediately; the pruning runs in a goroutine
// so a large log never delays monitoring. Failures go to onError (may be
// nil).
func (a *AuditLog) StartPruning(ctx context.Context, retentionDays int, onError func(error)) {
	if retentionDays <= 0 {
		return
	}
	olderThan := time.Duration(retentionDays) * 24 * time.Hour
	warn := func(err error) {
		if onError != nil {
			onError(err)
		}
	}
	go func() {
		// A teardown that cancels ctx before the first pass must not start a
		// prune it cannot finish: a killed tail copy leaves a temp file
		// behind (RemoveStaleAuditPruneTemps is the backstop).
		if ctx.Err() != nil {
			return
		}
		// prune reports whether to go on: a closed log ends the pruner.
		prune := func() bool {
			err := a.Prune(olderThan, time.Now())
			if errors.Is(err, errAuditLogClosed) {
				return false
			}
			if err != nil {
				warn(err)
			}
			return true
		}
		if !prune() {
			return
		}
		ticker := time.NewTicker(auditPruneInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !prune() {
					return
				}
			}
		}
	}()
}

// errAuditPruneAborted stops an internal prune step when Close arrives;
// pruneAuditFile turns it into "nothing removed", the file untouched.
var errAuditPruneAborted = errors.New("audit prune abandoned")

// PruneAuditFile removes the aged head of the legacy single-file JSONL
// audit log at path: entries whose "timestamp" is before now minus
// olderThan, rewritten atomically (temp file plus rename). New logs are day
// files deleted whole, so this rewrite is what bounds a log no writer opens
// anymore. Entries are appended in time order, so the scan stops at the
// first entry inside the retention; an entry it cannot date stops the scan
// too - pruning never deletes what it cannot date, and an out-of-order old
// entry after the first kept one is kept as well. dryRun counts the entries
// without touching the file. A missing file is a no-op. It returns the
// number of entries removed.
//
// Callers must not prune a file another process is appending to: the rename
// leaves that process writing to the replaced inode. A daemon prunes its own
// legacy log through AuditLog.Prune. A caller of PruneAuditFile must hold
// the log's lock (TryLockAuditLog) for the whole prune, which is what tells
// it the log is not live.
//
// Sweeping stale prune temps is the caller's job, once per directory (see
// RemoveStaleAuditPruneTemps; coi clean sweeps before its loop). Sweeping
// per file here would make a clean pass quadratic in the number of logs.
func PruneAuditFile(path string, olderThan time.Duration, now time.Time, dryRun bool) (int, error) {
	return pruneAuditFile(path, olderThan, now, dryRun, nil)
}

// pruneAuditFile is PruneAuditFile with a stop channel: once it is closed,
// the rewrite abandons between chunks and before the rename, leaving the
// log whole (see AuditLog.pruneAbort). A nil stop never abandons.
func pruneAuditFile(path string, olderThan time.Duration, now time.Time, dryRun bool, stop <-chan struct{}) (int, error) {
	src, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("open audit log: %w", err)
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return 0, fmt.Errorf("stat audit log: %w", err)
	}
	cut, count, err := scanAuditPrune(src, now.Add(-olderThan), stop)
	if errors.Is(err, errAuditPruneAborted) {
		return 0, nil
	}
	if err != nil || count == 0 || dryRun {
		return count, err
	}
	tmp, err := newAuditPruneTemp(src, path, cut, info.Size(), stop)
	if errors.Is(err, errAuditPruneAborted) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeded
	if auditPruneHook != nil {
		auditPruneHook()
	}
	// Close may have arrived while the hook parked the prune: abandoning
	// here keeps the rename from ever landing after Close released the lock.
	if aborted(stop) {
		tmp.Close()
		return 0, nil
	}
	// Entries appended while the tail was copied belong after it: a
	// starting session's policyaudit.Write appends to this log without
	// taking the lock, and the rename must not drop what it wrote
	// mid-prune (AuditLog.Prune does the same under its mutex).
	if err := copyAuditAppended(src, tmp, info.Size()); err != nil {
		tmp.Close()
		return 0, err
	}
	if err := finishAuditPrune(tmp, tmpName, path, info.Mode()); err != nil {
		return 0, err
	}
	return count, nil
}

// aborted reports whether the stop channel is closed; a nil channel never
// is.
func aborted(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

// copyAuditAppended copies what src gained beyond eof into tmp (nothing if
// it did not grow). The window between this and the rename is microseconds;
// a writer that lands inside it is the same residual race AuditLog.Prune
// accepts under its mutex.
func copyAuditAppended(src, tmp *os.File, eof int64) error {
	cur, err := src.Seek(0, io.SeekEnd)
	if err != nil {
		return fmt.Errorf("size audit log: %w", err)
	}
	if cur <= eof {
		return nil
	}
	if _, err := src.Seek(eof, io.SeekStart); err != nil {
		return fmt.Errorf("seek appended audit entries: %w", err)
	}
	if _, err := io.CopyN(tmp, src, cur-eof); err != nil {
		return fmt.Errorf("copy appended audit entries: %w", err)
	}
	return nil
}

// scanCheckEvery is how many aged lines scanAuditPrune reads between two
// looks at its stop channel.
const scanCheckEvery = 1024

// scanAuditPrune finds where the kept tail of an audit log starts: it reads
// from the beginning until the first entry that is not older than cutoff and
// returns the byte offset of that entry and how many entries precede it.
// Entries are appended in time order, so everything before the offset is
// aged and everything from it on is kept; the cost is the pruned bytes, and
// a log with nothing aged costs one line. It reads with a bufio.Reader, not
// a Scanner: a monitor snapshot lists every process's command line and can
// exceed any fixed token limit. A fully aged multi-gigabyte log costs a
// full read, so it checks stop every scanCheckEvery lines.
func scanAuditPrune(r io.Reader, cutoff time.Time, stop <-chan struct{}) (cut int64, count int, err error) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, rerr := br.ReadBytes('\n')
		if len(line) > 0 {
			if !auditLineOlderThan(line, cutoff) {
				return cut, count, nil
			}
			cut += int64(len(line))
			count++
			if count%scanCheckEvery == 0 && aborted(stop) {
				return 0, 0, errAuditPruneAborted
			}
		}
		if rerr != nil {
			if rerr != io.EOF {
				return 0, 0, fmt.Errorf("scan audit log: %w", rerr)
			}
			return cut, count, nil
		}
	}
}

// newAuditPruneTemp creates the prune temp file beside path, copies the kept
// tail [cut, eof) into it and syncs it: the expensive part of a prune runs
// outside the audit mutex, and finishAuditPrune only has to flush the few
// entries appended since. The caller keeps the handle open to append those.
// The copy runs in chunks and abandons (errAuditPruneAborted) when stop
// closes, so a Close lands within one chunk of interrupting a rewrite of a
// multi-gigabyte log.
func newAuditPruneTemp(src *os.File, path string, cut, eof int64, stop <-chan struct{}) (*os.File, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".prune-*")
	if err != nil {
		return nil, fmt.Errorf("create audit log prune temp: %w", err)
	}
	if _, err := src.Seek(cut, io.SeekStart); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("seek audit log: %w", err)
	}
	buf := make([]byte, 64*1024)
	lr := io.LimitReader(src, eof-cut)
	for {
		if aborted(stop) {
			tmp.Close()
			os.Remove(tmp.Name())
			return nil, errAuditPruneAborted
		}
		n, rerr := lr.Read(buf)
		if n > 0 {
			if _, werr := tmp.Write(buf[:n]); werr != nil {
				tmp.Close()
				return nil, fmt.Errorf("copy audit log tail: %w", werr)
			}
		}
		if rerr != nil {
			if rerr != io.EOF {
				tmp.Close()
				return nil, fmt.Errorf("copy audit log tail: %w", rerr)
			}
			break
		}
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("sync audit log prune temp: %w", err)
	}
	return tmp, nil
}

// finishAuditPrune flushes what newAuditPruneTemp did not hold yet (the
// entries appended while the tail was copied), gives the temp file the log's
// mode and renames it over path.
func finishAuditPrune(tmp *os.File, tmpName, path string, mode fs.FileMode) error {
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync audit log prune temp: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod audit log prune temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close audit log prune temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace audit log: %w", err)
	}
	return nil
}

// auditTimestampKey is the JSON key every audit writer emits near the front
// of a line, and auditTimestampLimit bounds the prefix search for it:
// monitor.MonitorSnapshot has the field first, and monitor.ThreatEvent and
// policyaudit.Record after the 36-byte uuid id - always inside the window,
// so the search can never date a line from a nested field.
const (
	auditTimestampKey   = `"timestamp":"`
	auditTimestampLimit = 64
)

// auditLineOlderThan reports whether the record's top-level "timestamp" is
// before cutoff. The value is read from the line's prefix instead of a full
// json.Unmarshal: a snapshot line is ~9 KB and the prune scan must not pay
// for parsing the lines it skips. A line without a parseable timestamp is
// never older than anything: it stops the scan and is kept.
func auditLineOlderThan(line []byte, cutoff time.Time) bool {
	limit := min(len(line), auditTimestampLimit)
	i := bytes.Index(line[:limit], []byte(auditTimestampKey))
	if i < 0 {
		return false
	}
	rest := line[i+len(auditTimestampKey):]
	j := bytes.IndexByte(rest, '"')
	if j < 0 {
		return false
	}
	ts, err := time.Parse(time.RFC3339, string(rest[:j]))
	if err != nil {
		return false
	}
	return ts.Before(cutoff)
}
