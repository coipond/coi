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

// auditLockNoticeOut receives lockAuditLog's waiting notice. A package var
// so tests capture it.
var auditLockNoticeOut io.Writer = os.Stderr

// errAuditLogClosed reports a Prune on an AuditLog that was closed: its lock
// is released, so the file may already belong to another process.
var errAuditLogClosed = errors.New("audit log closed")

// auditPruneHook, when set, runs between the prune's tail copy and its copy
// of the entries appended during that copy. A test seam for racing an
// unlocked writer (policyaudit.Write) against PruneAuditFile.
var auditPruneHook func()

// auditLogPruneHook, when set, runs in AuditLog.Prune after the tail copy
// and before the prune takes the audit mutex. A test seam for closing the
// log mid-prune.
var auditLogPruneHook func()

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
// auditLockNotice it prints that it is waiting, and after auditLockTimeout
// (or when ctx ends) it gives up with an error, so a lock held by another
// live monitor for the same container or a stuck process never hangs the
// session start silently.
func lockAuditLog(ctx context.Context, path string) (*os.File, error) {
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
			fmt.Fprintf(auditLockNoticeOut, "[security] Waiting for audit log %s: another coi process holds it (coi clean pruning it, or another monitor)...\n", path)
			noticed = true
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("lock audit log %s: %w", path, ctx.Err())
		case <-time.After(auditLockRetry):
		}
	}
}

// RemoveStaleAuditPruneTemps deletes prune temp files (see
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

// AuditLog manages persistent logging of monitoring events
type AuditLog struct {
	path     string
	file     *os.File
	lockFile *os.File // flock held for the AuditLog's life; see AuditLockPath
	mu       sync.Mutex
	closed   bool // set by Close; a Prune still running must not touch the file after it
}

// NewAuditLog creates a new audit log. It waits until the log is not held
// by another process (a running monitor or a prune) before opening it; see
// NewAuditLogContext.
func NewAuditLog(path string) (*AuditLog, error) {
	return NewAuditLogContext(context.Background(), path)
}

// NewAuditLogContext is NewAuditLog with a context that bounds the wait for
// the log's lock (see lockAuditLog for the other bounds).
func NewAuditLogContext(ctx context.Context, path string) (*AuditLog, error) {
	// Ensure directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("failed to create audit log directory: %w", err)
	}

	lockFile, err := lockAuditLog(ctx, path)
	if err != nil {
		return nil, err
	}

	// Open log file in append mode
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		lockFile.Close()
		return nil, fmt.Errorf("failed to open audit log: %w", err)
	}

	return &AuditLog{
		path:     path,
		file:     file,
		lockFile: lockFile,
	}, nil
}

// WriteSnapshot writes a monitoring snapshot to the audit log
func (a *AuditLog) WriteSnapshot(snapshot MonitorSnapshot) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	data, err := json.Marshal(snapshot)
	if err != nil {
		return fmt.Errorf("failed to marshal snapshot: %w", err)
	}

	// Write as JSON Lines format (one JSON object per line)
	if _, err := a.file.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("failed to write snapshot: %w", err)
	}

	return a.file.Sync()
}

// WriteThreat writes a threat event to the audit log
func (a *AuditLog) WriteThreat(threat ThreatEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	data, err := json.Marshal(threat)
	if err != nil {
		return fmt.Errorf("failed to marshal threat: %w", err)
	}

	// Write as JSON Lines format
	if _, err := a.file.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("failed to write threat: %w", err)
	}

	return a.file.Sync()
}

// Close closes the audit log file and releases its lock. A Prune still
// running finds the log closed and leaves the file alone: once the lock is
// released the path may already belong to another process. Closing twice is
// a no-op.
func (a *AuditLog) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		return nil
	}
	a.closed = true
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

// Prune removes entries older than olderThan from the audit log file and
// reopens it for appending. The scan and the copy of the kept tail run
// outside the audit mutex so a poll-loop write is never queued behind them:
// the mutex is held only for the entries appended during the copy, the
// rename and the reopen. Safe against concurrent WriteSnapshot/WriteThreat:
// they hold the same mutex.
func (a *AuditLog) Prune(olderThan time.Duration, now time.Time) (int, error) {
	if a.isClosed() {
		return 0, errAuditLogClosed
	}
	RemoveStaleAuditPruneTemps(filepath.Dir(a.path))
	src, err := os.Open(a.path)
	if err != nil {
		return 0, fmt.Errorf("open audit log: %w", err)
	}
	info, err := src.Stat()
	if err != nil {
		src.Close()
		return 0, fmt.Errorf("stat audit log: %w", err)
	}
	cut, count, err := scanAuditPrune(src, now.Add(-olderThan))
	if err != nil || count == 0 {
		src.Close()
		return count, err
	}
	eof := info.Size()
	tmp, err := newAuditPruneTemp(src, a.path, cut, eof)
	src.Close()
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeded
	if auditLogPruneHook != nil {
		auditLogPruneHook()
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	// Closed during the copy: the lock is gone, so the next owner of the
	// path (a new session's monitor, coi clean) may hold the file. Replacing
	// it now would orphan that owner's writes.
	if a.closed {
		tmp.Close()
		return 0, errAuditLogClosed
	}
	// Entries appended while the tail was copied belong after it; writers
	// are held off from here on, so one read to the current end suffices.
	appended, err := os.Open(a.path)
	if err != nil {
		tmp.Close()
		return 0, fmt.Errorf("reopen audit log for prune: %w", err)
	}
	err = func() error {
		defer appended.Close()
		cur, err := appended.Seek(0, io.SeekEnd)
		if err != nil || cur <= eof {
			return err
		}
		if _, err := appended.Seek(eof, io.SeekStart); err != nil {
			return err
		}
		_, err = io.Copy(tmp, appended)
		return err
	}()
	if err != nil {
		tmp.Close()
		return 0, fmt.Errorf("copy entries appended during prune: %w", err)
	}
	if err := finishAuditPrune(tmp, tmpName, a.path, info.Mode()); err != nil {
		return count, err
	}
	if err := a.file.Close(); err != nil {
		return count, fmt.Errorf("close audit log for prune: %w", err)
	}
	file, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return count, fmt.Errorf("reopen audit log after prune: %w", err)
	}
	a.file = file
	return count, nil
}

func (a *AuditLog) isClosed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

// StartPruning prunes entries older than retentionDays from log at once and
// then every auditPruneInterval until ctx ends; retentionDays <= 0 keeps
// everything. It returns immediately; the pruning runs in a goroutine so a
// large log never delays monitoring. Failures go to onError (may be nil).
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
			_, err := a.Prune(olderThan, time.Now())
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

// PruneAuditFile removes the aged head of the JSONL audit log at path:
// entries whose "timestamp" is before now minus olderThan, rewritten
// atomically (temp file plus rename). Entries are appended in time order, so
// the scan stops at the first entry inside the retention; an entry it cannot
// date stops the scan too - pruning never deletes what it cannot date, and an
// out-of-order old entry after the first kept one is kept as well. dryRun
// counts the entries without touching the file. A missing file is a no-op.
// It returns the number of entries removed.
//
// Callers must not prune a file another process is appending to: the rename
// leaves that process writing to the replaced inode. A daemon prunes its own
// log through AuditLog.Prune, which reopens the file; a caller of
// PruneAuditFile must hold the log's lock (TryLockAuditLog) for the whole
// prune, which is what tells it the log is not live.
//
// Sweeping stale prune temps is the caller's job, once per directory (see
// RemoveStaleAuditPruneTemps; coi clean sweeps before its loop). Sweeping
// per file here would make a clean pass quadratic in the number of logs.
func PruneAuditFile(path string, olderThan time.Duration, now time.Time, dryRun bool) (int, error) {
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
	cut, count, err := scanAuditPrune(src, now.Add(-olderThan))
	if err != nil || count == 0 || dryRun {
		return count, err
	}
	tmp, err := newAuditPruneTemp(src, path, cut, info.Size())
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeded
	if auditPruneHook != nil {
		auditPruneHook()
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

// scanAuditPrune finds where the kept tail of an audit log starts: it reads
// from the beginning until the first entry that is not older than cutoff and
// returns the byte offset of that entry and how many entries precede it.
// Entries are appended in time order, so everything before the offset is
// aged and everything from it on is kept; the cost is the pruned bytes, and
// a log with nothing aged costs one line. It reads with a bufio.Reader, not
// a Scanner: a monitor snapshot lists every process's command line and can
// exceed any fixed token limit.
func scanAuditPrune(r io.Reader, cutoff time.Time) (cut int64, count int, err error) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, rerr := br.ReadBytes('\n')
		if len(line) > 0 {
			if !auditLineOlderThan(line, cutoff) {
				return cut, count, nil
			}
			cut += int64(len(line))
			count++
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
func newAuditPruneTemp(src *os.File, path string, cut, eof int64) (*os.File, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".prune-*")
	if err != nil {
		return nil, fmt.Errorf("create audit log prune temp: %w", err)
	}
	if _, err := src.Seek(cut, io.SeekStart); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("seek audit log: %w", err)
	}
	if _, err := io.CopyN(tmp, src, eof-cut); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("copy audit log tail: %w", err)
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
