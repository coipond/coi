package monitor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// auditPruneInterval is how often a running daemon re-prunes its audit log.
// Entries age a day at a time, so a more frequent pass would only re-read the
// file. A package var so tests shorten it.
var auditPruneInterval = 24 * time.Hour

// AuditLog manages persistent logging of monitoring events
type AuditLog struct {
	path string
	file *os.File
	mu   sync.Mutex
}

// NewAuditLog creates a new audit log
func NewAuditLog(path string) (*AuditLog, error) {
	// Ensure directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("failed to create audit log directory: %w", err)
	}

	// Open log file in append mode
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("failed to open audit log: %w", err)
	}

	return &AuditLog{
		path: path,
		file: file,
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

// Close closes the audit log file
func (a *AuditLog) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.file != nil {
		return a.file.Close()
	}

	return nil
}

// Prune removes entries older than olderThan from the audit log file (see
// PruneAuditFile) and reopens it for appending. It is safe against concurrent
// WriteSnapshot/WriteThreat calls: they hold the same mutex.
func (a *AuditLog) Prune(olderThan time.Duration, now time.Time) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	removed, err := PruneAuditFile(a.path, olderThan, now, false)
	if err != nil || removed == 0 {
		return removed, err
	}
	if err := a.file.Close(); err != nil {
		return removed, fmt.Errorf("close audit log for prune: %w", err)
	}
	file, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return removed, fmt.Errorf("reopen audit log after prune: %w", err)
	}
	a.file = file
	return removed, nil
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
		if _, err := a.Prune(olderThan, time.Now()); err != nil {
			warn(err)
		}
		ticker := time.NewTicker(auditPruneInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := a.Prune(olderThan, time.Now()); err != nil {
					warn(err)
				}
			}
		}
	}()
}

// PruneAuditFile removes the entries of the JSONL audit log at path whose
// "timestamp" is before now minus olderThan, rewriting the file atomically
// (temp file plus rename). A line without a parseable "timestamp" is kept:
// pruning never deletes what it cannot date. dryRun counts the entries
// without touching the file. A missing file is a no-op. It returns the number
// of entries removed.
//
// Callers must not prune a file another process is appending to: the rename
// leaves that process writing to the replaced inode. A daemon prunes its own
// log through AuditLog.Prune, which reopens the file; coi clean only prunes
// logs whose container is stopped or gone.
func PruneAuditFile(path string, olderThan time.Duration, now time.Time, dryRun bool) (int, error) {
	removed, err := countAuditEntriesOlderThan(path, now.Add(-olderThan))
	if err != nil || removed == 0 || dryRun {
		return removed, err
	}

	src, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open audit log: %w", err)
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return 0, fmt.Errorf("stat audit log: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".prune-*")
	if err != nil {
		return 0, fmt.Errorf("create audit log prune temp: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeded

	cutoff := now.Add(-olderThan)
	if err := keepAuditLines(src, tmp, cutoff); err != nil {
		tmp.Close()
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return 0, fmt.Errorf("sync audit log prune temp: %w", err)
	}
	if err := tmp.Chmod(info.Mode()); err != nil {
		tmp.Close()
		return 0, fmt.Errorf("chmod audit log prune temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("close audit log prune temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return 0, fmt.Errorf("replace audit log: %w", err)
	}
	return removed, nil
}

// countAuditEntriesOlderThan counts the lines of the audit log at path whose
// timestamp is before cutoff. A missing file counts as empty.
func countAuditEntriesOlderThan(path string, cutoff time.Time) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	removed := 0
	scanAuditLines(f, func(line []byte) {
		if auditLineOlderThan(line, cutoff) {
			removed++
		}
	})
	return removed, nil
}

// keepAuditLines copies every line of src that is not older than cutoff to
// dst, preserving the lines verbatim (including a missing final newline).
func keepAuditLines(src io.Reader, dst io.Writer, cutoff time.Time) error {
	var writeErr error
	scanAuditLines(src, func(line []byte) {
		if writeErr != nil {
			return
		}
		if !auditLineOlderThan(line, cutoff) {
			if _, err := dst.Write(line); err != nil {
				writeErr = fmt.Errorf("write audit log prune temp: %w", err)
			}
		}
	})
	return writeErr
}

// scanAuditLines calls fn for every line of r, newline included. It reads
// with a bufio.Reader, not a Scanner: a monitor snapshot lists every
// process's command line and can exceed any fixed token limit.
func scanAuditLines(r io.Reader, fn func(line []byte)) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			fn(line)
		}
		if err != nil {
			return
		}
	}
}

// auditLineOlderThan reports whether the JSONL record's "timestamp" is before
// cutoff. A line that is not a JSON object with a parseable RFC3339
// "timestamp" is never older than anything: it is kept.
func auditLineOlderThan(line []byte, cutoff time.Time) bool {
	var rec struct {
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(line, &rec); err != nil || rec.Timestamp == "" {
		return false
	}
	ts, err := time.Parse(time.RFC3339, rec.Timestamp)
	if err != nil {
		return false
	}
	return ts.Before(cutoff)
}
