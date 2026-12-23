package audit

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/coipond/coi/internal/auditfile"
)

// tailFollow polls c's file for new content until ctx is done, emitting each
// newly completed line through c. It returns nil when ctx is done, and an
// error on a hard read error or a write error (EOF is slept through; a partial
// line waits in c until completed).
//
// Implementation is a 1-second poll loop — fsnotify would be more efficient
// but pulls in a dependency. Audit logs are low-frequency (1 record per
// monitor poll interval, default 5s) so polling overhead is negligible.
//
// A legacy prune replaces the log with a rename (see monitor.PruneAuditFile),
// so the path can refer to a different file than the one this follower holds.
// Each tick reopens the path when its inode differs from the open file's
// (os.SameFile) and resumes after the last line already emitted, so nothing
// written around the prune is lost and nothing is printed twice. Day files
// are never rewritten, only deleted whole when aged.
//
// When c's file is a day file, the follow continues in the later day files
// of the same log as they appear. The file it leaves stays followed until
// the next change of file: a writer picks the day before it writes, and the
// monitor falls back to its open file when it cannot open the new one, so a
// record can land in the old file after the new one exists.
func tailFollow(ctx context.Context, c *hostAuditCopier) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var prev *hostAuditCopier
	defer func() {
		c.f.Close()
		if prev != nil {
			prev.f.Close()
		}
	}()
	for {
		if prev != nil {
			if err := prev.poll(); err != nil {
				return err
			}
		}
		if err := c.poll(); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		next, err := c.openNextDay()
		if err != nil {
			return err
		}
		if next != nil {
			if prev != nil {
				// Like a dump, print a final record that never got its newline.
				err = prev.flush()
				prev.f.Close()
			}
			prev, c = c, next
			if err != nil {
				return err
			}
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// poll emits what c's file has gained and reopens the file if it was
// replaced.
func (c *hostAuditCopier) poll() error {
	if err := c.drain(); err != nil {
		return err
	}
	return c.reopenIfRotated()
}

// openNextDay returns a copier for the oldest existing day file of c's log
// after c's own day, up to the current UTC day. It returns nil when there is
// none yet or c's file is not a day file. A day without records has no file,
// so the next file can be several days ahead.
func (c *hostAuditCopier) openNextDay() (*hostAuditCopier, error) {
	name, day, ok := auditfile.ParseDayName(filepath.Base(c.path))
	if !ok {
		return nil, nil
	}
	base := filepath.Join(filepath.Dir(c.path), name)
	now := time.Now()
	for day = day.AddDate(0, 0, 1); !day.After(now); day = day.AddDate(0, 0, 1) {
		path := auditfile.DayPath(base, day)
		f, err := os.Open(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("open audit log: %w", err)
		}
		next := newHostAuditCopier(f, c.sessionID, c.container, c.out)
		next.path, next.f = path, f
		return next, nil
	}
	return nil, nil
}

// reopenIfRotated swaps c's file for a fresh handle on c.path when the inode
// at the path differs from the open file's, resuming where the emitted
// content ends (see skipResumed).
func (c *hostAuditCopier) reopenIfRotated() error {
	if c.path == "" || c.f == nil {
		return nil
	}
	info, err := os.Stat(c.path)
	if err != nil {
		return nil // gone (a delete races clean); keep polling
	}
	opened, err := c.f.Stat()
	if err != nil || os.SameFile(opened, info) {
		return nil
	}
	fresh, err := os.Open(c.path)
	if err != nil {
		return fmt.Errorf("reopen audit log: %w", err)
	}
	c.f.Close()
	c.f = fresh
	c.br = bufio.NewReader(fresh)
	c.pending = nil // the partial line completes again in the rewritten file
	c.skipUntil = c.last
	return nil
}
