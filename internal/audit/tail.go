package audit

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"time"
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
func tailFollow(ctx context.Context, c *hostAuditCopier) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if err := c.drain(); err != nil {
			return err
		}
		if err := c.reopenIfRotated(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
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
