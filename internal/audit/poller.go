package audit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/coipond/coi/internal/auditfile"
)

// HostAuditPoller incrementally reads the files of one container's host-side
// audit log and hands every complete line to a callback. It is the read-only
// form of the --follow path: it never creates an AuditLog, so it never takes
// the sidecar lock and can run beside the monitor daemon that writes the log.
//
// Each Poll re-lists the log's files (see auditfile.Files), opens the ones it
// has not read yet, drops the ones that are gone or have not been written
// within the window, and emits what every open file gained since the last
// Poll. A file replaced under the poller (a legacy prune's rename) is reopened
// and resumed after its last emitted line, so nothing is read twice.
type HostAuditPoller struct {
	ctx     context.Context
	base    string
	window  time.Duration
	each    func(line []byte)
	copiers map[string]*hostAuditCopier // open files, keyed by path
}

// NewHostAuditPoller returns a poller for the audit log whose base path is
// base (~/.coi/audit/<container>.jsonl, see auditfile.Files). each receives
// every complete line of the log's files, each line once across polls.
// window bounds how old a file's last write may be for the poller to read
// it: a file nobody wrote within the window holds no record newer than the
// window, so it is never opened and a copier ages out once its file is.
func NewHostAuditPoller(ctx context.Context, base string, window time.Duration, each func(line []byte)) *HostAuditPoller {
	return &HostAuditPoller{
		ctx:     ctx,
		base:    base,
		window:  window,
		each:    each,
		copiers: make(map[string]*hostAuditCopier),
	}
}

// Poll lists the log's files and emits every line added since the last
// poll. It returns the joined errors of the files it could not list, open or
// read; the files that could be read were still read. A file that vanished
// between the listing and the open is skipped, as in a dump: a retention pass
// may delete a day file at any time.
func (p *HostAuditPoller) Poll() error {
	paths, err := auditfile.Files(p.base)
	if err != nil {
		return err
	}
	present := make(map[string]bool, len(paths))
	for _, path := range paths {
		present[path] = true
	}

	var errs []error
	for path, c := range p.copiers {
		info, statErr := c.f.Stat()
		if !present[path] || statErr != nil || time.Since(info.ModTime()) > p.window {
			// Gone (a retention delete), unstatable, or last written
			// before the window: nothing newer can arrive in this file.
			c.f.Close()
			delete(p.copiers, path)
		}
	}
	for _, path := range paths {
		if _, open := p.copiers[path]; open {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			if !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("stat audit log %s: %w", path, err))
			}
			continue
		}
		if time.Since(info.ModTime()) > p.window {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			if !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("open audit log %s: %w", path, err))
			}
			continue
		}
		c := newHostAuditCopier(p.ctx, f, "", "", io.Discard)
		c.path, c.f = path, f
		c.each = p.each
		p.copiers[path] = c
	}
	for path, c := range p.copiers {
		if err := c.poll(); err != nil {
			errs = append(errs, fmt.Errorf("read audit log %s: %w", path, err))
		}
	}
	return errors.Join(errs...)
}

// Close releases every file the poller holds open.
func (p *HostAuditPoller) Close() {
	for path, c := range p.copiers {
		c.f.Close()
		delete(p.copiers, path)
	}
}
