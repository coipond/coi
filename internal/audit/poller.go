package audit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/coipond/coi/internal/auditfile"
)

const (
	// scanBufSize is the read buffer a file reader scans with: a monitor
	// snapshot line is ~9 KB, so a scan turns over whole snapshots without
	// a per-line allocation.
	scanBufSize = 256 << 10

	// probeBlock is the granularity of the binary search seekWindowStart
	// does: a dozen probes cover a day file, each reading two lines.
	probeBlock = 64 << 10

	// scanCheckEvery is how many lines a scan reads between two looks at
	// the poller's context: a first read of a day file is a full scan and
	// must not outrun the command that asked for it.
	scanCheckEvery = 1024
)

// HostAuditPoller incrementally reads the files of one container's host-side
// audit log and hands every threat record to a callback. It is the read-only
// form of the --follow path: it never creates an AuditLog, so it never takes
// the sidecar lock and can run beside the monitor daemon that writes the log.
//
// Each Poll re-lists the log's files (see auditfile.Files), opens the ones it
// has not read yet, drops the ones that are gone or have not been written
// within the window, and emits what every open file gained since the last
// Poll. A file is opened at the first record not older than the window: the
// log is append-only and in time order, so the poller binary-searches to the
// cutoff instead of reading an aged head. That bounds yesterday's day file,
// which stays writable until the end of today, and a legacy log a prune
// rewrote, whose fresh mtime says nothing about its records' age.
//
// Only lines starting with the prefix are copied and handed over, and only
// those whose record is within the window: a snapshot line is ~9 KB and the
// caller has no use for it, so lines are classified on the read buffer and
// the rest is skipped without a copy. A file replaced under the poller (a
// legacy prune's rename) is reopened and resumed after the last record
// emitted, so nothing is read twice.
type HostAuditPoller struct {
	ctx     context.Context
	base    string
	window  time.Duration
	prefix  []byte
	each    func(line []byte)
	readers map[string]*auditFileReader // open files, keyed by path
}

// NewHostAuditPoller returns a poller for the audit log whose base path is
// base (~/.coi/audit/<container>.jsonl, see auditfile.Files). each receives
// every complete line of the log's files that starts with prefix and whose
// record is not older than window, each line once across polls. window also
// bounds how old a file's last write may be for the poller to open it: a
// file nobody wrote within it holds no record newer than the window.
func NewHostAuditPoller(ctx context.Context, base string, window time.Duration, prefix string, each func(line []byte)) *HostAuditPoller {
	return &HostAuditPoller{
		ctx:     ctx,
		base:    base,
		window:  window,
		prefix:  []byte(prefix),
		each:    each,
		readers: make(map[string]*auditFileReader),
	}
}

// Poll lists the log's files and emits every record added since the last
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
	cutoff := time.Now().Add(-p.window)
	for path, r := range p.readers {
		info, statErr := r.f.Stat()
		if !present[path] || statErr != nil || time.Since(info.ModTime()) > p.window {
			// Gone (a retention delete), unstatable, or last written
			// before the window: nothing newer can arrive in this file.
			r.f.Close()
			delete(p.readers, path)
		}
	}
	for _, path := range paths {
		if _, open := p.readers[path]; open {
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
		r, err := newAuditFileReader(p.ctx, path, f, p.prefix, cutoff)
		if err != nil {
			f.Close()
			errs = append(errs, fmt.Errorf("read audit log %s: %w", path, err))
			continue
		}
		p.readers[path] = r
	}
	for _, path := range paths {
		r, open := p.readers[path]
		if !open {
			continue
		}
		// Files are scanned in the order Files lists them (oldest day
		// first), so when one threat is in two files its newest record
		// is the one a deduplicating callback ends up holding.
		if err := r.scan(cutoff, p.each); err != nil {
			errs = append(errs, fmt.Errorf("read audit log %s: %w", path, err))
			continue
		}
		if err := r.reopenIfReplaced(cutoff); err != nil {
			errs = append(errs, fmt.Errorf("read audit log %s: %w", path, err))
		}
	}
	return errors.Join(errs...)
}

// Close releases every file the poller holds open.
func (p *HostAuditPoller) Close() {
	for path, r := range p.readers {
		r.f.Close()
		delete(p.readers, path)
	}
}

// auditFileReader reads one open audit log file from a byte offset, handing
// every kept record to the poller's callback. It keeps its place between
// polls: a scan stops at the end of the file and the next scan continues
// there, so a refresh costs the new bytes and two stats, not the file.
type auditFileReader struct {
	ctx    context.Context
	path   string
	f      *os.File
	br     *bufio.Reader
	prefix []byte
	// pos is the offset the next read continues from and linePos the
	// offset of the line being read. A scan that hits EOF on a line with
	// no newline seeks back to linePos: a record the monitor is still
	// writing is read again, whole, on the next poll instead of in halves.
	pos     int64
	linePos int64
	// last is the last record emitted. skipUntil, set when the file is
	// reopened after a prune's rewrite, drops records until last passes,
	// so the rewrite is resumed without repeating what was emitted.
	last      []byte
	skipUntil []byte
}

// newAuditFileReader returns a reader on f, positioned at the first record
// not older than cutoff.
func newAuditFileReader(ctx context.Context, path string, f *os.File, prefix []byte, cutoff time.Time) (*auditFileReader, error) {
	off, err := seekWindowStart(f, cutoff)
	if err != nil {
		return nil, err
	}
	return &auditFileReader{
		ctx: ctx, path: path, f: f, br: bufio.NewReaderSize(f, scanBufSize),
		prefix: prefix, pos: off, linePos: off,
	}, nil
}

// scan hands every kept record appended since the last scan to each and
// stops at the end of the file. A record is kept when its line starts with
// the prefix and is not older than cutoff; both tests read the line on the
// buffer, so the ~9 KB snapshot lines that make up most of the log are
// skipped without being copied.
func (r *auditFileReader) scan(cutoff time.Time, each func(line []byte)) error {
	tooLong := false // the line overflowed the buffer: no prefix verdict applies
	for lines := 0; ; lines++ {
		if lines%scanCheckEvery == 0 && r.ctx.Err() != nil {
			return nil // the command is over; stop quietly, as the copier does
		}
		slice, err := r.br.ReadSlice('\n')
		if len(slice) > 0 && slice[len(slice)-1] == '\n' {
			r.pos += int64(len(slice))
			r.linePos = r.pos
			line := slice[:len(slice)-1]
			switch {
			case r.skipUntil != nil:
				if bytes.Equal(line, r.skipUntil) {
					r.skipUntil = nil
				}
			case !tooLong && bytes.HasPrefix(line, r.prefix) && !auditfile.LineOlderThan(line, cutoff):
				r.last = bytes.Clone(line)
				each(r.last)
			}
			tooLong = false
			continue
		}
		if err == bufio.ErrBufferFull {
			// A line longer than the buffer is never a threat record:
			// one is a small JSON object. Consume it and move on.
			r.pos += int64(len(slice))
			tooLong = true
			continue
		}
		if err == io.EOF {
			if len(slice) > 0 {
				if _, serr := r.f.Seek(r.linePos, io.SeekStart); serr != nil {
					return serr
				}
				r.pos = r.linePos
			}
			// A resume line that is gone for good (the rewrite dropped
			// it): stop dropping, as the copier's skipResumed does.
			r.skipUntil = nil
			r.br.Reset(r.f)
			return nil
		}
		return err
	}
}

// reopenIfReplaced swaps the file for a fresh handle when the path now holds
// a different file than the open one (a legacy prune's rename), positioning
// the fresh handle at the window and resuming after the last record emitted:
// nothing read twice, nothing lost. Day files are never rewritten, only
// deleted whole when aged.
func (r *auditFileReader) reopenIfReplaced(cutoff time.Time) error {
	info, err := os.Stat(r.path)
	if err != nil {
		return nil // gone (a delete races clean); keep polling
	}
	opened, err := r.f.Stat()
	if err != nil || os.SameFile(opened, info) {
		return nil
	}
	fresh, err := os.Open(r.path)
	if err != nil {
		return fmt.Errorf("reopen audit log: %w", err)
	}
	off, err := seekWindowStart(fresh, cutoff)
	if err != nil {
		fresh.Close()
		return err // the old handle stays; the next poll retries the swap
	}
	r.f.Close()
	r.f = fresh
	r.br = bufio.NewReaderSize(fresh, scanBufSize)
	r.pos, r.linePos = off, off
	r.skipUntil = r.last
	return nil
}

// seekWindowStart seeks f to the start of the first record that is not older
// than cutoff and returns that offset. Records are appended in time order,
// so a binary search over probeBlock-sized blocks finds where the window
// starts and the aged head is never read. A probe reads the first whole line
// after its block boundary; a line without a parseable timestamp counts as
// not older, so the search only ever moves earlier and no in-window record
// is skipped by mistake. The result keeps one block of slack and lands on a
// line start, so the scan starts whole.
func seekWindowStart(f *os.File, cutoff time.Time) (int64, error) {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, err
	}
	blocks := int(size / probeBlock)
	if blocks == 0 {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return 0, err
		}
		return 0, nil
	}
	probe := func(i int) bool {
		if _, err := f.Seek(int64(i)*probeBlock, io.SeekStart); err != nil {
			return true
		}
		br := bufio.NewReader(f)
		_, _ = br.ReadBytes('\n') // the boundary's remainder, maybe mid-line
		line, err := br.ReadBytes('\n')
		if err != nil && len(line) == 0 {
			return true // nothing after the boundary: the window starts earlier
		}
		return !auditfile.LineOlderThan(line, cutoff)
	}
	off := int64(sort.Search(blocks, probe)) * probeBlock
	if off > probeBlock {
		off -= probeBlock // one block of slack for a mid-line boundary
		prev := make([]byte, 1)
		if _, err := f.ReadAt(prev, off-1); err != nil {
			return 0, err
		}
		if prev[0] != '\n' { // the boundary split a line: step past it
			if _, err := f.Seek(off, io.SeekStart); err != nil {
				return 0, err
			}
			line, err := bufio.NewReader(f).ReadBytes('\n')
			if err != nil && len(line) == 0 {
				return 0, err
			}
			off += int64(len(line))
		}
	} else {
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return 0, err
	}
	return off, nil
}
