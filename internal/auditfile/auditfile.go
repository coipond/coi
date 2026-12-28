// Package auditfile names and finds the files one container's audit log is
// made of: a legacy single file <base> (read and pruned, never written) and
// one file per UTC day, <stem>.<YYYY-MM-DD>.jsonl beside it. Writers,
// readers and the retention passes share these names so they never disagree
// about which files belong to a container.
package auditfile

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// dayLayout is the date segment of a day file's name.
const dayLayout = "2006-01-02"

// DayPath is the audit file that holds t's UTC day for the log whose base
// path is base (~/.coi/audit/<container>.jsonl): the same directory and
// stem with the day inserted before the extension.
func DayPath(base string, t time.Time) string {
	y, m, d := t.UTC().Date()
	return fmt.Sprintf("%s.%04d-%02d-%02d.jsonl",
		strings.TrimSuffix(base, ".jsonl"), y, int(m), d)
}

// DayPattern is DayPath spelled with the day left as a placeholder, for
// messages that name where a container's audit records live.
func DayPattern(base string) string {
	return strings.TrimSuffix(base, ".jsonl") + ".<YYYY-MM-DD>.jsonl"
}

// ParseDayName splits a day file's name back into the base path of the log
// it belongs to and the UTC midnight of its day. A name that is not a day
// file (the legacy single file, a lock sidecar, a prune temp, a date that is
// not a real day) returns ok false.
func ParseDayName(name string) (base string, day time.Time, ok bool) {
	stem, found := strings.CutSuffix(name, ".jsonl")
	if !found {
		return "", time.Time{}, false
	}
	i := strings.LastIndexByte(stem, '.')
	if i <= 0 {
		return "", time.Time{}, false
	}
	day, err := time.Parse(dayLayout, stem[i+1:])
	if err != nil {
		return "", time.Time{}, false
	}
	return stem[:i] + ".jsonl", day, true
}

// Aged reports whether the whole day has aged past the cutoff: a day file is
// deleted only once its last possible entry is older than the cutoff, so
// entries can live up to one day past the retention.
func Aged(day, cutoff time.Time) bool {
	return !day.Add(24 * time.Hour).After(cutoff)
}

// Files lists the files of one container's audit log in read order: the
// legacy single file first if it exists, then the day files oldest first. A
// day file deleted between the listing and a later open is the caller's to
// skip. Call it per container, never in a loop over a directory: each call
// globs and stats.
func Files(base string) ([]string, error) {
	var out []string
	if _, err := os.Stat(base); err == nil {
		out = append(out, base)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat audit log %s: %w", base, err)
	}
	glob := strings.TrimSuffix(base, ".jsonl") + ".*.jsonl"
	matches, err := filepath.Glob(glob)
	if err != nil {
		return nil, fmt.Errorf("list audit log days: %w", err)
	}
	var days []string
	for _, m := range matches {
		if parsed, _, ok := ParseDayName(filepath.Base(m)); ok && parsed == filepath.Base(base) {
			days = append(days, m)
		}
	}
	// filepath.Glob sorts its matches and the ISO day sorts the name, so
	// the day files come out oldest first.
	return append(out, days...), nil
}

// CountLines counts the records (newlines) of the audit file at path, for
// retention passes that delete whole day files but still report how many
// entries went.
func CountLines(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()
	count := 0
	buf := make([]byte, 64*1024)
	for {
		n, err := f.Read(buf)
		count += strings.Count(string(buf[:n]), "\n")
		if err != nil {
			if err == io.EOF {
				return count, nil
			}
			return count, fmt.Errorf("read audit log: %w", err)
		}
	}
}

// timestampKey is the JSON key every audit writer emits near the front of a
// line, and timestampLimit bounds the prefix search for it:
// monitor.MonitorSnapshot has the field first, and monitor.ThreatEvent and
// policyaudit.Record after the 36-byte uuid id - always inside the window,
// so the search can never date a line from a nested field.
const (
	timestampKey   = `"timestamp":"`
	timestampLimit = 64
)

// LineOlderThan reports whether the record's top-level "timestamp" is before
// cutoff. The value is read from the line's prefix instead of a full
// json.Unmarshal: a snapshot line is ~9 KB and the prune scan and the
// windowed reader must not pay for parsing the lines they skip. A line
// without a parseable timestamp is never older than anything: it stops the
// scan and is kept.
func LineOlderThan(line []byte, cutoff time.Time) bool {
	limit := min(len(line), timestampLimit)
	i := bytes.Index(line[:limit], []byte(timestampKey))
	if i < 0 {
		return false
	}
	rest := line[i+len(timestampKey):]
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
