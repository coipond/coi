package container

import (
	"archive/tar"
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coipond/coi/internal/timing"
)

// maxPullEntries caps the entries of one directory pull (tar stream or
// bounded file pull). The tree is container-controlled, so it must not be
// able to exhaust host inodes.
var maxPullEntries = 500_000

// maxPullBytes caps the file content of one directory pull (tar stream or
// bounded file pull). The tree is container-controlled, so it must not be
// able to fill the host disk.
var maxPullBytes int64 = 8 << 30 // 8 GiB

// tarPullStallTimeout is how long the tar stream of PullDirectoryTar may
// deliver no bytes before the pull is stopped.
var tarPullStallTimeout = 15 * time.Second

// errTarPullUnsafe marks a stream the extractor refused (path escape, limit).
var errTarPullUnsafe = errors.New("unsafe tar stream")

// PullDirectoryTar copies containerPath (a directory) from a RUNNING
// container to localPath in ONE `incus exec … tar -c` stream, instead of
// `incus file pull -r`, which walks the tree file by file over SFTP and takes
// seconds for a busy ~/.claude.
//
// The stream is untrusted, so extraction is strict: only directories and
// regular files are materialized (symlinks, hard links, devices, FIFOs are
// dropped — the same rule sanitizePulledTree applies to `file pull`), every
// name must stay inside the pulled directory, modes keep only rwx bits, and
// total size and entry count are capped. Extraction goes to a temp directory
// first, so a failed pull never leaves a partial tree at localPath. Like
// PullDirectory, it refuses an existing localPath.
//
// A stream that delivers no bytes for tarPullStallTimeout, or is not done
// after pullTotalLimit, is stopped and the pull fails.
func (m *Manager) PullDirectoryTar(containerPath, localPath string) error {
	if _, err := os.Lstat(localPath); err == nil {
		return fmt.Errorf("destination %q already exists; remove it or choose another name", localPath)
	} else if !os.IsNotExist(err) {
		return err
	}
	clean := path.Clean(containerPath)
	parent, base := path.Dir(clean), path.Base(clean)
	if !path.IsAbs(clean) || base == "/" || base == "." || base == ".." {
		return fmt.Errorf("invalid container directory %q", containerPath)
	}

	tempDir, err := os.MkdirTemp(filepath.Dir(localPath), ".coi-pull-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)

	// GNU tar exits 1 for "a file changed as we read it" (routine for a live
	// config dir; the archive is complete). Map that to 0 INSIDE the container
	// so the host can accept exit 0 only: the incus client also exits 1 on its
	// own failures (a dropped stream), which must never pass as success.
	// --hard-dereference stores every name of a hard-linked file as a regular
	// file (the extractor drops link entries), matching what `file pull` saved.
	argv := buildIncusCommand("exec", m.ContainerName, "--", "sh", "-c",
		`tar --hard-dereference -C "$1" -cf - "$2"; rc=$?; [ "$rc" -eq 1 ] && rc=0; exit "$rc"`,
		"coi-tar-pull", parent, base)
	ctx, cancel := context.WithTimeout(context.Background(), pullTotalLimit)
	defer cancel()
	cmd := execIncusCommandContext(ctx, argv)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stop := timing.Start(timing.CatIncus, "exec tar -c "+clean)
	defer stop()
	if err := cmd.Start(); err != nil {
		return err
	}
	stream := &progressReader{r: stdout}
	stream.touch()
	stall := tarPullStallTimeout
	var stalled atomic.Bool
	watchDone := make(chan struct{})
	// Cancelling kills incus; the WaitDelay of execIncusCommandContext then
	// closes the pipe if a child still holds it open, ending a blocked read.
	go func() {
		defer close(watchDone)
		watchTarStall(ctx, stream, stall, func() {
			stalled.Store(true)
			cancel()
		})
	}()

	// One large read per pipe chunk keeps the progress bookkeeping off the
	// per-header reads of the extractor.
	buffered := bufio.NewReaderSize(stream, 64<<10)
	extractErr := extractTarStrict(buffered, tempDir, base)
	if extractErr != nil {
		cancel()
	} else {
		// The end-of-archive padding follows the last entry.
		_, _ = io.Copy(io.Discard, buffered)
	}
	waitErr := cmd.Wait()
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	cancel()
	<-watchDone
	if stalled.Load() {
		return fmt.Errorf("tar pull of %s: no data for %s", clean, stall)
	}
	if timedOut {
		return fmt.Errorf("tar pull of %s: not done after %s", clean, pullTotalLimit)
	}
	if extractErr != nil {
		return fmt.Errorf("tar pull of %s: %w", clean, extractErr)
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		return fmt.Errorf("tar pull of %s failed: %w: %s", clean, waitErr, msg)
	}

	pulled := filepath.Join(tempDir, base)
	if fi, err := os.Lstat(pulled); err != nil || !fi.IsDir() {
		return fmt.Errorf("tar pull of %s: no directory in stream", clean)
	}
	return os.Rename(pulled, localPath)
}

// progressReader records when its reader last delivered bytes.
type progressReader struct {
	r    io.Reader
	last atomic.Int64
}

// Read reads from the wrapped reader and records any progress.
func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.touch()
	}
	return n, err
}

// touch records progress now.
func (p *progressReader) touch() { p.last.Store(time.Now().UnixNano()) }

// watchTarStall calls onStall once r has delivered no bytes for stall. It
// returns when ctx is done.
func watchTarStall(ctx context.Context, r *progressReader, stall time.Duration, onStall func()) {
	ticker := time.NewTicker(pullProgressInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if time.Since(time.Unix(0, r.last.Load())) > stall {
				onStall()
				return
			}
		}
	}
}

// extractTarStrict extracts r into dir, accepting only directories and regular
// files whose names lie inside base/ (see PullDirectoryTar).
func extractTarStrict(r io.Reader, dir, base string) error {
	tr := tar.NewReader(r)
	var total int64
	entries := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		entries++
		if entries > maxPullEntries {
			return fmt.Errorf("%w: more than %d entries", errTarPullUnsafe, maxPullEntries)
		}

		rel, ok := safeTarName(hdr.Name, base)
		if !ok {
			return fmt.Errorf("%w: entry %q escapes %s", errTarPullUnsafe, hdr.Name, base)
		}
		target := filepath.Join(dir, filepath.FromSlash(rel))
		mode := os.FileMode(hdr.Mode & 0o777) //nolint:gosec // G115: masked to the 9 permission bits

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			// Owner keeps full access so later entries can be written; the
			// pulled tree only ever needs to be read back by coi.
			if err := os.Chmod(target, mode|0o700); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA: //nolint:staticcheck // TypeRegA: old archives
			total += hdr.Size
			if hdr.Size < 0 || total > maxPullBytes {
				return fmt.Errorf("%w: more than %d bytes", errTarPullUnsafe, maxPullBytes)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode|0o600) //nolint:gosec // G304: target validated by safeTarName
			if err != nil {
				return err
			}
			_, copyErr := io.CopyN(f, tr, hdr.Size)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		default:
			// symlink / hard link / device / FIFO / other: never materialized.
			fmt.Fprintf(os.Stderr, "Warning: dropping non-regular entry from pulled content: %s\n", hdr.Name)
		}
	}
}

// safeTarName validates a tar member name: it must be base or lie under base/,
// relative, with no "..", and returns it cleaned (slash-separated).
func safeTarName(name, base string) (string, bool) {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\x00") {
		return "", false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", false
		}
	}
	clean := path.Clean(strings.TrimPrefix(name, "./"))
	if clean != base && !strings.HasPrefix(clean, base+"/") {
		return "", false
	}
	return clean, true
}
