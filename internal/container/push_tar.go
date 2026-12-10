package container

import (
	"archive/tar"
	"bufio"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// PushDirectoryWithOwner pushes localPath to containerPath in a running
// container, so that containerPath is the pushed directory itself, with every
// entry owned by uid:gid and keeping its source mode. Entries already at
// containerPath are replaced or kept as `tar -x` does. Each container path in
// skip at or below containerPath is left out with everything below it, and so
// is an entry other than a directory on the way to one: `tar -x` cannot
// replace the directory holding it.
//
// It streams a tar built on the host, with the owner set in each header,
// into `tar -x` run as root in the container. `incus file push -r` cannot do
// this on every supported client: before 7.0.1 it ignores --uid/--gid and
// sends the source owner, which a host UID outside the container's ID range
// cannot be. Only directories, regular files and symlinks are sent.
func (m *Manager) PushDirectoryWithOwner(localPath, containerPath string, uid, gid int, skip []string) error {
	if info, err := os.Stat(localPath); err != nil || !info.IsDir() {
		return nil // Skip if not a directory (intentional nilerr)
	}
	if resolved, err := filepath.EvalSymlinks(localPath); err == nil {
		localPath = resolved
	}
	dest := path.Clean("/" + containerPath)
	var leave []string
	for _, p := range skip {
		p = path.Clean(p)
		if p == dest {
			leave = append(leave, ".")
		} else if rel, ok := strings.CutPrefix(p, strings.TrimSuffix(dest, "/")+"/"); ok {
			leave = append(leave, rel)
		}
	}

	argv := buildIncusCommand("exec", m.ContainerName, "--", "sh", "-c",
		`mkdir -p "$1" && exec tar -xpf - --numeric-owner -C "$1"`, "coi-tar-push", dest)
	cmd := execIncusCommandContext(context.Background(), argv)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	pr, pw := io.Pipe()
	cmd.Stdin = pr
	written := make(chan error, 1)
	go func() {
		err := writeOwnedTar(pw, localPath, uid, gid, leave)
		pw.CloseWithError(err)
		written <- err
	}()
	runErr := runIncus(cmd)
	// Unblocks the writer when incus stopped reading early.
	pr.CloseWithError(io.ErrClosedPipe)
	if err := <-written; err != nil && err != io.ErrClosedPipe {
		return fmt.Errorf("tar push of %s: %w", localPath, err)
	}
	if runErr != nil {
		return fmt.Errorf("tar push to %s failed: %w: %s", dest, runErr, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// writeOwnedTar writes the tree at root to w as a tar archive whose entries
// are named relative to root ("./" is root itself) and owned by uid:gid,
// with each entry's permission bits. Entries other than directories,
// regular files and symlinks are skipped, and so are the paths in leave
// (slash-separated, relative to root) as PushDirectoryWithOwner describes.
func writeOwnedTar(w io.Writer, root string, uid, gid int, leave []string) error {
	// Opens and reads links through r, so a swapped path cannot lead out.
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	bw := bufio.NewWriterSize(w, 64<<10)
	tw := tar.NewWriter(bw)
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if leftOut(filepath.ToSlash(rel), d.IsDir(), leave) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		hdr := &tar.Header{
			Name:    "./" + filepath.ToSlash(rel),
			Mode:    int64(info.Mode().Perm()),
			Uid:     uid,
			Gid:     gid,
			ModTime: info.ModTime(),
			Format:  tar.FormatPAX,
		}
		switch {
		case info.IsDir():
			hdr.Typeflag = tar.TypeDir
			if rel == "." {
				hdr.Name = "./"
			} else {
				hdr.Name += "/"
			}
		case info.Mode().IsRegular():
			hdr.Typeflag = tar.TypeReg
			hdr.Size = info.Size()
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := r.Readlink(rel)
			if err != nil {
				return err
			}
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = target
		default:
			return nil
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil
		}
		f, err := r.Open(rel)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.CopyN(tw, f, hdr.Size)
		return err
	})
	if err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return bw.Flush()
}

// leftOut reports whether the entry rel (a directory when isDir) is one of
// the paths in leave, or is not a directory and lies on the way to one.
func leftOut(rel string, isDir bool, leave []string) bool {
	for _, l := range leave {
		if rel == l || (!isDir && strings.HasPrefix(l, rel+"/")) {
			return true
		}
	}
	return false
}
