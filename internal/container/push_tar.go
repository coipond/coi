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
	return m.pushOwnedTar(`mkdir -p "$1" && exec tar -xpf - --numeric-owner -C "$1"`,
		dest, localPath, []ownedTarRoot{{local: localPath, leave: leave}}, uid, gid, false)
}

// PushedDir is one host directory of a multi-root push: Local is the host
// directory and Name the directory it becomes under the push's base.
type PushedDir struct {
	Local string
	Name  string
}

// PushDirectoriesWithOwner pushes every dir to <base>/<Name> in the running
// container in ONE exec whatever their number: prepare runs first as root,
// then a single host-built tar — entries ./<Name>/..., owned by uid:gid,
// regular files without their write bits — streams into
// `tar -xpf - --numeric-owner -C <base>`. Directories keep their source mode:
// a read-only directory could not be written into or deleted later. prepare
// may be empty; it is the caller's chance to remove the old copies and
// create base with its own ownership rules in the same exec, instead of
// paying another exec each. Each Local must be an existing host directory;
// the tar rules of PushDirectoryWithOwner apply.
func (m *Manager) PushDirectoriesWithOwner(dirs []PushedDir, base, prepare string, uid, gid int) error {
	if len(dirs) == 0 {
		return nil
	}
	dest := path.Clean("/" + base)
	script := `exec tar -xpf - --numeric-owner -C "$1"`
	if prepare != "" {
		script = prepare + "; " + script
	}
	roots := make([]ownedTarRoot, 0, len(dirs))
	for _, d := range dirs {
		local := d.Local
		if resolved, err := filepath.EvalSymlinks(local); err == nil {
			local = resolved
		}
		roots = append(roots, ownedTarRoot{local: local, prefix: d.Name})
	}
	return m.pushOwnedTar(script, dest, dest, roots, uid, gid, true)
}

// pushOwnedTar streams an owned tar of roots into the container: it runs
// script as root with the tar on stdin, where $1 is dest. label names the
// source in a writer error.
func (m *Manager) pushOwnedTar(script, dest, label string, roots []ownedTarRoot, uid, gid int, readOnly bool) error {
	argv := buildIncusCommand("exec", m.ContainerName, "--", "sh", "-c", script, "coi-tar-push", dest)
	cmd := execIncusCommandContext(context.Background(), argv)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	pr, pw := io.Pipe()
	cmd.Stdin = pr
	written := make(chan error, 1)
	go func() {
		err := writeOwnedTar(pw, roots, uid, gid, readOnly)
		pw.CloseWithError(err)
		written <- err
	}()
	runErr := runIncus(cmd)
	// Unblocks the writer when incus stopped reading early.
	pr.CloseWithError(io.ErrClosedPipe)
	if err := <-written; err != nil && err != io.ErrClosedPipe {
		return fmt.Errorf("tar push of %s: %w", label, err)
	}
	if runErr != nil {
		return fmt.Errorf("tar push to %s failed: %w: %s", dest, runErr, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// ownedTarRoot is one host tree inside an owned tar: its entries are written
// under prefix ("" puts the tree at the archive root itself); leave holds
// slash-separated paths relative to local that are left out.
type ownedTarRoot struct {
	local, prefix string
	leave         []string
}

// writeOwnedTar writes the trees at roots to w as one tar archive whose
// entries are owned by uid:gid and carry each entry's permission bits —
// regular files without their write bits when readOnly. Entries other than
// directories, regular files and symlinks are skipped, and so are the paths
// in a root's leave as PushDirectoryWithOwner describes.
func writeOwnedTar(w io.Writer, roots []ownedTarRoot, uid, gid int, readOnly bool) error {
	bw := bufio.NewWriterSize(w, 64<<10)
	tw := tar.NewWriter(bw)
	for _, root := range roots {
		if err := writeOwnedTree(tw, root, uid, gid, readOnly); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return bw.Flush()
}

// writeOwnedTree writes one root's tree into tw; see writeOwnedTar.
func writeOwnedTree(tw *tar.Writer, root ownedTarRoot, uid, gid int, readOnly bool) error {
	// Opens and reads links through r, so a swapped path cannot lead out.
	r, err := os.OpenRoot(root.local)
	if err != nil {
		return err
	}
	defer r.Close()
	return filepath.WalkDir(root.local, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root.local, p)
		if err != nil {
			return err
		}
		if leftOut(filepath.ToSlash(rel), d.IsDir(), root.leave) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		name := "./" + filepath.ToSlash(rel)
		if root.prefix != "" {
			if rel == "." {
				name = "./" + root.prefix
			} else {
				name = "./" + root.prefix + "/" + filepath.ToSlash(rel)
			}
		}
		hdr := &tar.Header{
			Name:    name,
			Mode:    int64(info.Mode().Perm()),
			Uid:     uid,
			Gid:     gid,
			ModTime: info.ModTime(),
			Format:  tar.FormatPAX,
		}
		switch {
		case info.IsDir():
			hdr.Typeflag = tar.TypeDir
			if rel == "." && root.prefix == "" {
				hdr.Name = "./"
			} else {
				hdr.Name += "/"
			}
		case info.Mode().IsRegular():
			hdr.Typeflag = tar.TypeReg
			hdr.Size = info.Size()
			if readOnly {
				hdr.Mode &^= 0o222
			}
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
