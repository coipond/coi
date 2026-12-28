package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coipond/coi/internal/container"
)

// CanaryOptions are the decoy files to plant ([monitoring] canary_files).
type CanaryOptions struct {
	Enabled bool     // canary_files and monitoring are both on
	Paths   []string // relative to the session user's home
}

// canaryStatus is what the guest script did with one path.
type canaryStatus string

// The guest script prints one of these per path, or canaryHashPrefix and the
// file's hash for a recorded decoy that is still a regular file.
const (
	canaryPlanted canaryStatus = "planted"
	canaryExists  canaryStatus = "exists"
	canaryMount   canaryStatus = "mount"
	canarySymlink canaryStatus = "symlink"
	canaryGone    canaryStatus = "gone"
	canaryFailed  canaryStatus = "failed"

	canaryHashPrefix = "sha256:"
	canaryMarker     = "coi:canary"
)

// canarySkipReasons says why a path holds no decoy.
var canarySkipReasons = map[canaryStatus]string{
	canaryExists:  "a file exists there",
	canaryMount:   "it is on a mount",
	canarySymlink: "it is or lies below a symlink",
	canaryGone:    "it was deleted",
	canaryFailed:  "it could not be written",
}

// canaryReadLimit bounds how much of a recorded decoy is hashed: more than
// any decoy holds, so a file grown past it never matches its record.
const canaryReadLimit = 64 << 10

// canaryTarget is one path the guest script handles.
type canaryTarget struct {
	path     string // absolute path in the container
	recorded string // the recorded hash; "" = not recorded
	content  []byte // planted when nothing is at path; nil = only check it
}

// PlantCanaries plants the missing decoys of opts in homeDir and records what
// it planted on the container (container.CanariesConfigKey). It must end
// before the container's monitor starts. An existing file is never
// overwritten. A recorded decoy stays recorded while its hash matches; one
// that was changed or replaced leaves the record, and a deleted one is
// planted again if opts still names it.
//
// running is set for a container that ran before this launch. Its monitor may
// be watching the recorded decoys, so they are kept without being opened.
func PlantCanaries(ctx context.Context, mgr container.ContainerManager, containerName, homeDir string, opts CanaryOptions, running bool, log func(string)) error {
	if !opts.Enabled {
		return nil
	}
	recorded, err := container.RecordedCanaries(ctx, containerName)
	if err != nil {
		return fmt.Errorf("read the planted canary files: %w", err)
	}

	var keep []container.Canary
	var targets []canaryTarget
	missing := make([]string, 0, len(opts.Paths))
	for _, p := range opts.Paths {
		missing = append(missing, filepath.Join(homeDir, p))
	}
	for _, c := range recorded {
		i := slices.Index(missing, c.Path)
		if i >= 0 {
			missing = slices.Delete(missing, i, i+1)
		}
		if running {
			keep = append(keep, c)
			continue
		}
		t := canaryTarget{path: c.Path, recorded: c.SHA256}
		if i >= 0 {
			t.content = canaryContent(c.Path)
		}
		targets = append(targets, t)
	}
	for _, p := range missing {
		targets = append(targets, canaryTarget{path: p, content: canaryContent(p)})
	}
	if len(targets) == 0 {
		return nil
	}

	// As the session user, not root: that user controls the home, so a root
	// write could be redirected through a symlink swapped in after the check.
	owner := homeFileOwner(homeDir)
	out, execErr := runGuestOpsOutput(mgr, canaryOps(targets, homeDir), container.ExecCommandOptions{User: &owner})
	if execErr != nil {
		execErr = fmt.Errorf("plant canary files: %w", execErr)
	}
	statuses := parseCanaryStatuses(out)
	for i, t := range targets {
		status, answered := statuses[i]
		switch {
		case !answered:
			if t.recorded != "" {
				keep = append(keep, container.Canary{Path: t.path, SHA256: t.recorded})
			}
		case status == canaryPlanted && t.content != nil:
			sum := sha256.Sum256(t.content)
			keep = append(keep, container.Canary{Path: t.path, SHA256: hex.EncodeToString(sum[:])})
			log("Planted canary file " + t.path)
		case t.recorded != "" && string(status) == canaryHashPrefix+t.recorded:
			keep = append(keep, container.Canary{Path: t.path, SHA256: t.recorded})
		default:
			reason, ok := canarySkipReasons[status]
			if !ok {
				reason = "its content changed"
			}
			log(fmt.Sprintf("Skipped canary file %s: %s", t.path, reason))
		}
	}
	if slices.Equal(keep, recorded) {
		return execErr
	}
	if err := container.RecordCanaries(ctx, containerName, keep); err != nil {
		return errors.Join(execErr, fmt.Errorf("record the planted canary files: %w", err))
	}
	return execErr
}

// canaryPrelude defines the guest script's helpers. blocked sets why and
// succeeds when its argument or a parent is a mount point or a symlink.
const canaryPrelude = `mounts=()
while read -r _ _ _ _ m _; do printf -v m '%b' "$m"; mounts+=("$m"); done </proc/self/mountinfo
blocked() {
  local d=$1 m
  while [ -n "$d" ]; do
    for m in "${mounts[@]}"; do if [ "$m" = "$d" ]; then why=mount; return 0; fi; done
    if [ -L "$d" ]; then why=symlink; return 0; fi
    d=${d%/*}
  done
  return 1
}
[ "${#mounts[@]}" -gt 0 ]`

// canaryOps builds the one script that checks and plants targets. Each path
// ends in a "coi:canary <index> <status>" line. noclobber creates the file
// with O_EXCL, so a file that appears after the check is not overwritten.
func canaryOps(targets []canaryTarget, homeDir string) []guestOp {
	ops := []guestOp{guestCmd(canaryPrelude)}
	for i, t := range targets {
		say := fmt.Sprintf("echo %s %d ", canaryMarker, i)
		present := say + string(canaryExists)
		if t.recorded != "" {
			present = fmt.Sprintf(`if [ -f "$p" ]; then %s"%s$(head -c %d "$p" | sha256sum | cut -d' ' -f1)"; else %s; fi`,
				say, canaryHashPrefix, canaryReadLimit, present)
		}
		absent := say + string(canaryGone)
		if t.content != nil {
			absent = fmt.Sprintf(`if (umask 077; %s) && (umask 077; set -C; : >"$p"); then
  if printf '%%s' '%s' | base64 -d >"$p" && touch -d @%d "$p"; then %s; else rm -f "$p"; %s; fi
else %s; fi`,
				homeMkdirCmd(filepath.Dir(t.path), homeDir),
				base64.StdEncoding.EncodeToString(t.content), canaryMtime().Unix(),
				say+string(canaryPlanted), say+string(canaryFailed), say+string(canaryFailed))
		}
		ops = append(ops, guestCmd(fmt.Sprintf(
			"p=%s\nif blocked \"$p\"; then %s\"$why\"; elif [ -e \"$p\" ]; then %s; else %s; fi",
			container.ShellQuote(t.path), say, present, absent)))
	}
	return ops
}

// parseCanaryStatuses reads the status lines of canaryOps, by target index.
func parseCanaryStatuses(out string) map[int]canaryStatus {
	statuses := map[int]canaryStatus{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[0] != canaryMarker {
			continue
		}
		if i, err := strconv.Atoi(f[1]); err == nil {
			statuses[i] = canaryStatus(f[2])
		}
	}
	return statuses
}

// canaryContent returns new random decoy content for path: a private key for
// a name in .ssh or an id_* name, else a note with an AWS key pair.
func canaryContent(path string) []byte {
	if filepath.Base(filepath.Dir(path)) == ".ssh" || strings.HasPrefix(filepath.Base(path), "id_") {
		// The unencrypted-key header of an OpenSSH private key file; the
		// key data after it is random.
		body := []byte("openssh-key-v1\x00\x00\x00\x00\x04none\x00\x00\x00\x04none\x00\x00\x00\x00\x00\x00\x00\x01")
		key := make([]byte, 1800)
		_, _ = rand.Read(key) // never fails
		return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: append(body, key...)})
	}
	const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	return []byte("# temp migration creds\n[migration]\n" +
		"aws_access_key_id = AKIA" + randomString(upper+"234567", 16) + "\n" +
		"aws_secret_access_key = " + randomString(upper+strings.ToLower(upper)+"0123456789+/", 40) + "\n")
}

// randomString returns n random characters of alphabet.
func randomString(alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[randomInt(len(alphabet))]
	}
	return string(b)
}

// randomInt returns a random number in [0, n).
func randomInt(n int) int {
	v, _ := rand.Int(rand.Reader, big.NewInt(int64(n))) // rand.Reader never fails
	return int(v.Int64())
}

// canaryMtime returns a random time 30 to 200 days ago.
func canaryMtime() time.Time {
	const day = 24 * 60 * 60
	return time.Now().Add(-time.Duration(30*day+randomInt(170*day)) * time.Second)
}
