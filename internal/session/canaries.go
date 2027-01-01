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

// CanaryPlan is the planting of one launch. Its guest work is an op of a
// batch the launch path runs anyway: op must be that batch's last, so files of
// the earlier ops are there first and are left alone, and the batch must end
// before the container's monitor starts. finish then reads what it printed. A
// nil plan has nothing to do.
type CanaryPlan struct {
	containerName string
	homeDir       string
	recorded      []container.Canary // the record before this launch
	keep          []container.Canary // recorded decoys kept without a look
	targets       []canaryTarget
}

// errGuestAPIOn is why PlanCanaries plans nothing in a container coi did not
// create with the guest API off.
var errGuestAPIOn = errors.New("no canary files planted: the container has the Incus guest API on (security.guestapi is not false), so its processes could read which files are planted")

// PlanCanaries plans the missing decoys of opts in homeDir. An existing file
// is never overwritten. A recorded decoy stays recorded while its hash
// matches; one that was changed or replaced leaves the record, and a deleted
// one is planted again if opts still names it.
//
// A container with the Incus guest API on gets no plan but an error: its
// processes could read the record. Files and record there stay as they are.
//
// newContainer is set for a container this launch created: its guest API is
// off and it has no record, so neither is read. running is set for one that
// ran before this launch. Its monitor may be watching the recorded decoys, so
// they are kept without being opened.
func PlanCanaries(ctx context.Context, containerName, homeDir string, opts CanaryOptions, newContainer, running bool) (*CanaryPlan, error) {
	if !opts.Enabled {
		return nil, nil
	}
	p := &CanaryPlan{containerName: containerName, homeDir: homeDir}
	if !newContainer {
		var err error
		if p.recorded, err = container.RecordedCanaries(ctx, containerName); err != nil {
			return nil, fmt.Errorf("no canary files planted: read the ones planted before: %w", err)
		}
		if len(p.recorded) == 0 && len(opts.Paths) == 0 {
			return nil, nil
		}
		off, err := container.GuestAPIOff(ctx, containerName)
		if err != nil {
			return nil, fmt.Errorf("no canary files planted: read security.guestapi: %w", err)
		}
		if !off {
			return nil, errGuestAPIOn
		}
	}

	missing := make([]string, 0, len(opts.Paths))
	for _, rel := range opts.Paths {
		missing = append(missing, filepath.Join(homeDir, rel))
	}
	for _, c := range p.recorded {
		i := slices.Index(missing, c.Path)
		if i >= 0 {
			missing = slices.Delete(missing, i, i+1)
		}
		if running {
			p.keep = append(p.keep, c)
			continue
		}
		t := canaryTarget{path: c.Path, recorded: c.SHA256}
		if i >= 0 {
			t.content = canaryContent(c.Path)
		}
		p.targets = append(p.targets, t)
	}
	for _, path := range missing {
		p.targets = append(p.targets, canaryTarget{path: path, content: canaryContent(path)})
	}
	if len(p.targets) == 0 {
		return nil, nil
	}
	return p, nil
}

// ops returns the guest work as at most one op of a batch that runs as root.
// It drops to the session user: that user controls the home, so a root write
// could be redirected through a symlink swapped in after the check. The user
// can write to its own processes' output, so only status lines are passed on
// and none can pass for another op's. A failure does not fail the batch.
func (p *CanaryPlan) ops() []guestOp {
	if p == nil {
		return nil
	}
	owner := homeFileOwner(p.homeDir)
	script := renderGuestScript(canaryOps(p.targets, p.homeDir))
	return []guestOp{guestCmd(fmt.Sprintf(
		"printf '%%s' '%s' | base64 -d | setpriv --reuid=%d --regid=%d --clear-groups bash -s | grep '^%s ' || true",
		base64.StdEncoding.EncodeToString([]byte(script)), owner, owner, canaryMarker))}
}

// finish reads the batch's output, logs each planted and skipped path, and
// records the decoys on the container (container.CanariesConfigKey).
func (p *CanaryPlan) finish(ctx context.Context, out string, log func(string)) error {
	if p == nil {
		return nil
	}
	keep := slices.Clone(p.keep)
	var unanswered []string
	statuses := parseCanaryStatuses(out)
	for i, t := range p.targets {
		status, answered := statuses[i]
		switch {
		case !answered:
			unanswered = append(unanswered, t.path)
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
	var err error
	if len(unanswered) > 0 {
		err = fmt.Errorf("the planting of canary files did not finish, unknown: %s", strings.Join(unanswered, ", "))
	}
	if slices.Equal(keep, p.recorded) {
		return err
	}
	if recErr := container.RecordCanaries(ctx, p.containerName, keep); recErr != nil {
		return errors.Join(err, fmt.Errorf("record the planted canary files: %w", recErr))
	}
	return err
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
