package monitor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/coipond/coi/internal/container"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

// logCandidates are log paths (relative to container rootfs) that the watcher tails.
var logCandidates = []string{
	"var/log/auth.log",
	"var/log/syslog",
	"var/log/audit/audit.log",
}

// logPattern defines a set of keywords that must all appear in a log line
// (case-insensitive) and the threat to raise when matched.
type logPattern struct {
	name     string
	keywords []string
	level    ThreatLevel
	title    string
	desc     string
}

var authLogPatterns = []logPattern{
	{
		name:     "ssh_failed_password",
		keywords: []string{"failed password"},
		level:    ThreatLevelWarning,
		title:    "SSH authentication failure",
		desc:     "Failed SSH password attempt detected in auth log",
	},
	{
		name:     "ssh_invalid_user",
		keywords: []string{"invalid user"},
		level:    ThreatLevelWarning,
		title:    "SSH login attempt with invalid user",
		desc:     "SSH login attempt with an unknown username detected in auth log",
	},
	{
		name:     "pam_auth_failure",
		keywords: []string{"pam_unix", "authentication failure"},
		level:    ThreatLevelWarning,
		title:    "PAM authentication failure",
		desc:     "PAM authentication failure detected in auth log",
	},
	{
		name:     "sudo_not_allowed",
		keywords: []string{"sudo", "command not allowed"},
		level:    ThreatLevelHigh,
		title:    "Unauthorized sudo command",
		desc:     "A user attempted an unauthorized sudo command",
	},
	{
		name:     "sudo_not_in_sudoers",
		keywords: []string{"sudo", "sudoers"},
		level:    ThreatLevelHigh,
		title:    "Unauthorized sudo attempt (not in sudoers)",
		desc:     "A user not listed in sudoers attempted to use sudo",
	},
	{
		name:     "su_failed",
		keywords: []string{"failed su for"},
		level:    ThreatLevelHigh,
		title:    "Failed su privilege escalation",
		desc:     "A failed su attempt was detected, indicating a possible privilege escalation",
	},
	{
		name:     "root_session",
		keywords: []string{"session opened for user root"},
		level:    ThreatLevelWarning,
		title:    "Root session opened",
		desc:     "A root session was opened inside the container",
	},
	// ── auditd patterns (key=value structured lines) ──────────────────────
	{
		name:     "auditd_auth_failure",
		keywords: []string{"type=user_auth", "res=failed"},
		level:    ThreatLevelHigh,
		title:    "Auditd: authentication failure",
		desc:     "auditd recorded a USER_AUTH failure",
	},
	{
		name:     "auditd_user_cmd_failed",
		keywords: []string{"type=user_cmd", "res=failed"},
		level:    ThreatLevelHigh,
		title:    "Auditd: unauthorized command",
		desc:     "auditd recorded a USER_CMD failure (unauthorized sudo or su)",
	},
	{
		name:     "auditd_login_failure",
		keywords: []string{"type=user_login", "res=failed"},
		level:    ThreatLevelWarning,
		title:    "Auditd: login failure",
		desc:     "auditd recorded a USER_LOGIN failure",
	},
	{
		name:     "auditd_acct_failure",
		keywords: []string{"type=user_acct", "res=failed"},
		level:    ThreatLevelWarning,
		title:    "Auditd: account action failure",
		desc:     "auditd recorded a USER_ACCT failure (account modification rejected)",
	},
}

// logState tracks the read position and inode for a single log file across
// polls so the watcher can detect log rotation and only process new lines.
type logState struct {
	offset           int64
	inode            uint64 // 0 = unknown (the log has not been read yet)
	usingFallback    bool   // true while the host-side path is unavailable
	cutReported      bool   // the cut notice for this log was already sent
	skipReported     bool   // the skip notice for this log was already sent
	noAnswerReported bool   // the no-answer notice for this log was already sent
	tailMissed       bool   // the last cycle got no answer from a container that could give one
}

// inotifyRawEvent is a minimal parsed inotify event.
type inotifyRawEvent struct {
	wd   int32
	mask uint32
}

// LogWatcher tails auth.log, syslog, and audit.log from the container. It
// uses inotify for near-instant detection, watching the log paths resolved
// inside /proc/<initPID>/root directly from the host, so the incus daemon
// subprocess is never involved.
//
// The inotify approach watches each log file for IN_MODIFY events and the
// parent directory for IN_CREATE so log rotation (mv + new file) is handled
// transparently. A 3-second backstop ticker covers missed events and
// container restarts. If inotify is unavailable, or reading it fails, the
// watcher falls back to 5-second polling.
//
// Each read takes at most maxLogRead bytes of the newest part of one log,
// and only from a regular file: a FIFO, a directory or a dangling symlink at
// a log path is skipped, and a symlinked log is read at its target when the
// target is a regular file, on the host path and inside the container alike.
// When a read is cut or a log is skipped, onError says so once per log.
//
// Note: unlike kernel-maintained sources (network, process, cgroup), auth.log
// and syslog are regular writable files. A root attacker inside the container
// could truncate or modify them. The host-side read buys independence from the
// incus daemon/agent and access to the live mount-namespace view.
//
// When the host path is unreadable (e.g. the monitor lacks ptrace permission
// in the container's user-namespace) the watcher tails all such logs through
// one incus exec per cycle and logs the transition once per log via onError.
type LogWatcher struct {
	containerName string
	onThreat      func(ThreatEvent)
	onError       func(error)
}

// NewLogWatcher creates a LogWatcher for the named container.
func NewLogWatcher(containerName string, onThreat func(ThreatEvent), onError func(error)) *LogWatcher {
	return &LogWatcher{
		containerName: containerName,
		onThreat:      onThreat,
		onError:       onError,
	}
}

// Run tails log files until ctx is cancelled. It tries inotify first for
// low-latency detection and falls back to 5-second polling if unavailable.
func (lw *LogWatcher) Run(ctx context.Context) {
	states := make(map[string]logState)

	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		lw.runPolling(ctx, states)
		return
	}
	pid, _ := GetContainerInitPID(ctx, lw.containerName)
	wdToRel, dirWd := addInotifyWatches(ifd, pid)

	// Initial read: catch lines written before the watches were registered.
	lw.pollCycle(ctx, logCandidates, states, pid)

	events := newInotifyReader(ctx, ifd)
	defer func() {
		// Close ifd only once the reader has stopped: a reader still polling a
		// closed fd number would read from whatever reuses it.
		for range events {
		}
		unix.Close(ifd)
	}()
	// Backstop: re-resolve PID on container restart and fill any missing watches.
	// 3 s keeps detection latency low when log files don't exist at watch-setup
	// time (e.g. container using overlayfs where IN_CREATE doesn't cross the
	// namespace boundary reliably). GetContainerInitPID is fast (cgroup reads).
	backstop := time.NewTicker(logBackstopInterval)
	defer backstop.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				if ctx.Err() == nil {
					// Unrecoverable read error: keep watching by polling.
					if lw.onError != nil {
						lw.onError(fmt.Errorf("logwatcher: inotify read failed, falling back to %s polling", logPollInterval))
					}
					lw.runPolling(ctx, states)
				}
				return
			}
			switch {
			case ev.mask&unix.IN_IGNORED != 0:
				// Kernel confirms watch removal (explicit rm or file deleted).
				delete(wdToRel, ev.wd)
				if ev.wd == dirWd {
					dirWd = -1
				}
			case ev.wd == dirWd && ev.mask&unix.IN_CREATE != 0:
				// A file appeared in the log directory (rotation target recreated).
				newWds, newDir := addInotifyWatches(ifd, pid)
				for wd, rel := range newWds {
					wdToRel[wd] = rel
				}
				if dirWd < 0 {
					dirWd = newDir
				}
				lw.pollCycle(ctx, logCandidates, states, pid)
			case ev.mask&(unix.IN_MOVE_SELF|unix.IN_DELETE_SELF) != 0:
				// Log file rotated away; the directory watch will fire IN_CREATE
				// when the replacement appears.
				unix.InotifyRmWatch(ifd, uint32(ev.wd)) //nolint:errcheck,gosec // G115: inotify wd fits in uint32
				delete(wdToRel, ev.wd)
			case ev.mask&unix.IN_MODIFY != 0:
				if rel, ok := wdToRel[ev.wd]; ok {
					lw.pollFile(ctx, rel, states, pid)
				}
			}
		case <-backstop.C:
			newPid, _ := GetContainerInitPID(ctx, lw.containerName)
			if newPid != pid {
				// Container restarted; all /proc/<old-pid> paths are invalid.
				pid = newPid
				for wd := range wdToRel {
					unix.InotifyRmWatch(ifd, uint32(wd)) //nolint:errcheck,gosec // G115: inotify wd fits in uint32
				}
				if dirWd >= 0 {
					unix.InotifyRmWatch(ifd, uint32(dirWd)) //nolint:errcheck,gosec // G115: inotify wd fits in uint32
				}
				wdToRel, dirWd = addInotifyWatches(ifd, pid)
			} else if len(wdToRel) < len(logCandidates) {
				// Some log files haven't been created yet; retry.
				newWds, newDir := addInotifyWatches(ifd, pid)
				for wd, rel := range newWds {
					wdToRel[wd] = rel
				}
				if dirWd < 0 {
					dirWd = newDir
				}
			}
			// Safety-net read to catch any events delivered while inotify fd
			// was being rebuilt or on the rare missed event.
			lw.pollCycle(ctx, logCandidates, states, pid)
		}
	}
}

// logPollInterval is the runPolling period. Same-package tests shorten it.
var logPollInterval = 5 * time.Second

// logBackstopInterval is the Run loop's safety-net period. Same-package
// tests shorten it.
var logBackstopInterval = 3 * time.Second

// newInotifyReader starts the inotify reader. Same-package tests replace it.
var newInotifyReader = inotifyReader

// runPolling is the fallback 5-second ticker path used when inotify is
// unavailable (e.g. kernel too old or resource limit reached) or its read
// fails.
func (lw *LogWatcher) runPolling(ctx context.Context, states map[string]logState) {
	ticker := time.NewTicker(logPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pid, _ := GetContainerInitPID(ctx, lw.containerName)
			lw.pollCycle(ctx, logCandidates, states, pid)
		}
	}
}

// addInotifyWatches registers IN_MODIFY/rotate watches on each log candidate
// resolved inside the container root of pid, and an IN_CREATE watch on their
// parent directory. Returns a wd→rel map and the directory watch descriptor
// (-1 if the watch could not be added).
func addInotifyWatches(ifd, pid int) (wdToRel map[int32]string, dirWd int32) {
	wdToRel = make(map[int32]string)
	dirWd = -1
	if pid <= 0 {
		return
	}
	for _, rel := range logCandidates {
		wd, err := addContainerWatch(ifd, pid, rel,
			unix.IN_MODIFY|unix.IN_MOVE_SELF|unix.IN_DELETE_SELF)
		if err == nil {
			wdToRel[int32(wd)] = rel //nolint:gosec // G115: InotifyAddWatch returns a 32-bit wd
		}
	}
	// Directory watch so we notice when a rotated log file is recreated.
	wd, err := addContainerWatch(ifd, pid, "var/log", unix.IN_CREATE)
	if err == nil {
		dirWd = int32(wd) //nolint:gosec // G115: InotifyAddWatch returns a 32-bit wd
	}
	return
}

// addContainerWatch resolves rel inside the container root of pid and adds
// an inotify watch with mask on the resolved inode. A log on its own mount is
// watched too; a procfs or sysfs target is refused.
func addContainerWatch(ifd, pid int, rel string, mask uint32) (int, error) {
	fd, err := openLogInContainer(pid, rel)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	return unix.InotifyAddWatch(ifd, fdPath(fd), mask)
}

// inotifyBufSize is large enough for a burst of 16 maximum-sized inotify events
// (each at most SizeofInotifyEvent + NAME_MAX + 1 bytes).
const inotifyBufSize = (unix.SizeofInotifyEvent + unix.NAME_MAX + 1) * 16

// inotifyReader spawns a goroutine that polls ifd (non-blocking) and forwards
// parsed events to the returned channel. The channel is closed when ctx is
// cancelled or an unrecoverable read error occurs. It never closes ifd: the
// caller closes it after the channel is closed.
func inotifyReader(ctx context.Context, ifd int) <-chan inotifyRawEvent {
	ch := make(chan inotifyRawEvent, 64)
	go func() {
		defer close(ch)
		buf := make([]byte, inotifyBufSize)
		fds := []unix.PollFd{{Fd: int32(ifd), Events: unix.POLLIN}} //nolint:gosec // G115: fd values are small non-negative ints
		for ctx.Err() == nil {
			n, err := unix.Poll(fds, 200) // 200 ms so ctx cancellation is noticed promptly
			if err == unix.EINTR {
				// poll(2) is never restarted after a signal (SIGCHLD from
				// the monitor's incus subprocesses).
				continue
			}
			if err != nil || n < 0 {
				return
			}
			if n == 0 {
				continue
			}
			nr, err := unix.Read(ifd, buf)
			if err != nil || nr < 16 {
				return
			}
			data := buf[:nr]
			for len(data) >= 16 {
				wd := int32(binary.NativeEndian.Uint32(data[0:])) //nolint:gosec // G115: inotify wd is a kernel int32 stored as 4 bytes
				mask := binary.NativeEndian.Uint32(data[4:])
				// data[8:12] = cookie (unused)
				nameLen := binary.NativeEndian.Uint32(data[12:])
				data = data[16:]
				if int(nameLen) > len(data) {
					break
				}
				data = data[nameLen:]
				select {
				case ch <- inotifyRawEvent{wd: wd, mask: mask}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return ch
}

// pollFile reads lines appended to rel since the last poll and fires threat
// events for any that match. It is the single-log form of pollCycle.
func (lw *LogWatcher) pollFile(ctx context.Context, rel string, states map[string]logState, pid int) {
	lw.pollCycle(ctx, []string{rel}, states, pid)
}

// pollCycle reads every rel once: each log is first tried through the direct
// host-side read, and all logs that need it are tailed together through ONE
// incus exec, so a cycle costs at most one exec no matter how many logs it
// covers (each exec is a full incus client + daemon + agent round trip, and
// the watcher runs a cycle every few seconds for the whole session).
func (lw *LogWatcher) pollCycle(ctx context.Context, rels []string, states map[string]logState, pid int) {
	var fallback []string
	if pid > 0 {
		for _, rel := range rels {
			c, err := readContainerLog(pid, rel, states[rel])
			switch {
			case err == nil:
				lw.applyChunk(rel, states, c, false)
			case errors.Is(err, errNotRegularFile):
				// No fallback: the in-container tail answers a FIFO or a
				// directory as "other" too, so an exec only repeats this skip.
				lw.reportSkip(states, rel, "not a regular file")
			case errors.Is(err, errPseudoFS):
				// Nor for a procfs or sysfs target: the tail would meet the
				// same file and read just as little from it.
				lw.reportSkip(states, rel, "on procfs or sysfs")
			case errors.Is(err, errLogAbsent):
				// Nothing writes an absent log, and the host already knows it
				// is absent: an exec would be asked the same question on every
				// poll of the session. The state is kept and the log stays
				// quiet, as the container's own "missing" answer leaves it.
			default:
				fallback = append(fallback, rel)
				continue
			}
			clearTailMiss(states, rel)
		}
	} else {
		fallback = rels
	}
	if len(fallback) > 0 {
		lw.pollFallback(ctx, fallback, states, pid)
	}
}

// pollFallback tails every rel in one incus exec and applies each log's
// answer. A log whose answer did not arrive (exec failed or timed out,
// malformed section) keeps its state and is retried next cycle; a second
// cycle in a row without one is reported once. The answers that did arrive
// are still applied.
func (lw *LogWatcher) pollFallback(ctx context.Context, rels []string, states map[string]logState, pid int) {
	for _, rel := range rels {
		// Log once per log when transitioning into fallback mode. The flag is
		// set for every log that went into the exec, not only for the ones an
		// answer applied: an absent or unreadable log must not repeat the
		// transition notice on every poll.
		if !states[rel].usingFallback && lw.onError != nil {
			lw.onError(fmt.Errorf("logwatcher: host-side read unavailable for %s (pid=%d), falling back to incus exec", rel, pid))
		}
		state := states[rel]
		state.usingFallback = true
		states[rel] = state
	}
	out, err := lw.execFileChunks(ctx, rels, states)
	if ctx.Err() != nil {
		// The session is ending: an exec cut short by cancellation is not a
		// gap in any log, and the notices would only fill the session log.
		return
	}
	if errors.Is(err, container.ErrIncusOutputLimit) {
		// The container wrote more than every log's limit together; the
		// output cannot be trusted or attributed to one log.
		for _, rel := range rels {
			lw.reportSkip(states, rel, "the tail read returned more than the limit")
		}
		return
	}
	// A container that is stopped, frozen or gone writes no logs, so its
	// missing answers are no gap in any log, and neither are the logs of a
	// session that ended while the lookup ran: its failure says nothing about
	// the container. A notice here would use up the one notice per log before
	// a real gap arrives. Answers that did arrive are still applied.
	noGap := (err != nil && lw.containerCannotAnswer(ctx)) || ctx.Err() != nil
	results := parseLogTailSections(out, rels)
	for i, rel := range rels {
		r := results[i]
		if r.present {
			clearTailMiss(states, rel)
		}
		switch {
		case !r.present:
			// No complete answer (exec failed or timed out, malformed
			// section): keep the state and retry next cycle. One missed cycle
			// is no gap — the offset is kept, so the next answer carries those
			// lines too — so the notice waits for a second one in a row. A
			// container that is stopping or gone answers nothing at all, and
			// starts the count again when it can answer.
			state := states[rel]
			missed := state.tailMissed
			state.tailMissed = !noGap
			states[rel] = state
			if !noGap && missed {
				lw.reportNoAnswer(states, rel)
			}
		case r.unreadable:
			lw.reportSkip(states, rel, "cannot be read")
		case r.other:
			lw.reportSkip(states, rel, "not a regular file")
		case r.missing:
			// Absent in the container: keep the state, stay silent.
		default:
			lw.applyChunk(rel, states, r.chunk, true)
		}
	}
}

// clearTailMiss starts rel's count of missed cycles again. The host path and
// the tail both answer for a log, so an answer from either one ends a run of
// missed cycles.
func clearTailMiss(states map[string]logState, rel string) {
	state := states[rel]
	state.tailMissed = false
	states[rel] = state
}

// containerCannotAnswer reports whether the container cannot answer a log
// tail now: Incus does not list it, or it is not running (stopped, frozen,
// or mid-transition). The lookup takes the tail's own limit: a daemon that
// hangs must not stall the poll loop. A failed lookup reports false, so the
// caller counts the miss and says the gap once it repeats.
func (lw *LogWatcher) containerCannotAnswer(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, logReadTimeout)
	defer cancel()
	status, listed, err := container.ListedStatusContext(ctx, lw.containerName)
	return err == nil && (!listed || !container.StatusIsRunning(status))
}

// applyChunk records chunk as rel's new position and fires threat events for
// its complete lines. viaFallback records which path produced the chunk so
// the transition notice fires once per transition, not per poll.
func (lw *LogWatcher) applyChunk(rel string, states map[string]logState, chunk logChunk, viaFallback bool) {
	newState := states[rel]
	newState.inode = chunk.inode
	newState.usingFallback = viaFallback
	newState.offset = chunk.start

	if chunk.skipped > 0 && !newState.cutReported {
		newState.cutReported = true
		if lw.onError != nil {
			lw.onError(fmt.Errorf("logwatcher: %s: %d bytes skipped: only the newest %d bytes of the log were read; later gaps in this log are not reported",
				rel, chunk.skipped, maxLogRead))
		}
	}

	if len(chunk.data) == 0 {
		states[rel] = newState
		return
	}

	// Only advance the offset to the last complete (newline-terminated) line.
	// Bytes after the final newline are a partial line mid-write; leaving the
	// offset before them means they will be re-read and completed next tick.
	lastNL := bytes.LastIndexByte(chunk.data, '\n')
	if lastNL < 0 {
		// No complete line yet — preserve offset, update inode.
		states[rel] = newState
		return
	}
	newState.offset = chunk.start + int64(lastNL+1)
	states[rel] = newState

	logFile := rel[strings.LastIndex(rel, "/")+1:]
	reader := bufio.NewReader(bytes.NewReader(chunk.data[:lastNL+1]))
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		if threat := parseAuthLogLine(logFile, trimmed); threat != nil && lw.onThreat != nil {
			lw.onThreat(*threat)
		}
	}
}

// reportSkip marks rel skipped and says so once for the watcher's life. The
// stored offset and inode are kept: a regular file at the path resumes where
// the log left off.
func (lw *LogWatcher) reportSkip(states map[string]logState, rel, why string) {
	state := states[rel]
	if state.skipReported {
		return
	}
	state.skipReported = true
	states[rel] = state
	if lw.onError != nil {
		lw.onError(fmt.Errorf("logwatcher: skipping %s: %s; later skips of this log are not reported", rel, why))
	}
}

// reportNoAnswer says once for the watcher's life that the tail exec keeps
// giving no answer for rel: the log's new lines are invisible while that
// lasts (the exec timed out or failed, or its output stopped before this
// log), and the gap must not stay silent. The caller calls it on the second
// cycle in a row without an answer; the stored offset and inode are kept.
func (lw *LogWatcher) reportNoAnswer(states map[string]logState, rel string) {
	state := states[rel]
	if state.noAnswerReported {
		return
	}
	state.noAnswerReported = true
	states[rel] = state
	if lw.onError != nil {
		lw.onError(fmt.Errorf("logwatcher: %s: the log tail gave no answer; later gaps in this log are not reported", rel))
	}
}

// maxLogRead is the most bytes one log read takes per poll. A log that grew
// by more is read from its newest maxLogRead bytes and the gap is reported
// once, so a watcher can never be made to copy an unbounded amount of log
// data per poll.
const maxLogRead = 1 << 20

// logReadTimeout bounds the per-poll log tail exec: the poll must not stall
// on a hung or frozen container. Same-package tests shorten it.
var logReadTimeout = 5 * time.Second

// errNotRegularFile marks a log path the watcher will not read: a FIFO (its
// reader would block), a directory (never a log), or a dangling symlink. A
// symlink to a regular file is read at its target, on the host path and
// inside the container alike.
var errNotRegularFile = errors.New("not a regular file")

// errLogAbsent marks a log path that is not inside a container root the host
// can read: nothing writes that log, so the tail exec would only be asked a
// question the host has already answered.
var errLogAbsent = errors.New("log absent in the container")

// missingWhy is what the host says about a log path the resolving lookup could
// not find.
type missingWhy int

const (
	// missingUnknown: the root itself did not open, so the host knows nothing.
	missingUnknown missingWhy = iota
	// missingAbsent: the path is not in the container, or was created only
	// after the resolving lookup.
	missingAbsent
	// missingDangling: the path is a symlink whose target is gone.
	missingDangling
)

// hostMissingWhy tells an absent log from a dangling symlink after the
// resolving lookup gave ENOENT: it looks rel up again with the final symlink
// left as itself, so a symlink there points to nothing and ENOENT is no path
// at all. Anything else there was created between the two lookups, as a
// rotation does: this poll has nothing to read and the next one finds the log,
// so it counts as absent. The root is opened on its own because its own ENOENT
// (a non-root coi cannot read it, or the init process is gone) says nothing
// about the log: that comes back as missingUnknown, and the caller asks the
// container.
func hostMissingWhy(pid int, rel string) missingWhy {
	fd, err := openInContainerNoFollow(pid, rel)
	switch {
	case err == nil:
		defer unix.Close(fd)
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFLNK {
			return missingAbsent
		}
		return missingDangling
	case errors.Is(err, errNoContainerRoot):
		return missingUnknown
	case errors.Is(err, unix.ENOENT):
		return missingAbsent
	default:
		return missingUnknown
	}
}

// readContainerLog reads the new part of rel inside the container root of
// pid, at most maxLogRead bytes of it. The file-type check and the read use
// the same lookup, so they use one and the same file: a symlink is read at
// its target, and a FIFO, a directory or a procfs or sysfs target is
// refused. When the host can read the root, a path that is not there is
// errLogAbsent and a symlink to nothing is errNotRegularFile; a root it
// cannot read keeps its own error, which says nothing about the log.
func readContainerLog(pid int, rel string, state logState) (logChunk, error) {
	fd, err := openLogInContainer(pid, rel)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			switch hostMissingWhy(pid, rel) {
			case missingAbsent:
				return logChunk{start: state.offset}, errLogAbsent
			case missingDangling:
				return logChunk{start: state.offset}, errNotRegularFile
			}
		}
		return logChunk{start: state.offset}, err
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return logChunk{start: state.offset}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return logChunk{start: state.offset}, errNotRegularFile
	}
	return readFileChunk(fdPath(fd), state)
}

// logChunk is one bounded read of a log: the bytes from start onward, the
// file's current inode, and the count of bytes jumped over when the new
// part was larger than maxLogRead. size is the file size the tail header
// reported; only the fallback path fills it (the host read knows the size
// from the stat it did itself).
type logChunk struct {
	data    []byte
	start   int64
	inode   uint64
	skipped int64
	size    int64
}

// readFileChunk opens path, detects log rotation (inode change or file
// smaller than the stored offset), and reads at most maxLogRead bytes of the
// newest part. When the new part is larger, the read starts at its last
// maxLogRead bytes and reports the jumped-over count in skipped: reading on
// from the offset would lag behind forever. The first line of a jumped read
// is a fragment; the patterns only test that keywords are contained, so a
// fragment can miss a match but never invent one, and the cut notice covers
// the gap. It returns errNotRegularFile when the file is not a regular file.
// It returns an empty chunk at the stored offset when the file has not grown.
// The caller resolved path inside the container root, so a symlink here is
// the resolved target and not a way out of that root.
func readFileChunk(path string, state logState) (logChunk, error) {
	// O_NONBLOCK so a FIFO cannot block the open; the type check below
	// rejects it. The path is already resolved, so a final symlink is kept.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return logChunk{start: state.offset}, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return logChunk{start: state.offset}, err
	}
	if !fi.Mode().IsRegular() {
		return logChunk{start: state.offset}, errNotRegularFile
	}

	var curInode uint64
	if sysInfo, ok := fi.Sys().(*syscall.Stat_t); ok {
		curInode = sysInfo.Ino
	}

	start := state.offset
	// Detect log rotation: inode changed (skip check when state.inode is 0,
	// which means the log has not been read with a known inode yet) or the
	// file is smaller than our offset (truncation / fresh rotation target).
	inodeChanged := state.inode != 0 && curInode != 0 && curInode != state.inode
	if inodeChanged || fi.Size() < start {
		start = 0
	}

	if fi.Size() == start {
		return logChunk{start: start, inode: curInode}, nil // no new data
	}

	var skipped int64
	if fi.Size()-start > maxLogRead {
		skipped = fi.Size() - start - maxLogRead
		start = fi.Size() - maxLogRead
	}

	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return logChunk{start: start, inode: curInode}, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxLogRead))
	if err != nil {
		return logChunk{start: start, inode: curInode}, err
	}

	return logChunk{data: data, start: start, inode: curInode, skipped: skipped}, nil
}

// logTailHeaderMax bounds one header line the container script prints before
// its data, so each log's share of the host-side read limit is the data limit
// plus this slack.
const logTailHeaderMax = 128

// logTailScript tails at most $1 bytes of each log given as a (path, offset,
// inode) triple after it, in order. For log number i it prints "log i
// missing", "log i other" or "log i unreadable" when the path is absent, is
// not a regular file or cannot be opened, else the header "log i file <size>
// <inode> <start> <skipped>", then exactly min($1, size-start) bytes, then
// the end marker "log i end". A symlink is read at its target: the target
// must be a regular file, and a dangling symlink is "other" like a FIFO or a
// directory. A header restarts at 0 when the file changed inode (inode 0 =
// unknown) or shrank. Each file is opened once on fd 3 and read back through
// /proc/self/fd/3, so a rotation between the stat and the tail cannot mix
// two files. The section is always exactly the length the header promises:
// the tail is cut to the size the stat saw, so a log that grows mid-read
// cannot spill past its section, and NUL padding from /dev/zero fills what a
// truncation between the stat and the tail took away, so no log can swallow
// the next log's section. A failed open would end the shell (a redirection
// error on exec is fatal), so each log is tailed in a subshell and only its
// own section is lost. stat, tail, head and /dev/zero are present in every
// offered image, and tail -c +N seeks rather than reads through, so a sparse
// log costs nothing unread. The host parses the sections in order and stops
// at the first one whose end marker is not where its header promised: the
// output of the logs already tailed survives an exec that fails, hangs, or
// meets a log that changed under it.
const logTailScript = `cap=$1
shift
i=0
tail_one() (
	f=$1 off=$2 ino=$3
	printf 'log %s ' "$i"
	if [ ! -e "$f" ]; then
		[ -L "$f" ] && echo other || echo missing
		exit 0
	fi
	[ -f "$f" ] || { echo other; exit 0; }
	exec 3< "$f" || exit 1
	set -- $(stat -Lc '%s %i' /proc/self/fd/3)
	size=$1 cur=$2 start=$off skipped=0
	[ "$ino" = 0 ] || [ "$cur" = "$ino" ] || start=0
	[ "$size" -lt "$start" ] && start=0
	if [ $((size - start)) -gt "$cap" ]; then
		skipped=$((size - start - cap))
		start=$((size - cap))
	fi
	echo "file $size $cur $start $skipped"
	{ tail -c +$((start + 1)) /proc/self/fd/3; head -c "$((size - start))" /dev/zero; } | head -c "$((size - start))"
	printf 'log %s end\n' "$i"
)
while [ $# -gt 0 ]; do
	tail_one "$1" "$2" "$3" || echo unreadable
	shift 3
	i=$((i + 1))
done`

// execFileChunks tails every rel through one incus exec, so a poll cycle
// costs one incus round trip for all fallback logs. The state offsets and
// inodes go in as argv, never spliced into the script. The output limit is
// the per-log limit plus header slack, times the number of logs. Whatever
// output arrived is returned even when the exec failed or timed out: a log
// that hung must not drop the logs already read. The exec's own failure
// comes back with it, so the caller can ask Incus whether the container
// could answer at all.
func (lw *LogWatcher) execFileChunks(ctx context.Context, rels []string, states map[string]logState) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, logReadTimeout)
	defer cancel()
	args := []string{
		"exec", lw.containerName, "--", "sh", "-c", logTailScript, "coi-log-tail",
		strconv.Itoa(maxLogRead),
	}
	for _, rel := range rels {
		state := states[rel]
		args = append(args, "/"+rel, strconv.FormatInt(state.offset, 10), strconv.FormatUint(state.inode, 10))
	}
	out, err := container.IncusOutputLimitedContext(ctx, len(rels)*(maxLogRead+logTailHeaderMax), args...)
	if errors.Is(err, container.ErrIncusOutputLimit) {
		return nil, err
	}
	return out, err
}

// tailResult is one log's answer in a batched tail output. present is false
// when no complete section arrived: the log keeps its state and is retried.
type tailResult struct {
	chunk      logChunk
	present    bool
	missing    bool // the path is absent in the container
	other      bool // the path is not a regular file
	unreadable bool // the path could not be opened
}

// parseLogTailSections splits the batched tail output into one result per
// rel, in order. Sections are read as "log <i> missing", "log <i> other",
// "log <i> unreadable" or "log <i> file <size> <inode> <start> <skipped>"
// followed by exactly min(maxLogRead, size-start) bytes and the end marker
// "log <i> end"; the container chooses these numbers, so each header is
// checked by parseLogTailHeader before its data is taken. Parsing stops at
// the first section that is not complete, whose end marker is not where its
// header promised, or that does not carry the expected log number: the rest
// of the stream cannot be trusted.
func parseLogTailSections(out []byte, rels []string) []tailResult {
	results := make([]tailResult, len(rels))
	rest := out
	for i := range rels {
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			break
		}
		prefix := fmt.Sprintf("log %d ", i)
		header := rest[:nl]
		if !bytes.HasPrefix(header, []byte(prefix)) {
			break
		}
		body := string(header[len(prefix):])
		switch body {
		case "missing":
			results[i] = tailResult{present: true, missing: true}
			rest = rest[nl+1:]
			continue
		case "other":
			results[i] = tailResult{present: true, other: true}
			rest = rest[nl+1:]
			continue
		case "unreadable":
			results[i] = tailResult{present: true, unreadable: true}
			rest = rest[nl+1:]
			continue
		}
		chunk, err := parseLogTailHeader([]byte(body), 0)
		if err != nil {
			break
		}
		want := chunk.size - chunk.start
		if want > maxLogRead {
			want = maxLogRead
		}
		end := fmt.Sprintf("log %d end\n", i)
		dataStart := nl + 1
		if len(rest) < dataStart+int(want)+len(end) ||
			string(rest[dataStart+int(want):dataStart+int(want)+len(end)]) != end {
			break // the data did not arrive as the header promised
		}
		data := rest[dataStart : dataStart+int(want)]
		if chunk, err = parseLogTailHeader([]byte(body), len(data)); err != nil {
			break
		}
		chunk.data = data
		results[i] = tailResult{present: true, chunk: chunk}
		rest = rest[dataStart+int(want)+len(end):]
	}
	return results
}

// parseLogTailHeader reads the "file <size> <inode> <start> <skipped>" line
// of the container script. dataLen is the byte count that followed the
// header; a header that does not describe that much data, or that is not
// four plain numbers, is refused: the container chooses these numbers and
// the host must not trust them unchecked.
func parseLogTailHeader(header []byte, dataLen int) (logChunk, error) {
	bad := func() error { return fmt.Errorf("logwatcher: malformed log tail header %q", header) }
	fields := strings.Fields(string(header))
	if len(fields) != 5 || fields[0] != "file" {
		return logChunk{}, bad()
	}
	size, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || size < 0 {
		return logChunk{}, bad()
	}
	inode, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil {
		return logChunk{}, bad()
	}
	start, err := strconv.ParseInt(fields[3], 10, 64)
	if err != nil || start < 0 {
		return logChunk{}, bad()
	}
	skipped, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil || skipped < 0 {
		return logChunk{}, bad()
	}
	if dataLen > maxLogRead || start > size || start+int64(dataLen) > size {
		return logChunk{}, fmt.Errorf("logwatcher: log tail header %q does not match %d bytes of data", header, dataLen)
	}
	return logChunk{start: start, inode: inode, skipped: skipped, size: size}, nil
}

// parseAuthLogLine checks a single log line against known auth patterns and
// returns a ThreatEvent if it matches, nil otherwise.
func parseAuthLogLine(logFile, line string) *ThreatEvent {
	lower := strings.ToLower(line)
	for _, p := range authLogPatterns {
		matched := true
		for _, kw := range p.keywords {
			if !strings.Contains(lower, kw) {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}

		evLine := truncateToRunes(line, 300)

		return &ThreatEvent{
			ID:          uuid.New().String(),
			Timestamp:   time.Now(),
			Level:       p.level,
			Category:    "auth",
			Title:       p.title,
			Description: p.desc + ": " + evLine,
			Evidence: Evidence{
				AuthLog: &AuthLogThreat{
					LogFile: logFile,
					Line:    evLine,
					Pattern: p.name,
				},
			},
			Action: "pending",
		}
	}
	return nil
}

// truncateToRunes truncates s to at most max Unicode code points, appending
// "…" if truncation occurs. This avoids splitting UTF-8 sequences mid-byte.
func truncateToRunes(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	runes := []rune(s)
	return string(runes[:limit]) + "…"
}
