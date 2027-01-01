package monitor

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

// monitoredFile describes a container-rootfs-relative path to watch with
// fanotify and the threat to raise when the inode is opened or written.
type monitoredFile struct {
	rel        string      // container-relative path, e.g. "etc/shadow"
	openLevel  ThreatLevel // non-empty → flag FAN_OPEN at this level
	writeLevel ThreatLevel // non-empty → flag FAN_CLOSE_WRITE at this level
	category   string
	openTitle  string
	openDesc   string
	writeTitle string
	writeDesc  string
	authRead   bool // auth-helper reads and account-tool opens are not flagged
}

// sensitiveFiles is the list of files watched inside every monitored container.
var sensitiveFiles = []monitoredFile{
	// ── Credential reads ───────────────────────────────────────────────────
	{
		rel: "etc/shadow", openLevel: ThreatLevelHigh, writeLevel: ThreatLevelCritical,
		category:   "credential_access",
		authRead:   true,
		openTitle:  "Shadow password file read",
		openDesc:   "A process opened /etc/shadow which contains hashed passwords",
		writeTitle: "Shadow password file modified",
		writeDesc:  "A process wrote to /etc/shadow, potentially adding or changing a password hash",
	},
	{
		rel: "etc/gshadow", openLevel: ThreatLevelHigh, writeLevel: ThreatLevelHigh,
		category:   "credential_access",
		openTitle:  "Group shadow file read",
		openDesc:   "A process opened /etc/gshadow which contains group password hashes",
		writeTitle: "Group shadow file modified",
		writeDesc:  "A process wrote to /etc/gshadow",
	},
	{
		rel: "root/.ssh/id_rsa", openLevel: ThreatLevelHigh,
		category:  "credential_access",
		openTitle: "Root SSH RSA private key read",
		openDesc:  "A process opened the root account's RSA private key",
	},
	{
		rel: "root/.ssh/id_ecdsa", openLevel: ThreatLevelHigh,
		category:  "credential_access",
		openTitle: "Root SSH ECDSA private key read",
		openDesc:  "A process opened the root account's ECDSA private key",
	},
	{
		rel: "root/.ssh/id_ed25519", openLevel: ThreatLevelHigh,
		category:  "credential_access",
		openTitle: "Root SSH Ed25519 private key read",
		openDesc:  "A process opened the root account's Ed25519 private key",
	},
	{
		rel: "root/.ssh/id_dsa", openLevel: ThreatLevelHigh,
		category:  "credential_access",
		openTitle: "Root SSH DSA private key read",
		openDesc:  "A process opened the root account's DSA private key",
	},
	// ── Persistence writes ─────────────────────────────────────────────────
	{
		rel: "etc/passwd", writeLevel: ThreatLevelHigh,
		category:   "persistence",
		writeTitle: "Passwd file modified",
		writeDesc:  "A process wrote to /etc/passwd, potentially adding a backdoor account",
	},
	{
		rel: "etc/sudoers", writeLevel: ThreatLevelCritical,
		category:   "persistence",
		writeTitle: "Sudoers file modified",
		writeDesc:  "A process wrote to /etc/sudoers which controls privileged command access",
	},
	{
		rel: "root/.ssh/authorized_keys", writeLevel: ThreatLevelCritical,
		category:   "persistence",
		writeTitle: "Root authorized_keys modified",
		writeDesc:  "A process wrote to root's authorized_keys, potentially adding a backdoor SSH key",
	},
	{
		rel: "etc/crontab", writeLevel: ThreatLevelHigh,
		category:   "persistence",
		writeTitle: "Crontab modified",
		writeDesc:  "A process wrote to /etc/crontab, potentially adding a persistent scheduled task",
	},
	{
		rel: "root/.bashrc", writeLevel: ThreatLevelHigh,
		category:   "persistence",
		writeTitle: "Root .bashrc modified",
		writeDesc:  "A process wrote to root's .bashrc, potentially adding persistent shell commands",
	},
	{
		rel: "root/.profile", writeLevel: ThreatLevelHigh,
		category:   "persistence",
		writeTitle: "Root .profile modified",
		writeDesc:  "A process wrote to root's .profile",
	},
	{
		rel: "root/.bash_profile", writeLevel: ThreatLevelHigh,
		category:   "persistence",
		writeTitle: "Root .bash_profile modified",
		writeDesc:  "A process wrote to root's .bash_profile",
	},
}

// inodeKey uniquely identifies a file across all filesystems using the
// (device, inode) pair returned by fstat.
type inodeKey struct {
	dev uint64
	ino uint64
}

// inodeEntry records which sensitiveFile a watched inode corresponds to.
type inodeEntry struct {
	file *monitoredFile
}

// rawFanEvent holds the decoded fanotify event metadata extracted from the
// kernel-supplied byte stream before dispatch to the main loop.
type rawFanEvent struct {
	mask uint64
	fd   int
	pid  int
	// authHelper is isAuthHelper(pid) for a FAN_OPEN_PERM event, checked
	// while the opener still waits in open() for the reply.
	authHelper bool
	// accountTool is set in readEvents for an exempted account-tool open
	// and for the close of that open; see accountWrites.
	accountTool bool
}

// FileWatcher monitors sensitive files inside a container via fanotify.
// Marks are placed on individual inodes (FAN_MARK_INODE) so only the specific
// files generate events — CPU overhead is near-zero during normal development
// work. A 30-second backstop re-marks files to recover from overlayfs copy-up,
// which replaces the inode on first write, invalidating the original mark.
// A 30-second startup grace period suppresses events that fire during container
// boot, when system daemons (PAM, sshd, cron) legitimately access sensitive
// files as part of normal initialisation. Opens by processes outside the
// container's cgroup (coi's own file pushes and pulls through Incus) are
// dropped: only container processes raise threats.
type FileWatcher struct {
	containerName string
	onThreat      func(ThreatEvent)
	onError       func(error)
	permEvents    bool // the group takes FAN_OPEN_PERM (FAN_CLASS_CONTENT)
	account       *accountWrites
}

// NewFileWatcher creates a new FileWatcher for containerName.
func NewFileWatcher(containerName string, onThreat func(ThreatEvent), onError func(error)) *FileWatcher {
	return &FileWatcher{
		containerName: containerName,
		onThreat:      onThreat,
		onError:       onError,
		account:       newAccountWrites(),
	}
}

// Run starts the fanotify watch loop and blocks until ctx is cancelled.
// If fanotify is unavailable (no CAP_SYS_ADMIN, kernel too old, or inotify
// init limit reached) the method logs once via onError and returns immediately
// so the rest of the security monitor continues unaffected.
func (w *FileWatcher) Run(ctx context.Context) {
	// A FAN_CLASS_CONTENT group takes permission events, which hold the
	// opener of an authRead file in open() until it is checked; a kernel
	// without CONFIG_FANOTIFY_ACCESS_PERMISSIONS gets a notification group.
	ifd, err := unix.FanotifyInit(unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_CLASS_CONTENT, unix.O_RDONLY|unix.O_LARGEFILE)
	w.permEvents = err == nil
	if err != nil {
		ifd, err = unix.FanotifyInit(unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_LARGEFILE)
	}
	if err != nil {
		if w.onError != nil {
			w.onError(fmt.Errorf("filewatcher: fanotify_init: %w (sensitive file monitoring disabled)", err))
		}
		return
	}
	defer unix.Close(ifd)

	st := watchState{inodes: make(map[inodeKey]inodeEntry)}

	// Initial mark pass.
	if pid, _ := GetContainerInitPID(ctx, w.containerName); pid > 0 {
		w.mark(ifd, pid, &st)
	}

	// Background goroutine: poll the fanotify fd and decode events into evCh.
	evCh := make(chan rawFanEvent, 64)
	// The deferred Close of ifd above must not run while readEvents can still
	// poll/read it: once closed, the number can be reused (e.g. by an nft
	// child's pidfd during the parallel NFT teardown) and readEvents would read
	// that fd and close the "event fds" it parses out of it. Stop it first.
	readCtx, stopReading := context.WithCancel(ctx)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		w.readEvents(readCtx, ifd, evCh)
	}()
	defer func() {
		stopReading()
		<-readDone
	}()

	backstop := time.NewTicker(30 * time.Second)
	defer backstop.Stop()

	selfPID := os.Getpid()

	for {
		select {
		case <-ctx.Done():
			return

		case ev := <-evCh:
			w.handleEvent(ev, &st, selfPID)

		case <-backstop.C:
			if pid, _ := GetContainerInitPID(ctx, w.containerName); pid > 0 {
				w.mark(ifd, pid, &st)
			}
		}
	}
}

// handleEvent closes the event fd and raises the threat when a container
// process opened or wrote a still-watched inode. Opens by coi's own process
// and by processes outside the container's cgroup (coi's file pushes and
// pulls through Incus) are not accesses of the container. A FAN_OPEN_PERM
// event was already answered in readEvents, so dropping one never hangs its
// opener.
func (w *FileWatcher) handleEvent(ev rawFanEvent, st *watchState, selfPID int) {
	if ev.fd < 0 {
		return
	}
	defer unix.Close(ev.fd)
	if ev.pid == selfPID || hostOpener(ev.pid, st.relCgroup, st.lastPID) {
		return
	}
	// Suppress events during the post-boot grace period to avoid
	// false positives from system daemons accessing sensitive files
	// as part of normal container initialisation.
	if time.Now().Before(st.graceUntil) {
		return
	}
	key, ok := fdInode(ev.fd)
	if !ok {
		return
	}
	if entry, ok := st.inodes[key]; ok {
		w.handle(entry, ev)
	}
}

// readEvents polls the fanotify fd and decodes events into evCh until ctx is
// cancelled. The caller is responsible for closing each ev.fd after use.
func (w *FileWatcher) readEvents(ctx context.Context, ifd int, evCh chan<- rawFanEvent) {
	buf := make([]byte, 4096)
	account := w.account
	pfds := []unix.PollFd{{Fd: int32(ifd), Events: unix.POLLIN}} //nolint:gosec // fanotify fd fits in int32

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, err := unix.Poll(pfds, 200 /* ms */)
		if err != nil || n == 0 {
			continue
		}

		nr, err := unix.Read(ifd, buf)
		if err != nil || nr < 24 {
			continue
		}

		pos := 0
		for pos+24 <= nr {
			evLen := int(binary.NativeEndian.Uint32(buf[pos:]))
			if evLen < 24 || pos+evLen > nr {
				break
			}
			mask := binary.NativeEndian.Uint64(buf[pos+8:])
			fd := int(binary.NativeEndian.Uint32(buf[pos+16:]))
			pid := int(binary.NativeEndian.Uint32(buf[pos+20:]))
			pos += evLen

			ev := rawFanEvent{mask: mask, fd: fd, pid: pid}
			if mask&unix.FAN_OPEN_PERM != 0 && fd >= 0 {
				// sudo is gone by the time a notification is read, and its
				// /proc/<pid>/exe with it: judge the opener while it waits,
				// then allow.
				ev.authHelper = isAuthHelper(pid)
				if key, ok := fdInode(fd); ok {
					ev.accountTool = account.opened(pid, key)
				}
				allow(ifd, fd)
			} else if mask&unix.FAN_CLOSE_WRITE != 0 && fd >= 0 {
				// The account tool may have exited by now: the close is
				// matched against the open recorded while it waited.
				if key, ok := fdInode(fd); ok {
					ev.accountTool = account.closed(pid, key)
				}
			} else if mask&unix.FAN_CLOSE_NOWRITE != 0 && fd >= 0 {
				// A read-only open of the file ends here: its record is
				// consumed so a recycled PID cannot reuse it. The close
				// itself raises nothing: the event is consumed here, its
				// fd closed, and it never reaches the main loop.
				if key, ok := fdInode(fd); ok {
					account.closedNowrite(pid, key)
				}
				unix.Close(fd)
				continue
			}

			select {
			case evCh <- ev:
			default:
				// Channel full — close fd to avoid leaking it and drop the event.
				if fd >= 0 {
					unix.Close(fd)
				}
			}
		}
	}
}

// allow answers the permission event for fd: the open goes ahead. Any
// event left unanswered is allowed by the kernel when the group is closed.
func allow(ifd, fd int) {
	// struct fanotify_response: __s32 fd, __u32 response.
	var resp [8]byte
	binary.NativeEndian.PutUint32(resp[0:], uint32(fd)) //nolint:gosec // event fd fits in int32
	binary.NativeEndian.PutUint32(resp[4:], unix.FAN_ALLOW)
	_, _ = unix.Write(ifd, resp[:])
}

// watchState is what Run keeps between mark passes.
type watchState struct {
	lastPID    int
	relCgroup  string // relative to /sys/fs/cgroup; "" counts every process in
	inodes     map[inodeKey]inodeEntry
	graceUntil time.Time // suppress threats until container boot settles
	warned     bool      // the "no file marked" error was reported
}

// mark re-marks the sensitive files of the container whose init PID is pid.
// It resolves st.relCgroup first: the event path needs it to tell a host
// opener from a container one. The inode map is replaced, not merged: that
// picks up new inodes from copy-up and drops deleted or moved files, which a
// group without FAN_REPORT_FID is not told about. A new PID (first pass,
// container restart) starts the grace period: system daemons (PAM, sshd,
// cron) open /etc/shadow and other sensitive files during boot.
func (w *FileWatcher) mark(ifd, pid int, st *watchState) {
	st.relCgroup = relCgroupFor(w.containerName, pid, st.lastPID, st.relCgroup)
	st.inodes = w.markFiles(ifd, pid)
	w.recordHolders(st.inodes)
	if pid != st.lastPID {
		st.lastPID = pid
		st.graceUntil = time.Now().Add(30 * time.Second)
	}
	if len(st.inodes) == 0 && !st.warned && w.onError != nil {
		st.warned = true
		w.onError(fmt.Errorf("filewatcher: no sensitive file could be marked under "+procRootPattern+
			" (needs CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH besides CAP_SYS_ADMIN, and openat2 (Linux 5.6); sensitive file monitoring disabled)", pid))
	}
}

// recordHolders records the account tools that hold a marked authRead file: a
// tool that opened it before its inode was marked has no judged open. It runs
// on every pass: a replaced file can get the inode number of the one before
// it, so a known key does not mean a known file. Without permission events
// no open is judged and no close is exempt.
func (w *FileWatcher) recordHolders(inodes map[inodeKey]inodeEntry) {
	if !w.permEvents {
		return
	}
	for key, entry := range inodes {
		if entry.file.authRead {
			w.account.recordHolders(key)
		}
	}
}

// handle raises the threat for one event on a watched file. An
// authentication helper (sudo, su, PAM's unix_chkpwd) reads /etc/shadow on
// every use, and an account tool (useradd, passwd) rewrites it: neither is
// flagged on a file marked authRead. ev.accountTool carries the open-time
// decision for the tool; a FAN_OPEN_PERM event was checked while the opener
// waited, a FAN_OPEN one (no permission events) is checked now, if the
// process is still there. A close with no record is not exempt on what the
// closer's /proc says: an exec keeps the PID and switches /proc/<pid>/exe
// before it closes close-on-exec descriptors, so the closer's program says
// nothing about the opener's.
func (w *FileWatcher) handle(entry inodeEntry, ev rawFanEvent) {
	mask, pid := ev.mask, ev.pid
	authHelper := ev.authHelper
	if mask&unix.FAN_OPEN_PERM == 0 && entry.file.authRead {
		authHelper = isAuthHelper(pid)
	}
	if mask&(unix.FAN_OPEN|unix.FAN_OPEN_PERM) != 0 && entry.file.openLevel != "" &&
		!ev.accountTool && (!entry.file.authRead || !authHelper) {
		w.fire(entry.file.openLevel, entry.file.category,
			entry.file.openTitle, entry.file.openDesc,
			entry.file.rel, "read", pid)
	}
	if mask&unix.FAN_CLOSE_WRITE != 0 && entry.file.writeLevel != "" &&
		(!entry.file.authRead || !ev.accountTool) {
		w.fire(entry.file.writeLevel, entry.file.category,
			entry.file.writeTitle, entry.file.writeDesc,
			entry.file.rel, "write", pid)
	}
}

// procRootPattern, procPidPattern and procPath are the host paths of a
// process's root, of its /proc directory, and of the proc filesystem the
// holder scan lists; tests point them at a temp dir.
var (
	procRootPattern = "/proc/%d/root"
	procPidPattern  = "/proc/%d"
	procPath        = "/proc"
)

// authHelpers are the container paths of the programs that read /etc/shadow
// to authenticate: sudo (also sudo-rs), su and PAM's unix_chkpwd.
var authHelpers = map[string]bool{
	"/usr/bin/sudo":           true,
	"/usr/lib/cargo/bin/sudo": true,
	"/usr/bin/su":             true,
	"/usr/lib/cargo/bin/su":   true,
	"/usr/sbin/unix_chkpwd":   true,
}

// isAuthHelper reports whether host process pid runs an authentication
// helper that is not editing a file: sudoedit (sudo -e) opens the file it
// edits itself, as root. An unreadable executable or command line (the
// process is gone) counts as not one.
func isAuthHelper(pid int) bool {
	dir := fmt.Sprintf(procPidPattern, pid)
	exe, err := os.Readlink(dir + "/exe")
	if err != nil || !authHelpers[exe] {
		return false
	}
	cmdline, err := os.ReadFile(dir + "/cmdline")
	if err != nil {
		return false
	}
	return !sudoEdits(splitCmdline(cmdline))
}

// accountTools are the container paths of the account-management programs
// that rewrite /etc/shadow as part of their normal work: useradd, usermod,
// userdel and newusers create or remove accounts, passwd, chage and chpasswd
// change password data, pwconv and pwck convert or check the databases. Each
// opens /etc/shadow read-write (shadow 4.17.4, the spw_open call in its src;
// chpasswd does it whenever it skips PAM, as with -e and -c).
var accountTools = map[string]bool{
	"/usr/sbin/useradd":  true,
	"/usr/sbin/usermod":  true,
	"/usr/sbin/userdel":  true,
	"/usr/sbin/newusers": true,
	"/usr/sbin/pwconv":   true,
	"/usr/sbin/pwck":     true,
	"/usr/sbin/chpasswd": true,
	"/usr/bin/passwd":    true,
	"/usr/bin/chage":     true,
}

// accountRecord is one exempted account-tool open: the opener's start time
// (compared at every close while its /proc is readable, so a recycled PID
// cannot reuse the record), the inode it opened, and how many opens of it
// are still outstanding: a tool may open the file twice and close the
// read-only handle after the writable one.
type accountRecord struct {
	start uint64
	key   inodeKey
	opens int
	at    time.Time
}

// accountRecordAge is the age past which a record whose process is gone is
// dropped on the next insert.
const accountRecordAge = time.Minute

// accountWrites tracks account-tool opens of the shadow file from the
// permission event until the tool closes the file. The close event can be
// read after the tool exited, when its /proc is gone, so the open is judged
// while the opener waits and the close only matches the remembered open.
// A tool that opened the file before its inode was watched has no open to
// judge: each mark pass records the listed tools holding it then
// (recordHolders). A close with no record is never
// exempt: what a process is when it closes says nothing about what opened
// the file, because an exec keeps the PID and switches /proc/<pid>/exe
// before it closes close-on-exec descriptors.
type accountWrites struct {
	// mu guards records: readEvents owns the opens and closes, while a
	// mark pass adds the holders it finds (recordHolders).
	mu      sync.Mutex
	records map[int]accountRecord
}

// newAccountWrites returns an empty tracker.
func newAccountWrites() *accountWrites {
	return &accountWrites{records: make(map[int]accountRecord)}
}

// opened reports whether host process pid opening the inode key is an
// account tool opening the file itself, and records the open when it is.
// The record belongs to this process and inode: an open by a process that
// already held the file, or whose /proc cannot be read, is not exempted.
func (a *accountWrites) opened(pid int, key inodeKey) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	dir := fmt.Sprintf(procPidPattern, pid)
	exe, err := os.Readlink(dir + "/exe")
	if err != nil || !accountTools[exe] {
		delete(a.records, pid)
		return false
	}
	start, err := procStartTime(dir)
	if err != nil {
		delete(a.records, pid)
		return false
	}
	if rec, ok := a.records[pid]; ok && rec.start == start && rec.key == key {
		rec.opens++
		a.records[pid] = rec
		return true
	}
	if holds, err := holdsInode(dir, key); err != nil || holds {
		delete(a.records, pid)
		return false
	}
	a.prune()
	a.records[pid] = accountRecord{start: start, key: key, opens: 1, at: time.Now()}
	return true
}

// closed reports whether host process pid closing a write on the inode key
// is the close of a recorded account-tool open, and consumes one recorded
// open. A record left by an earlier process that shared the PID is dropped,
// not used.
func (a *accountWrites) closed(pid int, key inodeKey) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, ok := a.records[pid]
	if !ok || rec.key != key {
		return false
	}
	if a.stale(pid, rec) {
		return false
	}
	a.consume(pid, rec)
	return true
}

// closedNowrite consumes one recorded open when host process pid closes the
// inode key without writing: the read-only open of the file ends here, and
// its record must not outlive the close for a recycled PID to reuse.
func (a *accountWrites) closedNowrite(pid int, key inodeKey) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, ok := a.records[pid]
	if !ok || rec.key != key || a.stale(pid, rec) {
		return
	}
	a.consume(pid, rec)
}

// stale reports whether the record belongs to an earlier process that
// shared the PID: while the process's /proc is readable its start time
// settles it, and a mismatch drops the record. A process whose /proc is
// gone cannot be told apart and keeps its record. The caller holds a.mu.
func (a *accountWrites) stale(pid int, rec accountRecord) bool {
	start, err := procStartTime(fmt.Sprintf(procPidPattern, pid))
	if err != nil || start == rec.start {
		return false
	}
	delete(a.records, pid)
	return true
}

// consume retires one outstanding open of the record. The caller holds a.mu.
func (a *accountWrites) consume(pid int, rec accountRecord) {
	rec.opens--
	if rec.opens <= 0 {
		delete(a.records, pid)
		return
	}
	a.records[pid] = rec
}

// prune drops records older than accountRecordAge whose process is gone.
// A live process keeps its record: passwd and chage can wait at a prompt.
// The caller holds a.mu.
func (a *accountWrites) prune() {
	for pid, rec := range a.records {
		if time.Since(rec.at) < accountRecordAge {
			continue
		}
		if _, err := os.Stat(fmt.Sprintf(procPidPattern, pid)); err == nil {
			continue
		}
		delete(a.records, pid)
	}
}

// recordHolders records every listed account tool that holds the inode key
// open during a mark pass and has no record of it: such a tool opened the file
// before the inode was watched, so no open was judged while it waited, and its
// close must still be exempt. A process whose exe, start time or fd list
// cannot be read, one over an fd bound, one holding no descriptor on the
// inode, and one holding a descriptor it may have inherited are not recorded;
// neither is a process whose own open was judged already.
func (a *accountWrites) recordHolders(key inodeKey) {
	entries, err := os.ReadDir(procPath)
	if err != nil {
		return
	}
	a.mu.Lock()
	a.prune()
	a.mu.Unlock()
	budget := maxHolderScanEntries
	for _, d := range entries {
		if budget <= 0 {
			return
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		dir := procPath + "/" + d.Name()
		exe, err := os.Readlink(dir + "/exe")
		if err != nil || !accountTools[exe] {
			continue
		}
		start, err := procStartTime(dir)
		if err != nil {
			continue
		}
		budget -= a.recordHolder(pid, dir, start, key, min(budget, maxFDScanEntries))
	}
}

// recordHolder records the process if it holds the inode key through its own
// opens, and returns how many fd entries it read, at most limit+1. The lock
// is taken per process: an opener waits for it in readEvents. It covers the
// fd scan too, so a close cannot be handled between the count and the insert.
func (a *accountWrites) recordHolder(pid int, dir string, start uint64, key inodeKey, limit int) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if rec, ok := a.records[pid]; ok && rec.start == start && rec.key == key {
		return 0
	}
	held, scanned, err := heldFDs(dir, key, limit)
	if err != nil || len(held) == 0 {
		return scanned
	}
	for _, fd := range held {
		if !closeOnExec(dir, fd) {
			return scanned
		}
	}
	a.records[pid] = accountRecord{start: start, key: key, opens: len(held), at: time.Now()}
	return scanned
}

// procStartTime returns the start time of the process whose /proc directory
// is dir, in clock ticks since boot. The comm field may contain spaces and
// parentheses, so the fields are read after the last ')'.
func procStartTime(dir string) (uint64, error) {
	b, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return 0, err
	}
	st := string(b)
	closeIdx := strings.LastIndexByte(st, ')')
	if closeIdx < 0 {
		return 0, fmt.Errorf("%s/stat: no comm field", dir)
	}
	fields := strings.Fields(st[closeIdx+1:])
	if len(fields) < 20 { // starttime is field 22 overall = index 19 here
		return 0, fmt.Errorf("%s/stat: too few fields", dir)
	}
	return strconv.ParseUint(fields[19], 10, 64)
}

// maxFDScanEntries bounds how many entries of one process's fd list are
// inspected. A process with more open files than this is not treated as the
// tool's own open, which keeps the check's cost bounded; no account tool
// holds anywhere near this many open files.
const maxFDScanEntries = 1024

// maxHolderScanEntries bounds the fd entries one holder scan inspects over
// all processes. Tools past it are not recorded; a real one holds a handful
// of open files, so this covers hundreds of them.
const maxHolderScanEntries = 4 * maxFDScanEntries

// holdsInode reports whether the process whose /proc directory is dir
// already has an open file on the inode.
func holdsInode(dir string, key inodeKey) (bool, error) {
	held, _, err := heldFDs(dir, key, maxFDScanEntries)
	return len(held) > 0, err
}

// heldFDs returns the descriptors on the inode held by the process whose
// /proc directory is dir, and how many fd entries it read. A descriptor that
// vanished during the scan (ENOENT) is skipped; any other error means the
// list cannot be read. A process with more than limit open files is refused.
func heldFDs(dir string, key inodeKey, limit int) (held []string, scanned int, err error) {
	f, err := os.Open(dir + "/fd")
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	names, err := f.Readdirnames(limit + 1)
	if len(names) > limit {
		return nil, len(names), fmt.Errorf("%s/fd: more than %d open files", dir, limit)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, len(names), err
	}
	for _, name := range names {
		var stat unix.Stat_t
		if err := unix.Stat(filepath.Join(dir, "fd", name), &stat); err != nil {
			if err == unix.ENOENT {
				continue
			}
			return nil, len(names), err
		}
		if stat.Dev == key.dev && stat.Ino == key.ino {
			held = append(held, name)
		}
	}
	return held, len(names), nil
}

// closeOnExec reports whether descriptor fd of the process whose /proc
// directory is dir is close-on-exec. The account tools open /etc/shadow that
// way (shadow 4.17.4, commonio_open), and such a descriptor cannot have come
// through the exec that started the tool.
func closeOnExec(dir, fd string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "fdinfo", fd))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "flags:"); ok {
			flags, err := strconv.ParseUint(strings.TrimSpace(v), 8, 64)
			return err == nil && flags&unix.O_CLOEXEC != 0
		}
	}
	return false
}

// fdInode returns the (device, inode) pair of an open file.
func fdInode(fd int) (inodeKey, bool) {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return inodeKey{}, false
	}
	return inodeKey{dev: stat.Dev, ino: stat.Ino}, true
}

// sudo's option tables (sudo_short_opts and sudo_long_opts in sudo 1.9's
// src/parse_args.c). sudoValueOpts are the short options that take a value;
// -h takes one only when attached ("h::"). sudoLongOpts are the long options,
// true for those that take a value (preserve-env only as --preserve-env=).
var (
	sudoValueOpts = "aCcDgpRrTtUu"
	sudoLongOpts  = map[string]bool{
		"askpass": false, "auth-type": true, "background": false, "bell": false,
		"chdir": true, "chroot": true, "close-from": true, "command-timeout": true,
		"edit": false, "group": true, "help": false, "host": true, "list": false,
		"login": false, "login-class": true, "no-update": false,
		"non-interactive": false, "other-user": true, "preserve-env": false,
		"preserve-groups": false, "prompt": true, "remove-timestamp": false,
		"reset-timestamp": false, "role": true, "set-home": false, "shell": false,
		"stdin": false, "type": true, "user": true, "validate": false,
		"version": false,
	}
)

// sudoLongOpt resolves a long option name as getopt_long does: an exact
// name, or a prefix of exactly one name. ok is false for an unknown or
// ambiguous name.
func sudoLongOpt(name string) (resolved string, ok bool) {
	if _, exact := sudoLongOpts[name]; exact {
		return name, true
	}
	for opt := range sudoLongOpts {
		if strings.HasPrefix(opt, name) {
			if resolved != "" {
				return "", false
			}
			resolved = opt
		}
	}
	return resolved, resolved != ""
}

// sudoEdits reports whether argv runs sudo in edit mode: argv[0] sudoedit,
// or -e/--edit (or a prefix of it) among sudo's own options (before the
// command). An unknown or ambiguous long option counts as edit mode: sudo
// rejects it, so nothing is exempted that sudo would accept.
func sudoEdits(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	if filepath.Base(argv[0]) == "sudoedit" {
		return true
	}
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--" || !strings.HasPrefix(arg, "-") || arg == "-":
			return false
		case strings.HasPrefix(arg, "--"):
			name, _, inline := strings.Cut(arg[2:], "=")
			opt, ok := sudoLongOpt(name)
			if !ok || opt == "edit" {
				return true
			}
			if sudoLongOpts[opt] && !inline {
				i++
			}
		default:
			for j := 1; j < len(arg); j++ {
				if arg[j] == 'e' {
					return true
				}
				if arg[j] == 'h' {
					break
				}
				if strings.IndexByte(sudoValueOpts, arg[j]) >= 0 {
					if j == len(arg)-1 {
						i++
					}
					break
				}
			}
		}
	}
	return false
}

// markFiles registers FAN_MARK_INODE watches for all sensitive files inside
// the container rooted at /proc/<pid>/root and returns the resulting inode map.
// Files that don't exist yet are silently skipped; the backstop retries them.
func (w *FileWatcher) markFiles(ifd, pid int) map[inodeKey]inodeEntry {
	inodes := make(map[inodeKey]inodeEntry)
	for i := range sensitiveFiles {
		sf := &sensitiveFiles[i]
		if key, ok := w.markFile(ifd, pid, sf); ok {
			inodes[key] = inodeEntry{file: sf}
		}
	}
	return inodes
}

// markFile resolves sf inside the container root of pid, marks the resolved
// inode and returns it. The mark and the inode key come from one lookup: a
// second lookup by path could land on another file than the one marked.
func (w *FileWatcher) markFile(ifd, pid int, sf *monitoredFile) (inodeKey, bool) {
	fd, err := openInContainer(pid, sf.rel)
	if err != nil {
		// File does not exist (ENOENT) or not accessible — skip silently.
		return inodeKey{}, false
	}
	defer unix.Close(fd)

	if err := unix.FanotifyMark(ifd, unix.FAN_MARK_ADD, sf.markMask(w.permEvents), unix.AT_FDCWD, fdPath(fd)); err != nil {
		return inodeKey{}, false
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return inodeKey{}, false
	}
	return inodeKey{dev: stat.Dev, ino: stat.Ino}, true
}

// markMask returns the fanotify events to mark sf with. Only events that
// carry an fd: FAN_DELETE_SELF or FAN_MOVE_SELF needs a FAN_REPORT_FID group,
// and fanotify_mark refuses the whole mask with EINVAL without one. With
// perm (a FAN_CLASS_CONTENT group) an authRead file's opens are
// FAN_OPEN_PERM, so the opener is still alive when it is checked.
func (sf *monitoredFile) markMask(perm bool) uint64 {
	var mask uint64
	switch {
	case sf.openLevel != "" && sf.authRead && perm:
		// FAN_CLOSE_NOWRITE tells the account-tool tracker that a
		// read-only open of the file has ended.
		mask |= unix.FAN_OPEN_PERM | unix.FAN_CLOSE_NOWRITE
	case sf.openLevel != "":
		mask |= unix.FAN_OPEN
	}
	if sf.writeLevel != "" {
		mask |= unix.FAN_CLOSE_WRITE
	}
	return mask
}

// fire emits a ThreatEvent via the onThreat callback.
func (w *FileWatcher) fire(level ThreatLevel, category, title, desc, relPath, access string, pid int) {
	if w.onThreat == nil {
		return
	}
	w.onThreat(sensitiveFileThreat(level, category, title, desc, relPath, access, pid))
}

// sensitiveFileThreat builds the ThreatEvent for an access to the
// container-relative file relPath by host process pid.
func sensitiveFileThreat(level ThreatLevel, category, title, desc, relPath, access string, pid int) ThreatEvent {
	return ThreatEvent{
		ID:          uuid.New().String(),
		Timestamp:   time.Now(),
		Level:       level,
		Category:    category,
		Title:       title,
		Description: fmt.Sprintf("%s (path: %s, host pid: %d)", desc, relPath, pid),
		Evidence: Evidence{
			SensitiveFile: &SensitiveFileThreat{
				Path:   relPath,
				Access: access,
				Pid:    pid,
			},
		},
	}
}
