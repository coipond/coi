package monitor

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestSensitiveFilesTable verifies the sensitiveFiles table is self-consistent:
// every entry has a non-empty rel path, at least one level set, and the correct
// category for its type.
func TestSensitiveFilesTable(t *testing.T) {
	for _, sf := range sensitiveFiles {
		if sf.rel == "" {
			t.Errorf("sensitiveFile with empty rel path")
		}
		if sf.openLevel == "" && sf.writeLevel == "" {
			t.Errorf("sensitiveFile %q has neither openLevel nor writeLevel set", sf.rel)
		}
		if sf.openLevel != "" && sf.openTitle == "" {
			t.Errorf("sensitiveFile %q has openLevel but no openTitle", sf.rel)
		}
		if sf.writeLevel != "" && sf.writeTitle == "" {
			t.Errorf("sensitiveFile %q has writeLevel but no writeTitle", sf.rel)
		}
		if sf.category == "" {
			t.Errorf("sensitiveFile %q has no category", sf.rel)
		}
	}
}

// TestSensitiveFilesThreatLevels checks specific files have the expected levels.
func TestSensitiveFilesThreatLevels(t *testing.T) {
	fileMap := make(map[string]*monitoredFile)
	for i := range sensitiveFiles {
		fileMap[sensitiveFiles[i].rel] = &sensitiveFiles[i]
	}

	cases := []struct {
		rel        string
		openLevel  ThreatLevel
		writeLevel ThreatLevel
	}{
		{"etc/shadow", ThreatLevelHigh, ThreatLevelCritical},
		{"etc/sudoers", "", ThreatLevelCritical},
		{"root/.ssh/authorized_keys", "", ThreatLevelCritical},
		{"etc/passwd", "", ThreatLevelHigh},
		{"etc/gshadow", ThreatLevelHigh, ThreatLevelHigh},
	}

	for _, tc := range cases {
		sf, ok := fileMap[tc.rel]
		if !ok {
			t.Errorf("expected %q in sensitiveFiles, not found", tc.rel)
			continue
		}
		if sf.openLevel != tc.openLevel {
			t.Errorf("%q openLevel: got %q, want %q", tc.rel, sf.openLevel, tc.openLevel)
		}
		if sf.writeLevel != tc.writeLevel {
			t.Errorf("%q writeLevel: got %q, want %q", tc.rel, sf.writeLevel, tc.writeLevel)
		}
	}
}

// TestMarkMaskOnlyFdEvents checks every mark mask holds only events that
// carry an fd: fanotify_mark refuses any other event with EINVAL in a group
// without FAN_REPORT_FID, so the file would never be watched.
func TestMarkMaskOnlyFdEvents(t *testing.T) {
	for _, perm := range []bool{false, true} {
		for i := range sensitiveFiles {
			sf := &sensitiveFiles[i]
			mask := sf.markMask(perm)
			if extra := mask &^ (unix.FAN_OPEN | unix.FAN_OPEN_PERM | unix.FAN_CLOSE_WRITE | unix.FAN_CLOSE_NOWRITE); extra != 0 {
				t.Errorf("%q mark mask has events without an fd: %#x", sf.rel, extra)
			}
			open := uint64(unix.FAN_OPEN)
			if perm && sf.authRead {
				open = unix.FAN_OPEN_PERM
			}
			if sf.openLevel != "" && mask&(unix.FAN_OPEN|unix.FAN_OPEN_PERM) != open {
				t.Errorf("%q (perm %v) open mask %#x, want %#x", sf.rel, perm, mask&(unix.FAN_OPEN|unix.FAN_OPEN_PERM), open)
			}
			if sf.writeLevel != "" && mask&unix.FAN_CLOSE_WRITE == 0 {
				t.Errorf("%q has writeLevel but no FAN_CLOSE_WRITE", sf.rel)
			}
			if perm && sf.authRead && mask&unix.FAN_CLOSE_NOWRITE == 0 {
				t.Errorf("%q has permission opens but no FAN_CLOSE_NOWRITE to end them", sf.rel)
			}
			if (!perm || !sf.authRead) && mask&unix.FAN_CLOSE_NOWRITE != 0 {
				t.Errorf("%q (perm %v) has FAN_CLOSE_NOWRITE without permission opens", sf.rel, perm)
			}
		}
	}
}

// TestSensitiveFileThreatEvidence verifies that Evidence.String() formats the
// SensitiveFile evidence correctly for deduplication.
func TestSensitiveFileThreatEvidence(t *testing.T) {
	ev := Evidence{
		SensitiveFile: &SensitiveFileThreat{
			Path:   "etc/shadow",
			Access: "read",
			Pid:    12345,
		},
	}
	got := ev.String()
	want := "file:etc/shadow:read"
	if got != want {
		t.Errorf("Evidence.String() = %q, want %q", got, want)
	}
}

// TestSensitiveFileThreatEvidenceWrite verifies write access formats correctly.
func TestSensitiveFileThreatEvidenceWrite(t *testing.T) {
	ev := Evidence{
		SensitiveFile: &SensitiveFileThreat{
			Path:   "etc/sudoers",
			Access: "write",
			Pid:    99,
		},
	}
	got := ev.String()
	want := "file:etc/sudoers:write"
	if got != want {
		t.Errorf("Evidence.String() = %q, want %q", got, want)
	}
}

// TestFileWatcherFireEmitsThreatEvent verifies that FileWatcher.fire() constructs
// a properly-formed ThreatEvent and delivers it via onThreat.
func TestFileWatcherFireEmitsThreatEvent(t *testing.T) {
	var got ThreatEvent
	w := NewFileWatcher("test-container", func(e ThreatEvent) { got = e }, nil)

	w.fire(ThreatLevelHigh, "credential_access",
		"Shadow read", "A process opened /etc/shadow",
		"etc/shadow", "read", 42)

	if got.Level != ThreatLevelHigh {
		t.Errorf("level: got %q, want %q", got.Level, ThreatLevelHigh)
	}
	if got.Category != "credential_access" {
		t.Errorf("category: got %q", got.Category)
	}
	if got.Title != "Shadow read" {
		t.Errorf("title: got %q", got.Title)
	}
	if got.Evidence.SensitiveFile == nil {
		t.Fatal("Evidence.SensitiveFile is nil")
	}
	sf := got.Evidence.SensitiveFile
	if sf.Path != "etc/shadow" {
		t.Errorf("path: got %q", sf.Path)
	}
	if sf.Access != "read" {
		t.Errorf("access: got %q", sf.Access)
	}
	if sf.Pid != 42 {
		t.Errorf("pid: got %d", sf.Pid)
	}
	if got.ID == "" {
		t.Error("ID should not be empty")
	}
	if got.Timestamp.IsZero() {
		t.Error("Timestamp should not be zero")
	}
}

// TestFileWatcherFireNilCallback verifies fire() is a no-op when onThreat is nil.
func TestFileWatcherFireNilCallback(t *testing.T) {
	w := NewFileWatcher("test-container", nil, nil)
	// Must not panic.
	w.fire(ThreatLevelHigh, "credential_access", "title", "desc", "etc/shadow", "read", 1)
}

// fakeProcRoot points procRootPattern at a temp dir and returns the root of
// pid 1 in it.
func fakeProcRoot(t *testing.T) string {
	t.Helper()
	return fakeProcRootPID(t, 1)
}

// fakeProcRootPID points procRootPattern at a temp dir and returns the root
// of pid in it.
func fakeProcRootPID(t *testing.T, pid int) string {
	t.Helper()
	dir := t.TempDir()
	old := procRootPattern
	procRootPattern = dir + "/%d"
	t.Cleanup(func() { procRootPattern = old })
	root := filepath.Join(dir, strconv.Itoa(pid))
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

// fidGroup returns a fanotify group an unprivileged process may create.
func fidGroup(t *testing.T) int {
	t.Helper()
	ifd, err := unix.FanotifyInit(unix.FAN_CLOEXEC|unix.FAN_REPORT_FID, unix.O_RDONLY)
	if err != nil {
		t.Skipf("unprivileged fanotify unavailable: %v", err)
	}
	t.Cleanup(func() { unix.Close(ifd) })
	return ifd
}

func inodeOf(t *testing.T, path string) inodeKey {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return inodeKey{dev: st.Dev, ino: st.Ino}
}

// TestMarkReplacesInodeMap checks a mark pass drops a moved file's inode:
// without FAN_REPORT_FID the watcher is not told about the move, and a merged
// map would keep flagging the file under its old name.
func TestMarkReplacesInodeMap(t *testing.T) {
	root := fakeProcRoot(t)
	ifd := fidGroup(t)
	sudoers := filepath.Join(root, "etc", "sudoers")
	if err := os.WriteFile(sudoers, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := inodeOf(t, sudoers)

	w := NewFileWatcher("test-container", nil, nil)
	st := watchState{}
	w.mark(ifd, 1, &st)
	if st.inodes[old].file == nil || st.inodes[old].file.rel != "etc/sudoers" {
		t.Fatalf("first pass did not mark etc/sudoers: %v", st.inodes)
	}
	grace := st.graceUntil
	if grace.IsZero() {
		t.Fatal("first pass did not start the grace period")
	}

	if err := os.Rename(sudoers, filepath.Join(root, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sudoers, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.mark(ifd, 1, &st)
	if _, ok := st.inodes[old]; ok {
		t.Error("the moved file's inode is still in the map")
	}
	if st.inodes[inodeOf(t, sudoers)].file == nil {
		t.Error("the new etc/sudoers is not in the map")
	}
	if !st.graceUntil.Equal(grace) {
		t.Error("a pass with the same PID restarted the grace period")
	}
}

// TestMarkFilesResolvesInsideContainerRoot checks a mark pass marks the
// inode the container sees: a watched path resolved through symlinks stays
// inside the container root, and a file that exists only beside the fake
// root is not marked. Retargeting a symlink between passes moves the mark.
func TestMarkFilesResolvesInsideContainerRoot(t *testing.T) {
	root := fakeProcRoot(t)
	ifd := fidGroup(t)
	dir := filepath.Dir(root)

	for _, d := range []string{
		filepath.Join(root, "data"),
		filepath.Join(root, "ssh-data"),
		filepath.Join(root, "root"),
		filepath.Join(dir, "outside"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, path string) {
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "etc", "real"), "in")
	write(filepath.Join(root, "data", "sudoers"), "in")
	write(filepath.Join(root, "ssh-data", "authorized_keys"), "in\n")
	write(filepath.Join(dir, "outside", "crontab"), "out")
	link("/etc/real", filepath.Join(root, "etc", "shadow"))
	link("../data/sudoers", filepath.Join(root, "etc", "sudoers"))
	link("/ssh-data", filepath.Join(root, "root", ".ssh"))
	link(filepath.Join(dir, "outside", "crontab"), filepath.Join(root, "etc", "crontab"))

	w := NewFileWatcher("test-container", nil, nil)
	st := watchState{}
	w.mark(ifd, 1, &st)

	for _, tc := range []struct{ rel, want string }{
		{"etc/shadow", filepath.Join(root, "etc", "real")},
		{"etc/sudoers", filepath.Join(root, "data", "sudoers")},
		{"root/.ssh/authorized_keys", filepath.Join(root, "ssh-data", "authorized_keys")},
	} {
		if got := st.inodes[inodeOf(t, tc.want)]; got.file == nil || got.file.rel != tc.rel {
			t.Errorf("%s: the in-root inode of %s is not marked", tc.rel, tc.want)
		}
	}
	if _, ok := st.inodes[inodeOf(t, filepath.Join(dir, "outside", "crontab"))]; ok {
		t.Error("the file beside the container root that the crontab symlink names was marked")
	}

	// Retarget the shadow symlink: the next pass marks the new target and
	// drops the old inode.
	write(filepath.Join(root, "etc", "real2"), "in2")
	if err := os.Remove(filepath.Join(root, "etc", "shadow")); err != nil {
		t.Fatal(err)
	}
	link("/etc/real2", filepath.Join(root, "etc", "shadow"))
	w.mark(ifd, 1, &st)
	if _, ok := st.inodes[inodeOf(t, filepath.Join(root, "etc", "real"))]; ok {
		t.Error("the retargeted-away inode is still in the map")
	}
	if got := st.inodes[inodeOf(t, filepath.Join(root, "etc", "real2"))]; got.file == nil || got.file.rel != "etc/shadow" {
		t.Error("the retargeted inode is not marked")
	}
}

// TestMarkReportsNoFileMarked checks a pass that marks nothing (e.g. coi has
// CAP_SYS_ADMIN but cannot reach /proc/<pid>/root) is reported, once.
func TestMarkReportsNoFileMarked(t *testing.T) {
	fakeProcRoot(t)
	ifd := fidGroup(t)
	var errs []error
	w := NewFileWatcher("test-container", nil, func(err error) { errs = append(errs, err) })
	st := watchState{}
	w.mark(ifd, 1, &st)
	w.mark(ifd, 1, &st)
	if len(errs) != 1 {
		t.Fatalf("got %d errors, want 1: %v", len(errs), errs)
	}
	if !strings.Contains(errs[0].Error(), "CAP_SYS_PTRACE") {
		t.Errorf("error does not name the missing capabilities: %v", errs[0])
	}
}

// TestHandleIgnoresAuthHelperReads checks a read of /etc/shadow by sudo, su
// or unix_chkpwd raises nothing, while a read by any other program, by
// sudoedit, by an unreadable process, a read of another file by sudo and a
// write by sudo do.
func TestHandleIgnoresAuthHelperReads(t *testing.T) {
	dir := t.TempDir()
	old := procPidPattern
	procPidPattern = dir + "/%d"
	t.Cleanup(func() { procPidPattern = old })
	procs := map[int]struct{ exe, cmdline string }{
		10: {"/usr/bin/sudo", "sudo\x00true"},
		11: {"/usr/lib/cargo/bin/sudo", "sudo\x00-u\x00root\x00grep\x00-e\x00x\x00f"},
		12: {"/usr/sbin/unix_chkpwd", "/usr/sbin/unix_chkpwd\x00code\x00chkexpiry"},
		13: {"/usr/bin/su", "su\x00-"},
		14: {"/usr/lib/cargo/bin/sudo", "sudoedit\x00/etc/shadow"},
		15: {"/usr/bin/sudo", "sudo\x00-u\x00root\x00-e\x00/etc/shadow"},
		20: {"/usr/bin/cat", "cat\x00/etc/shadow"},
		21: {"/tmp/sudo", "/tmp/sudo\x00true"},
		22: {"/usr/bin/sudo", ""},
	}
	for pid, p := range procs {
		pdir := filepath.Join(dir, strconv.Itoa(pid))
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p.exe, filepath.Join(pdir, "exe")); err != nil {
			t.Fatal(err)
		}
		if p.cmdline == "" {
			continue // no cmdline: the process is gone
		}
		if err := os.WriteFile(filepath.Join(pdir, "cmdline"), []byte(p.cmdline+"\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]*monitoredFile{}
	for i := range sensitiveFiles {
		files[sensitiveFiles[i].rel] = &sensitiveFiles[i]
	}

	var got []ThreatEvent
	w := NewFileWatcher("test-container", func(e ThreatEvent) { got = append(got, e) }, nil)
	for _, tc := range []struct {
		pid  int
		rel  string
		mask uint64
		want bool
	}{
		{10, "etc/shadow", unix.FAN_OPEN, false},
		{11, "etc/shadow", unix.FAN_OPEN, false},
		{12, "etc/shadow", unix.FAN_OPEN, false},
		{13, "etc/shadow", unix.FAN_OPEN, false},
		{14, "etc/shadow", unix.FAN_OPEN, true},
		{15, "etc/shadow", unix.FAN_OPEN, true},
		{14, "root/.ssh/id_rsa", unix.FAN_OPEN, true},
		{10, "root/.ssh/id_rsa", unix.FAN_OPEN, true},
		{20, "etc/shadow", unix.FAN_OPEN, true},
		{21, "etc/shadow", unix.FAN_OPEN, true},
		{22, "etc/shadow", unix.FAN_OPEN, true},
		{30, "etc/shadow", unix.FAN_OPEN, true},
		{10, "etc/shadow", unix.FAN_CLOSE_WRITE, true},
	} {
		got = nil
		w.handle(inodeEntry{file: files[tc.rel]}, rawFanEvent{mask: tc.mask, pid: tc.pid})
		if (len(got) > 0) != tc.want {
			t.Errorf("pid %d (%q) %s mask %#x: threats %v, want threat %v",
				tc.pid, procs[tc.pid].cmdline, tc.rel, tc.mask, got, tc.want)
		}
	}
}

// TestHandlePermEventUsesEarlyCheck checks a FAN_OPEN_PERM read of
// /etc/shadow is judged by the check made while the opener waited, not by a
// late /proc lookup: sudo has exited by then (pid 30 has no /proc entry).
func TestHandlePermEventUsesEarlyCheck(t *testing.T) {
	old := procPidPattern
	procPidPattern = t.TempDir() + "/%d"
	t.Cleanup(func() { procPidPattern = old })
	var shadow *monitoredFile
	for i := range sensitiveFiles {
		if sensitiveFiles[i].rel == "etc/shadow" {
			shadow = &sensitiveFiles[i]
		}
	}

	var got []ThreatEvent
	w := NewFileWatcher("test-container", func(e ThreatEvent) { got = append(got, e) }, nil)
	for _, tc := range []struct {
		ev   rawFanEvent
		want bool
	}{
		{rawFanEvent{mask: unix.FAN_OPEN_PERM, pid: 30, authHelper: true}, false},
		{rawFanEvent{mask: unix.FAN_OPEN_PERM, pid: 30}, true},
		{rawFanEvent{mask: unix.FAN_OPEN, pid: 30}, true},
	} {
		got = nil
		w.handle(inodeEntry{file: shadow}, tc.ev)
		if (len(got) > 0) != tc.want {
			t.Errorf("%+v: threats %v, want threat %v", tc.ev, got, tc.want)
		}
	}
}

// TestSudoEdits checks edit mode is found among sudo's own options only.
func TestSudoEdits(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want bool
	}{
		{[]string{"sudoedit", "/etc/shadow"}, true},
		{[]string{"/usr/bin/sudoedit", "f"}, true},
		{[]string{"sudo", "-e", "f"}, true},
		{[]string{"sudo", "--edit", "f"}, true},
		{[]string{"sudo", "-nE", "-e", "f"}, true},
		{[]string{"sudo", "-ne", "f"}, true},
		{[]string{"sudo", "-u", "root", "-e", "f"}, true},
		{[]string{"sudo", "-uroot", "-e", "f"}, true},
		{[]string{"sudo", "--user", "root", "--edit", "f"}, true},
		{[]string{"sudo", "--ed", "/etc/shadow"}, true},
		{[]string{"sudo", "--edi", "/etc/shadow"}, true},
		{[]string{"sudo", "--us", "root", "-e", "/etc/shadow"}, true},
		{[]string{"sudo", "--user=root", "-e", "f"}, true},
		{[]string{"sudo", "--bogus", "f"}, true},
		{[]string{"sudo", "--re", "true"}, true},
		{[]string{"sudo", "--us", "root", "true"}, false},
		{[]string{"sudo", "--user=e", "true"}, false},
		{[]string{"sudo", "--preserve-env=PATH", "true"}, false},
		{[]string{"sudo", "--no-update", "true"}, false},
		{[]string{"sudo", "--no-u", "true"}, false},
		{[]string{"sudo", "--n", "true"}, true},
		{[]string{"sudo", "--non-interactive", "true"}, false},
		{[]string{"sudo", "--auth-type", "e", "true"}, false},
		{[]string{"sudo", "--login-class", "e", "true"}, false},
		{[]string{"sudo", "-a", "x", "-e", "f"}, true},
		{[]string{"sudo", "-c", "x", "-e", "f"}, true},
		{[]string{"sudo", "-h", "-e", "f"}, true},
		{[]string{"sudo", "-hhost", "true"}, false},
		{[]string{"sudo", "-hexample", "true"}, false},
		{[]string{"sudo", "-N", "true"}, false},
		{[]string{"sudo", "true"}, false},
		{[]string{"sudo", "-E", "env"}, false},
		{[]string{"sudo", "-u", "e", "true"}, false},
		{[]string{"sudo", "grep", "-e", "x", "f"}, false},
		{[]string{"sudo", "--", "-e"}, false},
		{[]string{"su", "-"}, false},
		{nil, false},
	} {
		if got := sudoEdits(tc.argv); got != tc.want {
			t.Errorf("sudoEdits(%q) = %v, want %v", tc.argv, got, tc.want)
		}
	}
}

// openFD opens file read-only and returns its raw fd.
func openFD(t *testing.T, file string) int {
	t.Helper()
	fd, err := unix.Open(file, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

// TestFileWatcherHandleEventDropsHostOpens checks the event path drops
// opens by host processes (coi's own file pushes and pulls through Incus)
// and keeps every opener it cannot positively place on the host: a gone
// process, an unresolved container cgroup and a cache left stale by a
// restart keep their events. A dropped event gets its fd closed.
func TestFileWatcherHandleEventDropsHostOpens(t *testing.T) {
	dir := t.TempDir()
	old := procCgroupFmt
	procCgroupFmt = dir + "/cgroup-%d"
	t.Cleanup(func() { procCgroupFmt = old })

	// The init PID the cached cgroup was resolved for: alive inside it, so
	// a host opener is positively on the host.
	const initPID = 4240
	// An init PID that has moved out of the cached cgroup: the container
	// restarted and the next mark pass has not caught up.
	const movedPID = 4241
	// An init PID whose process is gone: the same stale cache, no cgroup file.
	const gonePID = 4249
	writeCgroup := func(pid int, cgroup string) {
		if err := os.WriteFile(fmt.Sprintf(procCgroupFmt, pid), []byte(cgroup), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeCgroup(initPID, "0::/lxc.payload.coi-1/init.scope\n")
	writeCgroup(movedPID, "0::/lxc.payload.coi-1-2/init.scope\n")

	file := filepath.Join(dir, "watched")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(file, &stat); err != nil {
		t.Fatal(err)
	}
	sf := &monitoredFile{
		rel: "etc/shadow", openLevel: ThreatLevelHigh, category: "credential_access",
		openTitle: "Shadow password file read", openDesc: "A process opened /etc/shadow",
	}

	for _, tc := range []struct {
		name      string
		pid       int
		cgroup    string // contents of the opener's cgroup file; "" means no file
		lastPID   int    // init PID the cached cgroup was resolved for
		relCgroup string
		want      bool
	}{
		{"container opener", 4242, "0::/lxc.payload.coi-1/init.scope\n", initPID, "/lxc.payload.coi-1", true},
		{"host opener", 4243, "0::/system.slice/incus.service\n", initPID, "/lxc.payload.coi-1", false},
		{"sibling container", 4244, "0::/lxc.payload.coi-12\n", initPID, "/lxc.payload.coi-1", false},
		{"gone opener", 4245, "", initPID, "/lxc.payload.coi-1", true},
		{"unresolved cgroup", 4246, "0::/system.slice/incus.service\n", initPID, "", true},
		{"restarted container, init moved", 4247, "0::/lxc.payload.coi-1-2/x\n", movedPID, "/lxc.payload.coi-1", true},
		{"restarted container, init gone", 4248, "0::/lxc.payload.coi-1-2/x\n", gonePID, "/lxc.payload.coi-1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.cgroup != "" {
				writeCgroup(tc.pid, tc.cgroup)
			}
			var got []ThreatEvent
			w := NewFileWatcher("coi-1", func(e ThreatEvent) { got = append(got, e) }, nil)
			st := &watchState{
				lastPID:   tc.lastPID,
				relCgroup: tc.relCgroup,
				inodes:    map[inodeKey]inodeEntry{{dev: stat.Dev, ino: stat.Ino}: {file: sf}},
			}
			fd := openFD(t, file)
			w.handleEvent(rawFanEvent{mask: unix.FAN_OPEN, fd: fd, pid: tc.pid}, st, os.Getpid()+1)
			if (len(got) > 0) != tc.want {
				t.Errorf("threats %v, want threat %v", got, tc.want)
			}
			if len(got) > 0 && got[0].Evidence.SensitiveFile.Access != "read" {
				t.Errorf("threat access %q, want read", got[0].Evidence.SensitiveFile.Access)
			}
			var st2 unix.Stat_t
			if err := unix.Fstat(fd, &st2); err == nil {
				t.Error("event fd left open")
			}
		})
	}
}

// TestFileWatcherMarkResolvesContainerCgroup checks the mark pass resolves
// the container cgroup from the init PID: the wiring the event path needs
// to tell host openers from container ones.
func TestFileWatcherMarkResolvesContainerCgroup(t *testing.T) {
	dir := t.TempDir()
	old := procCgroupFmt
	procCgroupFmt = dir + "/cgroup-%d"
	t.Cleanup(func() { procCgroupFmt = old })
	if err := os.WriteFile(filepath.Join(dir, "cgroup-42"), []byte("0::/lxc.payload.coi-1/init.scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w := NewFileWatcher("coi-1", nil, nil)
	st := watchState{}
	w.mark(-1, 42, &st)
	if st.relCgroup != "/lxc.payload.coi-1" {
		t.Errorf("relCgroup = %q, want /lxc.payload.coi-1", st.relCgroup)
	}
}

// TestFileWatcherContainerReadFromAnyPIDPosition flags a container read
// wherever the PID the mark pass resolved sits in the container's cgroup: a
// service with a PID below PID 1, a PID 1 moved into a sub-cgroup, or a
// leftover empty lxc.payload.<name> of an earlier run that pushed the live
// container to lxc.payload.<name>-1. Narrowing the subtree to the part around
// that PID would drop every other read of the container.
func TestFileWatcherContainerReadFromAnyPIDPosition(t *testing.T) {
	root := fakeProcRoot(t)
	ifd := fidGroup(t)
	shadow := filepath.Join(root, "etc", "shadow")
	if err := os.WriteFile(shadow, []byte("root:!:19000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	old := procCgroupFmt
	procCgroupFmt = dir + "/cgroup-%d"
	t.Cleanup(func() { procCgroupFmt = old })
	write := func(pid int, cgroup string) {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("cgroup-%d", pid)), []byte("0::"+cgroup+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct{ name, initPID, opener, want string }{
		{"root", "/lxc.payload.probe", "/lxc.payload.probe/.lxc", "/lxc.payload.probe"},
		{"init.scope", "/lxc.payload.probe/init.scope", "/lxc.payload.probe/.lxc", "/lxc.payload.probe"},
		{"service PID below PID 1", "/lxc.payload.probe/system.slice/cron.service", "/lxc.payload.probe/.lxc", "/lxc.payload.probe"},
		{"PID 1 in a sub-cgroup", "/lxc.payload.probe/evil", "/lxc.payload.probe/.lxc", "/lxc.payload.probe"},
		{"leftover cgroup, service PID", "/lxc.payload.probe-1/system.slice/cron.service", "/lxc.payload.probe-1/.lxc", "/lxc.payload.probe-1"},
		{"leftover cgroup, PID 1 in a sub-cgroup", "/lxc.payload.probe-1/evil", "/lxc.payload.probe-1/.lxc", "/lxc.payload.probe-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(1, tc.initPID)
			write(7, tc.opener)
			var got []ThreatEvent
			w := NewFileWatcher("probe", func(e ThreatEvent) { got = append(got, e) }, nil)
			st := watchState{}
			w.mark(ifd, 1, &st)
			if st.relCgroup != tc.want {
				t.Fatalf("relCgroup = %q, want %q", st.relCgroup, tc.want)
			}
			st.graceUntil = time.Time{} // past boot: this test is about the cgroup
			fd := openFD(t, shadow)
			w.handleEvent(rawFanEvent{mask: unix.FAN_OPEN, fd: fd, pid: 7}, &st, os.Getpid()+1)
			if len(got) == 0 {
				t.Error("a read by a process of the container was dropped")
			}
		})
	}
}

// TestFileWatcherHandleEventDropsOwnAndGrace checks the event path still
// drops coi's own opens and events inside the boot grace period.
func TestFileWatcherHandleEventDropsOwnAndGrace(t *testing.T) {
	dir := t.TempDir()
	old := procCgroupFmt
	procCgroupFmt = dir + "/cgroup-%d"
	t.Cleanup(func() { procCgroupFmt = old })

	file := filepath.Join(dir, "watched")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(file, &stat); err != nil {
		t.Fatal(err)
	}
	sf := &monitoredFile{
		rel: "etc/shadow", openLevel: ThreatLevelHigh, category: "credential_access",
		openTitle: "Shadow password file read", openDesc: "A process opened /etc/shadow",
	}
	if err := os.WriteFile(fmt.Sprintf(procCgroupFmt, os.Getpid()), []byte("0::/lxc.payload.coi-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		ev   func() rawFanEvent
		st   func() *watchState
	}{
		{
			"own pid", func() rawFanEvent { return rawFanEvent{mask: unix.FAN_OPEN, fd: openFD(t, file), pid: os.Getpid()} },
			func() *watchState {
				return &watchState{relCgroup: "/lxc.payload.coi-1", inodes: map[inodeKey]inodeEntry{{dev: stat.Dev, ino: stat.Ino}: {file: sf}}}
			},
		},
		{
			"grace period", func() rawFanEvent { return rawFanEvent{mask: unix.FAN_OPEN, fd: openFD(t, file), pid: 4247} },
			func() *watchState {
				if err := os.WriteFile(fmt.Sprintf(procCgroupFmt, 4247), []byte("0::/lxc.payload.coi-1\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return &watchState{
					relCgroup: "/lxc.payload.coi-1", graceUntil: time.Now().Add(time.Minute),
					inodes: map[inodeKey]inodeEntry{{dev: stat.Dev, ino: stat.Ino}: {file: sf}},
				}
			},
		},
		{
			"no fd", func() rawFanEvent { return rawFanEvent{mask: unix.FAN_OPEN, fd: -1, pid: 4248} },
			func() *watchState {
				return &watchState{relCgroup: "/lxc.payload.coi-1", inodes: map[inodeKey]inodeEntry{{dev: stat.Dev, ino: stat.Ino}: {file: sf}}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []ThreatEvent
			w := NewFileWatcher("coi-1", func(e ThreatEvent) { got = append(got, e) }, nil)
			ev := tc.ev()
			w.handleEvent(ev, tc.st(), os.Getpid())
			if len(got) > 0 {
				t.Errorf("threats %v, want none", got)
			}
			if ev.fd >= 0 {
				var st2 unix.Stat_t
				if err := unix.Fstat(ev.fd, &st2); err == nil {
					t.Error("event fd left open")
				}
			}
		})
	}
}

// TestMarkFilesClosesFds checks a mark pass leaves no descriptors behind:
// every resolved file fd is closed, whether the file gets marked or skipped.
func TestMarkFilesClosesFds(t *testing.T) {
	ifd := fidGroup(t)
	root := fakeProcRoot(t)
	for i := range sensitiveFiles {
		p := filepath.Join(root, sensitiveFiles[i].rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(root, "etc", "gshadow")); err != nil {
		t.Fatal(err) // one watched file missing: the skip path
	}

	w := NewFileWatcher("test", nil, nil)
	before := countOpenFds(t)
	if len(w.markFiles(ifd, 1)) != len(sensitiveFiles)-1 {
		t.Fatal("not every present file was marked")
	}
	if after := countOpenFds(t); after != before {
		t.Errorf("a mark pass left fds behind: %d before, %d after", before, after)
	}
}

// fakeProcPid points procPidPattern at a temp dir and returns it with a
// builder for fake /proc entries: an exe symlink ("" for unreadable), a stat
// file ("" for unreadable) and an fd dir (nil for unreadable) of symlinks,
// each close-on-exec in fdinfo as the account tools open the file.
func fakeProcPid(t *testing.T) (string, func(pid int, exe, stat string, fds map[string]string)) {
	t.Helper()
	dir := t.TempDir()
	old := procPidPattern
	procPidPattern = dir + "/%d"
	oldPath := procPath
	procPath = dir
	t.Cleanup(func() { procPidPattern = old; procPath = oldPath })
	mk := func(pid int, exe, stat string, fds map[string]string) {
		pdir := filepath.Join(dir, strconv.Itoa(pid))
		if err := os.RemoveAll(pdir); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if exe != "" {
			if err := os.Symlink(exe, filepath.Join(pdir, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if stat != "" {
			if err := os.WriteFile(filepath.Join(pdir, "stat"), []byte(stat), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if fds != nil {
			fddir := filepath.Join(pdir, "fd")
			infodir := filepath.Join(pdir, "fdinfo")
			for _, d := range []string{fddir, infodir} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for name, target := range fds {
				if err := os.Symlink(target, filepath.Join(fddir, name)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(infodir, name), []byte("pos:\t0\nflags:\t02100002\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	return dir, mk
}

// procStatLine builds a fake /proc/<pid>/stat line whose start time (field
// 22) is start.
func procStatLine(pid int, comm string, start uint64) string {
	return fmt.Sprintf("%d (%s) S %s %d", pid, comm, strings.Repeat("1 ", 18), start)
}

// TestAccountWrites checks the tracker rows: an account tool's own open is
// recorded and exempted and its re-read of the same inode keeps the record;
// an open by a process that already holds the file, by another program or
// with an unreadable /proc is not; a close matches only its own recorded
// open; and a record of a gone process is pruned while a live one is kept.
func TestAccountWrites(t *testing.T) {
	procDir, mk := fakeProcPid(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "shadow")
	other := filepath.Join(dir, "passwd")
	for _, f := range []string{target, other} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	key, otherKey := inodeOf(t, target), inodeOf(t, other)
	const tool = "/usr/sbin/useradd"
	empty := map[string]string{}

	t.Run("tool open recorded and exempt", func(t *testing.T) {
		mk(10, tool, procStatLine(10, "useradd", 5000), empty)
		a := newAccountWrites()
		if !a.opened(10, key) {
			t.Fatal("the tool's own open was not exempted")
		}
		if rec := a.records[10]; rec.start != 5000 || rec.key != key {
			t.Errorf("record %+v, want start 5000 and the opened inode", rec)
		}
	})
	t.Run("re-read while open keeps record", func(t *testing.T) {
		mk(11, tool, procStatLine(11, "useradd", 5000), empty)
		a := newAccountWrites()
		a.opened(11, key)
		mk(11, tool, procStatLine(11, "useradd", 5000), map[string]string{"3": target})
		if !a.opened(11, key) {
			t.Error("the re-read of the open inode was not exempted")
		}
	})
	t.Run("inherited fd refused", func(t *testing.T) {
		mk(12, tool, procStatLine(12, "useradd", 5000), map[string]string{"0": target})
		a := newAccountWrites()
		if a.opened(12, key) {
			t.Error("an open by a process already holding the file was exempted")
		}
		if len(a.records) != 0 {
			t.Errorf("a record was left: %v", a.records)
		}
	})
	t.Run("pid reuse with inherited fd refused", func(t *testing.T) {
		mk(13, tool, procStatLine(13, "useradd", 5000), empty)
		a := newAccountWrites()
		a.opened(13, key)
		mk(13, tool, procStatLine(13, "useradd", 6000), map[string]string{"0": target})
		if a.opened(13, key) {
			t.Error("a recycled pid holding the file was exempted")
		}
		if len(a.records) != 0 {
			t.Errorf("the stale record was kept: %v", a.records)
		}
	})
	t.Run("pid reuse clean replaces record", func(t *testing.T) {
		mk(14, tool, procStatLine(14, "useradd", 5000), empty)
		a := newAccountWrites()
		a.opened(14, key)
		mk(14, tool, procStatLine(14, "useradd", 6000), empty)
		if !a.opened(14, key) {
			t.Error("the new process's own open was not exempted")
		}
		if rec := a.records[14]; rec.start != 6000 {
			t.Errorf("record start %d, want the new process's 6000", rec.start)
		}
	})
	t.Run("other exe refused", func(t *testing.T) {
		mk(15, "/bin/cat", procStatLine(15, "cat", 5000), empty)
		a := newAccountWrites()
		if a.opened(15, key) {
			t.Error("an open by another program was exempted")
		}
	})
	t.Run("same name elsewhere refused", func(t *testing.T) {
		mk(16, "/tmp/useradd", procStatLine(16, "useradd", 5000), empty)
		a := newAccountWrites()
		if a.opened(16, key) {
			t.Error("an open by a same-named binary elsewhere was exempted")
		}
	})
	t.Run("open by another program drops the record", func(t *testing.T) {
		mk(26, tool, procStatLine(26, "useradd", 5000), empty)
		a := newAccountWrites()
		a.opened(26, key)
		mk(26, "/bin/cat", procStatLine(26, "cat", 5000), empty)
		if a.opened(26, key) {
			t.Error("an open by another program was exempted")
		}
		if a.closed(26, key) {
			t.Error("the old record exempted a write after another program's open")
		}
	})
	t.Run("unreadable start time drops the record", func(t *testing.T) {
		mk(27, tool, procStatLine(27, "useradd", 5000), empty)
		a := newAccountWrites()
		a.opened(27, key)
		mk(27, tool, "", empty)
		if a.opened(27, key) {
			t.Error("an open with an unreadable start time was exempted")
		}
		if a.closed(27, key) {
			t.Error("the old record exempted a write after the unreadable open")
		}
	})
	t.Run("unreadable exe refused", func(t *testing.T) {
		mk(17, "", procStatLine(17, "useradd", 5000), empty)
		a := newAccountWrites()
		if a.opened(17, key) {
			t.Error("an open with an unreadable exe was exempted")
		}
	})
	t.Run("unreadable stat refused", func(t *testing.T) {
		mk(18, tool, "", empty)
		a := newAccountWrites()
		if a.opened(18, key) {
			t.Error("an open with an unreadable stat was exempted")
		}
		mk(18, tool, "no parentheses here", empty)
		if a.opened(18, key) {
			t.Error("an open with a stat line without comm was exempted")
		}
		mk(18, tool, "18 (useradd) S 1 2", empty)
		if a.opened(18, key) {
			t.Error("an open with a stat line without a start time was exempted")
		}
	})
	t.Run("unreadable fd list refused", func(t *testing.T) {
		mk(19, tool, procStatLine(19, "useradd", 5000), nil)
		a := newAccountWrites()
		if a.opened(19, key) {
			t.Error("an open with an unreadable fd list was exempted")
		}
	})
	t.Run("vanished fd entry skipped", func(t *testing.T) {
		mk(20, tool, procStatLine(20, "useradd", 5000), map[string]string{"4": filepath.Join(dir, "gone")})
		a := newAccountWrites()
		if !a.opened(20, key) {
			t.Error("a descriptor that vanished during the scan refused the open")
		}
	})
	t.Run("fd entry stat error refused", func(t *testing.T) {
		mk(21, tool, procStatLine(21, "useradd", 5000), map[string]string{"5": target + "/sub"})
		a := newAccountWrites()
		if a.opened(21, key) {
			t.Error("an fd entry that cannot be stat-ed was skipped")
		}
	})
	t.Run("too many open files refused", func(t *testing.T) {
		fds := map[string]string{}
		for i := 0; i <= maxFDScanEntries; i++ {
			fds[strconv.Itoa(i)] = other
		}
		mk(24, tool, procStatLine(24, "useradd", 5000), fds)
		a := newAccountWrites()
		if a.opened(24, key) {
			t.Error("an open by a process over the fd bound was exempted")
		}
	})
	t.Run("fd list at the bound scanned", func(t *testing.T) {
		fds := map[string]string{}
		for i := 0; i < maxFDScanEntries; i++ {
			fds[strconv.Itoa(i)] = other
		}
		mk(25, tool, procStatLine(25, "useradd", 5000), fds)
		a := newAccountWrites()
		if !a.opened(25, key) {
			t.Error("an open by a process at the fd bound was not exempted")
		}
	})
	t.Run("bound stays small", func(t *testing.T) {
		// The bound's point is that one scan stays quick; a much
		// larger bound defeats it.
		if maxFDScanEntries > 4096 {
			t.Errorf("maxFDScanEntries = %d, the fd scan must stay bounded", maxFDScanEntries)
		}
	})
	t.Run("close matches recorded open", func(t *testing.T) {
		mk(22, tool, procStatLine(22, "useradd", 5000), empty)
		a := newAccountWrites()
		a.opened(22, key)
		if !a.closed(22, key) {
			t.Error("the close of the recorded open was not exempted")
		}
		if a.closed(22, key) {
			t.Error("a second close of the same pid was exempted")
		}
	})
	t.Run("read-only close consumes the record", func(t *testing.T) {
		mk(34, tool, procStatLine(34, "passwd", 5000), empty)
		a := newAccountWrites()
		a.opened(34, key)
		a.closedNowrite(34, key)
		if a.closed(34, key) {
			t.Error("a write close was exempted after the read-only close ended the record")
		}
	})
	t.Run("recycled pid cannot use the record at close", func(t *testing.T) {
		mk(35, tool, procStatLine(35, "passwd", 5000), empty)
		a := newAccountWrites()
		a.opened(35, key)
		mk(35, "/bin/bash", procStatLine(35, "bash", 6000), map[string]string{"7": target})
		if a.closed(35, key) {
			t.Error("a live process with a recycled pid used the old record")
		}
		if _, ok := a.records[35]; ok {
			t.Error("the stale record was kept")
		}
	})
	t.Run("overlapping opens are both consumed", func(t *testing.T) {
		mk(36, tool, procStatLine(36, "usermod", 5000), empty)
		a := newAccountWrites()
		a.opened(36, key)
		mk(36, tool, procStatLine(36, "usermod", 5000), map[string]string{"3": target})
		if !a.opened(36, key) {
			t.Fatal("the second open while the first was held was not exempted")
		}
		a.closedNowrite(36, key)
		if !a.closed(36, key) {
			t.Error("the writable close after the read-only close was not exempted")
		}
		if a.closed(36, key) {
			t.Error("a second writable close was exempted")
		}
	})
	t.Run("recycled pid cannot use the record at read close", func(t *testing.T) {
		mk(44, tool, procStatLine(44, "passwd", 5000), empty)
		a := newAccountWrites()
		a.opened(44, key)
		mk(44, tool, procStatLine(44, "passwd", 5000), map[string]string{"3": target})
		if !a.opened(44, key) {
			t.Fatal("the second open was not exempted")
		}
		mk(44, tool, procStatLine(44, "passwd", 6000), empty)
		a.closedNowrite(44, key)
		if _, ok := a.records[44]; ok {
			t.Error("the read close of a recycled pid left the old record")
		}
	})
	t.Run("read-only close of another inode keeps the record", func(t *testing.T) {
		mk(45, tool, procStatLine(45, "passwd", 5000), empty)
		a := newAccountWrites()
		a.opened(45, key)
		a.closedNowrite(45, otherKey)
		if _, ok := a.records[45]; !ok {
			t.Fatal("a close of another inode consumed the shadow record")
		}
		if !a.closed(45, key) {
			t.Error("the shadow close after another inode's read close was not exempted")
		}
	})
	t.Run("close of another inode keeps record", func(t *testing.T) {
		mk(23, tool, procStatLine(23, "useradd", 5000), empty)
		a := newAccountWrites()
		a.opened(23, key)
		if a.closed(23, otherKey) {
			t.Error("a close of another inode was exempted")
		}
		if _, ok := a.records[23]; !ok {
			t.Fatal("the shadow record was dropped by another file's close")
		}
		if !a.closed(23, key) {
			t.Error("the shadow close after another file's close was not exempted")
		}
	})
	t.Run("open of another inode replaces the record", func(t *testing.T) {
		mk(28, tool, procStatLine(28, "useradd", 5000), empty)
		a := newAccountWrites()
		a.opened(28, key)
		if !a.opened(28, otherKey) {
			t.Error("the open of another inode was not exempted")
		}
		if a.closed(28, key) {
			t.Error("the first inode's close was exempted after the record moved")
		}
		if !a.closed(28, otherKey) {
			t.Error("the close of the recorded inode was not exempted")
		}
	})
	t.Run("close without record", func(t *testing.T) {
		a := newAccountWrites()
		if a.closed(99, key) {
			t.Error("a close with no record was exempted")
		}
	})
	t.Run("prune drops gone old keeps live old", func(t *testing.T) {
		mk(31, tool, procStatLine(31, "useradd", 5000), empty)
		a := newAccountWrites()
		old := time.Now().Add(-2 * accountRecordAge)
		// pid 30: an old record with no /proc entry: the process is gone.
		a.records[30] = accountRecord{start: 1, key: otherKey, at: old}
		if !a.opened(31, key) {
			t.Fatal("the tool's own open was not exempted")
		}
		if _, ok := a.records[30]; ok {
			t.Error("the gone process's old record was kept")
		}
		// pid 32: an old record of a live process: kept.
		mk(32, tool, procStatLine(32, "useradd", 5000), empty)
		a.records[32] = accountRecord{start: 1, key: otherKey, at: old}
		mk(33, tool, procStatLine(33, "useradd", 5000), empty)
		a.opened(33, key)
		if _, ok := a.records[32]; !ok {
			t.Error("the live process's old record was pruned")
		}
	})
	t.Run("fresh record of a gone process survives prune", func(t *testing.T) {
		mk(37, tool, procStatLine(37, "useradd", 5000), empty)
		a := newAccountWrites()
		a.opened(37, key)
		if err := os.RemoveAll(filepath.Join(procDir, "37")); err != nil {
			t.Fatal(err)
		}
		mk(38, tool, procStatLine(38, "useradd", 5000), empty)
		a.opened(38, key) // the insert prunes: 37's record is fresh and must stay
		if !a.closed(37, key) {
			t.Error("the exited tool lost its record before its close was read")
		}
	})
	t.Run("every listed tool is exempt", func(t *testing.T) {
		// The paths are spelled out, not read back from accountTools:
		// dropping an entry from the list must fail here.
		want := []string{
			"/usr/sbin/useradd", "/usr/sbin/usermod", "/usr/sbin/userdel",
			"/usr/sbin/newusers", "/usr/sbin/pwconv", "/usr/sbin/pwck",
			"/usr/sbin/chpasswd", "/usr/bin/passwd", "/usr/bin/chage",
		}
		pid := 40
		for _, exe := range want {
			if !accountTools[exe] {
				t.Errorf("%s is not in accountTools", exe)
				continue
			}
			mk(pid, exe, procStatLine(pid, filepath.Base(exe), 5000), empty)
			a := newAccountWrites()
			if !a.opened(pid, key) {
				t.Errorf("%s opening the file itself was not exempted", exe)
			}
			pid++
		}
	})
}

// TestAccountWritesRecordHolders checks the mark-pass holder scan: a listed
// tool holding the inode when a mark pass first marks it gets a record of
// one open per held descriptor, so its later closes stay exempt; a process
// that is not a listed tool, holds nothing, cannot be read, or is over the
// fd bound does not; and a record from the tool's own judged open survives
// the scan untouched.
func TestAccountWritesRecordHolders(t *testing.T) {
	procDir, mk := fakeProcPid(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "shadow")
	other := filepath.Join(dir, "passwd")
	for _, f := range []string{target, other} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	key, otherKey := inodeOf(t, target), inodeOf(t, other)
	const tool = "/usr/sbin/useradd"
	empty := map[string]string{}

	t.Run("holder recorded, closes exempt", func(t *testing.T) {
		mk(50, tool, procStatLine(50, "useradd", 5000), map[string]string{"4": target})
		a := newAccountWrites()
		a.recordHolders(key)
		if !a.closed(50, key) {
			t.Error("the close of a holder found at mark time was not exempted")
		}
		if a.closed(50, key) {
			t.Error("a second close of one held descriptor was exempted")
		}
	})
	t.Run("two descriptors two closes", func(t *testing.T) {
		mk(51, tool, procStatLine(51, "useradd", 5000), map[string]string{"4": target, "5": target})
		a := newAccountWrites()
		a.recordHolders(key)
		if !a.closed(51, key) {
			t.Error("the first held descriptor was not exempted")
		}
		if !a.closed(51, key) {
			t.Error("the second held descriptor was not exempted")
		}
		if a.closed(51, key) {
			t.Error("a third close was exempted")
		}
	})
	t.Run("other inode not recorded", func(t *testing.T) {
		mk(52, tool, procStatLine(52, "useradd", 5000), map[string]string{"4": other})
		a := newAccountWrites()
		a.recordHolders(key)
		if _, ok := a.records[52]; ok {
			t.Error("a holder of another inode was recorded")
		}
	})
	t.Run("tool holding nothing not recorded", func(t *testing.T) {
		mk(53, tool, procStatLine(53, "useradd", 5000), empty)
		a := newAccountWrites()
		a.recordHolders(key)
		if _, ok := a.records[53]; ok {
			t.Error("a tool holding nothing was recorded")
		}
	})
	t.Run("unlisted holder not recorded", func(t *testing.T) {
		mk(54, "/bin/bash", procStatLine(54, "bash", 5000), map[string]string{"7": target})
		a := newAccountWrites()
		a.recordHolders(key)
		if _, ok := a.records[54]; ok {
			t.Error("an unlisted holder was recorded")
		}
	})
	t.Run("unreadable exe or stat skipped", func(t *testing.T) {
		mk(55, "", procStatLine(55, "useradd", 5000), map[string]string{"4": target})
		mk(56, tool, "", map[string]string{"4": target})
		a := newAccountWrites()
		a.recordHolders(key)
		if _, ok := a.records[55]; ok {
			t.Error("a holder with an unreadable exe was recorded")
		}
		if _, ok := a.records[56]; ok {
			t.Error("a holder with an unreadable stat was recorded")
		}
	})
	t.Run("holder over the fd bound not recorded", func(t *testing.T) {
		fds := map[string]string{"4": target}
		for i := 1; i <= maxFDScanEntries; i++ {
			fds[strconv.Itoa(i+10)] = other
		}
		mk(57, tool, procStatLine(57, "useradd", 5000), fds)
		a := newAccountWrites()
		a.recordHolders(key)
		if _, ok := a.records[57]; ok {
			t.Error("a holder over the fd bound was recorded")
		}
	})
	t.Run("judged open survives the scan", func(t *testing.T) {
		mk(58, tool, procStatLine(58, "useradd", 5000), empty)
		a := newAccountWrites()
		a.opened(58, key)
		mk(58, tool, procStatLine(58, "useradd", 5000), map[string]string{"4": target, "5": target})
		a.recordHolders(key)
		if rec := a.records[58]; rec.opens != 1 {
			t.Errorf("record %+v: the scan overwrote the judged open", rec)
		}
	})
	t.Run("recycled pid record replaced", func(t *testing.T) {
		mk(59, tool, procStatLine(59, "useradd", 6000), map[string]string{"4": target})
		a := newAccountWrites()
		a.records[59] = accountRecord{start: 111, key: otherKey, opens: 1}
		a.recordHolders(key)
		if rec := a.records[59]; rec.start != 6000 || rec.key != key {
			t.Errorf("record %+v, want the live process's start and inode", rec)
		}
	})
	t.Run("record of another inode replaced", func(t *testing.T) {
		mk(60, tool, procStatLine(60, "useradd", 5000), map[string]string{"4": target})
		a := newAccountWrites()
		a.records[60] = accountRecord{start: 5000, key: otherKey, opens: 1}
		a.recordHolders(key)
		if rec := a.records[60]; rec.key != key || rec.opens != 1 {
			t.Errorf("record %+v, want the held inode with one open", rec)
		}
	})
	t.Run("recycled pid record of the same inode replaced", func(t *testing.T) {
		mk(64, tool, procStatLine(64, "useradd", 6000), map[string]string{"4": target})
		a := newAccountWrites()
		a.records[64] = accountRecord{start: 111, key: key, opens: 1}
		a.recordHolders(key)
		if rec := a.records[64]; rec.start != 6000 {
			t.Errorf("record %+v, want the live process's start", rec)
		}
	})
	t.Run("holder that exited survives a prune", func(t *testing.T) {
		mk(65, tool, procStatLine(65, "useradd", 5000), map[string]string{"4": target})
		a := newAccountWrites()
		a.recordHolders(key)
		if err := os.RemoveAll(filepath.Join(procDir, "65")); err != nil {
			t.Fatal(err)
		}
		a.prune()
		if !a.closed(65, key) {
			t.Error("the close of a holder that had just exited was not exempted")
		}
	})
	t.Run("same inode number on another device not recorded", func(t *testing.T) {
		mk(66, tool, procStatLine(66, "useradd", 5000), map[string]string{"4": target})
		a := newAccountWrites()
		a.recordHolders(inodeKey{dev: key.dev + 1, ino: key.ino})
		if _, ok := a.records[66]; ok {
			t.Error("a holder of a file on another device was recorded")
		}
	})
	t.Run("scan prunes gone records", func(t *testing.T) {
		mk(61, tool, procStatLine(61, "useradd", 5000), map[string]string{"4": target})
		a := newAccountWrites()
		a.records[62] = accountRecord{start: 1, key: otherKey, opens: 1, at: time.Now().Add(-2 * accountRecordAge)}
		a.recordHolders(key)
		if _, ok := a.records[62]; ok {
			t.Error("the scan kept a gone process's old record")
		}
	})
	for name, info := range map[string]string{
		"not close-on-exec": "pos:\t0\nflags:\t0100002\n",
		"no flags line":     "pos:\t0\n",
		"bad flags":         "flags:\t02100009\n",
		"unreadable fdinfo": "",
	} {
		// Either descriptor may be listed first, so each is tried.
		for _, fd := range []string{"4", "5"} {
			t.Run("holder with a descriptor not its own: "+name+", fd "+fd, func(t *testing.T) {
				mk(63, tool, procStatLine(63, "useradd", 5000), map[string]string{"4": target, "5": target})
				file := filepath.Join(procDir, "63", "fdinfo", fd)
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
				if info != "" {
					if err := os.WriteFile(file, []byte(info), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				a := newAccountWrites()
				a.recordHolders(key)
				if rec, ok := a.records[63]; ok {
					t.Errorf("record %+v, want none", rec)
				}
			})
		}
	}
	t.Run("non-numeric proc entries skipped", func(t *testing.T) {
		if err := os.MkdirAll(filepath.Join(procDir, "self"), 0o755); err != nil {
			t.Fatal(err)
		}
		a := newAccountWrites()
		a.recordHolders(key)
	})
}

// TestMarkRecordsHolders checks every mark pass records the account tools
// that hold a marked authRead file, also when the file's inode was in the
// pass before, and that only permission events and authRead files count.
func TestMarkRecordsHolders(t *testing.T) {
	root := fakeProcRoot(t)
	ifd := fidGroup(t)
	_, mk := fakeProcPid(t)
	shadow := filepath.Join(root, "etc", "shadow")
	sudoers := filepath.Join(root, "etc", "sudoers")
	for _, f := range []string{shadow, sudoers} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// No open level: the unprivileged group takes no permission events.
	oldFiles := sensitiveFiles
	t.Cleanup(func() { sensitiveFiles = oldFiles })
	sensitiveFiles = []monitoredFile{
		{rel: "etc/shadow", writeLevel: ThreatLevelCritical, authRead: true},
		{rel: "etc/sudoers", writeLevel: ThreatLevelCritical},
	}
	const tool = "/usr/sbin/useradd"

	w := NewFileWatcher("test-container", nil, nil)
	w.permEvents = true
	st := watchState{}
	w.mark(ifd, 1, &st)
	if len(st.inodes) != 2 {
		t.Fatalf("marked %d files, want 2", len(st.inodes))
	}
	mk(90, tool, procStatLine(90, "useradd", 5000), map[string]string{"4": shadow})
	mk(91, tool, procStatLine(91, "useradd", 5000), map[string]string{"4": sudoers})
	w.mark(ifd, 1, &st)
	if _, ok := w.account.records[90]; !ok {
		t.Error("a holder was not recorded in a pass that marked a known inode")
	}
	if _, ok := w.account.records[91]; ok {
		t.Error("a holder of a file that is not authRead was recorded")
	}

	w = NewFileWatcher("test-container", nil, nil)
	w.mark(ifd, 1, &watchState{})
	if len(w.account.records) != 0 {
		t.Errorf("records without permission events: %v", w.account.records)
	}
}

// TestAccountWritesRecordHoldersBudget checks the bound of 4096 fd entries
// over all processes. The scan reads /proc in name order.
func TestAccountWritesRecordHoldersBudget(t *testing.T) {
	target := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := inodeOf(t, target)
	for _, tc := range []struct {
		name    string
		entries []int // fd entries of each holder, in scan order
		want    []bool
	}{
		{"last entry used", []int{1000, 1000, 1000, 1000, 95, 1}, []bool{true, true, true, true, true, true}},
		{"list crosses the bound", []int{1000, 1000, 1000, 1000, 1, 96}, []bool{true, true, true, true, true, false}},
		{"refused lists count", []int{1025, 1025, 1025, 1025, 1}, []bool{false, false, false, false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			procDir, mk := fakeProcPid(t)
			for i, n := range tc.entries {
				fds := map[string]string{"3": target}
				for fd := 4; len(fds) < n; fd++ {
					fds[strconv.Itoa(fd)] = os.DevNull
				}
				mk(70+i, "/usr/sbin/useradd", procStatLine(70+i, "useradd", 5000), fds)
			}
			// A tool past the bound must not be read at all: its stat is a
			// FIFO nobody writes, so a scan that goes on never returns.
			mk(79, "/usr/sbin/useradd", "", map[string]string{"3": target})
			if err := unix.Mkfifo(filepath.Join(procDir, "79", "stat"), 0o644); err != nil {
				t.Fatal(err)
			}

			a := newAccountWrites()
			scanned := make(chan struct{})
			go func() {
				a.recordHolders(key)
				close(scanned)
			}()
			select {
			case <-scanned:
			case <-time.After(5 * time.Second):
				t.Fatal("the scan went on past the bound")
			}
			for i, want := range tc.want {
				if _, ok := a.records[70+i]; ok != want {
					t.Errorf("holder %d recorded = %v, want %v", 70+i, ok, want)
				}
			}
		})
	}
}

// TestAccountWritesJudgesDuringHolderScan checks that an open is judged
// while a holder scan is still running: the first process's stat is a FIFO,
// so the scan waits in the middle until the test writes it.
func TestAccountWritesJudgesDuringHolderScan(t *testing.T) {
	procDir, mk := fakeProcPid(t)
	target := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := inodeOf(t, target)
	const tool = "/usr/sbin/useradd"
	mk(80, tool, "", map[string]string{"4": target})
	statFifo := filepath.Join(procDir, "80", "stat")
	if err := unix.Mkfifo(statFifo, 0o644); err != nil {
		t.Fatal(err)
	}
	mk(81, tool, procStatLine(81, "useradd", 5000), map[string]string{})

	a := newAccountWrites()
	scanned := make(chan struct{})
	go func() {
		a.recordHolders(key)
		close(scanned)
	}()
	// Opening the write end returns once the scan has opened the other.
	fifo, err := os.OpenFile(statFifo, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	judged := make(chan bool, 1)
	go func() { judged <- a.opened(81, key) }()
	select {
	case ok := <-judged:
		if !ok {
			t.Error("the open judged during the scan was not exempted")
		}
	case <-time.After(5 * time.Second):
		t.Error("the open waited for the holder scan")
	}
	if _, err := fifo.WriteString(procStatLine(80, "useradd", 5000)); err != nil {
		t.Fatal(err)
	}
	fifo.Close()
	select {
	case <-scanned:
	case <-time.After(5 * time.Second):
		t.Fatal("the holder scan did not finish")
	}
	if _, ok := a.records[80]; !ok {
		t.Error("the holder found by the scan was not recorded")
	}
}

// TestReadEventsJudgesAccountTools checks the readEvents wiring over a
// socketpair: an account tool's open is exempted and answered before the
// reply, its close stays exempt after the tool's /proc is gone, another
// program's open and close are not exempted, a live tool's exe does not
// exempt a close that has no record, a close of another file keeps the
// record for the shadow close that follows, and a read-only close
// consumes the record.
func TestReadEventsJudgesAccountTools(t *testing.T) {
	procDir, mk := fakeProcPid(t)
	dir := t.TempDir()
	shadow := filepath.Join(dir, "shadow")
	passwd := filepath.Join(dir, "passwd")
	for _, f := range []string{shadow, passwd} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	shadowFd, err := unix.Open(shadow, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(shadowFd)
	passwdFd, err := unix.Open(passwd, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(passwdFd)

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	evCh := make(chan rawFanEvent, 16)
	w := NewFileWatcher("test-container", nil, nil)
	go w.readEvents(ctx, fds[0], evCh)

	send := func(mask uint64, fd, pid int) {
		var buf [24]byte
		binary.NativeEndian.PutUint32(buf[0:], 24)
		buf[4] = 1 // vers
		binary.NativeEndian.PutUint16(buf[6:], 24)
		binary.NativeEndian.PutUint64(buf[8:], mask)
		binary.NativeEndian.PutUint32(buf[16:], uint32(fd))
		binary.NativeEndian.PutUint32(buf[20:], uint32(pid))
		if _, err := unix.Write(fds[1], buf[:]); err != nil {
			t.Fatal(err)
		}
	}
	next := func(what string) rawFanEvent {
		select {
		case ev := <-evCh:
			return ev
		case <-time.After(5 * time.Second):
			t.Fatalf("no event for %s", what)
			return rawFanEvent{}
		}
	}
	nextAllow := func(what string, wantFD int) {
		var resp [8]byte
		n, err := unix.Read(fds[1], resp[:])
		if err != nil || n != 8 {
			t.Fatalf("no allow response for %s: n=%d err=%v", what, n, err)
		}
		if fd := int(int32(binary.NativeEndian.Uint32(resp[0:]))); fd != wantFD {
			t.Errorf("allow response fd %d, want %d", fd, wantFD)
		}
		if r := binary.NativeEndian.Uint32(resp[4:]); r != unix.FAN_ALLOW {
			t.Errorf("allow response %d, want FAN_ALLOW", r)
		}
	}

	mk(4242, "/usr/sbin/useradd", procStatLine(4242, "useradd", 5000), map[string]string{})
	send(unix.FAN_OPEN_PERM, shadowFd, 4242)
	if ev := next("useradd open"); !ev.accountTool {
		t.Error("the account tool's open was not flagged exempt")
	} else if ev.authHelper {
		t.Error("the account tool was flagged an auth helper")
	}
	nextAllow("useradd open", shadowFd)
	if err := os.RemoveAll(filepath.Join(procDir, "4242")); err != nil {
		t.Fatal(err)
	}
	send(unix.FAN_CLOSE_WRITE, shadowFd, 4242)
	if ev := next("useradd close"); !ev.accountTool {
		t.Error("the close was not exempt after the tool's /proc was gone")
	}

	mk(4243, "/bin/bash", procStatLine(4243, "bash", 5000), map[string]string{})
	send(unix.FAN_OPEN_PERM, shadowFd, 4243)
	if ev := next("bash open"); ev.accountTool {
		t.Error("another program's open was flagged exempt")
	}
	nextAllow("bash open", shadowFd)
	send(unix.FAN_CLOSE_WRITE, shadowFd, 4243)
	if ev := next("bash close"); ev.accountTool {
		t.Error("another program's close was flagged exempt")
	}

	// A live tool's exe alone does not exempt: a process that exec'd
	// into a tool after opening the file has no record of that open,
	// and an exec switches /proc/<pid>/exe before close-on-exec
	// descriptors are closed, so the close must be judged like any
	// other program's.
	mk(4246, "/usr/sbin/useradd", procStatLine(4246, "useradd", 5000), map[string]string{})
	send(unix.FAN_CLOSE_WRITE, shadowFd, 4246)
	if ev := next("close by a tool exe with no record"); ev.accountTool {
		t.Error("a close with no record was flagged exempt on the live exe alone")
	}

	mk(4244, "/usr/sbin/useradd", procStatLine(4244, "useradd", 5000), map[string]string{})
	send(unix.FAN_OPEN_PERM, shadowFd, 4244)
	if ev := next("useradd open before passwd"); !ev.accountTool {
		t.Fatal("the account tool's open was not flagged exempt")
	}
	nextAllow("useradd open before passwd", shadowFd)
	send(unix.FAN_CLOSE_WRITE, passwdFd, 4244)
	if ev := next("passwd close"); ev.accountTool {
		t.Error("the close of another file was flagged exempt")
	}
	send(unix.FAN_CLOSE_WRITE, shadowFd, 4244)
	if ev := next("shadow close after passwd"); !ev.accountTool {
		t.Error("the shadow close after another file's close was not exempt")
	}

	// A read-only close ends the record and is consumed in readEvents:
	// its fd is closed and nothing is forwarded. The write close that
	// follows is judged on its own, and a tool that has exited by then
	// is not exempt.
	mk(4245, "/usr/bin/passwd", procStatLine(4245, "passwd", 5000), map[string]string{})
	send(unix.FAN_OPEN_PERM, shadowFd, 4245)
	if ev := next("passwd open"); !ev.accountTool {
		t.Fatal("the account tool's open was not flagged exempt")
	}
	nextAllow("passwd open", shadowFd)
	readFd, err := unix.Open(shadow, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	send(unix.FAN_CLOSE_NOWRITE, readFd, 4245)
	if err := os.RemoveAll(filepath.Join(procDir, "4245")); err != nil {
		t.Fatal(err)
	}
	send(unix.FAN_CLOSE_WRITE, shadowFd, 4245)
	ev := next("shadow write close after read close")
	if ev.mask&unix.FAN_CLOSE_WRITE == 0 {
		t.Errorf("the event after the read close has mask %#x: the read close was forwarded", ev.mask)
	}
	if ev.accountTool {
		t.Error("the write close was exempt after the read-only close consumed the record")
	}
	if err := unix.Close(readFd); err != unix.EBADF {
		t.Errorf("the read-close fd: %v, want EBADF: readEvents must close it", err)
	}

	// An event fd that cannot be fstat-ed: not approved, but its opener
	// must still get its reply.
	send(unix.FAN_OPEN_PERM, 999999, 4244)
	if ev := next("open with unreadable fd"); ev.accountTool {
		t.Error("an open with an unreadable event fd was flagged exempt")
	}
	nextAllow("open with unreadable fd", 999999)
}

// TestReadEventsAnswersAfterJudging checks that a permission event is
// answered only after the opener was judged: the fake process's stat is a
// FIFO, so the judgement waits for the test to write it, and no reply may
// reach the group before that.
func TestReadEventsAnswersAfterJudging(t *testing.T) {
	procDir, mk := fakeProcPid(t)
	dir := t.TempDir()
	shadow := filepath.Join(dir, "shadow")
	if err := os.WriteFile(shadow, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	shadowFd, err := unix.Open(shadow, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(shadowFd)

	const pid = 4250
	mk(pid, "/usr/sbin/useradd", "", map[string]string{})
	statFifo := filepath.Join(procDir, strconv.Itoa(pid), "stat")
	if err := unix.Mkfifo(statFifo, 0o644); err != nil {
		t.Fatal(err)
	}

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	evCh := make(chan rawFanEvent, 4)
	w := NewFileWatcher("test-container", nil, nil)
	go w.readEvents(ctx, fds[0], evCh)

	var buf [24]byte
	binary.NativeEndian.PutUint32(buf[0:], 24)
	buf[4] = 1 // vers
	binary.NativeEndian.PutUint16(buf[6:], 24)
	binary.NativeEndian.PutUint64(buf[8:], unix.FAN_OPEN_PERM)
	binary.NativeEndian.PutUint32(buf[16:], uint32(shadowFd))
	binary.NativeEndian.PutUint32(buf[20:], pid)
	if _, err := unix.Write(fds[1], buf[:]); err != nil {
		t.Fatal(err)
	}

	// The judgement waits at the FIFO: no reply may be written yet.
	pfds := []unix.PollFd{{Fd: int32(fds[1]), Events: unix.POLLIN}}
	n, err := unix.Poll(pfds, 300 /* ms */)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("the permission event was answered before the opener was judged")
	}

	// Write the start time: the judgement finishes and the reply follows.
	go func() {
		f, err := os.OpenFile(statFifo, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		_, _ = f.WriteString(procStatLine(pid, "useradd", 5000))
		_ = f.Close()
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, err := unix.Poll(pfds, 100 /* ms */)
		if err == nil && n > 0 {
			var resp [8]byte
			rn, rerr := unix.Read(fds[1], resp[:])
			if rerr != nil || rn != 8 {
				t.Fatalf("allow response: n=%d err=%v", rn, rerr)
			}
			if r := binary.NativeEndian.Uint32(resp[4:]); r != unix.FAN_ALLOW {
				t.Errorf("allow response %d, want FAN_ALLOW", r)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no allow response after the judgement was released")
		}
	}
	select {
	case ev := <-evCh:
		if !ev.accountTool {
			t.Error("the judged open was not flagged exempt")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no event for the judged open")
	}
}

// TestHandleAccountToolEvents checks the exemption in handle: an exempted
// open or close of /etc/shadow raises nothing, an unexempted one raises the
// file's own level, the exemption never covers another file or a fallback
// FAN_OPEN event, and a write close with no record is flagged even when the
// writer's /proc names a listed tool: only a recorded open exempts, because
// an exec keeps the PID and what closes need not be what opened.
func TestHandleAccountToolEvents(t *testing.T) {
	old := procPidPattern
	procDir := t.TempDir()
	procPidPattern = procDir + "/%d"
	t.Cleanup(func() { procPidPattern = old })
	// pid 31: a live account tool's exe; pid 32: no /proc at all.
	if err := os.MkdirAll(filepath.Join(procDir, "31"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/sbin/useradd", filepath.Join(procDir, "31", "exe")); err != nil {
		t.Fatal(err)
	}
	files := map[string]*monitoredFile{}
	for i := range sensitiveFiles {
		files[sensitiveFiles[i].rel] = &sensitiveFiles[i]
	}
	var got []ThreatEvent
	w := NewFileWatcher("test-container", func(e ThreatEvent) { got = append(got, e) }, nil)
	wPerm := NewFileWatcher("test-container", func(e ThreatEvent) { got = append(got, e) }, nil)
	wPerm.permEvents = true
	for _, tc := range []struct {
		name string
		rel  string
		ev   rawFanEvent
		perm bool        // the group takes permission events
		want ThreatLevel // "" = no threat
	}{
		{"shadow perm open exempt", "etc/shadow", rawFanEvent{mask: unix.FAN_OPEN_PERM, pid: 30, accountTool: true}, true, ""},
		{"shadow write exempt", "etc/shadow", rawFanEvent{mask: unix.FAN_CLOSE_WRITE, pid: 30, accountTool: true}, true, ""},
		{"shadow perm open flagged", "etc/shadow", rawFanEvent{mask: unix.FAN_OPEN_PERM, pid: 30}, true, ThreatLevelHigh},
		{"shadow write flagged", "etc/shadow", rawFanEvent{mask: unix.FAN_CLOSE_WRITE, pid: 30}, true, ThreatLevelCritical},
		{"shadow read close ignored", "etc/shadow", rawFanEvent{mask: unix.FAN_CLOSE_NOWRITE, pid: 30}, true, ""},
		{"shadow write live tool exe no record flagged", "etc/shadow", rawFanEvent{mask: unix.FAN_CLOSE_WRITE, pid: 31}, true, ThreatLevelCritical},
		{"shadow write live unknown flagged", "etc/shadow", rawFanEvent{mask: unix.FAN_CLOSE_WRITE, pid: 32}, true, ThreatLevelCritical},
		{"passwd write still flagged", "etc/passwd", rawFanEvent{mask: unix.FAN_CLOSE_WRITE, pid: 30, accountTool: true}, true, ThreatLevelHigh},
		{"gshadow write still flagged", "etc/gshadow", rawFanEvent{mask: unix.FAN_CLOSE_WRITE, pid: 30, accountTool: true}, true, ThreatLevelHigh},
		{"fallback open flagged", "etc/shadow", rawFanEvent{mask: unix.FAN_OPEN, pid: 30}, false, ThreatLevelHigh},
		{"fallback write live tool flagged", "etc/shadow", rawFanEvent{mask: unix.FAN_CLOSE_WRITE, pid: 31}, false, ThreatLevelCritical},
	} {
		got = nil
		h := w
		if tc.perm {
			h = wPerm
		}
		h.handle(inodeEntry{file: files[tc.rel]}, tc.ev)
		switch {
		case tc.want == "" && len(got) > 0:
			t.Errorf("%s: threats %v, want none", tc.name, got)
		case tc.want != "" && len(got) == 0:
			t.Errorf("%s: no threat, want %s", tc.name, tc.want)
		case tc.want != "" && got[0].Level != tc.want:
			t.Errorf("%s: level %q, want %q", tc.name, got[0].Level, tc.want)
		}
	}
}
