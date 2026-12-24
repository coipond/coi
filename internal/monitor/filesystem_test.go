package monitor

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// counterDelta must clamp a backwards-going cumulative counter to 0 instead of
// underflowing. A container's cgroup I/O counters restart at 0 when it
// restarts, below the monitor's last sample; unguarded unsigned subtraction
// would wrap to ~2^64 bytes and spuriously trip large-read detection, freezing
// a healthy container.
func TestCounterDelta(t *testing.T) {
	cases := []struct {
		name              string
		current, previous uint64
		want              uint64
	}{
		{"normal increase", 100, 40, 60},
		{"no change", 100, 100, 0},
		{"backwards (to zero)", 0, 50 * 1024 * 1024, 0},
		{"backwards (counter reset)", 10, 1_000_000, 0},
		{"from zero baseline", 60, 0, 60},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := counterDelta(tc.current, tc.previous); got != tc.want {
				t.Errorf("counterDelta(%d, %d) = %d, want %d", tc.current, tc.previous, got, tc.want)
			}
		})
	}
}

func TestParseDfBMOutput(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantUsed    float64
		wantTotal   float64
		wantPercent float64
	}{
		{
			name:        "typical tmpfs",
			input:       "Filesystem     1M-blocks  Used Available Use% Mounted on\ntmpfs              2048M  100M     1948M   5% /tmp\n",
			wantUsed:    100,
			wantTotal:   2048,
			wantPercent: 5,
		},
		{
			name:        "full tmpfs",
			input:       "Filesystem     1M-blocks  Used Available Use% Mounted on\ntmpfs               512M  512M        0M 100% /tmp\n",
			wantUsed:    512,
			wantTotal:   512,
			wantPercent: 100,
		},
		{
			name:        "empty output",
			input:       "",
			wantUsed:    0,
			wantTotal:   0,
			wantPercent: 0,
		},
		{
			name:        "header only",
			input:       "Filesystem     1M-blocks  Used Available Use% Mounted on\n",
			wantUsed:    0,
			wantTotal:   0,
			wantPercent: 0,
		},
		{
			name:        "large tmpfs",
			input:       "Filesystem     1M-blocks    Used Available Use% Mounted on\ntmpfs             16384M  8192M     8192M  50% /tmp\n",
			wantUsed:    8192,
			wantTotal:   16384,
			wantPercent: 50,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			used, total, pct := parseDfBMOutput(tt.input)
			if used != tt.wantUsed {
				t.Errorf("used: got %v want %v", used, tt.wantUsed)
			}
			if total != tt.wantTotal {
				t.Errorf("total: got %v want %v", total, tt.wantTotal)
			}
			if pct != tt.wantPercent {
				t.Errorf("percent: got %v want %v", pct, tt.wantPercent)
			}
		})
	}
}

// fakeDfIncus puts an `incus` script on PATH that runs body.
func fakeDfIncus(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestCollectDiskSpaceViaIncusExec(t *testing.T) {
	fakeDfIncus(t, `printf 'Filesystem 1M-blocks Used Available Use%% Mounted on\ntmpfs 64M 58M 6M 91%% /tmp\n'`)

	used, total, pct, err := collectDiskSpaceViaIncusExec(t.Context(), "c1")
	if err != nil {
		t.Fatalf("collectDiskSpaceViaIncusExec: %v", err)
	}
	if used != 58 || total != 64 || pct != 91 {
		t.Errorf("got used=%v total=%v pct=%v, want 58/64/91", used, total, pct)
	}
}

// A df that prints nothing parseable must fail, not report an empty /tmp.
func TestCollectDiskSpaceViaIncusExecUnparseable(t *testing.T) {
	fakeDfIncus(t, `echo garbage`)

	if _, _, _, err := collectDiskSpaceViaIncusExec(t.Context(), "c1"); err == nil {
		t.Fatal("want an error for unparseable df output")
	}
}

func TestCollectDiskSpaceViaIncusExecTimesOut(t *testing.T) {
	fakeDfIncus(t, `exec sleep 30`)
	old := diskSpaceExecTimeout
	diskSpaceExecTimeout = 200 * time.Millisecond
	t.Cleanup(func() { diskSpaceExecTimeout = old })

	start := time.Now()
	_, _, _, err := collectDiskSpaceViaIncusExec(t.Context(), "c1")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want context.DeadlineExceeded, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("df fallback took %v, want it bounded by the timeout", elapsed)
	}
}

func TestDiskSpaceTransition(t *testing.T) {
	fm := NewFilesystemMonitor("")
	boom := errors.New("boom")

	steps := []struct {
		in   error
		want error
	}{
		{nil, nil},
		{boom, boom},
		{boom, nil},
		{nil, nil},
		{boom, boom},
	}
	for i, s := range steps {
		if got := fm.diskSpaceTransition(s.in); !errors.Is(got, s.want) || (got == nil) != (s.want == nil) {
			t.Errorf("step %d: diskSpaceTransition(%v) = %v, want %v", i, s.in, got, s.want)
		}
	}
}

// The monitor's first sample is the baseline that opens the detector's
// start-up window; later samples are not.
func TestFilesystemMonitorMarksBaseline(t *testing.T) {
	oldStats, oldDisk := filesystemIOStats, collectDiskSpace
	t.Cleanup(func() { filesystemIOStats, collectDiskSpace = oldStats, oldDisk })
	filesystemIOStats = func(context.Context, string, string) (map[string]IOCounters, error) {
		return ioStatsSample(1024, 0), nil
	}
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}

	fm := NewFilesystemMonitor("")
	first := fm.Collect(t.Context(), "c1")
	if !first.baseline {
		t.Error("first Collect: baseline = false, want true")
	}
	second := fm.Collect(t.Context(), "c1")
	if second.baseline {
		t.Error("second Collect: baseline = true, want false")
	}
}

func TestCollectorReportsDiskSpaceFailureOnce(t *testing.T) {
	fakeDfIncus(t, `exit 1`)
	oldStats, oldDisk := filesystemIOStats, collectDiskSpace
	t.Cleanup(func() { filesystemIOStats, collectDiskSpace = oldStats, oldDisk })
	filesystemIOStats = func(context.Context, string, string) (map[string]IOCounters, error) {
		return ioStatsSample(0, 0), nil
	}
	diskErr := errors.New("df failed")
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		if diskErr != nil {
			return 0, 0, 0, diskErr
		}
		return 10, 64, 15.6, nil
	}

	c := NewCollector("c1", "", "/workspace", nil)
	diskErrors := func() []string {
		t.Helper()
		snapshot, err := c.Collect(t.Context())
		if err != nil {
			t.Fatalf("Collect: %v", err)
		}
		var got []string
		for _, e := range snapshot.Errors {
			if strings.HasPrefix(e, "disk space: ") {
				got = append(got, e)
			}
		}
		return got
	}

	if got := diskErrors(); len(got) != 1 || got[0] != "disk space: df failed" {
		t.Fatalf("first failing poll: got %q, want one disk space error", got)
	}
	if got := diskErrors(); len(got) != 0 {
		t.Fatalf("second failing poll: got %q, want none", got)
	}
	diskErr = nil
	if got := diskErrors(); len(got) != 0 {
		t.Fatalf("recovered poll: got %q, want none", got)
	}
	diskErr = errors.New("df failed again")
	if got := diskErrors(); len(got) != 1 {
		t.Fatalf("failing again: got %q, want one disk space error", got)
	}
}

// The collector's baseline sample opens the detector's start-up window: the
// tool's start-up read is suppressed, the quiet interval closes the window,
// and the next large read is reported.
func TestCollectorIOStartupNotReported(t *testing.T) {
	fakeDfIncus(t, `exit 1`)
	oldStats, oldDisk := filesystemIOStats, collectDiskSpace
	t.Cleanup(func() { filesystemIOStats, collectDiskSpace = oldStats, oldDisk })
	counters := []float64{0, 400, 400, 460}
	call := 0
	filesystemIOStats = func(context.Context, string, string) (map[string]IOCounters, error) {
		read := counters[call] * 1024 * 1024
		call++
		return ioStatsSample(read, 0), nil
	}
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}

	c := NewCollector("c1", "", "/workspace", nil)
	d := NewDetector(50, 10)
	for i := 1; i <= 4; i++ {
		snapshot, err := c.Collect(t.Context())
		if err != nil {
			t.Fatalf("Collect %d: %v", i, err)
		}
		var got []string
		for _, threat := range d.Analyze(snapshot) {
			if threat.Category == "filesystem" {
				got = append(got, threat.Title)
			}
		}
		want := ""
		if i == 4 {
			want = "Large container I/O read detected"
		}
		if strings.Join(got, ",") != want {
			t.Errorf("poll %d: filesystem threats = %q, want %q", i, got, want)
		}
	}
}

// The rate's interval spans io.stat reads: a slow disk-space exec on the
// previous poll must not shrink the next interval and inflate the rate (a
// benign 6.25 MB/s read reported at 31.25 MB/s), and a slow exec on the
// current poll must not widen it and hide the rate.
func TestFilesystemMonitorRatesFromIOTime(t *testing.T) {
	oldStats, oldDisk, oldNow := filesystemIOStats, collectDiskSpace, collectNow
	t.Cleanup(func() { filesystemIOStats, collectDiskSpace, collectNow = oldStats, oldDisk, oldNow })
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := t0
	collectNow = func() time.Time { return now }
	counters := []float64{0, 12.5, 25, 37.5}
	call := 0
	filesystemIOStats = func(context.Context, string, string) (map[string]IOCounters, error) {
		read := counters[call] * 1024 * 1024
		call++
		return ioStatsSample(read, 0), nil
	}
	slow := map[int]bool{1: true, 3: true} // the disk-space exec of polls 1 and 3
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		if slow[call] {
			now = now.Add(1600 * time.Millisecond)
		}
		return 0, 0, 0, nil
	}

	fm := NewFilesystemMonitor("")
	fm.Collect(t.Context(), "c1") // baseline
	for i, at := range []time.Duration{2 * time.Second, 4 * time.Second, 6 * time.Second} {
		now = t0.Add(at) // the poll interval, measured io.stat to io.stat
		stats := fm.Collect(t.Context(), "c1")
		if stats.TotalReadMB != 12.5 || stats.ReadRateMBPerSec != 6.25 {
			t.Errorf("poll %d: read %.2f MB at %.2f MB/s, want 12.5 MB at 6.25 MB/s (the io.stat-to-io.stat interval)",
				i+1, stats.TotalReadMB, stats.ReadRateMBPerSec)
		}
	}
}

// writeIOStat writes an io.stat with one line per entry of devices, keyed by
// "major:minor".
func writeIOStat(t *testing.T, path string, devices map[string]IOCounters) {
	t.Helper()
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(devices)) {
		fmt.Fprintf(&b, "%s rbytes=%.0f wbytes=%.0f rios=1 wios=1\n",
			name, devices[name].Read, devices[name].Write)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeIOStatMB writes an io.stat whose single device has cumulatively read
// readMB and written writeMB megabytes.
func writeIOStatMB(t *testing.T, path string, readMB, writeMB float64) {
	t.Helper()
	mb := 1024.0 * 1024.0
	writeIOStat(t, path, map[string]IOCounters{
		"259:0": {Read: readMB * mb, Write: writeMB * mb},
	})
}

// ioStatsSample builds a per-device io.stat sample with one device line.
func ioStatsSample(read, write float64) map[string]IOCounters {
	return map[string]IOCounters{"259:0": {Read: read, Write: write}}
}

// loopFixture is a fake sysfs around a real temp file: a loop device's lower
// device is the real st_dev of its backing file, which sysfs cannot fake. The
// fake sysfs names that device whatever it is, so a tmpfs or overlay st_dev
// works as well as a disk's.
type loopFixture struct {
	image string                 // the loop's backing file, on pool
	pool  uint64                 // the real device holding image
	loop  uint64                 // a loop device over image
	dev   func(minor int) uint64 // a fake device, clear of pool's major
}

func newLoopFixture(t *testing.T) loopFixture {
	t.Helper()
	image := filepath.Join(t.TempDir(), "pool.img")
	if err := os.WriteFile(image, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(image, &st); err != nil {
		t.Fatal(err)
	}
	major := unix.Major(st.Dev) + 1
	return loopFixture{
		image: image,
		pool:  st.Dev,
		loop:  unix.Mkdev(major, 0),
		dev:   func(minor int) uint64 { return unix.Mkdev(major, uint32(minor)) },
	}
}

// fakeIOPollTime points collectNow at a clock the test advances. It returns
// the clock and restores the seam.
func fakeIOPollTime(t *testing.T) *time.Time {
	t.Helper()
	old := collectNow
	t.Cleanup(func() { collectNow = old })
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	collectNow = func() time.Time { return now }
	return &now
}

// An unreadable io.stat is a missed sample: the baseline stays at the last
// good sample, so the next readable poll reports only the I/O since then,
// spread over the whole gap, and no false large-I/O threat follows.
func TestCollectorUnreadableIOStatKeepsBaseline(t *testing.T) {
	fakeDfIncus(t, `exit 1`)
	root := fakeCgroupRoot(t)
	dir := filepath.Join(root, "lxc.payload.c1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ioStat := filepath.Join(dir, "io.stat")
	oldDisk := collectDiskSpace
	t.Cleanup(func() { collectDiskSpace = oldDisk })
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}
	now := fakeIOPollTime(t)

	writeIOStatMB(t, ioStat, 100, 50)
	c := NewCollector("c1", "", "", nil)
	if _, err := c.Collect(t.Context()); err != nil {
		t.Fatalf("baseline Collect: %v", err)
	}

	if err := os.Remove(ioStat); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(10 * time.Second)
	snapshot, err := c.Collect(t.Context())
	if err != nil {
		t.Fatalf("unreadable Collect: %v", err)
	}
	if snapshot.Filesystem.Available {
		t.Error("unreadable poll: Filesystem.Available = true, want false")
	}
	var fsErr bool
	for _, e := range snapshot.Errors {
		if strings.HasPrefix(e, "filesystem: ") {
			fsErr = true
		}
	}
	if !fsErr {
		t.Error("unreadable poll: no filesystem error in the snapshot")
	}

	writeIOStatMB(t, ioStat, 105, 52)
	*now = now.Add(10 * time.Second)
	snapshot, err = c.Collect(t.Context())
	if err != nil {
		t.Fatalf("recovered Collect: %v", err)
	}
	if snapshot.Filesystem.TotalReadMB != 5 {
		t.Errorf("recovered poll: TotalReadMB = %v, want 5 (the I/O since the last good sample)", snapshot.Filesystem.TotalReadMB)
	}
	if snapshot.Filesystem.ReadRateMBPerSec != 0.25 {
		t.Errorf("recovered poll: ReadRateMBPerSec = %v, want 0.25 (5 MB over the 20 s gap)", snapshot.Filesystem.ReadRateMBPerSec)
	}
	if snapshot.Filesystem.TotalWriteMB != 2 {
		t.Errorf("recovered poll: TotalWriteMB = %v, want 2 (the I/O since the last good sample)", snapshot.Filesystem.TotalWriteMB)
	}
	if snapshot.Filesystem.WriteRateMBPerSec != 0.1 {
		t.Errorf("recovered poll: WriteRateMBPerSec = %v, want 0.1 (2 MB over the 20 s gap)", snapshot.Filesystem.WriteRateMBPerSec)
	}
	d := NewDetector(50, 10)
	for _, threat := range d.Analyze(snapshot) {
		if threat.Category == "filesystem" {
			t.Errorf("recovered poll: false filesystem threat %q", threat.Title)
		}
	}
}

// A lasting io.stat failure is reported once, when it starts; later polls
// still show the I/O as missed without a new error line.
func TestCollectorReportsIOFailureOnce(t *testing.T) {
	fakeDfIncus(t, `exit 1`)
	root := fakeCgroupRoot(t)
	if err := os.MkdirAll(filepath.Join(root, "lxc.payload.c1"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldDisk := collectDiskSpace
	t.Cleanup(func() { collectDiskSpace = oldDisk })
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}

	c := NewCollector("c1", "", "", nil)
	fsErrors := func() int {
		t.Helper()
		snapshot, err := c.Collect(t.Context())
		if err != nil {
			t.Fatalf("Collect: %v", err)
		}
		if snapshot.Filesystem.Available {
			t.Error("poll: Filesystem.Available = true, want false")
		}
		n := 0
		for _, e := range snapshot.Errors {
			if strings.HasPrefix(e, "filesystem: ") {
				n++
			}
		}
		return n
	}
	if got := fsErrors(); got != 1 {
		t.Fatalf("first failing poll: %d filesystem errors, want 1", got)
	}
	for poll := 2; poll <= 5; poll++ {
		if got := fsErrors(); got != 0 {
			t.Errorf("poll %d: %d filesystem errors, want 0", poll, got)
		}
	}

	// Recovery clears the state, so a later failure is reported again.
	ioStat := filepath.Join(root, "lxc.payload.c1", "io.stat")
	writeIOStatMB(t, ioStat, 0, 0)
	snapshot, err := c.Collect(t.Context())
	if err != nil {
		t.Fatalf("recovered Collect: %v", err)
	}
	if !snapshot.Filesystem.Available {
		t.Error("recovered poll: Filesystem.Available = false, want true")
	}
	if err := os.Remove(ioStat); err != nil {
		t.Fatal(err)
	}
	if got := fsErrors(); got != 1 {
		t.Errorf("second failure: %d filesystem errors, want 1", got)
	}
	if got := fsErrors(); got != 0 {
		t.Errorf("poll after the second failure: %d filesystem errors, want 0", got)
	}
}

// An unreadable io.stat must not drop the disk-space sample: the /tmp
// warning keeps firing on every poll while the I/O sample is missed.
func TestCollectorDiskSpaceWarningSurvivesIOMiss(t *testing.T) {
	fakeDfIncus(t, `exit 1`)
	root := fakeCgroupRoot(t)
	if err := os.MkdirAll(filepath.Join(root, "lxc.payload.c1"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldDisk := collectDiskSpace
	t.Cleanup(func() { collectDiskSpace = oldDisk })
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 95, 100, 95, nil
	}

	c := NewCollector("c1", "", "", nil)
	d := NewDetector(50, 10)
	for poll := 1; poll <= 5; poll++ {
		snapshot, err := c.Collect(t.Context())
		if err != nil {
			t.Fatalf("Collect %d: %v", poll, err)
		}
		warn := false
		for _, threat := range d.Analyze(snapshot) {
			if threat.Title == "Low disk space on /tmp" {
				warn = true
			}
		}
		if !warn {
			t.Errorf("poll %d: no low-disk-space warning while the I/O sample is missed", poll)
		}
	}
}

// The amount thresholds are per poll interval: I/O that only exceeds one
// interval's threshold because samples were missed gives no threat, while
// I/O really over the limit per interval is still reported.
func TestFilesystemMonitorGapAmountPerInterval(t *testing.T) {
	setup := func(t *testing.T) (string, string, *time.Time) {
		t.Helper()
		root := fakeCgroupRoot(t)
		dir := filepath.Join(root, "lxc.payload.c1")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		oldDisk := collectDiskSpace
		t.Cleanup(func() { collectDiskSpace = oldDisk })
		collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
			return 0, 0, 0, nil
		}
		return dir, filepath.Join(dir, "io.stat"), fakeIOPollTime(t)
	}

	t.Run("9 MB/s over two missed 2 s polls", func(t *testing.T) {
		_, ioStat, now := setup(t)
		writeIOStatMB(t, ioStat, 0, 0)
		fm := NewFilesystemMonitor("")
		fm.Collect(t.Context(), "c1")
		*now = now.Add(2 * time.Second)
		os.Remove(ioStat)
		fm.Collect(t.Context(), "c1")
		*now = now.Add(2 * time.Second)
		fm.Collect(t.Context(), "c1")
		writeIOStatMB(t, ioStat, 54, 54)
		*now = now.Add(2 * time.Second)
		stats := fm.Collect(t.Context(), "c1")
		if stats.TotalReadMB != 54 || stats.TotalWriteMB != 54 {
			t.Fatalf("recovered poll: read %v MB write %v MB, want 54/54", stats.TotalReadMB, stats.TotalWriteMB)
		}
		if th := DetectLargeReads(stats, 50, 10); th != nil {
			t.Errorf("false read threat: %+v", th)
		}
		if th := DetectLargeWrites(stats, 50, 10); th != nil {
			t.Errorf("false write threat: %+v", th)
		}
	})

	t.Run("8 MB/s over one missed 5 s poll", func(t *testing.T) {
		_, ioStat, now := setup(t)
		writeIOStatMB(t, ioStat, 0, 0)
		fm := NewFilesystemMonitor("")
		fm.Collect(t.Context(), "c1")
		*now = now.Add(5 * time.Second)
		os.Remove(ioStat)
		fm.Collect(t.Context(), "c1")
		writeIOStatMB(t, ioStat, 80, 80)
		*now = now.Add(5 * time.Second)
		stats := fm.Collect(t.Context(), "c1")
		if stats.TotalReadMB != 80 || stats.TotalWriteMB != 80 {
			t.Fatalf("recovered poll: read %v MB write %v MB, want 80/80", stats.TotalReadMB, stats.TotalWriteMB)
		}
		if th := DetectLargeReads(stats, 50, 10); th != nil {
			t.Errorf("false read threat: %+v", th)
		}
		if th := DetectLargeWrites(stats, 50, 10); th != nil {
			t.Errorf("false write threat: %+v", th)
		}
	})

	t.Run("over the limit per interval is still reported", func(t *testing.T) {
		_, ioStat, now := setup(t)
		writeIOStatMB(t, ioStat, 0, 0)
		fm := NewFilesystemMonitor("")
		fm.Collect(t.Context(), "c1")
		*now = now.Add(2 * time.Second)
		os.Remove(ioStat)
		fm.Collect(t.Context(), "c1")
		writeIOStatMB(t, ioStat, 120, 120)
		*now = now.Add(2 * time.Second)
		stats := fm.Collect(t.Context(), "c1")
		th := DetectLargeReads(stats, 50, 0)
		if th == nil {
			t.Fatal("120 MB over two intervals: want a read threat")
		}
		if th.Duration != "2 poll intervals" {
			t.Errorf("Duration = %q, want %q", th.Duration, "2 poll intervals")
		}
		thw := DetectLargeWrites(stats, 50, 0)
		if thw == nil {
			t.Fatal("120 MB over two intervals: want a write threat")
		}
		if thw.Duration != "2 poll intervals" {
			t.Errorf("write Duration = %q, want %q", thw.Duration, "2 poll intervals")
		}

		// The scale returns to one after the gap: the next single interval
		// over the threshold is judged against it, not the widened one.
		writeIOStatMB(t, ioStat, 180, 180)
		*now = now.Add(2 * time.Second)
		stats = fm.Collect(t.Context(), "c1")
		th = DetectLargeReads(stats, 50, 0)
		if th == nil {
			t.Fatal("60 MB in one normal interval: want a read threat")
		}
		if th.Duration != "current interval" {
			t.Errorf("Duration = %q, want %q", th.Duration, "current interval")
		}
		thw = DetectLargeWrites(stats, 50, 0)
		if thw == nil {
			t.Fatal("60 MB in one normal interval: want a write threat")
		}
		if thw.Duration != "current interval" {
			t.Errorf("write Duration = %q, want %q", thw.Duration, "current interval")
		}
	})
}

// With no good sample yet, the first readable one only sets the baseline.
func TestFilesystemMonitorUnreadableFirstSampleBaselines(t *testing.T) {
	root := fakeCgroupRoot(t)
	dir := filepath.Join(root, "lxc.payload.c1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	oldDisk := collectDiskSpace
	t.Cleanup(func() { collectDiskSpace = oldDisk })
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}

	fm := NewFilesystemMonitor("")
	if miss := fm.Collect(t.Context(), "c1"); miss.Available || miss.ioErr == nil {
		t.Fatalf("missing io.stat: got %+v, want a missed sample with an error", miss)
	}
	writeIOStatMB(t, filepath.Join(dir, "io.stat"), 100, 50)
	stats := fm.Collect(t.Context(), "c1")
	if !stats.baseline {
		t.Error("first readable sample: baseline = false, want true")
	}
	if stats.TotalReadMB != 0 || stats.TotalWriteMB != 0 {
		t.Errorf("first readable sample: read %v MB write %v MB, want 0/0 (baseline only)", stats.TotalReadMB, stats.TotalWriteMB)
	}
}

// A container restart resets its cgroup counters below the monitor's last
// sample: the delta clamps to 0 and the next increase counts from the reset
// counter.
func TestFilesystemMonitorCounterResetClamps(t *testing.T) {
	root := fakeCgroupRoot(t)
	dir := filepath.Join(root, "lxc.payload.c1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ioStat := filepath.Join(dir, "io.stat")
	oldDisk := collectDiskSpace
	t.Cleanup(func() { collectDiskSpace = oldDisk })
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}
	now := fakeIOPollTime(t)

	writeIOStatMB(t, ioStat, 100, 50)
	fm := NewFilesystemMonitor("")
	fm.Collect(t.Context(), "c1")

	writeIOStatMB(t, ioStat, 3, 1)
	*now = now.Add(10 * time.Second)
	stats := fm.Collect(t.Context(), "c1")
	if stats.TotalReadMB != 0 || stats.TotalWriteMB != 0 {
		t.Errorf("reset poll: read %v MB write %v MB, want 0/0 (clamped)", stats.TotalReadMB, stats.TotalWriteMB)
	}

	writeIOStatMB(t, ioStat, 8, 4)
	*now = now.Add(20 * time.Second)
	stats = fm.Collect(t.Context(), "c1")
	if stats.TotalReadMB != 5 {
		t.Errorf("post-reset poll: TotalReadMB = %v, want 5 (counted from the reset counter)", stats.TotalReadMB)
	}
	if stats.TotalWriteMB != 3 {
		t.Errorf("post-reset poll: TotalWriteMB = %v, want 3 (counted from the reset counter)", stats.TotalWriteMB)
	}
}

func TestReadIOStatsDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "io.stat")
	stat := "252:1 rbytes=1000 wbytes=2000 rios=1 wios=1\n" +
		"259:0 rbytes=10 wbytes=20 rios=1 wios=1\n" +
		"253:9 \n"
	if err := os.WriteFile(path, []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		device string
		want   map[string]IOCounters
	}{
		{"", map[string]IOCounters{"252:1": {Read: 1000, Write: 2000}, "259:0": {Read: 10, Write: 20}}},
		{"252:1", map[string]IOCounters{"252:1": {Read: 1000, Write: 2000}}},
		{"8:0", map[string]IOCounters{}},
	}
	for _, tt := range tests {
		got, err := readIOStats(path, tt.device)
		if err != nil {
			t.Fatalf("readIOStats(%q): %v", tt.device, err)
		}
		if !maps.Equal(got, tt.want) {
			t.Errorf("readIOStats(%q) = %+v, want %+v", tt.device, got, tt.want)
		}
	}
}

// fakeBlockDev is a block device in a fake sysfs.
type fakeBlockDev struct {
	partitionOf string   // the disk of a partition
	slaves      []string // the devices below a dm or md device
	backingFile string   // the backing file of a loop device
	dmUUID      string   // the dm/uuid file of a device-mapper device
	dmName      string   // the dm/name file of a device-mapper device
	mdLevel     string   // the md/level file of an md device
}

// fakeSysDevBlock points sysDevBlock at a fake sysfs with the given devices,
// keyed by "major:minor".
func fakeSysDevBlock(t *testing.T, devs map[string]fakeBlockDev) {
	t.Helper()
	root := t.TempDir()
	byDev := filepath.Join(root, "dev", "block")
	if err := os.MkdirAll(byDev, 0o755); err != nil {
		t.Fatal(err)
	}
	dirOf := func(name string) string {
		dir := filepath.Join(root, "devices")
		if disk := devs[name].partitionOf; disk != "" {
			dir = filepath.Join(dir, strings.ReplaceAll(disk, ":", "-"))
		}
		return filepath.Join(dir, strings.ReplaceAll(name, ":", "-"))
	}
	write := func(path, data string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, dev := range devs {
		dir := dirOf(name)
		write(filepath.Join(dir, "dev"), name)
		if dev.partitionOf != "" {
			write(filepath.Join(dir, "partition"), "1")
		}
		if dev.backingFile != "" {
			write(filepath.Join(dir, "loop", "backing_file"), dev.backingFile)
		}
		if dev.dmUUID != "" {
			write(filepath.Join(dir, "dm", "uuid"), dev.dmUUID)
		}
		if dev.dmName != "" {
			write(filepath.Join(dir, "dm", "name"), dev.dmName)
		}
		if dev.mdLevel != "" {
			write(filepath.Join(dir, "md", "level"), dev.mdLevel)
		}
		if err := os.MkdirAll(filepath.Join(dir, "slaves"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, slave := range dev.slaves {
			if err := os.Symlink(dirOf(slave), filepath.Join(dir, "slaves", strings.ReplaceAll(slave, ":", "-"))); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(dir, filepath.Join(byDev, name)); err != nil {
			t.Fatal(err)
		}
	}
	old := sysDevBlock
	t.Cleanup(func() { sysDevBlock = old })
	sysDevBlock = byDev
}

func TestIODevice(t *testing.T) {
	fakeSysDevBlock(t, map[string]fakeBlockDev{
		"259:0": {},
		"259:1": {partitionOf: "259:0"},
		"259:3": {partitionOf: "259:0"},
		"8:0":   {},
		"8:1":   {partitionOf: "8:0"},
		"252:0": {slaves: []string{"259:3"}},
		"252:1": {slaves: []string{"252:0"}},
		"252:2": {slaves: []string{"252:0"}},
		"252:3": {slaves: []string{"8:1"}},
	})
	dev := unix.Mkdev
	tests := []struct {
		name          string
		workspace, fs uint64
		want          string
	}{
		{"own disk", dev(252, 1), dev(252, 3), "252:1"},
		{"partition: its disk", dev(259, 3), dev(8, 1), "259:0"},
		{"shares rootfs device", dev(252, 1), dev(252, 1), ""},
		{"partitions of one disk", dev(259, 3), dev(259, 1), ""},
		{"partition and its disk", dev(259, 3), dev(259, 0), ""},
		{"dm rootfs on the workspace disk", dev(259, 1), dev(252, 2), ""},
		{"dm volumes on one disk", dev(252, 1), dev(252, 2), ""},
		{"workspace has no block device", dev(0, 70), dev(252, 1), ""},
		{"rootfs has no block device (zfs, btrfs)", dev(252, 1), dev(0, 70), ""},
		{"unknown workspace device", dev(7, 9), dev(252, 1), ""},
		{"unknown rootfs device", dev(252, 1), dev(7, 9), ""},
	}
	for _, tt := range tests {
		if got := ioDevice(tt.workspace, tt.fs); got != tt.want {
			t.Errorf("%s: ioDevice = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestIODeviceStackLimit(t *testing.T) {
	devs := map[string]fakeBlockDev{
		"8:0":   {},
		"252:0": {slaves: []string{"252:1"}},
		"252:1": {slaves: []string{"252:0"}},
	}
	// A stack of maxDeviceDepth+2 dm devices over 8:0, from 253:0 down.
	for i := range maxDeviceDepth + 2 {
		below := fmt.Sprintf("253:%d", i+1)
		if i == maxDeviceDepth+1 {
			below = "8:0"
		}
		devs[fmt.Sprintf("253:%d", i)] = fakeBlockDev{slaves: []string{below}}
	}
	devs["259:0"] = fakeBlockDev{}
	fakeSysDevBlock(t, devs)
	if got := ioDevice(unix.Mkdev(259, 0), unix.Mkdev(253, 2)); got != "259:0" {
		t.Errorf("stack within the limit: ioDevice = %q, want 259:0", got)
	}
	// One level past the limit, so the limit itself is pinned from both sides.
	if got := ioDevice(unix.Mkdev(259, 0), unix.Mkdev(253, 1)); got != "" {
		t.Errorf("stack one level past the limit: ioDevice = %q, want whole container", got)
	}
	// Fatal before the cycle, which would recurse without the limit.
	if got := ioDevice(unix.Mkdev(259, 0), unix.Mkdev(253, 0)); got != "" {
		t.Fatalf("stack deeper than the limit: ioDevice = %q, want whole container", got)
	}
	if got := ioDevice(unix.Mkdev(259, 0), unix.Mkdev(252, 0)); got != "" {
		t.Errorf("slaves cycle: ioDevice = %q, want whole container", got)
	}
}

func TestIODeviceLoop(t *testing.T) {
	image := filepath.Join(t.TempDir(), "pool.img")
	if err := os.WriteFile(image, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(image, &st); err != nil {
		t.Fatal(err)
	}
	// Fake devices around the real device holding image, so none collides.
	major := unix.Major(st.Dev)
	imageDisk, otherDisk := st.Dev, unix.Mkdev(major+1, 0)
	loop, goneLoop := unix.Mkdev(major+2, 0), unix.Mkdev(major+2, 1)
	fakeSysDevBlock(t, map[string]fakeBlockDev{
		deviceName(imageDisk): {},
		deviceName(otherDisk): {},
		deviceName(loop):      {backingFile: image},
		deviceName(goneLoop):  {backingFile: filepath.Join(t.TempDir(), "missing.img")},
	})
	tests := []struct {
		name          string
		workspace, fs uint64
		want          string
	}{
		{"loop rootfs on the workspace disk", imageDisk, loop, ""},
		{"loop rootfs on another disk", otherDisk, loop, deviceName(otherDisk)},
		{"loop backing file gone", otherDisk, goneLoop, ""},
	}
	for _, tt := range tests {
		if got := ioDevice(tt.workspace, tt.fs); got != tt.want {
			t.Errorf("%s: ioDevice = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestCollectContainerRootDevice(t *testing.T) {
	fakeDfIncus(t, `case "$*" in *"exec c1 -- stat -c %d /"*) echo 64513 ;; *) exit 1 ;; esac`)

	got, err := collectContainerRootDevice(t.Context(), "c1")
	if err != nil {
		t.Fatalf("collectContainerRootDevice: %v", err)
	}
	if got != unix.Mkdev(252, 1) {
		t.Errorf("collectContainerRootDevice = %d, want %d", got, unix.Mkdev(252, 1))
	}
}

func TestWorkspaceIODeviceFallsBackToContainer(t *testing.T) {
	old := containerRootDevice
	t.Cleanup(func() { containerRootDevice = old })
	containerRootDevice = func(context.Context, string) (uint64, error) {
		return 0, errors.New("exec failed")
	}

	for _, path := range []string{"", filepath.Join(t.TempDir(), "missing"), t.TempDir()} {
		if got := workspaceIODevice(t.Context(), "c1", path); got != "" {
			t.Errorf("workspaceIODevice(%q) = %q, want whole container", path, got)
		}
	}
}

func TestFilesystemMonitorCountsWorkspaceDevice(t *testing.T) {
	oldStats, oldDisk, oldRoot := filesystemIOStats, collectDiskSpace, containerRootDevice
	t.Cleanup(func() { filesystemIOStats, collectDiskSpace, containerRootDevice = oldStats, oldDisk, oldRoot })
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}
	// The package dir, not t.TempDir(): /tmp is often tmpfs or zfs.
	workspace, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(workspace, &st); err != nil {
		t.Fatal(err)
	}
	if unix.Major(st.Dev) == 0 {
		t.Skip("package dir has no block device")
	}
	want := deviceName(st.Dev)
	rootDev := unix.Mkdev(unix.Major(st.Dev)+1, 0)
	fakeSysDevBlock(t, map[string]fakeBlockDev{want: {}, deviceName(rootDev): {}})
	containerRootDevice = func(context.Context, string) (uint64, error) {
		return rootDev, nil
	}
	var devices []string
	written := 0.0
	filesystemIOStats = func(_ context.Context, _ string, device string) (map[string]IOCounters, error) {
		devices = append(devices, device)
		written += 100 * 1024 * 1024
		return ioStatsSample(0, written), nil
	}

	fm := NewFilesystemMonitor(workspace)
	fm.Collect(t.Context(), "c1")
	stats := fm.Collect(t.Context(), "c1")
	if len(devices) != 2 || devices[0] != want || devices[1] != want {
		t.Errorf("io.stat devices read = %q, want %q twice", devices, want)
	}
	if stats.WorkspaceDevice != want || stats.TotalWriteMB != 100 {
		t.Errorf("stats = %+v, want device %q and 100 MB written", stats, want)
	}
}

// countStackedOnce charges one stack of loop, dm or md lines once and adds
// unrelated devices together. The two stack cases use io.stat samples taken
// from containers on loop- and dm-backed storage pools.
func TestCountStackedOnce(t *testing.T) {
	f := newLoopFixture(t)
	low1, low2, other := f.dev(1), f.dev(2), f.dev(3)
	dm1, dm2 := f.dev(4), f.dev(5)
	top, middle, lowest := f.dev(6), f.dev(7), f.dev(8)
	goneLoop := f.dev(9)
	cycA, cycB := f.dev(10), f.dev(11)
	crypt := f.dev(12)
	missing := f.dev(20)

	loopOverDisk := map[string]fakeBlockDev{
		deviceName(f.pool): {},
		deviceName(f.loop): {backingFile: f.image},
	}
	loopOverDM := map[string]fakeBlockDev{
		deviceName(f.pool): {slaves: []string{deviceName(low1), deviceName(low2)}, dmUUID: "LVM-pool"},
		deviceName(f.loop): {backingFile: f.image},
		deviceName(low1):   {},
		deviceName(low2):   {},
	}
	threeDeep := map[string]fakeBlockDev{
		deviceName(top):    {slaves: []string{deviceName(middle)}},
		deviceName(middle): {slaves: []string{deviceName(lowest)}},
		deviceName(lowest): {},
	}

	tests := []struct {
		name        string
		devs        map[string]fakeBlockDev
		lines       map[string]IOCounters
		read, write float64
	}{
		{
			name: "loop over one disk",
			devs: loopOverDisk,
			lines: map[string]IOCounters{
				deviceName(f.loop): {Read: 505184256, Write: 9961472},
				deviceName(f.pool): {Read: 583843840, Write: 9961472},
			},
			read: 583843840, write: 9961472,
		},
		{
			name: "loop over a dm spanning two disks",
			devs: loopOverDM,
			lines: map[string]IOCounters{
				deviceName(f.loop): {Read: 521052160, Write: 13824000},
				deviceName(f.pool): {Read: 521068544, Write: 13824000},
				deviceName(low1):   {Read: 521052160, Write: 13824000},
				deviceName(low2):   {Read: 16384},
			},
			read: 521068544, write: 13824000,
		},
		{
			name: "layers differ within one sample",
			devs: loopOverDM,
			lines: map[string]IOCounters{
				deviceName(f.loop): {Write: 15306752},
				deviceName(f.pool): {Write: 15306752},
				deviceName(low1):   {Write: 17403904},
			},
			write: 17403904,
		},
		{
			name: "one disk",
			devs: map[string]fakeBlockDev{deviceName(other): {}},
			lines: map[string]IOCounters{
				deviceName(other): {Read: 100, Write: 200},
			},
			read: 100, write: 200,
		},
		{
			name: "two independent disks",
			devs: map[string]fakeBlockDev{deviceName(f.pool): {}, deviceName(other): {}},
			lines: map[string]IOCounters{
				deviceName(f.pool): {Read: 100},
				deviceName(other):  {Read: 50},
			},
			read: 150,
		},
		{
			name: "a stack plus an independent disk",
			devs: map[string]fakeBlockDev{
				deviceName(f.pool): {},
				deviceName(f.loop): {backingFile: f.image},
				deviceName(other):  {},
			},
			lines: map[string]IOCounters{
				deviceName(f.loop): {Read: 10},
				deviceName(f.pool): {Read: 20},
				deviceName(other):  {Read: 5},
			},
			read: 25,
		},
		{
			name: "two dm volumes on one disk",
			devs: map[string]fakeBlockDev{
				deviceName(dm1):   {slaves: []string{deviceName(other)}},
				deviceName(dm2):   {slaves: []string{deviceName(other)}},
				deviceName(other): {},
			},
			lines: map[string]IOCounters{
				deviceName(dm1):   {Read: 100},
				deviceName(dm2):   {Read: 50},
				deviceName(other): {Read: 120},
			},
			read: 150,
		},
		{
			// The LVM-thin shape: the pool reaches the disk twice, through its
			// data and its metadata volume.
			name: "one stack reaching one disk by two paths",
			devs: map[string]fakeBlockDev{
				deviceName(top):    {slaves: []string{deviceName(middle)}, dmUUID: "LVM-thin"},
				deviceName(middle): {slaves: []string{deviceName(lowest), deviceName(dm1)}, dmUUID: "LVM-pool-tpool"},
				deviceName(lowest): {slaves: []string{deviceName(other)}, dmUUID: "LVM-pool-tdata"},
				deviceName(dm1):    {slaves: []string{deviceName(other)}, dmUUID: "LVM-pool-tmeta"},
				deviceName(other):  {},
			},
			lines: map[string]IOCounters{
				deviceName(top):    {Read: 1000, Write: 400},
				deviceName(middle): {Read: 1000, Write: 400},
				deviceName(lowest): {Read: 1000, Write: 400},
				deviceName(dm1):    {Read: 50, Write: 20},
				deviceName(other):  {Read: 1050, Write: 420},
			},
			read: 1050, write: 420,
		},
		{
			name: "idle sample",
			devs: threeDeep,
			lines: map[string]IOCounters{
				deviceName(top):    {},
				deviceName(middle): {},
				deviceName(lowest): {},
			},
		},
		{
			// dm-crypt re-issues a write in its own kernel worker, off the
			// writing process, so the container's cgroup charges it on the
			// crypt device and not again on the disk below: two amounts.
			name: "dm-crypt splits its writes",
			devs: map[string]fakeBlockDev{
				deviceName(crypt): {slaves: []string{deviceName(other)}, dmUUID: "CRYPT-LUKS2-1f4c8-root"},
				deviceName(other): {},
			},
			lines: map[string]IOCounters{
				deviceName(crypt): {Read: 50, Write: 45},
				deviceName(other): {Read: 50, Write: 45},
			},
			read: 50, write: 90,
		},
		{
			// A layer can hold I/O that stops there: neither the top sum nor the
			// lowest one covers the middle line, so the stack never counts less
			// than its heaviest line.
			name: "middle layer holds the most I/O",
			devs: threeDeep,
			lines: map[string]IOCounters{
				deviceName(top):    {Write: 10},
				deviceName(middle): {Write: 110},
				deviceName(lowest): {Write: 4},
			},
			write: 110,
		},
		{
			name: "zero write line does not hide a middle device",
			devs: threeDeep,
			lines: map[string]IOCounters{
				deviceName(top):    {Read: 5, Write: 100},
				deviceName(middle): {Read: 5, Write: 300},
				deviceName(lowest): {Read: 5},
			},
			read: 5, write: 300,
		},
		{
			// A line whose counter is zero takes no part in that counter, so it
			// cannot fold two volumes into one stack: their writes are two
			// amounts even though the disk under both shows none.
			name: "zero line does not join two volumes",
			devs: map[string]fakeBlockDev{
				deviceName(top):    {slaves: []string{deviceName(middle)}},
				deviceName(middle): {slaves: []string{deviceName(lowest), deviceName(dm1)}},
				deviceName(lowest): {slaves: []string{deviceName(other)}},
				deviceName(dm1):    {slaves: []string{deviceName(other)}},
				deviceName(other):  {},
			},
			lines: map[string]IOCounters{
				deviceName(top):    {Read: 5},
				deviceName(middle): {Read: 5},
				deviceName(lowest): {Read: 5, Write: 50},
				deviceName(dm1):    {Read: 5, Write: 60},
				deviceName(other):  {Read: 5},
			},
			read: 5, write: 110,
		},
		{
			name: "two dm volumes, the disk line absent",
			devs: map[string]fakeBlockDev{
				deviceName(dm1):   {slaves: []string{deviceName(other)}},
				deviceName(dm2):   {slaves: []string{deviceName(other)}},
				deviceName(other): {},
			},
			lines: map[string]IOCounters{
				deviceName(dm1): {Read: 100},
				deviceName(dm2): {Read: 50},
			},
			read: 150,
		},
		{
			name: "middle line absent",
			devs: threeDeep,
			lines: map[string]IOCounters{
				deviceName(top):    {Read: 100},
				deviceName(lowest): {Read: 120},
			},
			read: 120,
		},
		{
			name: "only the top line",
			devs: threeDeep,
			lines: map[string]IOCounters{
				deviceName(top): {Read: 100},
			},
			read: 100,
		},
		{
			name: "lower line smaller than the top",
			devs: loopOverDisk,
			lines: map[string]IOCounters{
				deviceName(f.loop): {Read: 500},
				deviceName(f.pool): {Read: 100},
			},
			read: 500,
		},
		{
			name: "read and write maxima on different layers",
			devs: loopOverDisk,
			lines: map[string]IOCounters{
				deviceName(f.loop): {Read: 500, Write: 10},
				deviceName(f.pool): {Read: 100, Write: 400},
			},
			read: 500, write: 400,
		},
		{
			name: "zero lowest line does not hide a middle device",
			devs: threeDeep,
			lines: map[string]IOCounters{
				deviceName(top):    {Read: 100},
				deviceName(middle): {Read: 300},
				deviceName(lowest): {},
			},
			read: 300,
		},
		{
			name: "device missing from sysfs",
			devs: map[string]fakeBlockDev{deviceName(f.pool): {}},
			lines: map[string]IOCounters{
				deviceName(f.pool):  {Read: 100, Write: 70},
				deviceName(missing): {Read: 50, Write: 30},
			},
			read: 150, write: 100,
		},
		{
			name: "backing file gone",
			devs: map[string]fakeBlockDev{
				deviceName(f.pool):   {},
				deviceName(goneLoop): {backingFile: filepath.Join(t.TempDir(), "missing.img")},
			},
			lines: map[string]IOCounters{
				deviceName(goneLoop): {Read: 100, Write: 60},
				deviceName(f.pool):   {Read: 200, Write: 40},
			},
			read: 300, write: 100,
		},
		{
			name: "slaves cycle",
			devs: map[string]fakeBlockDev{
				deviceName(cycA): {slaves: []string{deviceName(cycB)}},
				deviceName(cycB): {slaves: []string{deviceName(cycA)}},
			},
			lines: map[string]IOCounters{
				deviceName(cycA): {Read: 100, Write: 20},
				deviceName(cycB): {Read: 200, Write: 30},
			},
			read: 300, write: 50,
		},
		{
			name: "unparseable line",
			devs: map[string]fakeBlockDev{deviceName(f.pool): {}},
			lines: map[string]IOCounters{
				deviceName(f.pool): {Read: 100, Write: 15},
				"not-a-device":     {Read: 50, Write: 25},
			},
			read: 150, write: 40,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeSysDevBlock(t, tt.devs)
			got := countStackedOnce(tt.lines)
			if got.Read != tt.read || got.Write != tt.write {
				t.Errorf("countStackedOnce = read %v write %v, want read %v write %v",
					got.Read, got.Write, tt.read, tt.write)
			}
		})
	}
}

// md raid4/5/6 write from the array's own thread, so the container is charged
// on the array only; the other levels pass the write on, charged on each disk.
func TestCountStackedOnceMDLevels(t *testing.T) {
	f := newLoopFixture(t)
	array, low1, low2 := f.dev(1), f.dev(2), f.dev(3)
	for level, want := range map[string]IOCounters{
		"raid0":  {Read: 120, Write: 120},
		"raid1":  {Read: 120, Write: 120},
		"raid10": {Read: 120, Write: 120},
		"raid4":  {Read: 120, Write: 220},
		"raid5":  {Read: 120, Write: 220},
		"raid6":  {Read: 120, Write: 220},
	} {
		t.Run(level, func(t *testing.T) {
			fakeSysDevBlock(t, map[string]fakeBlockDev{
				deviceName(array): {slaves: []string{deviceName(low1), deviceName(low2)}, mdLevel: level},
				deviceName(low1):  {},
				deviceName(low2):  {},
			})
			got := countStackedOnce(map[string]IOCounters{
				deviceName(array): {Read: 100, Write: 100},
				deviceName(low1):  {Read: 60, Write: 60},
				deviceName(low2):  {Read: 60, Write: 60},
			})
			if got != want {
				t.Errorf("countStackedOnce = %+v, want %+v", got, want)
			}
		})
	}
}

// LVM raid shows no level in sysfs, only its image volumes: three or more count
// as raid4/5/6, whose writes are charged on the volume only, while a two-way
// mirror passes its writes on, whatever its number of metadata volumes.
func TestCountStackedOnceLVMRaid(t *testing.T) {
	f := newLoopFixture(t)
	volume := f.dev(1)
	for _, tt := range []struct {
		name   string
		images int
		want   IOCounters
	}{
		{"two-way mirror", 2, IOCounters{Read: 100, Write: 100}},
		{"raid5", 3, IOCounters{Read: 100, Write: 145}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			devs := map[string]fakeBlockDev{}
			var slaves []string
			for i := range tt.images {
				disk, image, meta := f.dev(10+i), f.dev(20+i), f.dev(30+i)
				devs[deviceName(disk)] = fakeBlockDev{}
				devs[deviceName(image)] = fakeBlockDev{
					slaves: []string{deviceName(disk)}, dmUUID: "LVM-image", dmName: fmt.Sprintf("vg-root_rimage_%d", i),
				}
				devs[deviceName(meta)] = fakeBlockDev{
					slaves: []string{deviceName(disk)}, dmUUID: "LVM-meta", dmName: fmt.Sprintf("vg-root_rmeta_%d", i),
				}
				slaves = append(slaves, deviceName(image), deviceName(meta))
			}
			devs[deviceName(volume)] = fakeBlockDev{slaves: slaves, dmUUID: "LVM-root", dmName: "vg-root"}
			fakeSysDevBlock(t, devs)
			got := countStackedOnce(map[string]IOCounters{
				deviceName(volume):    {Read: 100, Write: 100},
				deviceName(f.dev(10)): {Read: 45, Write: 45},
			})
			if got != tt.want {
				t.Errorf("countStackedOnce = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Incus keeps the loop backing files of a ZFS pool out of a non-root coi's
// reach, so the stack is found through the backing file's directory instead.
func TestCountStackedOnceUnreadableBackingFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory")
	}
	f := newLoopFixture(t)
	dir := filepath.Dir(f.image)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	})
	fakeSysDevBlock(t, map[string]fakeBlockDev{
		deviceName(f.pool): {},
		deviceName(f.loop): {backingFile: f.image},
	})
	got := countStackedOnce(map[string]IOCounters{
		deviceName(f.loop): {Read: 100},
		deviceName(f.pool): {Read: 250},
	})
	if got.Read != 250 {
		t.Errorf("countStackedOnce = %+v, want read 250 (the stack counted once)", got)
	}
}

// An unreadable loop backing file leaves the workspace device unknown, so the
// monitor keeps counting the whole container rather than a wrong device.
func TestIODeviceLoopUnreadableBacking(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory")
	}
	f := newLoopFixture(t)
	dir := filepath.Dir(f.image)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	})
	other := f.dev(1)
	fakeSysDevBlock(t, map[string]fakeBlockDev{
		deviceName(f.pool): {},
		deviceName(f.loop): {backingFile: f.image},
		deviceName(other):  {},
	})
	if got := ioDevice(other, f.loop); got != "" {
		t.Errorf("ioDevice = %q, want the whole container", got)
	}
}

// A rootfs read through a loop stack is charged on every layer of it: the
// monitor reports it once, so a benign read stays under the threshold, while
// two independent disks still add up and trip it.
func TestFilesystemMonitorCountsStackOnce(t *testing.T) {
	root := fakeCgroupRoot(t)
	dir := filepath.Join(root, "lxc.payload.c1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ioStat := filepath.Join(dir, "io.stat")
	oldDisk := collectDiskSpace
	t.Cleanup(func() { collectDiskSpace = oldDisk })
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}
	now := fakeIOPollTime(t)

	f := newLoopFixture(t)
	low1, low2, other := f.dev(1), f.dev(2), f.dev(3)
	fakeSysDevBlock(t, map[string]fakeBlockDev{
		deviceName(f.pool): {slaves: []string{deviceName(low1), deviceName(low2)}},
		deviceName(f.loop): {backingFile: f.image},
		deviceName(low1):   {},
		deviceName(low2):   {},
		deviceName(other):  {},
	})

	const mb = 1024 * 1024
	writeIOStat(t, ioStat, map[string]IOCounters{})
	fm := NewFilesystemMonitor("")
	if stats := fm.Collect(t.Context(), "c1"); stats.TotalReadMB != 0 {
		t.Errorf("baseline poll: TotalReadMB = %v, want 0", stats.TotalReadMB)
	}

	*now = now.Add(10 * time.Second)
	writeIOStat(t, ioStat, map[string]IOCounters{
		deviceName(f.loop): {Read: 30 * mb},
		deviceName(f.pool): {Read: 30 * mb},
		deviceName(low1):   {Read: 30 * mb},
		deviceName(low2):   {},
	})
	stats := fm.Collect(t.Context(), "c1")
	if stats.TotalReadMB != 30 {
		t.Errorf("loop stack poll: TotalReadMB = %v, want 30 (the stack counted once)", stats.TotalReadMB)
	}
	if threat := DetectLargeReads(stats, 50, -1); threat != nil {
		t.Errorf("loop stack poll: threat %+v, want none (30 MB stays under 50 MB)", threat)
	}

	*now = now.Add(10 * time.Second)
	writeIOStat(t, ioStat, map[string]IOCounters{
		deviceName(f.loop): {Read: 30 * mb},
		deviceName(f.pool): {Read: 30 * mb},
		deviceName(low1):   {Read: 60 * mb},
		deviceName(other):  {Read: 30 * mb},
	})
	stats = fm.Collect(t.Context(), "c1")
	if stats.TotalReadMB != 60 {
		t.Errorf("two disks poll: TotalReadMB = %v, want 60 (independent disks add up)", stats.TotalReadMB)
	}
	if threat := DetectLargeReads(stats, 50, -1); threat == nil {
		t.Error("two disks poll: no threat, want one (60 MB over the 50 MB threshold)")
	}
}

// A rootfs on dm-crypt and another partition of the same disk: dm-crypt
// re-issues a write in its own kernel worker, so the container's cgroup charges
// it on the crypt device and not again on the disk below. The two lines are two
// amounts, and folding them would hide half of the write from the detector.
func TestFilesystemMonitorCountsSplitWrites(t *testing.T) {
	root := fakeCgroupRoot(t)
	dir := filepath.Join(root, "lxc.payload.c1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ioStat := filepath.Join(dir, "io.stat")
	oldDisk := collectDiskSpace
	t.Cleanup(func() { collectDiskSpace = oldDisk })
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}
	now := fakeIOPollTime(t)

	f := newLoopFixture(t)
	disk, crypt := f.dev(1), f.dev(2)
	fakeSysDevBlock(t, map[string]fakeBlockDev{
		deviceName(crypt): {slaves: []string{deviceName(disk)}, dmUUID: "CRYPT-LUKS2-1f4c8-root"},
		deviceName(disk):  {},
	})

	const mb = 1024 * 1024
	writeIOStat(t, ioStat, map[string]IOCounters{})
	fm := NewFilesystemMonitor("")
	if stats := fm.Collect(t.Context(), "c1"); stats.TotalWriteMB != 0 {
		t.Errorf("baseline poll: TotalWriteMB = %v, want 0", stats.TotalWriteMB)
	}

	*now = now.Add(10 * time.Second)
	writeIOStat(t, ioStat, map[string]IOCounters{
		deviceName(crypt): {Write: 45 * mb},
		deviceName(disk):  {Write: 45 * mb},
	})
	stats := fm.Collect(t.Context(), "c1")
	if stats.TotalWriteMB != 90 {
		t.Errorf("dm-crypt poll: TotalWriteMB = %v, want 90 (the crypt write is not charged below)",
			stats.TotalWriteMB)
	}
	if threat := DetectLargeWrites(stats, 50, -1); threat == nil {
		t.Error("dm-crypt poll: no threat, want one (90 MB over the 50 MB threshold)")
	}
}

// Device lines appear and disappear between polls, and a container restart
// resets one counter: the delta is per device, so the combined total follows
// the new I/O of the interval and never the cumulative counters.
func TestFilesystemMonitorDeviceLinesChange(t *testing.T) {
	root := fakeCgroupRoot(t)
	dir := filepath.Join(root, "lxc.payload.c1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ioStat := filepath.Join(dir, "io.stat")
	oldDisk := collectDiskSpace
	t.Cleanup(func() { collectDiskSpace = oldDisk })
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}
	now := fakeIOPollTime(t)

	f := newLoopFixture(t)
	other := f.dev(1)
	fakeSysDevBlock(t, map[string]fakeBlockDev{
		deviceName(f.pool): {},
		deviceName(f.loop): {backingFile: f.image},
		deviceName(other):  {},
	})

	const mb = 1024 * 1024
	tests := []struct {
		name  string
		lines map[string]IOCounters
		read  float64
	}{
		{
			name:  "baseline",
			lines: map[string]IOCounters{deviceName(f.loop): {Read: 1000 * mb}, deviceName(f.pool): {Read: 100 * mb}},
		},
		{
			name:  "only the lower disk reads",
			lines: map[string]IOCounters{deviceName(f.loop): {Read: 1000 * mb}, deviceName(f.pool): {Read: 130 * mb}},
			read:  30,
		},
		{
			name: "a new line counts its whole value",
			lines: map[string]IOCounters{
				deviceName(f.loop): {Read: 1000 * mb},
				deviceName(f.pool): {Read: 130 * mb},
				deviceName(other):  {Read: 20 * mb},
			},
			read: 20,
		},
		{
			name:  "a gone line contributes nothing",
			lines: map[string]IOCounters{deviceName(f.loop): {Read: 1000 * mb}, deviceName(f.pool): {Read: 130 * mb}},
		},
		{
			name: "a returning line counts from zero",
			lines: map[string]IOCounters{
				deviceName(f.loop): {Read: 1000 * mb},
				deviceName(f.pool): {Read: 130 * mb},
				deviceName(other):  {Read: 45 * mb},
			},
			read: 45,
		},
		{
			name: "one device resets while another grows",
			lines: map[string]IOCounters{
				deviceName(f.loop): {Read: 5 * mb},
				deviceName(f.pool): {Read: 160 * mb},
				deviceName(other):  {Read: 45 * mb},
			},
			read: 30,
		},
	}
	fm := NewFilesystemMonitor("")
	for i, tt := range tests {
		if i > 0 {
			*now = now.Add(10 * time.Second)
		}
		writeIOStat(t, ioStat, tt.lines)
		if got := fm.Collect(t.Context(), "c1").TotalReadMB; got != tt.read {
			t.Errorf("%s: TotalReadMB = %v, want %v", tt.name, got, tt.read)
		}
	}
}
