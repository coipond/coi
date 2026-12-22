package monitor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	filesystemIOStats = func(context.Context, string, string) (ioStats, error) {
		return ioStats{read: 1024}, nil
	}
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}

	fm := NewFilesystemMonitor("")
	first, err := fm.Collect(t.Context(), "c1")
	if err != nil {
		t.Fatalf("first Collect: %v", err)
	}
	if !first.baseline {
		t.Error("first Collect: baseline = false, want true")
	}
	second, err := fm.Collect(t.Context(), "c1")
	if err != nil {
		t.Fatalf("second Collect: %v", err)
	}
	if second.baseline {
		t.Error("second Collect: baseline = true, want false")
	}
}

func TestCollectorReportsDiskSpaceFailureOnce(t *testing.T) {
	fakeDfIncus(t, `exit 1`)
	oldStats, oldDisk := filesystemIOStats, collectDiskSpace
	t.Cleanup(func() { filesystemIOStats, collectDiskSpace = oldStats, oldDisk })
	filesystemIOStats = func(context.Context, string, string) (ioStats, error) {
		return ioStats{}, nil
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
	filesystemIOStats = func(context.Context, string, string) (ioStats, error) {
		read := counters[call] * 1024 * 1024
		call++
		return ioStats{read: read}, nil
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
	filesystemIOStats = func(context.Context, string, string) (ioStats, error) {
		read := counters[call] * 1024 * 1024
		call++
		return ioStats{read: read}, nil
	}
	slow := map[int]bool{1: true, 3: true} // the disk-space exec of polls 1 and 3
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		if slow[call] {
			now = now.Add(1600 * time.Millisecond)
		}
		return 0, 0, 0, nil
	}

	fm := NewFilesystemMonitor("")
	if _, err := fm.Collect(t.Context(), "c1"); err != nil {
		t.Fatalf("baseline Collect: %v", err)
	}
	for i, at := range []time.Duration{2 * time.Second, 4 * time.Second, 6 * time.Second} {
		now = t0.Add(at) // the poll interval, measured io.stat to io.stat
		stats, err := fm.Collect(t.Context(), "c1")
		if err != nil {
			t.Fatalf("Collect %d: %v", i+1, err)
		}
		if stats.TotalReadMB != 12.5 || stats.ReadRateMBPerSec != 6.25 {
			t.Errorf("poll %d: read %.2f MB at %.2f MB/s, want 12.5 MB at 6.25 MB/s (the io.stat-to-io.stat interval)",
				i+1, stats.TotalReadMB, stats.ReadRateMBPerSec)
		}
	}
}

// writeIOStatReadMB writes an io.stat whose single device has read mb
// megabytes cumulatively.
func writeIOStatReadMB(t *testing.T, path string, mb float64) {
	t.Helper()
	data := fmt.Sprintf("259:0 rbytes=%.0f wbytes=0 rios=1 wios=1\n", mb*1024*1024)
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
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
	oldDisk, oldNow := collectDiskSpace, collectNow
	t.Cleanup(func() { collectDiskSpace, collectNow = oldDisk, oldNow })
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := t0
	collectNow = func() time.Time { return now }

	writeIOStatReadMB(t, ioStat, 100)
	c := NewCollector("c1", "", "", nil)
	if _, err := c.Collect(t.Context()); err != nil {
		t.Fatalf("baseline Collect: %v", err)
	}

	if err := os.Remove(ioStat); err != nil {
		t.Fatal(err)
	}
	now = t0.Add(10 * time.Second)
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

	writeIOStatReadMB(t, ioStat, 105)
	now = t0.Add(20 * time.Second)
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
	d := NewDetector(50, 10)
	for _, threat := range d.Analyze(snapshot) {
		if threat.Category == "filesystem" {
			t.Errorf("recovered poll: false filesystem threat %q", threat.Title)
		}
	}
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
	if _, err := fm.Collect(t.Context(), "c1"); err == nil {
		t.Fatal("missing io.stat: want the poll to fail, got no error")
	}
	writeIOStatReadMB(t, filepath.Join(dir, "io.stat"), 100)
	stats, err := fm.Collect(t.Context(), "c1")
	if err != nil {
		t.Fatalf("first readable Collect: %v", err)
	}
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
	oldDisk, oldNow := collectDiskSpace, collectNow
	t.Cleanup(func() { collectDiskSpace, collectNow = oldDisk, oldNow })
	collectDiskSpace = func(context.Context, string) (float64, float64, float64, error) {
		return 0, 0, 0, nil
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := t0
	collectNow = func() time.Time { return now }

	writeIOStatReadMB(t, ioStat, 100)
	fm := NewFilesystemMonitor("")
	if _, err := fm.Collect(t.Context(), "c1"); err != nil {
		t.Fatalf("baseline Collect: %v", err)
	}

	writeIOStatReadMB(t, ioStat, 3)
	now = t0.Add(10 * time.Second)
	stats, err := fm.Collect(t.Context(), "c1")
	if err != nil {
		t.Fatalf("reset Collect: %v", err)
	}
	if stats.TotalReadMB != 0 {
		t.Errorf("reset poll: TotalReadMB = %v, want 0 (clamped)", stats.TotalReadMB)
	}

	writeIOStatReadMB(t, ioStat, 8)
	now = t0.Add(20 * time.Second)
	stats, err = fm.Collect(t.Context(), "c1")
	if err != nil {
		t.Fatalf("post-reset Collect: %v", err)
	}
	if stats.TotalReadMB != 5 {
		t.Errorf("post-reset poll: TotalReadMB = %v, want 5 (counted from the reset counter)", stats.TotalReadMB)
	}
}

func TestReadIOStatsDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "io.stat")
	stat := "252:1 rbytes=1000 wbytes=2000 rios=1 wios=1\n" +
		"259:0 rbytes=10 wbytes=20 rios=1 wios=1\n"
	if err := os.WriteFile(path, []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		device      string
		read, write float64
	}{
		{"", 1010, 2020},
		{"252:1", 1000, 2000},
		{"8:0", 0, 0},
	}
	for _, tt := range tests {
		got, err := readIOStats(path, tt.device)
		if err != nil {
			t.Fatalf("readIOStats(%q): %v", tt.device, err)
		}
		if got.read != tt.read || got.write != tt.write {
			t.Errorf("readIOStats(%q) = %+v, want read=%v write=%v", tt.device, got, tt.read, tt.write)
		}
	}
}

// fakeBlockDev is a block device in a fake sysfs.
type fakeBlockDev struct {
	partitionOf string   // the disk of a partition
	slaves      []string // the devices below a dm or md device
	backingFile string   // the backing file of a loop device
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
	filesystemIOStats = func(_ context.Context, _ string, device string) (ioStats, error) {
		devices = append(devices, device)
		written += 100 * 1024 * 1024
		return ioStats{write: written}, nil
	}

	fm := NewFilesystemMonitor(workspace)
	if _, err := fm.Collect(t.Context(), "c1"); err != nil {
		t.Fatal(err)
	}
	stats, err := fm.Collect(t.Context(), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 2 || devices[0] != want || devices[1] != want {
		t.Errorf("io.stat devices read = %q, want %q twice", devices, want)
	}
	if stats.WorkspaceDevice != want || stats.TotalWriteMB != 100 {
		t.Errorf("stats = %+v, want device %q and 100 MB written", stats, want)
	}
}
