package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/tool"
)

// ownerFor finds the owner entry the sweep would pass for a container, from
// the saved sessions under home.
func ownerFor(home, name string) containerOwner {
	return newestSessionForContainer(filepath.Join(home, ".coi"), allSessionsTools(tool.GetDefault()), name)
}

const addressErr = `Error: Failed to start device "eth0": No available IP could not be found`

// stubAddressRetry makes the retry loop not sleep: it records each wait and
// returns ctx's error, so a cancelled ctx stops the loop.
func stubAddressRetry(t *testing.T) *[]time.Duration {
	t.Helper()
	waits := &[]time.Duration{}
	prevWait, prevDelays := addressRetryWait, addressRetryDelays
	t.Cleanup(func() { addressRetryWait, addressRetryDelays = prevWait, prevDelays })
	addressRetryWait = func(ctx context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		return ctx.Err()
	}
	return waits
}

func TestStartWithAddressRetry_SucceedsAfterRetry(t *testing.T) {
	useTempLaunchLocks(t)
	stubPrefixInstances(t, nil, nil)
	waits := stubAddressRetry(t)
	starts := 0
	err := StartWithAddressRetry(context.Background(), "c1", func(string) error {
		starts++
		if starts == 1 {
			return errors.New(addressErr)
		}
		return nil
	}, nil)
	if err != nil {
		t.Fatalf("the retried start must succeed: %v", err)
	}
	if starts != 2 {
		t.Errorf("start calls = %d, want 2", starts)
	}
	if len(*waits) != 1 {
		t.Errorf("waits = %d, want 1", len(*waits))
	}
}

func TestStartWithAddressRetry_ExhaustsPool(t *testing.T) {
	useTempLaunchLocks(t)
	stubPrefixInstances(t, nil, nil)
	// The fake answers the lookups logAddressLeases makes: the instance
	// query reports no NIC (so the default profile's bridge is used) and
	// the lease list has one row.
	cases := `  *"profile device show default"*) printf 'eth0:\n  name: eth0\n  network: incusbr0\n  type: nic\n' ;;
  *"network list-leases "*) echo "incusbr0,static,10.0.0.9,00:16:3e:74:ba:07,c1" ;;
`
	fakeLimitsIncusCases(t, "c1", "", "", cases)
	waits := stubAddressRetry(t)
	var logs []string
	starts := 0
	err := StartWithAddressRetry(context.Background(), "c1", func(string) error {
		starts++
		return errors.New(addressErr)
	}, func(m string) { logs = append(logs, m) })
	if !errors.Is(err, container.ErrAddressPoolExhausted) {
		t.Fatalf("want the exhausted sentinel, got %v", err)
	}
	if !strings.Contains(err.Error(), "No available IP") {
		t.Errorf("the incus text must stay in the error: %v", err)
	}
	if !strings.Contains(err.Error(), "after 5 start attempts") {
		t.Errorf("the error must name the attempts: %v", err)
	}
	if starts != 5 {
		t.Errorf("start calls = %d, want 5", starts)
	}
	if len(*waits) != 4 {
		t.Errorf("waits = %d, want 4", len(*waits))
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "attempt 5/5") || strings.Contains(joined, "attempt 6/5") {
		t.Errorf("every attempt must be logged, once each:\n%s", joined)
	}
	if !strings.Contains(joined, "10.0.0.9") {
		t.Errorf("the leases must be logged:\n%s", joined)
	}
}

func TestStartWithAddressRetry_OtherErrorUnchanged(t *testing.T) {
	useTempLaunchLocks(t)
	stubPrefixInstances(t, nil, nil)
	waits := stubAddressRetry(t)
	want := errors.New("forklxc: exit status 1")
	starts := 0
	err := StartWithAddressRetry(context.Background(), "c1", func(string) error {
		starts++
		return want
	}, nil)
	if err != want {
		t.Errorf("error = %v, want it unchanged", err)
	}
	if errors.Is(err, container.ErrAddressPoolExhausted) {
		t.Error("an unrelated failure must not carry the exhausted sentinel")
	}
	if starts != 1 || len(*waits) != 0 {
		t.Errorf("starts = %d, waits = %d, want 1 and 0", starts, len(*waits))
	}
}

func TestStartWithAddressRetry_CtxCancelStopsWait(t *testing.T) {
	useTempLaunchLocks(t)
	stubPrefixInstances(t, nil, nil)
	stubAddressRetry(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	starts := 0
	err := StartWithAddressRetry(ctx, "c1", func(string) error {
		starts++
		return errors.New(addressErr)
	}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want the ctx error, got %v", err)
	}
	if starts != 1 {
		t.Errorf("start calls = %d, want 1", starts)
	}
}

// The retry holds the target's cleanup lock across its start only for a slot
// name: the sweep the lock guards against only ever handles slot names, and a
// lock taken for any other name would leave a lock file behind for a
// container no sweep can touch.
func TestStartWithAddressRetry_HoldsCleanupLockOnlyForSlotNames(t *testing.T) {
	useTempLaunchLocks(t)
	stubPrefixInstances(t, nil, nil)
	stubAddressRetry(t)

	held := false
	if err := StartWithAddressRetry(context.Background(), "coi-aaaaaaaa-1", func(string) error {
		lock, err := tryCleanupLock("coi-aaaaaaaa-1")
		if err == nil {
			lock.Close()
		}
		held = err != nil
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	if !held {
		t.Error("the retry of a slot-named container must hold its cleanup lock during the start")
	}

	if err := StartWithAddressRetry(context.Background(), "mybox", func(string) error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	path, err := cleanupLockFile("mybox")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a start of a non-slot name must leave no cleanup lock file (stat: %v)", err)
	}
}

// stubPrefixInstancesCounted stubs the sweep's listing and counts how often
// it runs, returning no rows.
func stubPrefixInstancesCounted(t *testing.T, calls *int) {
	t.Helper()
	orig := listPrefixInstances
	t.Cleanup(func() { listPrefixInstances = orig })
	listPrefixInstances = func() ([]container.ContainerStatus, error) {
		*calls++
		return nil, nil
	}
}

// A network-device failure that is not the address pool (a missing bridge) is
// retried but never sweeps and never claims pool exhaustion.
func TestStartWithAddressRetry_OtherDeviceErrorRetriesWithoutSweep(t *testing.T) {
	useTempLaunchLocks(t)
	lists := 0
	stubPrefixInstancesCounted(t, &lists)
	waits := stubAddressRetry(t)
	want := errors.New(`Error: Failed to start device "eth0": Parent device "incusbr0" doesn't exist`)
	starts := 0
	var logs []string
	err := StartWithAddressRetry(context.Background(), "c1", func(string) error {
		starts++
		return want
	}, func(m string) { logs = append(logs, m) })
	if err != want {
		t.Errorf("error = %v, want it unchanged", err)
	}
	if errors.Is(err, container.ErrAddressPoolExhausted) {
		t.Error("a non-address eth0 failure must not carry the exhausted sentinel")
	}
	if starts != 5 {
		t.Errorf("start calls = %d, want 5", starts)
	}
	if len(*waits) != 4 {
		t.Errorf("waits = %d, want 4", len(*waits))
	}
	if lists != 0 {
		t.Errorf("the sweep ran %d listings, want 0", lists)
	}
	if joined := strings.Join(logs, "\n"); strings.Contains(joined, "address") {
		t.Errorf("a non-address failure must not claim an address problem:\n%s", joined)
	}
}

// The address-pool failure sweeps before every wait, not only before the
// first: five attempts mean four sweeps.
func TestStartWithAddressRetry_SweepsBeforeEveryWait(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	t.Setenv("HOME", t.TempDir())
	fake := &stoppedLeftoverFake{}
	stubSweptManagers(t, map[string]*stoppedLeftoverFake{"coi-bbbbbbbb-2": fake})
	lists := 0
	orig := listPrefixInstances
	t.Cleanup(func() { listPrefixInstances = orig })
	listPrefixInstances = func() ([]container.ContainerStatus, error) {
		lists++
		return []container.ContainerStatus{{Name: "coi-bbbbbbbb-2", Status: "STOPPED", KeyValue: "false"}}, nil
	}
	stubAddressRetry(t)
	starts := 0
	_ = StartWithAddressRetry(context.Background(), "coi-aaaaaaaa-1", func(string) error {
		starts++
		return errors.New(addressErr)
	}, nil)
	if starts != 5 {
		t.Errorf("start calls = %d, want 5", starts)
	}
	if lists != 4 {
		t.Errorf("sweep listings = %d, want 4 (one before each wait)", lists)
	}
	if len(fake.calls) == 0 || fake.calls[0] != "delete" {
		t.Errorf("the orphan seen by the first listing was not deleted: %q", fake.calls)
	}
}

// stubSweptManagers makes the sweep use a fake manager per container name.
func stubSweptManagers(t *testing.T, managers map[string]*stoppedLeftoverFake) {
	t.Helper()
	prev := sweptContainerManager
	t.Cleanup(func() { sweptContainerManager = prev })
	sweptContainerManager = func(name string) container.ContainerManager {
		if m, ok := managers[name]; ok {
			return m
		}
		return &stoppedLeftoverFake{}
	}
}

// A sweep from another start that runs during this start's wait must not
// delete the container being retried: the retry holds that container's
// cleanup lock across the attempts and waits, and the sweep skips held locks.
func TestStartWithAddressRetry_SweepDuringWaitLeavesTarget(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	t.Setenv("HOME", t.TempDir())
	x := &stoppedLeftoverFake{}
	stubSweptManagers(t, map[string]*stoppedLeftoverFake{"coi-cccccccc-1": x})
	stubPrefixInstances(t, []container.ContainerStatus{{Name: "coi-cccccccc-1", Status: "STOPPED", KeyValue: "false"}}, nil)
	prevWait, prevDelays := addressRetryWait, addressRetryDelays
	t.Cleanup(func() { addressRetryWait, addressRetryDelays = prevWait, prevDelays })
	addressRetryDelays = []time.Duration{time.Millisecond}
	swept := false
	addressRetryWait = func(ctx context.Context, d time.Duration) error {
		if !swept {
			swept = true
			// Another coi process whose own start hit the same full pool.
			reclaimStaleContainerAddresses("coi-pppppppp-1", func(string) {})
		}
		return ctx.Err()
	}
	err := StartWithAddressRetry(context.Background(), "coi-cccccccc-1",
		func(string) error { return errors.New(addressErr) }, nil)
	if n := len(x.calls); n != 0 {
		t.Errorf("the sweep must leave the retried container alone, calls = %q", x.calls)
	}
	if !errors.Is(err, container.ErrAddressPoolExhausted) {
		t.Errorf("final error = %v, want ErrAddressPoolExhausted", err)
	}
}

func TestReclaimStaleContainerAddresses(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	t.Setenv("HOME", t.TempDir())

	// A launch in progress for this identity: the sweep must skip its slots.
	lockPath, err := launchLockFile("coi-11111111")
	if err != nil {
		t.Fatal(err)
	}
	f, err := flock.TryLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	fakes := map[string]*stoppedLeftoverFake{
		"coi-aaaaaaaa-1": {}, "coi-bbbbbbbb-2": {}, "coi-cccccccc-1": {},
		"coi-dddddddd-1": {}, "coi-eeeeeeee-1": {}, "coi-ffffffff-1-backup": {},
		"coi-11111111-3": {},
	}
	stubSweptManagers(t, fakes)
	stubPrefixInstances(t, []container.ContainerStatus{
		{Name: "coi-aaaaaaaa-1", Status: "STOPPED", KeyValue: "false"},        // this launch's own container
		{Name: "coi-bbbbbbbb-2", Status: "STOPPED", KeyValue: "false"},        // the only orphan
		{Name: "coi-cccccccc-1", Status: "RUNNING", KeyValue: "false"},        // live session
		{Name: "coi-dddddddd-1", Status: "STOPPED", KeyValue: "true"},         // persistent
		{Name: "coi-eeeeeeee-1", Status: "STOPPED", KeyValue: ""},             // persistence unknown
		{Name: "coi-ffffffff-1-backup", Status: "STOPPED", KeyValue: "false"}, // not a slot name
		{Name: "coi-11111111-3", Status: "STOPPED", KeyValue: "false"},        // launch in progress
	}, nil)

	var logs []string
	reclaimStaleContainerAddresses("coi-aaaaaaaa-1", func(m string) { logs = append(logs, m) })

	if got := strings.Join(fakes["coi-bbbbbbbb-2"].calls, ","); got != "delete" {
		t.Errorf("orphan calls = %q, want delete", got)
	}
	for _, kept := range []string{"coi-aaaaaaaa-1", "coi-cccccccc-1", "coi-dddddddd-1", "coi-eeeeeeee-1", "coi-ffffffff-1-backup", "coi-11111111-3"} {
		if n := len(fakes[kept].calls); n != 0 {
			t.Errorf("%s calls = %q, want none", kept, fakes[kept].calls)
		}
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "Deleted stopped container coi-bbbbbbbb-2 (no live session) to free its network address") {
		t.Errorf("the delete must be logged:\n%s", joined)
	}
}

// The sweep's real listing must stay a prefix-wide `incus list` carrying the
// persistent key: master's #1338 narrowed the slot listing to one identity
// and only a compile error caught it. This runs the real listPrefixInstances
// against a fake incus and checks the call args and that a stopped false row
// of another identity is swept.
func TestReclaimStaleContainerAddresses_RealPrefixListing(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	t.Setenv("HOME", t.TempDir())
	logPath := fakeLimitsIncusCases(t, "rl-none", "", "",
		`  *"--columns=ns,user.coi.persistent"*) echo coi-dddddddd-9,STOPPED,false ;;`+"\n")
	fake := &stoppedLeftoverFake{}
	stubSweptManagers(t, map[string]*stoppedLeftoverFake{"coi-dddddddd-9": fake})

	reclaimStaleContainerAddresses("coi-aaaaaaaa-1", nil)

	if got := strings.Join(fake.calls, ","); got != "delete" {
		t.Errorf("other identity's stopped row calls = %q, want delete", got)
	}
	b, _ := os.ReadFile(logPath)
	want := "--project default list ^coi- --format=csv --columns=ns,user.coi.persistent"
	if !strings.Contains(string(b), want) {
		t.Errorf("listing calls =\n%s\nwant a line %q", b, want)
	}
}

// A stopped leftover whose session was saved before the container was created
// is saved into that session before it is deleted.
func TestReclaimStoppedContainer_SavesBeforeDelete(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	sessions := filepath.Join(home, ".coi", "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-bbbbbbbb-2", "2026-11-22T10:00:00Z", "old")
	fake := &stoppedLeftoverFake{
		files:   map[string]string{"history.jsonl": "latest"},
		created: time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC),
	}
	stubSweptManagers(t, map[string]*stoppedLeftoverFake{"coi-bbbbbbbb-2": fake})

	reclaimStoppedContainer("coi-bbbbbbbb-2", ownerFor(home, "coi-bbbbbbbb-2"), func(string) {})

	if got := strings.Join(fake.calls, ","); got != "pull,delete" {
		t.Errorf("calls = %q, want pull,delete", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "abc", ".claude"), "latest")
}

// A save that fails keeps the container: it holds the only copy.
func TestReclaimStoppedContainer_KeepsWhenSaveFails(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	sessions := filepath.Join(home, ".coi", "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-bbbbbbbb-2", "2026-11-22T10:00:00Z", "old")
	fake := &stoppedLeftoverFake{
		pullErr: errors.New("pull failed"),
		created: time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC),
	}
	stubSweptManagers(t, map[string]*stoppedLeftoverFake{"coi-bbbbbbbb-2": fake})

	var logs []string
	reclaimStoppedContainer("coi-bbbbbbbb-2", ownerFor(home, "coi-bbbbbbbb-2"), func(m string) { logs = append(logs, m) })

	if got := strings.Join(fake.calls, ","); got != "pull" {
		t.Errorf("calls = %q, want pull and no delete", got)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "keeping it") {
		t.Errorf("a failed save must log keeping the container:\n%s", strings.Join(logs, "\n"))
	}
}

// An unreadable creation time keeps the container: ownership cannot be proven.
func TestReclaimStoppedContainer_KeepsWhenCreationUnknown(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	sessions := filepath.Join(home, ".coi", "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-bbbbbbbb-2", "2026-11-22T10:00:00Z", "old")
	fake := &stoppedLeftoverFake{createdErr: errors.New("no creation time")}
	stubSweptManagers(t, map[string]*stoppedLeftoverFake{"coi-bbbbbbbb-2": fake})

	var logs []string
	reclaimStoppedContainer("coi-bbbbbbbb-2", ownerFor(home, "coi-bbbbbbbb-2"), func(m string) { logs = append(logs, m) })

	if n := len(fake.calls); n != 0 {
		t.Errorf("calls = %q, want none", fake.calls)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "could not read when stopped container") {
		t.Errorf("an unreadable creation time must warn:\n%s", strings.Join(logs, "\n"))
	}
}

// A container created after its session's newest save holds no saved copy: it
// is deleted unsaved.
func TestReclaimStoppedContainer_DeletesUnsavedWhenCreatedAfterNewestSave(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	sessions := filepath.Join(home, ".coi", "sessions-claude")
	writeLeftoverSession(t, sessions, "abc", "coi-bbbbbbbb-2", "2026-11-22T10:00:00Z", "old")
	fake := &stoppedLeftoverFake{
		files:   map[string]string{"history.jsonl": "latest"},
		created: time.Date(2026, 11, 22, 11, 0, 0, 0, time.UTC),
	}
	stubSweptManagers(t, map[string]*stoppedLeftoverFake{"coi-bbbbbbbb-2": fake})

	reclaimStoppedContainer("coi-bbbbbbbb-2", ownerFor(home, "coi-bbbbbbbb-2"), func(string) {})

	if got := strings.Join(fake.calls, ","); got != "delete" {
		t.Errorf("calls = %q, want delete (unsaved)", got)
	}
}

// When two saved sessions name the container, the one with the newest
// saved_at owns it: the sweep saves into that one, not the older one.
func TestReclaimStoppedContainer_NewestSaveOwns(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	sessions := filepath.Join(home, ".coi", "sessions-claude")
	writeLeftoverSession(t, sessions, "aaa", "coi-bbbbbbbb-2", "2026-11-22T09:00:00Z", "older")
	writeLeftoverSession(t, sessions, "bbb", "coi-bbbbbbbb-2", "2026-11-22T11:00:00Z", "newer")
	fake := &stoppedLeftoverFake{
		files:   map[string]string{"history.jsonl": "latest"},
		created: time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC),
	}
	stubSweptManagers(t, map[string]*stoppedLeftoverFake{"coi-bbbbbbbb-2": fake})

	reclaimStoppedContainer("coi-bbbbbbbb-2", ownerFor(home, "coi-bbbbbbbb-2"), func(string) {})

	if got := strings.Join(fake.calls, ","); got != "pull,delete" {
		t.Errorf("calls = %q, want pull,delete", got)
	}
	assertSavedCopy(t, filepath.Join(sessions, "bbb", ".claude"), "latest")
}

// A container whose Cleanup is saving it (cleanup lock held) is skipped.
func TestReclaimStoppedContainer_SkipsWhileCleanupLockHeld(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	t.Setenv("HOME", t.TempDir())
	fake := &stoppedLeftoverFake{}
	stubSweptManagers(t, map[string]*stoppedLeftoverFake{"coi-bbbbbbbb-2": fake})
	cl, err := tryCleanupLock("coi-bbbbbbbb-2")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	reclaimStoppedContainer("coi-bbbbbbbb-2", containerOwner{}, func(string) {})

	if n := len(fake.calls); n != 0 {
		t.Errorf("calls = %q, want none while the cleanup lock is held", fake.calls)
	}
}

// A container a publish is reading (publish lock held) is skipped by the sweep
// too: TryLockForDelete takes the publish lock, so the sweep does not delete a
// container mid-publish.
func TestReclaimStoppedContainer_SkipsWhilePublishLockHeld(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	t.Setenv("HOME", t.TempDir())
	fake := &stoppedLeftoverFake{}
	stubSweptManagers(t, map[string]*stoppedLeftoverFake{"coi-bbbbbbbb-2": fake})
	release, err := TryLockForPublish("coi-bbbbbbbb-2")
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	reclaimStoppedContainer("coi-bbbbbbbb-2", containerOwner{}, func(string) {})

	if n := len(fake.calls); n != 0 {
		t.Errorf("calls = %q, want none while the publish lock is held", fake.calls)
	}
}

// The sweep releases both locks it took, so a later launch is not blocked.
func TestReclaimStoppedContainer_ReleasesLocks(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	t.Setenv("HOME", t.TempDir())
	fake := &stoppedLeftoverFake{}
	stubSweptManagers(t, map[string]*stoppedLeftoverFake{"coi-bbbbbbbb-2": fake})

	reclaimStoppedContainer("coi-bbbbbbbb-2", containerOwner{}, func(string) {})

	lp, err := launchLockFile("coi-bbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	if lf, err := flock.TryLock(lp); err != nil {
		t.Errorf("launch lock still held after the sweep: %v", err)
	} else {
		lf.Close()
	}
	if cf, err := tryCleanupLock("coi-bbbbbbbb-2"); err != nil {
		t.Errorf("cleanup lock still held after the sweep: %v", err)
	} else {
		cf.Close()
	}
}

// The shell reuse path retries a start that fails with the address error.
func TestRestartStoppedContainer_AddressRetry(t *testing.T) {
	useTempLaunchLocks(t)
	name := "addr-restart"
	cases := `  *" start ` + name + `") [ -f $d/started ] || { touch $d/started; echo '` + addressErr + `' >&2; exit 1; } ;;
`
	logPath := fakeLimitsIncusCases(t, name, "config: {}\ndevices: {}\n", "STOPPED", cases)
	stubPrefixInstances(t, nil, nil)
	stubAddressRetry(t)
	result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
	opts := &SetupOptions{Logger: func(string) {}}
	opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
	if err := restartStoppedContainer(context.Background(), result, opts, name); err != nil {
		t.Fatalf("the retried start must succeed: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if n := strings.Count(string(b), "start "+name); n != 2 {
		t.Errorf("start calls = %d, want 2 (failed start + retry)", n)
	}
}

// A start that never gets an address ends the reuse phase carrying the
// exhausted sentinel through its "failed to start container" wrapper, so the
// CLI can map it to its own exit code.
func TestRestartStoppedContainer_AddressPoolExhausted(t *testing.T) {
	useTempLaunchLocks(t)
	name := "addr-exhaust"
	cases := `  *" start ` + name + `") echo '` + addressErr + `' >&2; exit 1 ;;
`
	fakeLimitsIncusCases(t, name, "config: {}\ndevices: {}\n", "STOPPED", cases)
	stubPrefixInstances(t, nil, nil)
	stubAddressRetry(t)
	result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
	opts := &SetupOptions{Logger: func(string) {}}
	opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
	err := restartStoppedContainer(context.Background(), result, opts, name)
	if !errors.Is(err, container.ErrAddressPoolExhausted) {
		t.Fatalf("the phase error must carry the exhausted sentinel for the exit code: %v", err)
	}
}

// A fresh launch whose start never gets an address ends the phase carrying
// the exhausted sentinel through its wrapper — on the isolated branch and on
// the branch where isolation was never set.
func TestCreateAndStartContainer_AddressPoolExhausted(t *testing.T) {
	useTempLaunchLocks(t)
	for _, isolateFails := range []bool{false, true} {
		name := fmt.Sprintf("addr-exhaust-create-%v", isolateFails)
		cases := `  *" start ` + name + `") echo '` + addressErr + `' >&2; exit 1 ;;
`
		if isolateFails {
			cases = `  *"config set "*` + name + `" security.idmap.isolated"*) exit 1 ;;
` + cases
		}
		fakeLimitsIncusCases(t, name, "", "", cases)
		stubPrefixInstances(t, nil, nil)
		stubAddressRetry(t)
		result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
		opts := &SetupOptions{WorkspacePath: t.TempDir(), Logger: func(string) {}}
		opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
		err := createAndStartContainer(context.Background(), result, opts, "img", name)
		if !errors.Is(err, container.ErrAddressPoolExhausted) {
			t.Fatalf("isolateFails=%v: the phase error must carry the exhausted sentinel for the exit code: %v", isolateFails, err)
		}
	}
}

// A fresh container whose first start hits the address error is retried and
// the session comes up — on the isolated branch and on the branch where
// isolation was never set.
func TestCreateAndStartContainer_AddressRetry(t *testing.T) {
	useTempLaunchLocks(t)
	for _, isolateFails := range []bool{false, true} {
		name := fmt.Sprintf("addr-create-%v", isolateFails)
		cases := `  *" start ` + name + `") [ -f $d/started ] || { touch $d/started; echo '` + addressErr + `' >&2; exit 1; } ;;
`
		if isolateFails {
			cases = `  *"config set "*` + name + `" security.idmap.isolated"*) exit 1 ;;
` + cases
		}
		logPath := fakeLimitsIncusCases(t, name, "", "", cases)
		stubPrefixInstances(t, nil, nil)
		stubAddressRetry(t)
		result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
		opts := &SetupOptions{WorkspacePath: t.TempDir(), Logger: func(string) {}}
		opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
		if err := createAndStartContainer(context.Background(), result, opts, "img", name); err != nil {
			t.Fatalf("isolateFails=%v: the retried start must succeed: %v", isolateFails, err)
		}
		b, _ := os.ReadFile(logPath)
		if n := strings.Count(string(b), "start "+name); n != 2 {
			t.Errorf("isolateFails=%v: start calls = %d, want 2 (failed start + retry)", isolateFails, n)
		}
	}
}

// stubPrefixInstances makes listPrefixInstances return list and err for the
// test.
func stubPrefixInstances(t *testing.T, list []container.ContainerStatus, err error) {
	t.Helper()
	orig := listPrefixInstances
	t.Cleanup(func() { listPrefixInstances = orig })
	listPrefixInstances = func() ([]container.ContainerStatus, error) { return list, err }
}
