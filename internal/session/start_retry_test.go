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
)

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

// fakeLeasesIncus puts an `incus` on PATH that answers the lookups
// logAddressLeases makes: the instance query reports no NIC (so the default
// profile's bridge is used) and the lease list has one row.
func fakeLeasesIncus(t *testing.T) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >> ` + logPath + `
case "$*" in
  *"query -X GET /1.0/instances/"*) echo '{"description":""}' ;;
  *"profile device show default"*) printf 'eth0:\n  name: eth0\n  network: incusbr0\n  type: nic\n' ;;
  *"network list-leases "*) echo "incusbr0,static,10.0.0.9,00:16:3e:74:ba:07,c1" ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func TestStartWithAddressRetry_SucceedsAfterRetry(t *testing.T) {
	stubSlotInstances(t, nil, nil)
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
	stubSlotInstances(t, nil, nil)
	fakeLeasesIncus(t)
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
	stubSlotInstances(t, nil, nil)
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
	stubSlotInstances(t, nil, nil)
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

func TestReclaimStaleContainerAddresses(t *testing.T) {
	useTempLaunchLocks(t)
	t.Setenv("COI_CONTAINER_PREFIX", "")
	logPath := fakeListIncus(t, "")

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

	stubSlotInstances(t, []container.ContainerStatus{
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

	b, _ := os.ReadFile(logPath)
	var deletes []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.Contains(line, " delete ") {
			deletes = append(deletes, line)
		}
	}
	if want := []string{"--project default delete coi-bbbbbbbb-2 --force"}; len(deletes) != 1 || deletes[0] != want[0] {
		t.Errorf("deletes = %q, want exactly %q", deletes, want)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "Deleted stopped container coi-bbbbbbbb-2 (no live session) to free its network address") {
		t.Errorf("the delete must be logged:\n%s", joined)
	}
	for _, kept := range []string{"coi-aaaaaaaa-1", "coi-cccccccc-1", "coi-dddddddd-1", "coi-eeeeeeee-1", "coi-ffffffff-1-backup", "coi-11111111-3"} {
		if strings.Contains(joined, kept) {
			t.Errorf("%s must be kept, logs:\n%s", kept, joined)
		}
	}
}

// The shell reuse path retries a start that fails with the address error.
func TestRestartStoppedContainer_AddressRetry(t *testing.T) {
	name := "addr-restart"
	cases := `  *" start ` + name + `") [ -f $d/started ] || { touch $d/started; echo '` + addressErr + `' >&2; exit 1; } ;;
`
	logPath := fakeLimitsIncusCases(t, name, "config: {}\ndevices: {}\n", "STOPPED", cases)
	stubSlotInstances(t, nil, nil)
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

// A fresh container whose first start hits the address error is retried and
// the session comes up — on the isolated branch and on the branch where
// isolation was never set.
func TestCreateAndStartContainer_AddressRetry(t *testing.T) {
	for _, isolateFails := range []bool{false, true} {
		name := fmt.Sprintf("addr-create-%v", isolateFails)
		cases := `  *" start ` + name + `") [ -f $d/started ] || { touch $d/started; echo '` + addressErr + `' >&2; exit 1; } ;;
`
		if isolateFails {
			cases = `  *"config set "*` + name + `" security.idmap.isolated"*) exit 1 ;;
` + cases
		}
		logPath := fakeLimitsIncusCases(t, name, "", "", cases)
		stubSlotInstances(t, nil, nil)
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
