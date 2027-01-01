package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/policyaudit"
)

// batchFake is a stopped container with a MountDisks (one PATCH per call).
type batchFake struct {
	fakeDiskDevices
	patches   [][]container.DiskMount
	failBatch bool            // fail any MountDisks call with more than one device
	failNames map[string]bool // fail MountDisks for these devices
}

func (f *batchFake) MountDisks(mounts []container.DiskMount) error {
	if f.failBatch && len(mounts) > 1 {
		return errors.New("batch rejected")
	}
	for _, d := range mounts {
		if f.failNames[d.Name] {
			return errors.New("device rejected")
		}
	}
	f.patches = append(f.patches, append([]container.DiskMount(nil), mounts...))
	for _, d := range mounts {
		f.devices[d.Name] = container.DiskDevice{Source: d.Source, Path: d.Path, Shift: d.Shift, Readonly: d.Readonly}
	}
	return nil
}

func newBatchFake() *batchFake {
	return &batchFake{fakeDiskDevices: fakeDiskDevices{devices: map[string]container.DiskDevice{
		"workspace":       {Source: "/old", Path: "/workspace", Shift: true},
		"protect-husky":   {Source: "/old/.husky", Path: "/workspace/.husky", Readonly: true},
		"protect-dropped": {Source: "/old/.x", Path: "/workspace/.x", Readonly: true},
	}, names: []string{"workspace", "protect-husky", "protect-dropped"}}}
}

// A reuse with a new workspace source replaces every device in ONE update, and
// removes only what is not re-added.
func TestDeviceBatch_ReplacementsAreOnePatch(t *testing.T) {
	f := newBatchFake()
	b := newDeviceBatch(f, func(string) {})

	_ = b.RemoveDevice("workspace")
	_ = b.MountDisk("workspace", "/new", "/workspace", true, false)
	_ = b.RemoveDevice("protect-husky")
	_ = b.MountDisk("protect-husky", "/new/.husky", "/workspace/.husky", false, true)
	_ = b.RemoveDevice("protect-dropped")
	_ = b.MountDisks([]container.DiskMount{{Name: "pin-abc", Source: "/new", Path: "/workspace/sub"}})

	if len(f.patches)+len(f.adds)+len(f.removes) != 0 {
		t.Fatalf("changes applied before Flush: patches=%v adds=%v removes=%v", f.patches, f.adds, f.removes)
	}
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	if len(f.patches) != 1 || len(f.patches[0]) != 3 {
		t.Fatalf("want one PATCH with 3 devices, got %v", f.patches)
	}
	if got := strings.Join(f.removes, ","); got != "protect-dropped" {
		t.Fatalf("only the dropped device is removed, got %q", got)
	}
	if d := f.devices["workspace"]; d.Source != "/new" {
		t.Fatalf("workspace not replaced: %+v", d)
	}
	if d := f.devices["protect-husky"]; d.Source != "/new/.husky" || !d.Readonly {
		t.Fatalf("protect device not replaced: %+v", d)
	}
}

// A removal for a device that does not exist is skipped, not an error.
func TestDeviceBatch_RemovalOfMissingDeviceIsSkipped(t *testing.T) {
	f := newBatchFake()
	b := newDeviceBatch(f, func(string) {})
	_ = b.RemoveDevice("git-worktree-common")
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	if len(f.removes) != 0 {
		t.Fatalf("removed a missing device: %v", f.removes)
	}
}

// When the PATCH fails, each device is retried alone: a failing pin is a
// warning, the rest still lands.
func TestDeviceBatch_FailedBatchRetriesPerDevice(t *testing.T) {
	f := newBatchFake()
	f.failBatch, f.failNames = true, map[string]bool{"pin-bad": true}
	var warnings []string
	b := newDeviceBatch(f, func(s string) { warnings = append(warnings, s) })
	_ = b.MountDisk("workspace", "/new", "/workspace", true, false)
	_ = b.MountDisks([]container.DiskMount{{Name: "pin-bad", Source: "/new", Path: "/workspace/p"}})

	if err := b.Flush(); err != nil {
		t.Fatalf("a failing pin must not fail the flush: %v", err)
	}
	if f.devices["workspace"].Source != "/new" {
		t.Fatal("workspace not mounted after per-device retry")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "not pinned") {
		t.Fatalf("want one pin warning, got %v", warnings)
	}
}

// A non-pin device that fails alone fails the flush (fail closed: the start is
// aborted rather than booting without a protect device). The error names the
// container path of every failed device, not the hashed device name, and the
// devices after a failed one are still mounted.
func TestDeviceBatch_FailedSecurityDeviceFailsFlush(t *testing.T) {
	f := newBatchFake()
	f.failBatch, f.failNames = true, map[string]bool{"protect-husky": true, "protect-vscode": true}
	b := newDeviceBatch(f, func(string) {})
	_ = b.MountDisk("workspace", "/new", "/workspace", true, false)
	_ = b.MountDisk("protect-husky", "/new/.husky", "/workspace/.husky", false, true)
	_ = b.MountDisk("protect-vscode", "/new/.vscode", "/workspace/.vscode", false, true)
	_ = b.MountDisk("protect-idea", "/new/.idea", "/workspace/.idea", false, true)
	err := b.Flush()
	if !errors.Is(err, ErrProtectFailed) {
		t.Fatalf("want ErrProtectFailed, got %v", err)
	}
	for _, want := range []string{"/workspace/.husky: device rejected", "/workspace/.vscode: device rejected"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "protect-") {
		t.Errorf("error %q names a device, want the path", err)
	}
	if f.devices["protect-idea"].Source != "/new/.idea" {
		t.Error("the device after the failed ones was not mounted")
	}
}

// Without MountDisks the batch is a pass-through (old behavior).
func TestDeviceBatch_PassThroughWithoutBatchMounter(t *testing.T) {
	f := &fakeDiskDevices{devices: map[string]container.DiskDevice{"workspace": {Source: "/old"}}}
	b := newDeviceBatch(f, func(string) {})
	_ = b.RemoveDevice("workspace")
	_ = b.MountDisk("workspace", "/new", "/workspace", false, false)
	if strings.Join(f.removes, ",") != "workspace" || strings.Join(f.adds, ",") != "workspace" {
		t.Fatalf("want immediate remove+add, got removes=%v adds=%v", f.removes, f.adds)
	}
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
}

// The security reconciler routed through the batch: changed devices become
// one PATCH entry each, unrequested ones are removed at Flush.
func TestDeviceBatch_WithSecurityReconciler(t *testing.T) {
	f := newBatchFake()
	// Reconciler snapshot needs existing sources on disk; use the batch only
	// as its writer, as restartStoppedContainer does.
	r := &SecurityDeviceReconciler{ContainerManager: f, existing: map[string]container.DiskDevice{
		"protect-husky":   f.devices["protect-husky"],
		"protect-dropped": f.devices["protect-dropped"],
	}, wanted: map[string]bool{}, logger: func(string) {}}
	b := newDeviceBatch(f, func(string) {})
	r.ContainerManager = b

	if err := r.MountDisk("protect-husky", "/new/.husky", "/workspace/.husky", false, true); err != nil {
		t.Fatal(err)
	}
	r.Finish()
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	if len(f.patches) != 1 || f.patches[0][0].Name != "protect-husky" {
		t.Fatalf("want one PATCH replacing protect-husky, got %v", f.patches)
	}
	if strings.Join(f.removes, ",") != "protect-dropped" {
		t.Fatalf("want protect-dropped removed, got %v", f.removes)
	}
}

// A fresh coi shell adds the workspace and every protected path in one
// PATCH before the start, with no `config device add`. A privileged
// default profile ends the setup before the start.
func TestCreateAndStartContainer_FreshDevicesAreOnePatch(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakeLimitsIncusCases(t, "cas-fresh", "config: {}\ndevices: {}\n", "",
		`  *"profile get default security.privileged"*) echo true ;;
`)
	ws := t.TempDir()
	for _, d := range []string{".git/hooks", ".husky", ".vscode"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	opts := &SetupOptions{WorkspacePath: ws, Logger: func(string) {}}
	opts.Security.ProtectedPaths = []string{".git/hooks", ".husky", ".vscode"}
	result := &SetupResult{ContainerName: "cas-fresh", Manager: container.NewManager("cas-fresh")}

	if err := createAndStartContainer(context.Background(), result, opts, "coi-default", "cas-fresh"); err == nil || !strings.Contains(err.Error(), "security.privileged=true") {
		t.Fatalf("want the privileged error, got %v", err)
	}
	b, _ := os.ReadFile(logPath)
	calls := string(b)
	if n := strings.Count(calls, "config device add"); n != 0 {
		t.Errorf("config device add calls = %d, want 0; calls:\n%s", n, calls)
	}
	if n := strings.Count(calls, "query -X PATCH"); n != 1 {
		t.Errorf("PATCH calls = %d, want 1; calls:\n%s", n, calls)
	}
	for _, want := range []string{`"path":"/workspace"`, `"path":"/workspace/.git/hooks"`, `"path":"/workspace/.husky"`, `"path":"/workspace/.vscode"`} {
		if !strings.Contains(calls, want) {
			t.Errorf("PATCH does not add %s", want)
		}
	}
}

// When Incus refuses a fresh coi shell's batch, the start fails closed and
// nothing reports the paths as protected: no success line, no applied audit
// record, no immutable flag.
func TestCreateAndStartContainer_RefusedBatchReportsNoProtection(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeLimitsIncusCases(t, "cas-refused", "config: {}\ndevices: {}\n", "",
		`  *"query -X PATCH"*'"path":"/workspace/.vscode"'*) echo "Error: refused" >&2; exit 1 ;;
`)
	ws := t.TempDir()
	for _, d := range []string{".husky", ".vscode"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var logs []string
	opts := &SetupOptions{WorkspacePath: ws, Logger: func(s string) { logs = append(logs, s) }}
	opts.Security.ProtectedPaths = []string{".husky", ".vscode"}
	opts.Security.HostImmutable = true
	result := &SetupResult{ContainerName: "cas-refused", Manager: container.NewManager("cas-refused")}

	err := createAndStartContainer(context.Background(), result, opts, "coi-default", "cas-refused")
	if !errors.Is(err, ErrProtectFailed) || !strings.Contains(err.Error(), "/workspace/.vscode: ") {
		t.Fatalf("want ErrProtectFailed naming .vscode, got %v", err)
	}
	all := strings.Join(logs, "\n")
	if strings.Contains(all, "Protected paths (mounted read-only)") || strings.Contains(all, "mmutable") {
		t.Errorf("protection reported for a refused batch; logs:\n%s", all)
	}
	for _, r := range policyRecords(t, home, "cas-refused") {
		if r.Action == policyaudit.ActionApplied {
			t.Errorf("applied audit record for a refused batch: %+v", r)
		}
	}
}

// On the shell reuse path (persistent or --container) the reconciler wraps
// the batch: a refused batch leaves no success line, no applied audit record
// and no immutable flag, and an accepted one reports the paths as protected.
func TestRestartStoppedContainer_BatchFlushedBeforeProtectionReport(t *testing.T) {
	for _, tc := range []struct{ refused, explicit bool }{{true, true}, {true, false}, {false, true}, {false, false}} {
		refused := tc.refused
		t.Run(fmt.Sprintf("refused=%v/explicit=%v", tc.refused, tc.explicit), func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			ws := t.TempDir()
			for _, d := range []string{".husky", ".vscode"} {
				if err := os.MkdirAll(filepath.Join(ws, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			name := fmt.Sprintf("rsc-batch-%v-%v", tc.refused, tc.explicit)
			// With CAP_LINUX_IMMUTABLE an accepted batch sets +i, which would
			// fail the TempDir cleanup.
			t.Cleanup(func() { RemoveImmutable(name, func(string) {}) })
			cases := ""
			if refused {
				cases = `  *"query -X PATCH"*'"path":"/workspace/.vscode"'*) echo "Error: refused" >&2; exit 1 ;;
`
			}
			logPath := fakeLimitsIncusCases(t, name, "config: {}\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n", "", cases)
			var logs []string
			opts := &SetupOptions{WorkspacePath: ws, Logger: func(s string) { logs = append(logs, s) }}
			if tc.explicit {
				opts.ContainerName = name
			}
			opts.Security.ProtectedPaths = []string{".husky", ".vscode"}
			opts.Security.HostImmutable = true
			result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}

			err := restartStoppedContainer(context.Background(), result, opts, name)
			all := strings.Join(logs, "\n")
			records := policyRecords(t, home, name)
			applied := slices.ContainsFunc(records, func(r policyaudit.Record) bool { return r.Action == policyaudit.ActionApplied })
			if !refused {
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(all, "Protected paths (mounted read-only): 2") || !applied {
					t.Errorf("protection not reported; logs:\n%s\naudit:\n%+v", all, records)
				}
				// ApplyImmutable logs either outcome; which one depends on
				// CAP_LINUX_IMMUTABLE.
				if !strings.Contains(all, "Host-side immutable protection applied: 2") && !strings.Contains(all, "Cannot set immutable attribute") {
					t.Errorf("ApplyImmutable did not run; logs:\n%s", all)
				}
				return
			}
			if !errors.Is(err, ErrProtectFailed) || !strings.Contains(err.Error(), "/workspace/.vscode: ") {
				t.Fatalf("want ErrProtectFailed naming .vscode, got %v", err)
			}
			if strings.Contains(all, "Protected paths (mounted read-only)") || strings.Contains(all, "mmutable") || result.HasImmutableProtection {
				t.Errorf("protection reported for a refused batch; logs:\n%s", all)
			}
			if applied {
				t.Errorf("applied audit record for a refused batch:\n%+v", records)
			}
			if b, _ := os.ReadFile(logPath); strings.Contains(string(b), " start ") {
				t.Errorf("want no start, calls:\n%s", b)
			}
		})
	}
}

// A stopped restart that drops a security device removes it in the same flush
// as the PATCH, before it, and reads no devices after it.
func TestRestartStoppedContainer_DroppedDeviceRemovedInSameFlush(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	for _, d := range []string{".husky", ".x"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	name := "rsc-dropped"
	logPath := fakeLimitsIncusCases(t, name, "config: {}\ndevices:\n"+
		"  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n"+
		"  protect-dropped:\n    path: /workspace/.x\n    readonly: \"true\"\n    source: "+ws+"/.x\n    type: disk\n", "", "")
	opts := &SetupOptions{ContainerName: name, WorkspacePath: ws, Logger: func(string) {}}
	opts.Security.ProtectedPaths = []string{".husky"}
	result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}

	if err := restartStoppedContainer(context.Background(), result, opts, name); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	calls := string(b)
	remove := strings.Index(calls, "config device remove "+name+" protect-dropped")
	patch := strings.Index(calls, "query -X PATCH")
	if remove < 0 || patch < 0 || remove > patch {
		t.Errorf("want protect-dropped removed before the PATCH; calls:\n%s", calls)
	}
	if n := strings.Count(calls, "config device remove"); n != 1 {
		t.Errorf("device removals = %d, want 1; calls:\n%s", n, calls)
	}
	// Before the PATCH the count depends on the host UID: a raw.idmap write
	// clears the config cache.
	if patch >= 0 {
		if n := strings.Count(calls[patch:], "config show "+name); n != 0 {
			t.Errorf("config show calls after the PATCH = %d, want 0; calls:\n%s", n, calls)
		}
	}
}

// foldFake adds MountDisksWithConfig to batchFake, recording the folded
// config and the info the decide callback saw.
type foldFake struct {
	batchFake
	gotCfg   map[string]string
	gotSeen  bool
	failFold bool // fail the folded call, so the plain retry path runs
}

func (f *foldFake) MountDisksWithConfig(mounts []container.DiskMount, decide func(*container.PatchConfigInfo) map[string]string) error {
	info := &container.PatchConfigInfo{Devices: map[string]map[string]string{}}
	for n, d := range f.devices {
		m := map[string]string{"type": "disk", "source": d.Source, "path": d.Path}
		if d.Readonly {
			m["readonly"] = "true"
		}
		info.Devices[n] = m
	}
	f.gotCfg = decide(info)
	f.gotSeen = true
	if f.failFold {
		return errors.New("folded patch rejected")
	}
	return f.MountDisks(mounts)
}

// The batch PATCH carries the git gc env when the container ends up with a
// read-only sibling admin dir, and MountBatched reports the decision as
// folded.
func TestDeviceBatch_FoldsGcEnvIntoPatch(t *testing.T) {
	f := &foldFake{batchFake: *newBatchFake()}
	commonName, common := gcTestCommonDevice()
	sibName, sib := gcTestSiblingDevice(gcTestSibRel)
	folded, err := MountBatched(f, func(string) {}, func(mgr container.ContainerManager) error {
		return mgr.(diskBatchMounter).MountDisks([]container.DiskMount{
			{Name: commonName, Source: common.Source, Path: common.Path},
			{Name: sibName, Source: sib.Source, Path: sib.Path, Readonly: true},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !f.gotSeen {
		t.Fatal("decide never ran")
	}
	if len(f.gotCfg) != 6 || f.gotCfg["environment.GIT_CONFIG_COUNT"] != "2" {
		t.Errorf("folded config = %v", f.gotCfg)
	}
	if !folded {
		t.Error("MountBatched did not report the fold")
	}
}

// Without a sibling the PATCH carries no config and the reconciler stays on
// duty for the clear case.
func TestDeviceBatch_NoSiblingNoFold(t *testing.T) {
	f := &foldFake{batchFake: *newBatchFake()}
	b := newDeviceBatch(f, func(string) {})
	_ = b.MountDisk("plain", "/src", "/workspace/plain", false, true)
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	if f.gotCfg != nil {
		t.Errorf("no sibling but config folded: %v", f.gotCfg)
	}
	if b.gcFolded {
		t.Error("batch reported a fold it did not make")
	}
}

// A refused PATCH that carried config may have been refused for the config:
// the plain devices-only batch retries and lands the devices in one call
// (the reconciler then writes the config). Flipping retryPlain to !sentCfg
// skips that retry and drops to per-device calls, which this pins.
func TestDeviceBatch_RefusedFoldedPatchRetriesPlain(t *testing.T) {
	f := &foldFake{batchFake: *newBatchFake(), failFold: true}
	commonName, common := gcTestCommonDevice()
	sibName, sib := gcTestSiblingDevice(gcTestSibRel)
	_, err := MountBatched(f, func(string) {}, func(mgr container.ContainerManager) error {
		return mgr.(diskBatchMounter).MountDisks([]container.DiskMount{
			{Name: commonName, Source: common.Source, Path: common.Path},
			{Name: sibName, Source: sib.Source, Path: sib.Path, Readonly: true},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.gotCfg) == 0 {
		t.Fatal("the fold sent no config: no plain retry would be owed")
	}
	if len(f.patches) != 1 || len(f.patches[0]) != 2 {
		t.Errorf("want one plain batch retry carrying both devices, got %v", f.patches)
	}
}
