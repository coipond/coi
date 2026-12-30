package image

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// fakeBuildNetwork is a buildNetwork that appends each call to the same log
// file the incus stub writes to, so one file orders the build against the
// policy steps. Any step can be made to fail.
type fakeBuildNetwork struct {
	logPath  string
	mode     config.NetworkMode
	checkErr error
	bootErr  error
	applyErr error
	calls    []string
}

func (f *fakeBuildNetwork) record(step string) {
	f.calls = append(f.calls, step)
	if f.logPath == "" {
		return
	}
	fh, err := os.OpenFile(f.logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer fh.Close()
	_, _ = fh.WriteString("net " + step + "\n")
}

func (f *fakeBuildNetwork) Mode() config.NetworkMode { return f.mode }
func (f *fakeBuildNetwork) Check() error             { f.record("check"); return f.checkErr }
func (f *fakeBuildNetwork) BlockBoot() error         { f.record("boot"); return f.bootErr }
func (f *fakeBuildNetwork) Apply(context.Context) error {
	f.record("apply")
	return f.applyErr
}
func (f *fakeBuildNetwork) Teardown() { f.record("teardown") }

// useFakeNetwork installs a fakeBuildNetwork as the builder's constructor and
// stubs the bridge ensure, so a Build runs end to end without nft or Incus.
// `cases` are extra arms for the incus stub. Returns the shared call log path.
func useFakeNetwork(t *testing.T, fake *fakeBuildNetwork, cases string) string {
	t.Helper()
	logPath := fakeIncusCases(t, cases)
	fake.logPath = logPath
	origNet := newBuildNetwork
	origBridge := ensureBridgeInTrustedZone
	t.Cleanup(func() {
		newBuildNetwork = origNet
		ensureBridgeInTrustedZone = origBridge
	})
	newBuildNetwork = func(*config.NetworkConfig, string, *logger.SessionLogger) buildNetwork { return fake }
	ensureBridgeInTrustedZone = func(func(string)) {}
	return logPath
}

// readLog returns the shared call log.
func readLog(t *testing.T, logPath string) string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("no calls recorded: %v", err)
	}
	return string(data)
}

// indexAfter reports whether marker a appears before marker b in the log.
func before(log, a, b string) bool {
	ia, ib := strings.Index(log, a), strings.Index(log, b)
	return ia >= 0 && ib >= 0 && ia < ib
}

// customBuildOptions builds a failing custom image: the script exists but its
// in-container exec fails, so Build reaches cleanup without publishing.
func customBuildOptions(t *testing.T, logPath string) BuildOptions {
	t.Helper()
	script := filepath.Join(t.TempDir(), "build.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho build\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return BuildOptions{
		ImageType:   "custom",
		AliasName:   "custom",
		BaseImage:   "coi-base",
		BuildScript: script,
		Force:       true,
		Logger:      func(string) {},
	}
}

// The policy steps must interleave with the launch in one fixed order: NIC
// keys before the start, the boot block right after it, the policy before any
// build step runs, and the teardown only once the container is deleted.
func TestBuild_PolicyOrder(t *testing.T) {
	fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted}
	logPath := useFakeNetwork(t, fake,
		`*"ip -4 addr show"*) echo "inet 10.0.0.2/24 brd +" ;;
*"bash -c /tmp/build.sh"*) exit 1 ;;`)

	b := NewBuilder(customBuildOptions(t, logPath))
	res := b.Build()
	if res.Error == nil || !strings.Contains(res.Error.Error(), "custom build script failed") {
		t.Fatalf("err = %v, want the script failure", res.Error)
	}

	log := readLog(t, logPath)
	if !before(log, "config device override "+BuildContainer, "start "+BuildContainer) {
		t.Errorf("NIC anti-spoofing keys must be set before the start:\n%s", log)
	}
	if !before(log, "start "+BuildContainer, "net boot") {
		t.Errorf("the boot block must follow the start:\n%s", log)
	}
	if !before(log, "net boot", "net apply") {
		t.Errorf("the policy must be applied after the boot block:\n%s", log)
	}
	if !before(log, "net apply", "file push") {
		t.Errorf("the policy must be in place before the first build asset push:\n%s", log)
	}
	if !before(log, "delete "+BuildContainer, "net teardown") {
		t.Errorf("the teardown must follow the container delete:\n%s", log)
	}
	if strings.Contains(log, "publish "+BuildContainer) {
		t.Errorf("a failed build must not publish:\n%s", log)
	}
}

// A policy the host cannot enforce stops the build before any Incus work.
func TestBuild_CheckError_NoLaunch(t *testing.T) {
	fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted, checkErr: errors.New("nft not available")}
	logPath := useFakeNetwork(t, fake, "")

	b := NewBuilder(customBuildOptions(t, logPath))
	res := b.Build()
	if res.Error == nil || !strings.Contains(res.Error.Error(), "nft not available") {
		t.Fatalf("err = %v, want the Check error", res.Error)
	}
	log := readLog(t, logPath)
	if strings.Contains(log, "init ") || strings.Contains(log, "start "+BuildContainer) {
		t.Errorf("a refused Check must not create the container:\n%s", log)
	}
}

// A policy that cannot be applied on the running container fails the build,
// deletes the container and tears the partial rules down without publishing.
func TestBuild_ApplyError_CleansUp(t *testing.T) {
	fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted, applyErr: errors.New("nft rules failed")}
	logPath := useFakeNetwork(t, fake, `*"ip -4 addr show"*) echo "inet 10.0.0.2/24 brd +" ;;`)

	b := NewBuilder(customBuildOptions(t, logPath))
	res := b.Build()
	if res.Error == nil || !strings.Contains(res.Error.Error(), "nft rules failed") {
		t.Fatalf("err = %v, want the Apply error", res.Error)
	}
	log := readLog(t, logPath)
	if !strings.Contains(log, "delete "+BuildContainer) {
		t.Errorf("the container must be deleted:\n%s", log)
	}
	if !strings.Contains(log, "net teardown") {
		t.Errorf("the partial rules must be torn down:\n%s", log)
	}
	if strings.Contains(log, "publish "+BuildContainer) {
		t.Errorf("a failed policy must not publish:\n%s", log)
	}
}

// Ctrl-C during the build script: the watcher force-stops the container so the
// exec returns, the build reports ErrInterrupted, and cleanup still deletes
// the container and tears the rules down without publishing.
func TestBuild_Interrupt(t *testing.T) {
	fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted}
	done := filepath.Join(t.TempDir(), "stopped")
	logPath := useFakeNetwork(t, fake,
		`*"ip -4 addr show"*) echo "inet 10.0.0.2/24 brd +" ;;
*"bash -c /tmp/build.sh"*) kill -TERM $PPID; i=0; while [ ! -f `+done+` ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done; exit 1 ;;
*"stop"*) touch `+done+` ;;`)

	b := NewBuilder(customBuildOptions(t, logPath))
	res := b.Build()
	if !errors.Is(res.Error, ErrInterrupted) {
		t.Fatalf("err = %v, want ErrInterrupted", res.Error)
	}
	log := readLog(t, logPath)
	if !strings.Contains(log, "delete "+BuildContainer) {
		t.Errorf("the interrupted build must delete the container:\n%s", log)
	}
	if !strings.Contains(log, "net teardown") {
		t.Errorf("the interrupted build must tear the rules down:\n%s", log)
	}
	if strings.Contains(log, "publish "+BuildContainer) {
		t.Errorf("an interrupted build must not publish:\n%s", log)
	}
}

// The caller's [network] config reaches the policy enforcer unchanged.
func TestNewBuilder_PassesNetworkConfig(t *testing.T) {
	on := true
	cfg := &config.NetworkConfig{Mode: config.NetworkModeRestricted, BlockMetadataEndpoint: &on}
	var got *config.NetworkConfig
	orig := newBuildNetwork
	t.Cleanup(func() { newBuildNetwork = orig })
	newBuildNetwork = func(c *config.NetworkConfig, _ string, _ *logger.SessionLogger) buildNetwork {
		got = c
		return &fakeBuildNetwork{}
	}

	NewBuilder(BuildOptions{Network: cfg, Logger: func(string) {}})
	if got != cfg {
		t.Errorf("BuildOptions.Network = %v, want the caller's config", got)
	}
}
