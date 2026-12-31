package image

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// fakeBuildNetwork is a buildNetwork that appends each call to the same log
// file the incus stub writes to, so one file orders the build against the
// policy steps. Any step can be made to fail.
type fakeBuildNetwork struct {
	logPath    string
	mode       config.NetworkMode
	checkErr   error
	bootErr    error
	applyErr   error
	applyFn    func() // runs inside Apply, e.g. to raise SIGTERM at that step
	teardownFn func() // runs inside Teardown, i.e. during the builder's cleanup
	calls      []string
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
	if f.applyFn != nil {
		f.applyFn()
	}
	return f.applyErr
}

func (f *fakeBuildNetwork) Teardown() {
	f.record("teardown")
	if f.teardownFn != nil {
		f.teardownFn()
	}
}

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

// before reports whether marker a appears before marker b in the log.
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

// A boot block that cannot be installed fails the build before the policy is
// applied: the container is deleted and its partial rules torn down.
func TestBuild_BlockBootError_FailsBuild(t *testing.T) {
	fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted, bootErr: errors.New("boot block failed")}
	logPath := useFakeNetwork(t, fake, `*"ip -4 addr show"*) echo "inet 10.0.0.2/24 brd +" ;;`)

	b := NewBuilder(customBuildOptions(t, logPath))
	res := b.Build()
	if res.Error == nil || !strings.Contains(res.Error.Error(), "boot block failed") {
		t.Fatalf("err = %v, want the boot-block error", res.Error)
	}
	log := readLog(t, logPath)
	if strings.Contains(log, "net apply") {
		t.Errorf("a failed boot block must stop the build before the policy:\n%s", log)
	}
	if !strings.Contains(log, "delete "+BuildContainer) {
		t.Errorf("the container must be deleted:\n%s", log)
	}
	if !strings.Contains(log, "net teardown") {
		t.Errorf("the partial rules must be torn down:\n%s", log)
	}
}

// The eth0 anti-spoofing keys are set before the start, and a restricted build
// cannot enforce its rules without them: it fails closed. Open mode only warns.
func TestLaunchBuildContainer_NICKeysFailure(t *testing.T) {
	failing := `*"config device"*) echo "no such device" >&2; exit 1 ;;`

	t.Run("restricted fails", func(t *testing.T) {
		fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted}
		useFakeNetwork(t, fake, failing)
		b := NewBuilder(BuildOptions{BaseImage: "coi-base", Logger: func(string) {}})
		err := b.launchBuildContainer()
		if err == nil || !strings.Contains(err.Error(), "NIC anti-spoofing") {
			t.Fatalf("err = %v, want the NIC anti-spoofing failure", err)
		}
	})

	t.Run("open warns", func(t *testing.T) {
		fake := &fakeBuildNetwork{mode: config.NetworkModeOpen}
		useFakeNetwork(t, fake, failing)
		var logged []string
		b := NewBuilder(BuildOptions{BaseImage: "coi-base", Logger: func(m string) { logged = append(logged, m) }})
		if err := b.launchBuildContainer(); err != nil {
			t.Fatalf("open mode must not fail on the keys: %v", err)
		}
		if !strings.Contains(strings.Join(logged, "\n"), "NIC security hardening not applied") {
			t.Errorf("open mode must warn; logged %q", logged)
		}
	})
}

// Ctrl-C while the netplan step waits: the build ends as interrupted before the
// policy is applied, so no rule is installed for a container that is leaving.
func TestBuild_InterruptBeforePolicy(t *testing.T) {
	fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted}
	logPath := useFakeNetwork(t, fake, `*"ip -4 addr show"*) kill -TERM $PPID; sleep 0.3 ;;`)

	b := NewBuilder(customBuildOptions(t, logPath))
	res := b.Build()
	if !errors.Is(res.Error, ErrInterrupted) {
		t.Fatalf("err = %v, want ErrInterrupted", res.Error)
	}
	log := readLog(t, logPath)
	if strings.Contains(log, "net apply") {
		t.Errorf("the policy must not be applied after an interrupt:\n%s", log)
	}
	if !strings.Contains(log, "net teardown") {
		t.Errorf("the interrupted build must tear the rules down:\n%s", log)
	}
}

// Ctrl-C during the publish: even when the publish finishes, the build reports
// the interrupt and the alias is not moved to the new image.
func TestBuild_InterruptDuringPublish(t *testing.T) {
	aliasFile := filepath.Join(t.TempDir(), "alias")
	fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted}
	logPath := useFakeNetwork(t, fake,
		`*"ip -4 addr show"*) echo "inet 10.0.0.2/24 brd +" ;;
*"bash -c /tmp/build.sh"*) exit 0 ;;
*"publish `+BuildContainer+`"*) echo "$*" | sed -n 's/.*--alias \([^ ]*\).*/\1/p' > `+aliasFile+`; kill -TERM $PPID; sleep 0.3 ;;
*"image list"*) echo "[{\"fingerprint\":\"f00d\",\"aliases\":[{\"name\":\"$(cat `+aliasFile+`)\"}]}]" ;;`)

	b := NewBuilder(customBuildOptions(t, logPath))
	res := b.Build()
	if !errors.Is(res.Error, ErrInterrupted) {
		t.Fatalf("err = %v, want ErrInterrupted", res.Error)
	}
	if res.Fingerprint == "" {
		t.Error("the published image is known: the result should carry its fingerprint")
	}
	log := readLog(t, logPath)
	if !strings.Contains(log, "publish "+BuildContainer) {
		t.Fatalf("the publish must have run:\n%s", log)
	}
	if strings.Contains(log, "image alias create") {
		t.Errorf("an interrupted build must not move the alias:\n%s", log)
	}
}

// Every step of a build can die from Ctrl-C, and each one has to report
// ErrInterrupted: `coi build --all` only ends the run when it sees that error,
// otherwise it builds straight on through the images the user asked to stop.
// The signal is raised at the step itself, so the step's own failure (the
// killed incus call) is what the builder must translate.
func TestBuild_InterruptAtEachStep(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		at    func(*fakeBuildNetwork)
	}{
		{
			name:  "launching the container",
			cases: `*"start ` + BuildContainer + `"*) kill -TERM $PPID; sleep 0.3; exit 1 ;;`,
		},
		{
			name:  "applying the policy",
			cases: `*"ip -4 addr show"*) echo "inet 10.0.0.2/24 brd +" ;;`,
			at: func(f *fakeBuildNetwork) {
				f.applyFn = func() {
					_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
					time.Sleep(300 * time.Millisecond) // let the watcher cancel the context
				}
				f.applyErr = errors.New("nft rules failed")
			},
		},
		{
			name: "waiting for the network",
			cases: `*"ip -4 addr show"*) echo "inet 10.0.0.2/24 brd +" ;;
*"exec 3<>/dev/tcp"*) kill -TERM $PPID; sleep 0.3; exit 1 ;;
*"ping -c 1"*) exit 1 ;;`,
		},
		{
			name: "publishing the image",
			cases: `*"ip -4 addr show"*) echo "inet 10.0.0.2/24 brd +" ;;
*"bash -c /tmp/build.sh"*) exit 0 ;;
*"publish ` + BuildContainer + `"*) kill -TERM $PPID; sleep 0.3; echo "publish failed" >&2; exit 1 ;;`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted}
			if tc.at != nil {
				tc.at(fake)
			}
			logPath := useFakeNetwork(t, fake, tc.cases)

			b := NewBuilder(customBuildOptions(t, logPath))
			res := b.Build()
			if !errors.Is(res.Error, ErrInterrupted) {
				t.Errorf("err = %v, want ErrInterrupted", res.Error)
			}
			log := readLog(t, logPath)
			if !strings.Contains(log, "delete "+BuildContainer) {
				t.Errorf("the interrupted build must delete the container:\n%s", log)
			}
			if !strings.Contains(log, "net teardown") {
				t.Errorf("the interrupted build must tear the rules down:\n%s", log)
			}
		})
	}
}

// Ctrl-C while the build script finishes anyway: its result is not published.
func TestBuild_InterruptInFinishedScript(t *testing.T) {
	fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted}
	logPath := useFakeNetwork(t, fake,
		`*"ip -4 addr show"*) echo "inet 10.0.0.2/24 brd +" ;;
*"bash -c /tmp/build.sh"*) kill -TERM $PPID; sleep 0.3 ;;`)

	res := NewBuilder(customBuildOptions(t, logPath)).Build()
	if !errors.Is(res.Error, ErrInterrupted) {
		t.Fatalf("err = %v, want ErrInterrupted", res.Error)
	}
	if log := readLog(t, logPath); strings.Contains(log, "publish "+BuildContainer) {
		t.Errorf("an interrupted build must not publish:\n%s", log)
	}
}

// publishedBuildCases are incus stub arms for a build that gets as far as its
// published image: the script exits with scriptExit, and the image list holds
// the version alias the publish was given.
func publishedBuildCases(t *testing.T, scriptExit string) string {
	t.Helper()
	aliasFile := filepath.Join(t.TempDir(), "alias")
	return `*"ip -4 addr show"*) echo "inet 10.0.0.2/24 brd +" ;;
*"bash -c /tmp/build.sh"*) exit ` + scriptExit + ` ;;
*"publish ` + BuildContainer + `"*) echo "$*" | sed -n 's/.*--alias \([^ ]*\).*/\1/p' > ` + aliasFile + ` ;;
*"image list"*) echo "[{\"fingerprint\":\"f00d\",\"aliases\":[{\"name\":\"$(cat ` + aliasFile + `)\"}]}]" ;;
`
}

// The steps after the cleanup run without the signal watcher, and releasing it
// cancels the same context a signal does. So their failure with no signal at
// all must keep its own cause: reporting an interrupt there makes
// `coi build --all` drop the images it has not built yet, and hides what went
// wrong.
func TestBuild_ErrorAfterCleanup(t *testing.T) {
	tests := []struct {
		name        string
		aliasCreate string
		want        string
	}{
		{
			name:        "alias update",
			aliasCreate: `echo "alias create failed" >&2; exit 1`,
			want:        "failed to create alias",
		},
		{
			name:        "user-hosts state",
			aliasCreate: `mkdir -p "$HOME/.coi/network-cache/images-with-hosts"`, // a directory, so the read fails
			want:        "failed to record user-hosts state",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted}
			logPath := useFakeNetwork(t, fake,
				publishedBuildCases(t, "0")+`*"image alias create"*) `+tc.aliasCreate+` ;;`)

			res := NewBuilder(customBuildOptions(t, logPath)).Build()
			if errors.Is(res.Error, ErrInterrupted) {
				t.Fatalf("err = %v, want the step's own failure, not an interrupt", res.Error)
			}
			if res.Error == nil || !strings.Contains(res.Error.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", res.Error, tc.want)
			}
			if res.Fingerprint == "" {
				t.Error("the image was published: the result should carry its fingerprint")
			}
		})
	}
}

// The cleanup deletes the container and its rules with the signal handler
// still in place, so a signal in it does not end the process: the build has to
// report it, whether the steps before it worked or failed.
func TestBuild_InterruptDuringCleanup(t *testing.T) {
	tests := []struct {
		name          string
		scriptExit    string
		wantPublished bool
	}{
		{name: "after a good build", scriptExit: "0", wantPublished: true},
		{name: "after a failed script", scriptExit: "1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted}
			fake.teardownFn = func() {
				_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
				time.Sleep(300 * time.Millisecond) // let the watcher cancel the context
			}
			logPath := useFakeNetwork(t, fake, publishedBuildCases(t, tc.scriptExit))

			res := NewBuilder(customBuildOptions(t, logPath)).Build()
			if !errors.Is(res.Error, ErrInterrupted) {
				t.Fatalf("err = %v, want ErrInterrupted", res.Error)
			}
			if res.Success {
				t.Error("an interrupted build must not report success")
			}
			if got := res.Fingerprint != ""; got != tc.wantPublished {
				t.Errorf("fingerprint = %q, want one: %v", res.Fingerprint, tc.wantPublished)
			}
			log := readLog(t, logPath)
			if got := strings.Contains(log, "publish "+BuildContainer); got != tc.wantPublished {
				t.Errorf("published = %v, want %v:\n%s", got, tc.wantPublished, log)
			}
			if strings.Contains(log, "image alias create") {
				t.Errorf("an interrupted build must not move the alias:\n%s", log)
			}
		})
	}
}
