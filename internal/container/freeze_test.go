package container

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFreeze(t *testing.T) {
	tests := []struct {
		name, body  string
		wantAlready bool
		wantErr     string
	}{
		{name: "running", body: "exit 0"},
		{name: "already frozen", body: `echo "Error: The container is already frozen" >&2; exit 1`, wantAlready: true},
		{name: "refused", body: `echo "Error: The instance isn't running" >&2; exit 1`, wantErr: "exit status 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeIncusScript(t, tt.body)
			already, err := Freeze(t.Context(), "c1")
			if already != tt.wantAlready || (err == nil) != (tt.wantErr == "") {
				t.Errorf("Freeze() = %v, %v, want %v and error %q", already, err, tt.wantAlready, tt.wantErr)
			}
			if b, _ := os.ReadFile(log); !strings.HasSuffix(string(b), "pause c1\n") {
				t.Errorf("calls = %q, want one pause", b)
			}
		})
	}
}

// statusFile puts an incus on PATH that lists c1 with the status in the
// returned file, and with config as its config.
func statusFile(t *testing.T, status, config string) (path, log string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "status")
	if err := os.WriteFile(path, []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
	log = fakeIncusScript(t, `case "$*" in
  *" list "*) echo "c1,$(cat `+path+`)" ;;
  *"config show "*) printf '`+config+`' ;;
esac`)
	return path, log
}

// A graceful stop would resume a frozen container with a replaced file
// readable, so one with secret masks is stopped by force.
func TestGracefulStop_ForcesAFrozenContainerWithMasks(t *testing.T) {
	const masked = `devices:\n  mask-1:\n    type: disk\n`
	for name, tt := range map[string]struct {
		status, config string
		force          bool
	}{
		"frozen, masks":    {"FROZEN", masked, true},
		"frozen, no masks": {"FROZEN", `devices: {}\n`, false},
		"running, masks":   {"RUNNING", masked, false},
	} {
		for how, stop := range map[string]func() error{
			"Stop":               func() error { return NewManager("c1").Stop(false) },
			"StopContainerQuiet": func() error { _, err := StopContainerQuiet(t.Context(), "c1", false); return err },
		} {
			t.Run(name+"/"+how, func(t *testing.T) {
				t.Setenv("HOME", t.TempDir())
				invalidateConfigCache()
				_, log := statusFile(t, tt.status, tt.config)
				if err := stop(); err != nil {
					t.Fatal(err)
				}
				b, _ := os.ReadFile(log)
				if !strings.Contains(string(b), "stop c1") || strings.Contains(string(b), "stop c1 --force") != tt.force {
					t.Errorf("want force = %v; calls:\n%s", tt.force, b)
				}
			})
		}
	}
}

// coi container stop reads the whole instance for its IP, so the check for
// secret masks needs no Incus call of its own.
func TestContainerFullJSON_FillsTheConfigCache(t *testing.T) {
	for name, tt := range map[string]struct {
		json      string
		wantCalls int
	}{
		"complete":   {`{"config":{"k":"v"},"devices":{"mask-1":{"type":"disk"}}}`, 1},
		"no devices": {`{"config":{"k":"v"}}`, 2},
	} {
		t.Run(name, func(t *testing.T) {
			invalidateConfigCache()
			t.Cleanup(invalidateConfigCache)
			log := fakeIncusScript(t, `case "$*" in
  *query*) echo '`+tt.json+`' ;;
  *"config show"*) printf 'devices:\n  mask-1:\n    type: disk\n' ;;
esac`)
			if _, err := ContainerFullJSON("c1"); err != nil {
				t.Fatal(err)
			}
			if !HasSecretMasks("c1") {
				t.Error("the mask was not found")
			}
			if b, _ := os.ReadFile(log); strings.Count(string(b), "\n") != tt.wantCalls {
				t.Errorf("want %d calls:\n%s", tt.wantCalls, b)
			}
		})
	}
}

// An answer that a config change overtook is not kept.
func TestCacheContainerJSON_DropsAStaleAnswer(t *testing.T) {
	gen := configCacheGeneration()
	invalidateConfigCache()
	t.Cleanup(invalidateConfigCache)
	cacheContainerJSON("c1", `{"devices":{}}`, gen)
	configCacheMu.Lock()
	defer configCacheMu.Unlock()
	if len(configCache) != 0 {
		t.Errorf("cache = %v, want it empty", configCache)
	}
}

func TestMountPoints(t *testing.T) {
	log := fakeIncusScript(t, `cat <<'EOF'
1 2 0:3 / / rw shared:1 - zfs a rw
4 1 0:5 /x /workspace/.env ro,relatime - zfs b rw
6 1 0:7 / /workspace/a\040b\134c ro - zfs d rw

short line
EOF`)
	got, err := MountPoints(t.Context(), "c1")
	if want := map[string]bool{"/": true, "/workspace/.env": true, `/workspace/a b\c`: true}; err != nil || !maps.Equal(got, want) {
		t.Errorf("MountPoints() = %v, %v, want %v", got, err, want)
	}
	if b, _ := os.ReadFile(log); !strings.HasSuffix(string(b), "file pull c1/proc/1/mountinfo -\n") {
		t.Errorf("calls = %q", b)
	}
	fakeIncusScript(t, `exit 1`)
	if _, err := MountPoints(t.Context(), "c1"); err == nil {
		t.Error("no error for unreadable mounts")
	}
}
