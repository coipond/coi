package health

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
)

func TestVMCheckName(t *testing.T) {
	for in, want := range map[string]string{"/dev/kvm": "vm_kvm", "/dev/vhost-vsock": "vm_vhost_vsock", "virtiofsd": "vm_virtiofsd"} {
		if got := vmCheckName(in); got != want {
			t.Errorf("vmCheckName(%q) = %q, want %q", in, got, want)
		}
	}
}

// CheckVMHost always reports the three requirements, as ok or failed.
func TestCheckVMHost_ThreeRequirements(t *testing.T) {
	got := CheckVMHost()
	for _, n := range []string{"vm_kvm", "vm_vhost_vsock", "vm_virtiofsd"} {
		c, ok := got[n]
		if !ok || (c.Status != StatusOK && c.Status != StatusFailed) {
			t.Errorf("%s = %+v", n, c)
		}
	}
	if len(got) != 3 {
		t.Errorf("checks = %v", got)
	}
}

// The VM section is shown only when backend = "vm".
func TestRunAllChecks_VMSectionOnlyForVMBackend(t *testing.T) {
	for _, tc := range []struct {
		backend string
		want    bool
	}{{"container", false}, {"vm", true}} {
		cfg := config.GetDefaultConfig()
		cfg.Container.Backend = tc.backend
		res := RunAllChecks(cfg, false)
		_, has := res.Checks["vm_kvm"]
		if has != tc.want {
			t.Errorf("backend %q: vm_kvm present = %v, want %v", tc.backend, has, tc.want)
		}
	}
}

// fakeHealthIncus puts an `incus` first on PATH that reports the given server
// version and image list (JSON) and logs every call to the returned file.
func fakeHealthIncus(t *testing.T, version, images string) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	script := `#!/bin/sh
echo "$*" >> ` + log + `
case "$*" in
*" version"*|"version") printf 'Client version: ` + version + `\nServer version: ` + version + `\n' ;;
*"image list"*) cat <<'JSON'
` + images + `
JSON
;;
*" info"*) exit 0 ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

func imageJSON(typ string, aliases ...string) string {
	var as []string
	for _, a := range aliases {
		as = append(as, `{"name":"`+a+`"}`)
	}
	return `[{"fingerprint":"abcdef0123456789","type":"` + typ + `","created_at":"` + time.Now().UTC().Format(time.RFC3339) + `","aliases":[` + strings.Join(as, ",") + `]}]`
}

// With backend = "vm" the image and image-age checks look at the image a VM
// session launches (the stored "-vm" alias), not at the container image.
func TestRunAllChecks_VMImageChecksUseTheLaunchImage(t *testing.T) {
	for _, tc := range []struct {
		name, backend, configured, stored string
	}{
		{"vm default image", "vm", "", "coi-default-vm"},
		{"vm custom image", "vm", "my-img", "my-img-vm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeHealthIncus(t, "7.7", imageJSON("virtual-machine", tc.stored))
			cfg := config.GetDefaultConfig()
			cfg.Container.Backend = tc.backend
			cfg.Container.Image = tc.configured
			res := RunAllChecks(cfg, false)
			if got := res.Checks["image"]; got.Status != StatusOK || !strings.HasPrefix(got.Message, tc.stored+" ") {
				t.Errorf("image = %s %q, want OK naming %s", got.Status, got.Message, tc.stored)
			}
			if got := res.Checks["image_age"]; got.Status != StatusOK {
				t.Errorf("image_age = %s %q, want OK for %s", got.Status, got.Message, tc.stored)
			}
		})
	}
}

// The container backend keeps checking the container image.
func TestRunAllChecks_ContainerImageMissingNamesTheContainerImage(t *testing.T) {
	fakeHealthIncus(t, "7.7", "[]")
	cfg := config.GetDefaultConfig()
	cfg.Container.Image = "container-only-image"
	res := RunAllChecks(cfg, false)
	if got := res.Checks["image"]; got.Status != StatusFailed || !strings.Contains(got.Message, "'container-only-image' not found") {
		t.Errorf("image = %s %q, want failed naming container-only-image", got.Status, got.Message)
	}
}

// A VM host that built only the VM image is not told the container image is
// missing, and one that has only the container image is told which one is not.
func TestRunAllChecks_VMImageMissingNamesTheVMImage(t *testing.T) {
	// A name of its own: container.ImageExists remembers an image it found.
	fakeHealthIncus(t, "7.7", imageJSON("container", "only-built-as-container"))
	cfg := config.GetDefaultConfig()
	cfg.Container.Backend = "vm"
	cfg.Container.Image = "only-built-as-container"
	res := RunAllChecks(cfg, false)
	got := res.Checks["image"]
	if got.Status != StatusFailed || !strings.Contains(got.Message, "'only-built-as-container-vm' not found") {
		t.Errorf("image = %s %q, want failed naming only-built-as-container-vm", got.Status, got.Message)
	}
	if age := res.Checks["image_age"]; !strings.Contains(age.Message, "'only-built-as-container-vm' not found") {
		t.Errorf("image_age = %q, want it to name coi-default-vm", age.Message)
	}
}

var wantProbeChecks = []string{"container_connectivity", "network_restriction", "secret_masking", "host_credential_isolation"}

// The four probes launch a container, which says nothing about a VM session:
// with backend = "vm" none is run and none reports OK; each is a warning that
// says why, and no instance is created.
func TestRunAllChecks_VMContainerProbesAreNotRun(t *testing.T) {
	log := fakeHealthIncus(t, "7.7", imageJSON("virtual-machine", "coi-default-vm"))
	cfg := config.GetDefaultConfig()
	cfg.Container.Backend = "vm"
	res := RunAllChecks(cfg, false)
	for _, name := range wantProbeChecks {
		got, ok := res.Checks[name]
		if !ok {
			t.Errorf("%s is missing from the report", name)
			continue
		}
		if got.Status != StatusWarning || !strings.Contains(got.Message, "Not run: backend = vm (container probe)") {
			t.Errorf("%s = %s %q, want a warning \"Not run: backend = vm (container probe)\"", name, got.Status, got.Message)
		}
	}
	calls, _ := os.ReadFile(log)
	for _, bad := range []string{" init ", " launch ", "init coi-health", " start "} {
		if strings.Contains(string(calls), bad) {
			t.Errorf("a probe created an instance (%q in the incus calls):\n%s", bad, calls)
		}
	}
}

// With the container backend the probes are still run (they skip on their own
// when the image is missing, which is what this fake reports).
func TestRunAllChecks_ContainerBackendStillRunsTheProbes(t *testing.T) {
	fakeHealthIncus(t, "7.7", "[]")
	cfg := config.GetDefaultConfig()
	res := RunAllChecks(cfg, false)
	for _, name := range wantProbeChecks {
		if got := res.Checks[name]; strings.Contains(got.Message, "Not run: backend = vm") {
			t.Errorf("%s = %q on the container backend", name, got.Message)
		}
	}
}

// With backend = "vm" the Incus check fails below the VM minimum (7.7) and
// says why; the container backend keeps its own minimum (6.1).
func TestRunAllChecks_VMIncusBelowMinimumFails(t *testing.T) {
	for _, tc := range []struct {
		backend, version string
		wantFailed       bool
	}{
		{"vm", "7.6", true},
		{"vm", "7.7", false},
		{"vm", "8.0", false},
		{"container", "7.6", false},
		{"container", "6.1", false},
	} {
		t.Run(tc.backend+" "+tc.version, func(t *testing.T) {
			fakeHealthIncus(t, tc.version, "[]")
			cfg := config.GetDefaultConfig()
			cfg.Container.Backend = tc.backend
			got := RunAllChecks(cfg, false).Checks["incus"]
			if tc.wantFailed {
				if got.Status != StatusFailed || !strings.Contains(got.Message, "7.7") || !strings.Contains(got.Message, `backend = "vm"`) {
					t.Errorf("incus = %s %q, want failed naming 7.7 and the VM backend", got.Status, got.Message)
				}
			} else if got.Status != StatusOK {
				t.Errorf("incus = %s %q, want OK", got.Status, got.Message)
			}
		})
	}
}

// A VM host whose Incus version cannot be read is refused, as coi shell does:
// an unreadable version proves nothing about a minimum.
func TestRunAllChecks_VMIncusVersionUnreadableFails(t *testing.T) {
	fakeHealthIncus(t, "garbage", "[]")
	cfg := config.GetDefaultConfig()
	cfg.Container.Backend = "vm"
	got := RunAllChecks(cfg, false).Checks["incus"]
	if got.Status != StatusFailed || !strings.Contains(got.Message, "7.7") {
		t.Errorf("incus = %s %q, want failed naming 7.7", got.Status, got.Message)
	}
}
