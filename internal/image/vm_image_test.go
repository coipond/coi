package image

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/instance"
)

// vmIndexFixture mirrors the shape of
// https://images.linuxcontainers.org/streams/v1/images.json (verified
// 2026-12-11): products carry "aliases", versions carry typed items.
const vmIndexFixture = `{
  "products": {
    "ubuntu:resolute:amd64:default": {
      "aliases": "ubuntu/resolute/default,ubuntu/26.04/default,ubuntu/resolute,ubuntu/26.04",
      "arch": "amd64", "os": "Ubuntu", "variant": "default",
      "versions": {
        "20261209_07:42": {"items": {
          "incus.tar.xz": {"ftype": "incus.tar.xz", "path": "old/incus.tar.xz", "sha256": "aa"},
          "disk-kvm.img": {"ftype": "disk-kvm.img", "path": "old/disk.qcow2", "sha256": "bb"}}},
        "20261210_07:42": {"items": {
          "incus.tar.xz": {"ftype": "incus.tar.xz", "path": "new/incus.tar.xz", "sha256": "cc"},
          "disk-kvm.img": {"ftype": "disk-kvm.img", "path": "new/disk.qcow2", "sha256": "dd"},
          "squashfs": {"ftype": "squashfs", "path": "new/rootfs.squashfs", "sha256": "ee"}}}
      }
    },
    "ubuntu:resolute:amd64:cloud": {
      "aliases": "ubuntu/26.04/cloud",
      "arch": "amd64", "os": "Ubuntu", "variant": "cloud",
      "versions": {"20261210_07:42": {"items": {
        "incus.tar.xz": {"ftype": "incus.tar.xz", "path": "cloud/incus.tar.xz", "sha256": "11"},
        "disk-kvm.img": {"ftype": "disk-kvm.img", "path": "cloud/disk.qcow2", "sha256": "22"}}}}
    },
    "ubuntu:resolute:arm64:default": {
      "aliases": "ubuntu/26.04",
      "arch": "arm64", "os": "Ubuntu", "variant": "default",
      "versions": {"20261210_07:42": {"items": {
        "incus.tar.xz": {"ftype": "incus.tar.xz", "path": "arm/incus.tar.xz", "sha256": "33"},
        "disk-kvm.img": {"ftype": "disk-kvm.img", "path": "arm/disk.qcow2", "sha256": "44"}}}}
    },
    "debian:trixie:amd64:default": {
      "aliases": "debian/13",
      "arch": "amd64", "os": "Debian", "variant": "default",
      "versions": {"20261210_05:24": {"items": {
        "incus.tar.xz": {"ftype": "incus.tar.xz", "path": "deb/incus.tar.xz", "sha256": "55"},
        "disk-kvm.img": {"ftype": "disk-kvm.img", "path": "deb/disk.qcow2", "sha256": "66"}}}}
    },
    "ubuntu:noble:amd64:default": {
      "aliases": "ubuntu/24.04",
      "arch": "amd64", "os": "Ubuntu", "variant": "default",
      "versions": {"20261210_07:42": {"items": {
        "incus.tar.xz": {"ftype": "incus.tar.xz", "path": "noble/incus.tar.xz", "sha256": "77"}}}}
    }
  }
}`

func TestFetchUbuntuVMImageURLs_PicksLatestDefaultVariantForArch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(vmIndexFixture))
	}))
	defer srv.Close()
	origURL, origBase := vmStreamsURL, vmBaseURL
	vmStreamsURL, vmBaseURL = srv.URL, "https://example.invalid/"
	t.Cleanup(func() { vmStreamsURL, vmBaseURL = origURL, origBase })

	metaURL, diskURL, metaSha, diskSha, err := fetchUbuntuVMImageURLs("26.04", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if metaURL != "https://example.invalid/new/incus.tar.xz" || diskURL != "https://example.invalid/new/disk.qcow2" {
		t.Errorf("urls = %q, %q", metaURL, diskURL)
	}
	if metaSha != "cc" || diskSha != "dd" {
		t.Errorf("sha256 = %q, %q", metaSha, diskSha)
	}
	if _, _, _, _, err := fetchUbuntuVMImageURLs("26.04", "arm64"); err != nil {
		t.Errorf("arm64: %v", err)
	}
}

func TestFetchUbuntuVMImageURLs_Errors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(vmIndexFixture))
	}))
	defer srv.Close()
	origURL := vmStreamsURL
	vmStreamsURL = srv.URL
	t.Cleanup(func() { vmStreamsURL = origURL })

	for _, tc := range []struct{ name, version, arch, want string }{
		{"unknown release", "99.04", "amd64", "not found in the Incus image index"},
		{"unknown arch", "26.04", "riscv64", "not found in the Incus image index"},
		{"no disk item", "24.04", "amd64", "disk-kvm.img not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, _, err := fetchUbuntuVMImageURLs(tc.version, tc.arch)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

// An item without a checksum is never imported unverified.
func TestSelectUbuntuVMImage_RefusesMissingChecksum(t *testing.T) {
	streams := vmStreams{Products: map[string]vmProduct{"p": {
		Aliases: "ubuntu/26.04", Arch: "amd64", OS: "Ubuntu", Variant: "default",
		Versions: map[string]vmVersions{"v": {Items: map[string]canonicalItem{
			"a": {Ftype: "incus.tar.xz", Path: "m", Sha256: "x"},
			"b": {Ftype: "disk-kvm.img", Path: "d"},
		}}},
	}}}
	if _, _, _, _, err := selectUbuntuVMImage(streams, "26.04", "amd64"); err == nil || !strings.Contains(err.Error(), "no sha256") {
		t.Errorf("err = %v, want the unverified-import refusal", err)
	}
}

// The download path verifies the checksum the index gave.
func TestDownloadToTemp_VMDiskChecksumMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not the disk"))
	}))
	defer srv.Close()
	if _, err := downloadToTemp(srv.URL+"/disk.qcow2", "00ff", metaClient, nil); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Errorf("err = %v, want a sha256 mismatch", err)
	}
}

func TestVMAliasNamespace(t *testing.T) {
	if got := VMBaseAlias("26.04"); got != "coi-ubuntu-26.04-vm" {
		t.Errorf("VMBaseAlias = %q", got)
	}
	// The VM base alias is its own alias, distinct from the container one, and
	// the cache prune matches it with the same version rule.
	if VMBaseAlias("26.04") == "coi-ubuntu-26.04" {
		t.Error("the VM base alias collides with the container base namespace")
	}
	if m := ubuntuCacheAlias.FindStringSubmatch(VMBaseAlias("26.04")); m == nil || m[1] != "26.04" {
		t.Errorf("the cache prune does not match the VM base alias: %v", m)
	}

	c := NewBuilder(BuildOptions{AliasName: CoiAlias, Instance: instance.Container()})
	v := NewBuilder(BuildOptions{AliasName: CoiAlias, Instance: instance.VM()})
	if c.Alias() != "coi-default" || v.Alias() != "coi-default-vm" {
		t.Errorf("aliases = %q, %q", c.Alias(), v.Alias())
	}
	// The VM alias starts with the container alias; version listing guards
	// against that (TestListVersions_VMAliasIsNotAVersion).
	if !strings.HasSuffix(v.Alias(), "-vm") {
		t.Errorf("VM alias %q lacks the -vm suffix", v.Alias())
	}
}

func TestCheckInstanceSupport(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts BuildOptions
		want string
	}{
		{"no instance type", BuildOptions{ImageType: "coi", BaseImage: BaseImage}, "no instance type"},
		{"container custom ok", BuildOptions{ImageType: "custom", Instance: instance.Container()}, ""},
		{"vm coi ok", BuildOptions{ImageType: "coi", BaseImage: "ubuntu:26.04", Instance: instance.VM()}, ""},
		{"vm custom", BuildOptions{ImageType: "custom", BaseImage: "ubuntu:26.04", Instance: instance.VM()}, `image type "custom" is not supported with [container] backend = "vm"`},
		{"vm non-ubuntu base", BuildOptions{ImageType: "coi", BaseImage: "images:debian/13", Instance: instance.VM()}, `base "images:debian/13" is not supported with [container] backend = "vm"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := NewBuilder(tc.opts).checkInstanceSupport()
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

// A refused build makes no Incus call.
func TestBuild_VMRefusalBeforeIncus(t *testing.T) {
	log := fakeIncusCases(t, "")
	res := NewBuilder(BuildOptions{ImageType: "custom", AliasName: "x", BaseImage: "ubuntu:26.04", Instance: instance.VM(), Logger: func(string) {}}).Build()
	if res.Error == nil || !strings.Contains(res.Error.Error(), "not supported with [container] backend = \"vm\"") {
		t.Fatalf("err = %v", res.Error)
	}
	if b, _ := os.ReadFile(log); strings.TrimSpace(string(b)) != "" {
		t.Errorf("incus was called:\n%s", b)
	}
}

func TestBuildScriptEnv_InstanceType(t *testing.T) {
	t.Setenv("COI_APT_MIRROR", "")
	if env := buildScriptEnv(nil, false, instance.KindVM); env["COI_INSTANCE_TYPE"] != "vm" {
		t.Errorf("vm env = %v", env)
	}
	// A container build passes nothing: build.sh builds the container image
	// when COI_INSTANCE_TYPE is unset.
	if env := buildScriptEnv(nil, false, instance.KindContainer); env != nil {
		t.Errorf("container env = %v, want nil", env)
	}
	b := NewBuilder(BuildOptions{Instance: instance.VM()})
	if got := b.buildScriptExecOpts().Env["COI_INSTANCE_TYPE"]; got != "vm" {
		t.Errorf("exec opts COI_INSTANCE_TYPE = %q", got)
	}
}

// fakeIncusBody puts an incus on PATH that logs its argv and runs body.
func fakeIncusBody(t *testing.T, body string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"$*\" >> " + logPath + "\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func shortAgentWait(t *testing.T) {
	t.Helper()
	origT, origI := vmAgentTimeout, vmAgentPollInterval
	vmAgentTimeout, vmAgentPollInterval = 150*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { vmAgentTimeout, vmAgentPollInterval = origT, origI })
}

func TestWaitForAgent_TimeoutNamesTheAgent(t *testing.T) {
	shortAgentWait(t)
	fakeIncusBody(t, `echo "Error: VM agent isn't currently running" >&2; exit 1`)
	b := NewBuilder(BuildOptions{Instance: instance.VM(), Logger: func(string) {}})
	err := b.waitForAgent()
	if err == nil || !strings.Contains(err.Error(), "incus-agent in VM "+BuildContainer+" not ready") {
		t.Fatalf("err = %v, want the agent timeout", err)
	}
}

func TestWaitForAgent_ReturnsOnceAgentAnswers(t *testing.T) {
	shortAgentWait(t)
	counter := filepath.Join(t.TempDir(), "n")
	// Fails twice, then succeeds.
	fakeIncusBody(t, `n=$(cat `+counter+` 2>/dev/null || echo 0); n=$((n+1)); echo $n > `+counter+`; [ "$n" -ge 3 ] || { echo "agent not running" >&2; exit 1; }`)
	b := NewBuilder(BuildOptions{Instance: instance.VM(), Logger: func(string) {}})
	if err := b.waitForAgent(); err != nil {
		t.Fatal(err)
	}
	if n, _ := os.ReadFile(counter); strings.TrimSpace(string(n)) != "3" {
		t.Errorf("exec attempts = %q, want 3", n)
	}
}

// A container image the user named "foo-vm" is not the VM image of "foo": the
// build's exists-check looks at the image's real type, not the alias.
func TestBuild_ExistingImageOfOtherKindIsAnError(t *testing.T) {
	fakeIncusBody(t, `case "$*" in
  *"image list"*) echo '[{"fingerprint":"a","type":"container","aliases":[{"name":"kindcheck-foo-vm"}]}]' ;;
esac`)
	b := NewBuilder(BuildOptions{AliasName: "kindcheck-foo", ImageType: "coi", BaseImage: "ubuntu:26.04", Instance: instance.VM(), Logger: func(string) {}})
	res := b.Build()
	if res.Error == nil || !strings.Contains(res.Error.Error(), `image "kindcheck-foo-vm" is of type "container" but [container] backend = "vm" needs a "virtual-machine" image`) {
		t.Fatalf("err = %v, want the image-type mismatch", res.Error)
	}
	if res.Skipped {
		t.Error("build was skipped as if the image existed")
	}
}

// A VM is stopped gracefully before it is imaged (a forced power-off left the
// guest's rootless dockerd database corrupt in the image); a container is
// stopped with --force as before.
func TestCreateImage_VMStopsGracefully(t *testing.T) {
	for _, tc := range []struct {
		name      string
		inst      instance.Type
		wantForce bool
	}{{"vm", instance.VM(), false}, {"container", instance.Container(), true}} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeIncus(t, "v1")
			b := NewBuilder(BuildOptions{Instance: tc.inst, Description: "t", Logger: func(string) {}})
			if _, _, err := b.createImage("v1"); err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(logPath)
			var stop string
			for _, l := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(l, "stop ") || strings.Contains(l, " stop ") {
					stop = l
				}
			}
			if stop == "" || strings.Contains(stop, "--force") != tc.wantForce {
				t.Errorf("stop call = %q, want force=%v", stop, tc.wantForce)
			}
			if !tc.wantForce && !strings.HasSuffix(stop, "stop "+BuildContainer+" --timeout 120") {
				t.Errorf("vm stop call = %q, want a 120s --timeout", stop)
			}
		})
	}
}

// A VM that does not shut down in time fails the build naming the instance and
// the timeout; the stop is never retried with --force.
func TestCreateImage_VMStopTimeoutFails(t *testing.T) {
	logPath := fakeIncusBody(t, `case "$*" in *"stop "*) echo "Error: shutdown timed out" >&2; exit 1 ;; esac`)
	b := NewBuilder(BuildOptions{Instance: instance.VM(), Description: "t", Logger: func(string) {}})
	_, _, err := b.createImage("v1")
	if err == nil || !strings.Contains(err.Error(), BuildContainer) || !strings.Contains(err.Error(), "2m0s") {
		t.Fatalf("err = %v, want one naming %s and the 2m0s timeout", err, BuildContainer)
	}
	data, _ := os.ReadFile(logPath)
	if strings.Contains(string(data), "--force") || strings.Contains(string(data), "publish") {
		t.Errorf("forced stop or publish after a stop timeout:\n%s", data)
	}
}

// A real (trimmed) Incus image stream: the disk is picked by its ftype
// "disk-kvm.img" (its item key is "disk.qcow2"), the newest version wins, the
// default variant is chosen over cloud, and the metadata is incus.tar.xz, not
// the container root.tar.xz.
func TestSelectUbuntuVMImage_RealStreamFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "images-ubuntu-vm.json"))
	if err != nil {
		t.Fatal(err)
	}
	var streams vmStreams
	if err := json.Unmarshal(raw, &streams); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ version, arch, dir string }{
		{"26.04", "amd64", "ubuntu/resolute/amd64/default"},
		{"24.04", "amd64", "ubuntu/noble/amd64/default"},
		{"24.04", "arm64", "ubuntu/noble/arm64/default"},
	} {
		t.Run(tc.version+"/"+tc.arch, func(t *testing.T) {
			meta, disk, metaSha, diskSha, err := selectUbuntuVMImage(streams, tc.version, tc.arch)
			if err != nil {
				t.Fatal(err)
			}
			base := vmBaseURL + "images/" + tc.dir + "/20261211_07:42/"
			if meta != base+"incus.tar.xz" || disk != base+"disk.qcow2" {
				t.Errorf("meta %q disk %q, want under %q", meta, disk, base)
			}
			if len(metaSha) != 64 || len(diskSha) != 64 || metaSha == diskSha {
				t.Errorf("checksums meta %q disk %q", metaSha, diskSha)
			}
		})
	}
}

// A path from the unsigned index that would leave the base URL is refused, for
// either item, with an error naming the path.
func TestSelectUbuntuVMImage_RefusesEscapingPaths(t *testing.T) {
	for _, tc := range []struct{ name, path, want string }{
		{"absolute", "/etc/passwd", "is absolute"},
		{"dot-dot", "images/../../x", ".. element"},
		{"dot-dot only", "..", ".. element"},
		{"scheme", "http://evil.example/x", "has a scheme"},
		{"backslash", `images\x`, "has a backslash"},
		{"newline", "images/x\ny", "control character"},
		{"nul", "images/x\x00y", "control character"},
		{"empty", "", "empty path"},
	} {
		for _, bad := range []string{"incus.tar.xz", "disk-kvm.img"} {
			t.Run(tc.name+"/"+bad, func(t *testing.T) {
				meta, disk := canonicalItem{Ftype: "incus.tar.xz", Path: "m", Sha256: "x"}, canonicalItem{Ftype: "disk-kvm.img", Path: "d", Sha256: "y"}
				if bad == "incus.tar.xz" {
					meta.Path = tc.path
				} else {
					disk.Path = tc.path
				}
				streams := vmStreams{Products: map[string]vmProduct{"p": {
					Aliases: "ubuntu/26.04", Arch: "amd64", OS: "Ubuntu", Variant: "default",
					Versions: map[string]vmVersions{"v": {Items: map[string]canonicalItem{"a": meta, "b": disk}}},
				}}}
				_, _, _, _, err := selectUbuntuVMImage(streams, "26.04", "amd64")
				if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), bad) {
					t.Errorf("err = %v, want one naming %s and containing %q", err, bad, tc.want)
				}
			})
		}
	}
}
