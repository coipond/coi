package container

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// fakeQueryIncus logs "<method> <body length>" per `incus query` call and
// saves each PATCH body; GET answers with an instance description.
func fakeQueryIncus(t *testing.T) (logPath, bodyDir string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	bodyDir = t.TempDir()
	script := `#!/bin/sh
case "$3" in
  GET) echo "GET $4" >> ` + logPath + `; echo '{"description":"keep me","devices":{}}' ;;
  PATCH) n=$(ls ` + bodyDir + ` | wc -l); printf '%s' "$5" > ` + bodyDir + `/$n.json; echo "PATCH ${#5} $6" >> ` + logPath + ` ;;
  *) echo "$*" >> ` + logPath + ` ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath, bodyDir
}

func diskMounts(n int, pad string) []DiskMount {
	out := make([]DiskMount, n)
	for i := range out {
		s := strconv.Itoa(i)
		out[i] = DiskMount{Name: "protect-" + s, Source: "/host/" + pad + s, Path: "/workspace/" + pad + s, Readonly: true}
	}
	return out
}

func TestMountDisks_OnePatchForManyDevices(t *testing.T) {
	logPath, bodyDir := fakeQueryIncus(t)
	m := &Manager{ContainerName: "c1"}

	mounts := diskMounts(500, "")
	mounts[3].Shift = true
	if err := m.MountDisks(mounts); err != nil {
		t.Fatal(err)
	}
	got := calls(t, logPath)
	if len(got) != 2 || !strings.HasPrefix(got[0], "GET /1.0/instances/c1?project=") || !strings.HasPrefix(got[1], "PATCH ") {
		t.Fatalf("want one GET and one PATCH, got %v", got)
	}

	b, err := os.ReadFile(filepath.Join(bodyDir, "0.json"))
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Description string                       `json:"description"`
		Devices     map[string]map[string]string `json:"devices"`
	}
	if err := json.Unmarshal(b, &body); err != nil {
		t.Fatal(err)
	}
	if body.Description != "keep me" {
		t.Errorf("description must be sent back, got %q", body.Description)
	}
	want := map[string]string{"type": "disk", "source": "/host/7", "path": "/workspace/7", "readonly": "true"}
	if len(body.Devices) != 500 || len(body.Devices["protect-7"]) != len(want) {
		t.Fatalf("devices = %d, protect-7 = %v", len(body.Devices), body.Devices["protect-7"])
	}
	for k, v := range want {
		if body.Devices["protect-7"][k] != v {
			t.Errorf("protect-7 %s = %q, want %q", k, body.Devices["protect-7"][k], v)
		}
	}
	if body.Devices["protect-3"]["shift"] != "true" {
		t.Errorf("Shift mount must send shift=true, got %v", body.Devices["protect-3"])
	}
}

// A body over the argument limit is split; every chunk stays under it.
func TestMountDisks_ChunksLargeBodies(t *testing.T) {
	logPath, bodyDir := fakeQueryIncus(t)
	m := &Manager{ContainerName: "c1"}

	if err := m.MountDisks(diskMounts(2000, strings.Repeat("x", 60))); err != nil {
		t.Fatal(err)
	}
	patches := 0
	for _, c := range calls(t, logPath) {
		f := strings.Fields(c)
		if f[0] != "PATCH" {
			continue
		}
		patches++
		if n, _ := strconv.Atoi(f[1]); n > 128*1024 {
			t.Errorf("PATCH body %d bytes exceeds MAX_ARG_STRLEN", n)
		}
	}
	if patches < 2 {
		t.Errorf("expected the body to be split, got %d PATCH calls", patches)
	}

	names := map[string]bool{}
	for i := range patches {
		b, err := os.ReadFile(filepath.Join(bodyDir, strconv.Itoa(i)+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			Devices map[string]json.RawMessage `json:"devices"`
		}
		if err := json.Unmarshal(b, &body); err != nil {
			t.Fatal(err)
		}
		for n := range body.Devices {
			names[n] = true
		}
	}
	for i := range 2000 {
		if !names["protect-"+strconv.Itoa(i)] {
			t.Errorf("device protect-%d missing from the PATCH bodies", i)
		}
	}
}

func TestMountDisks_NoMountsNoCalls(t *testing.T) {
	logPath, _ := fakeQueryIncus(t)
	if err := (&Manager{ContainerName: "c1"}).MountDisks(nil); err != nil {
		t.Fatal(err)
	}
	if got := calls(t, logPath); len(got) != 0 {
		t.Errorf("expected no incus calls, got %v", got)
	}
}

// A refused device carries Incus's message, not only the exit status.
func TestMountDisk_ErrorCarriesIncusMessage(t *testing.T) {
	fakeIncusScript(t, `echo "Error: The device already exists" >&2; exit 1`)
	err := (&Manager{ContainerName: "c1"}).MountDisk("protect-vscode", "/ws/.vscode", "/workspace/.vscode", false, true)
	if err == nil || !strings.Contains(err.Error(), "The device already exists") {
		t.Fatalf("want an error with the Incus message, got %v", err)
	}
}

// A recognized failure additionally matches its sentinel, so `coi container
// mount` can exit 3 or 4; the message keeps the Incus text.
func TestMountDisk_ClassifiesRecognizedFailure(t *testing.T) {
	fakeIncusScript(t, `echo "Error: The incus daemon doesn't appear to be started (socket path: /x)" >&2; exit 1`)
	err := (&Manager{ContainerName: "c1"}).MountDisk("m", "/ws", "/workspace/m", false, false)
	if !errors.Is(err, ErrIncusUnavailable) {
		t.Fatalf("want ErrIncusUnavailable, got %v", err)
	}
	if !strings.Contains(err.Error(), "doesn't appear to be started") {
		t.Errorf("error text = %q, want the Incus message", err)
	}
}

// The config keys go into the last PATCH only: a failure before it must not
// leave them set.
func TestMountDisksWithConfig(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mounts []DiskMount
	}{
		{"one body", diskMounts(1, "")},
		{"split bodies", diskMounts(2000, strings.Repeat("x", 60))},
		{"no devices", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logPath, bodyDir := fakeQueryIncus(t)
			m := &Manager{ContainerName: "c1"}
			if err := m.MountDisksWithConfig(tt.mounts, map[string]string{"user.k": "v"}); err != nil {
				t.Fatal(err)
			}
			patches := len(calls(t, logPath)) - 1
			if patches < 1 {
				t.Fatal("no PATCH")
			}
			for i := range patches {
				b, err := os.ReadFile(filepath.Join(bodyDir, strconv.Itoa(i)+".json"))
				if err != nil {
					t.Fatal(err)
				}
				if got, want := strings.Contains(string(b), `"config":{"user.k":"v"}`), i == patches-1; got != want {
					t.Errorf("PATCH %d of %d sets the config = %v, want %v", i+1, patches, got, want)
				}
			}
		})
	}
}
