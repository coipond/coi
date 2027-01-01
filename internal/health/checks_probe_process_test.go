package health

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
)

// The check needs one running container: it waits for the lock of a frozen one
// only when no other runs, and then a short freeze counts as running.
func TestCheckProcessMonitoringCapability_FrozenContainers(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	fakeList := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "incus"), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	fakeList(`printf 'c1,FROZEN\nc2,RUNNING\n'`)
	release := time.AfterFunc(2*time.Second, container.LockFreeze(t.Context(), "c1"))
	got := CheckProcessMonitoringCapability("")
	if !release.Stop() {
		t.Error("waited for the lock of the frozen container")
	}
	if got.Details["container"] != "c2" {
		t.Errorf("got %+v, want c2 checked", got)
	}

	t.Setenv("HOME", t.TempDir()) // the lock above stays held
	container.LockFreeze(t.Context(), "c1")()
	fakeList(`case "$*" in *c1*) echo c1,RUNNING ;; *"--columns=ns"*) echo c1,FROZEN ;; esac`)
	if got := CheckProcessMonitoringCapability(""); got.Details["container"] != "c1" {
		t.Errorf("got %+v, want c1 checked", got)
	}

	fakeList("exit 1")
	if got := CheckProcessMonitoringCapability(""); !strings.Contains(got.Message, "Unable to list") {
		t.Errorf("got %+v, want the list failure", got)
	}
}
