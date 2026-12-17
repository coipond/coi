package container

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeIncusBinary points incusBinary at a script with body for the test.
func fakeIncusBinary(t *testing.T, body string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "incus")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	orig := incusBinary
	incusBinary = p
	t.Cleanup(func() { incusBinary = orig })
}

func TestIncusOutputBounded(t *testing.T) {
	t.Run("answer", func(t *testing.T) {
		fakeIncusBinary(t, `echo hello`)
		out, err := IncusOutputBounded(5*time.Second, 1024, "exec", "x")
		if err != nil || out != "hello" {
			t.Fatalf("out=%q err=%v", out, err)
		}
	})
	t.Run("a silent guest is cut off at the timeout", func(t *testing.T) {
		fakeIncusBinary(t, `sleep 30`)
		start := time.Now()
		_, err := IncusOutputBounded(300*time.Millisecond, 1024, "exec", "x")
		if err == nil || !strings.Contains(err.Error(), "no answer within") {
			t.Fatalf("err = %v", err)
		}
		if time.Since(start) > 10*time.Second {
			t.Errorf("took %s, the command was not stopped", time.Since(start))
		}
	})
	t.Run("output over the cap is an error", func(t *testing.T) {
		fakeIncusBinary(t, `yes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`)
		start := time.Now()
		out, err := IncusOutputBounded(20*time.Second, 4096, "exec", "x")
		if err == nil || !strings.Contains(err.Error(), "output over 4096 bytes") || out != "" {
			t.Fatalf("out len %d, err = %v", len(out), err)
		}
		if time.Since(start) > 10*time.Second {
			t.Errorf("took %s, the command was not stopped", time.Since(start))
		}
	})
}
