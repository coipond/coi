package session

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/logger"
)

// fakeLearnManager is a network manager whose ReportLearned returns text
// and err and records the path it was given.
type fakeLearnManager struct {
	text string
	err  error
	path string
}

func (f *fakeLearnManager) SetupForContainer(context.Context, string) error { return nil }
func (f *fakeLearnManager) Teardown(context.Context, string) error          { return nil }

// ReportLearned records path and returns the canned text and error.
func (f *fakeLearnManager) ReportLearned(path string) (string, error) {
	f.path = path
	return f.text, f.err
}

// The suggestion is saved next to the session's stdout log, and the user is
// told where; a failed save warns; nothing to report says nothing.
func TestReportLearnedNetwork(t *testing.T) {
	sl := logger.New("coi-learn-1", t.TempDir())
	t.Cleanup(func() { _ = sl.Close() })
	wantPath := filepath.Join(filepath.Dir(sl.OutPath()), "coi-learn-1.allowed-domains.toml")
	for _, tc := range []struct {
		name string
		fake *fakeLearnManager
		want string
	}{
		{"saved", &fakeLearnManager{text: "allowed_domains = []\n"}, "Suggested allowed_domains saved to " + wantPath},
		{"save failed", &fakeLearnManager{text: "allowed_domains = []\n", err: errors.New("disk full")}, "Warning: network learn mode: disk full"},
		{"nothing learned", &fakeLearnManager{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logged []string
			reportLearnedNetwork(CleanupOptions{
				NetworkManager: tc.fake,
				SessionLogger:  sl,
				Logger:         func(msg string) { logged = append(logged, msg) },
			})
			if tc.fake.path != wantPath {
				t.Errorf("path = %q, want %q", tc.fake.path, wantPath)
			}
			if got := strings.Join(logged, "\n"); got != tc.want {
				t.Errorf("logged %q, want %q", got, tc.want)
			}
		})
	}
	// Without a session log there is no file, only the printed text.
	f := &fakeLearnManager{}
	reportLearnedNetwork(CleanupOptions{NetworkManager: f, Logger: func(string) {}})
	if f.path != "" {
		t.Errorf("no session log: path = %q, want none", f.path)
	}
}
