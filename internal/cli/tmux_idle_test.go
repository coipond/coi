package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseTmuxIdle(t *testing.T) {
	for _, tc := range []struct {
		out     string
		want    time.Duration
		wantErr bool
	}{
		{"1700000100 1700000040\n", 60 * time.Second, false},
		{"1700000100 1700000100\n", 0, false},
		{"1700000100 1700000105\n", 0, false},  // clock skew: never negative
		{"1700000100 \n", noClientIdle, false}, // no client attached
		{"", 0, true},
		{"abc 1700000040", 0, true},
		{"1700000100 abc", 0, true},
		{"1 2 3", 0, true},
	} {
		got, err := parseTmuxIdle(tc.out)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseTmuxIdle(%q) err = %v, wantErr %v", tc.out, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("parseTmuxIdle(%q) = %s, want %s", tc.out, got, tc.want)
		}
	}
}

func TestTmuxIdleScript_TargetsToolSession(t *testing.T) {
	s := tmuxIdleScript("coi-abc-1")
	for _, want := range []string{"date +%s", "tmux list-clients -t '=coi-coi-abc-1'", "#{client_activity}", "sort -n"} {
		if !strings.Contains(s, want) {
			t.Errorf("script %q lacks %q", s, want)
		}
	}
}

func TestTmuxIdleWatcher_RunsAsCodeUserOnce(t *testing.T) {
	uid := 1000
	resolved := 0
	var users []*int
	w := &tmuxIdleWatcher{
		containerName: "c",
		resolveUID:    func() (*int, error) { resolved++; return &uid, nil },
		exec: func(_ string, u *int) (string, error) {
			users = append(users, u)
			return "100 90", nil
		},
	}
	for range 2 {
		got, err := w.IdleFor(context.Background())
		if err != nil || got != 10*time.Second {
			t.Fatalf("IdleFor = %s, %v; want 10s", got, err)
		}
	}
	w.Notify(context.Background(), "it's time")
	if resolved != 1 {
		t.Errorf("code uid resolved %d times, want 1", resolved)
	}
	for _, u := range users {
		if u == nil || *u != uid {
			t.Errorf("tmux command ran as %v, want uid %d (tmux has one socket per uid)", u, uid)
		}
	}
}

func TestTmuxIdleWatcher_Errors(t *testing.T) {
	w := &tmuxIdleWatcher{
		containerName: "c",
		resolveUID:    func() (*int, error) { return nil, errors.New("no user") },
	}
	if _, err := w.IdleFor(context.Background()); err == nil {
		t.Error("IdleFor must fail when the code user is unknown")
	}
	uid := 1000
	w = &tmuxIdleWatcher{
		containerName: "c",
		resolveUID:    func() (*int, error) { return &uid, nil },
		exec:          func(string, *int) (string, error) { return "", errors.New("exec failed") },
	}
	if _, err := w.IdleFor(context.Background()); err == nil {
		t.Error("IdleFor must fail when the exec fails")
	}
}
