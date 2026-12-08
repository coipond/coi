package container

import (
	"strings"
	"testing"
	"time"
)

func TestCreatedAt_ReadsInstance(t *testing.T) {
	logPath := fakeIncusScript(t, `echo '{"name":"c1","created_at":"2026-11-22T10:00:00.123456789Z"}'`)
	got, err := (&Manager{ContainerName: "c1"}).CreatedAt()
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 11, 22, 10, 0, 0, 123456789, time.UTC); !got.Equal(want) {
		t.Errorf("CreatedAt = %v, want %v", got, want)
	}
	if c := incusCalls(t, logPath); len(c) != 1 || !strings.HasPrefix(c[0], "query -X GET /1.0/instances/c1?project=") {
		t.Errorf("calls = %v, want one instance GET", c)
	}
}

func TestCreatedAt_QueryError(t *testing.T) {
	fakeIncusScript(t, "exit 1")
	if _, err := (&Manager{ContainerName: "c1"}).CreatedAt(); err == nil {
		t.Error("CreatedAt succeeded; want the query error")
	}
}

func TestLastUsedAt_ReadsInstance(t *testing.T) {
	fakeIncusScript(t, `echo '{"name":"c1","created_at":"2026-11-22T10:00:00Z","last_used_at":"2026-12-08T19:00:00.5Z"}'`)
	got, err := (&Manager{ContainerName: "c1"}).LastUsedAt()
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 8, 19, 0, 0, 500000000, time.UTC); !got.Equal(want) {
		t.Errorf("LastUsedAt = %v, want %v", got, want)
	}
}
