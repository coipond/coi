package container

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRecordCanaries_OneCall(t *testing.T) {
	for _, tc := range []struct {
		name     string
		canaries []Canary
		want     string
	}{
		{"set", []Canary{{Path: "/home/code/a b", SHA256: "ab12"}}, `config set c1 user.coi.canaries=[{"path":"/home/code/a b","sha256":"ab12"}]`},
		{"empty removes the key", nil, "config unset c1 user.coi.canaries"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeIncusScript(t, "exit 0")
			if err := RecordCanaries(context.Background(), "c1", tc.canaries); err != nil {
				t.Fatal(err)
			}
			if got := incusCalls(t, logPath); !reflect.DeepEqual(got, []string{tc.want}) {
				t.Errorf("calls = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRecordedCanaries(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		want         []Canary
		wantErr      string
	}{
		{name: "none", config: "config: {}\ndevices: {}\n"},
		{
			name: "one", config: "config:\n  user.coi.canaries: '[{\"path\":\"/home/code/a\",\"sha256\":\"ab12\"}]'\ndevices: {}\n",
			want: []Canary{{Path: "/home/code/a", SHA256: "ab12"}},
		},
		{name: "not JSON", config: "config:\n  user.coi.canaries: edited\ndevices: {}\n", wantErr: "parse user.coi.canaries"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalidateConfigCache()
			cfg := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(cfg, []byte(tc.config), 0o644); err != nil {
				t.Fatal(err)
			}
			fakeIncusScript(t, `case "$*" in *"config show "*) cat `+cfg+` ;; esac`)
			got, err := RecordedCanaries(context.Background(), "c1")
			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("canaries = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestRecordedCanaries_ReturnsIncusError(t *testing.T) {
	invalidateConfigCache()
	fakeIncusScript(t, "echo 'Error: boom' >&2; exit 1")
	if _, err := RecordedCanaries(context.Background(), "c1"); err == nil {
		t.Error("err = nil, want the failed read")
	}
}

func TestGuestAPIOff(t *testing.T) {
	for val, want := range map[string]bool{"false": true, "0": true, "no": true, "Off": true, "true": false, "1": false, "": false} {
		invalidateConfigCache()
		fakeIncusScript(t, `case "$*" in *"config show --expanded "*) printf 'config:\n  security.guestapi: "`+val+`"\n' ;; esac`)
		if got, err := GuestAPIOff(context.Background(), "c1"); err != nil || got != want {
			t.Errorf("security.guestapi %q: off = %v, %v, want %v", val, got, err, want)
		}
	}
	invalidateConfigCache()
	fakeIncusScript(t, "exit 1")
	if off, err := GuestAPIOff(context.Background(), "c1"); err == nil || off {
		t.Errorf("failed read: off = %v, %v, want an error", off, err)
	}
}
