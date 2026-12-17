package container

import (
	"strings"
	"testing"

	"github.com/coipond/coi/internal/instance"
)

func TestParseIncusVersion(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		major   int
		minor   int
		wantErr bool
	}{
		{"standard version", "6.20", 6, 20, false},
		{"minimum version", "6.1", 6, 1, false},
		{"patch version", "6.0.3", 6, 0, false},
		{"next major", "7.0", 7, 0, false},
		{"with whitespace", "  6.5  ", 6, 5, false},
		{"empty string", "", 0, 0, true},
		{"no minor", "6", 0, 0, true},
		{"invalid major", "abc.1", 0, 0, true},
		{"invalid minor", "6.abc", 0, 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := ParseIncusVersion(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if v.Major != tt.major {
				t.Errorf("major = %d, want %d", v.Major, tt.major)
			}
			if v.Minor != tt.minor {
				t.Errorf("minor = %d, want %d", v.Minor, tt.minor)
			}
		})
	}
}

func TestExtractServerVersion(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{
			"multi-line with server version",
			"Client version: 6.20\nServer version: 6.20",
			"6.20",
			false,
		},
		{
			"multi-line different versions",
			"Client version: 6.21\nServer version: 6.18",
			"6.18",
			false,
		},
		{
			"single line fallback",
			"6.5",
			"6.5",
			false,
		},
		{
			"empty string",
			"",
			"",
			true,
		},
		{
			"whitespace only",
			"   ",
			"",
			true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ExtractServerVersion(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMeetsMinimumVersion(t *testing.T) {
	tests := []struct {
		name  string
		major int
		minor int
		want  bool
	}{
		{"exact minimum", 6, 1, true},
		{"above minimum", 6, 20, true},
		{"below minimum", 6, 0, false},
		{"higher major", 7, 0, true},
		{"lower major", 5, 9, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := &IncusVersion{Major: tt.major, Minor: tt.minor, Raw: "test"}
			got := MeetsMinimumVersion(v)
			if got != tt.want {
				t.Errorf("MeetsMinimumVersion(%d.%d) = %v, want %v", tt.major, tt.minor, got, tt.want)
			}
		})
	}
}

func TestMeetsRecommendedVersion(t *testing.T) {
	tests := []struct {
		name  string
		major int
		minor int
		want  bool
	}{
		{"below", 7, 5, false},
		{"lower major", 6, 9, false},
		{"exact", 7, 6, true},
		{"higher major", 8, 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := &IncusVersion{Major: tt.major, Minor: tt.minor, Raw: "test"}
			if got := MeetsRecommendedVersion(v); got != tt.want {
				t.Errorf("MeetsRecommendedVersion(%d.%d) = %v, want %v", tt.major, tt.minor, got, tt.want)
			}
		})
	}
}

func TestFormatMinVersionError(t *testing.T) {
	v := &IncusVersion{Major: 6, Minor: 0, Raw: "6.0.3"}
	msg := FormatMinVersionError(v)

	if !strings.Contains(msg, "6.0.3") {
		t.Error("message should contain the actual version")
	}
	if !strings.Contains(msg, "6.1") {
		t.Error("message should contain the minimum version")
	}
	if !strings.Contains(msg, "zabbly") {
		t.Error("message should contain zabbly URL")
	}
}

func TestCheckIncusVersion(t *testing.T) {
	tests := []struct {
		name        string
		script      string
		wantErr     bool
		wantWarning bool
	}{
		{"below minimum", "echo 'Server version: 6.0.3'", true, false},
		{"minimum, below recommended", "echo 'Server version: 6.1'", false, true},
		{"just below recommended", "printf 'Client version: 7.5\\nServer version: 7.5.1\\n'", false, true},
		{"recommended", "echo 'Server version: 7.6.0'", false, false},
		{"newer", "echo 'Server version: 8.0'", false, false},
		{"incus fails", "exit 1", false, false},
		{"unparseable", "echo 'Server version: unknown-dev'", false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeIncusScript(t, tt.script)
			warning, err := CheckIncusVersion(instance.Container())
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if (warning != "") != tt.wantWarning {
				t.Fatalf("warning = %q, wantWarning %v", warning, tt.wantWarning)
			}
		})
	}
}

func TestFormatRecommendedVersionWarning(t *testing.T) {
	msg := FormatRecommendedVersionWarning(&IncusVersion{Major: 7, Minor: 5, Raw: "7.5.1"})

	for _, want := range []string{"7.5.1", "7.6", "security fixes", "still runs", "zabbly"} {
		if !strings.Contains(msg, want) {
			t.Errorf("warning should contain %q, got %q", want, msg)
		}
	}
}

// A VM needs Incus >= 7.7; a container keeps 6.1. Below the VM minimum a VM
// refuses naming both versions; an unreadable version refuses a VM (a
// container passes as before).
func TestCheckIncusVersion_VM(t *testing.T) {
	tests := []struct {
		name       string
		script     string
		vmErr      bool
		contErr    bool
		wantInText []string
	}{
		{"6.1: container ok, vm refused", "echo 'Server version: 6.1'", true, false, []string{"6.1", "7.7", "6.1"}},
		{"7.6: container ok, vm refused", "echo 'Server version: 7.6.0'", true, false, []string{"7.6.0", "7.7", "6.1"}},
		{"7.7: both ok", "echo 'Server version: 7.7'", false, false, nil},
		{"8.0: both ok", "echo 'Server version: 8.0'", false, false, nil},
		{"6.0: both refused", "echo 'Server version: 6.0.3'", true, true, nil},
		{"incus fails: vm refused", "exit 1", true, false, nil},
		{"unparseable: vm refused", "echo 'Server version: unknown-dev'", true, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeIncusScript(t, tt.script)
			_, err := CheckIncusVersion(instance.VM())
			if (err != nil) != tt.vmErr {
				t.Fatalf("vm: err = %v, want error %v", err, tt.vmErr)
			}
			for _, w := range tt.wantInText {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("vm error %q lacks %q", err, w)
				}
			}
			if _, err := CheckIncusVersion(instance.Container()); (err != nil) != tt.contErr {
				t.Fatalf("container: err = %v, want error %v", err, tt.contErr)
			}
		})
	}
}
