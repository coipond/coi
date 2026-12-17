package session

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

func TestWorkspaceHash(t *testing.T) {
	tests := []struct {
		name          string
		workspacePath string
		wantLength    int
	}{
		{
			name:          "simple path",
			workspacePath: "/home/user/project",
			wantLength:    8,
		},
		{
			name:          "complex path",
			workspacePath: "/home/user/my-workspace/project-1",
			wantLength:    8,
		},
		{
			name:          "empty path",
			workspacePath: "",
			wantLength:    8,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hash := WorkspaceHash(tt.workspacePath)

			if len(hash) != tt.wantLength {
				t.Errorf("WorkspaceHash() returned length %d, want %d", len(hash), tt.wantLength)
			}

			// Verify it's hex
			for _, c := range hash {
				if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
					t.Errorf("WorkspaceHash() contains non-hex character: %c", c)
				}
			}
		})
	}

	// Test deterministic hashing
	path := "/test/path"
	hash1 := WorkspaceHash(path)
	hash2 := WorkspaceHash(path)

	if hash1 != hash2 {
		t.Errorf("WorkspaceHash() not deterministic: %s != %s", hash1, hash2)
	}

	// Test different paths produce different hashes
	hash3 := WorkspaceHash("/different/path")
	if hash1 == hash3 {
		t.Error("WorkspaceHash() produced same hash for different paths")
	}
}

func TestWorkspaceHashFormat(t *testing.T) {
	// Test that the hash matches the expected SHA256 format
	path := "/test/workspace"
	hash := WorkspaceHash(path)

	// Calculate expected hash
	h := sha256.New()
	h.Write([]byte(path))
	expected := fmt.Sprintf("%x", h.Sum(nil))[:8]

	if hash != expected {
		t.Errorf("WorkspaceHash() = %s, want %s", hash, expected)
	}
}

func TestContainerName(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	tests := []struct {
		name          string
		workspacePath string
		slot          int
		wantPrefix    string
	}{
		{
			name:          "slot 1",
			workspacePath: "/home/user/project",
			slot:          1,
			wantPrefix:    "coi-",
		},
		{
			name:          "slot 5",
			workspacePath: "/home/user/project",
			slot:          5,
			wantPrefix:    "coi-",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := ContainerName(tt.workspacePath, "", tt.slot)

			// Check prefix
			if len(name) < len(tt.wantPrefix) || name[:len(tt.wantPrefix)] != tt.wantPrefix {
				t.Errorf("ContainerName() = %s, want prefix %s", name, tt.wantPrefix)
			}

			// Check format: coi-<hash>-<slot>
			expectedHash := WorkspaceHash(tt.workspacePath)
			expectedName := fmt.Sprintf("coi-%s-%d", expectedHash, tt.slot)

			if name != expectedName {
				t.Errorf("ContainerName() = %s, want %s", name, expectedName)
			}
		})
	}

	// Test deterministic naming
	path := "/test/path"
	slot := 1
	name1 := ContainerName(path, "", slot)
	name2 := ContainerName(path, "", slot)

	if name1 != name2 {
		t.Errorf("ContainerName() not deterministic: %s != %s", name1, name2)
	}
}

func TestContainerNameDifferentSlots(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	path := "/test/workspace"
	name1 := ContainerName(path, "", 1)
	name2 := ContainerName(path, "", 2)

	if name1 == name2 {
		t.Error("ContainerName() produced same name for different slots")
	}

	// Check that only the slot number differs
	hash := WorkspaceHash(path)
	expected1 := fmt.Sprintf("coi-%s-1", hash)
	expected2 := fmt.Sprintf("coi-%s-2", hash)

	if name1 != expected1 {
		t.Errorf("ContainerName(slot 1) = %s, want %s", name1, expected1)
	}

	if name2 != expected2 {
		t.Errorf("ContainerName(slot 2) = %s, want %s", name2, expected2)
	}
}

func TestParseContainerName(t *testing.T) {
	tests := []struct {
		name          string
		prefix        string
		containerName string
		wantHash      string
		wantSlot      int
		wantErr       bool
	}{
		{
			name:          "valid container name",
			containerName: "coi-abc12345-1",
			wantHash:      "abc12345",
			wantSlot:      1,
			wantErr:       false,
		},
		{
			name:          "valid container name slot 10",
			containerName: "coi-abc12345-10",
			wantHash:      "abc12345",
			wantSlot:      10,
			wantErr:       false,
		},
		{
			name:          "invalid format - no prefix",
			containerName: "container-abc12345-1",
			wantErr:       true,
		},
		{
			name:          "invalid format - bare hash and slot",
			containerName: "abcdef12-1",
			wantErr:       true,
		},
		{
			name:          "invalid format - short hash",
			containerName: "claude-abc123-1",
			wantErr:       true,
		},
		{
			name:          "invalid format - no slot",
			containerName: "claude-abc12345",
			wantErr:       true,
		},
		{
			name:          "invalid format - non-numeric slot",
			containerName: "claude-abc12345-abc",
			wantErr:       true,
		},
		{
			name:          "slot 0",
			containerName: "coi-abcdef12-0",
			wantHash:      "abcdef12",
			wantSlot:      0,
		},
		{
			name:          "invalid - slot overflows int",
			containerName: "coi-abcdef12-99999999999999999999",
			wantErr:       true,
		},
		{
			name:          "invalid - upper-case hash",
			containerName: "coi-ABCDEF12-1",
			wantErr:       true,
		},
		{
			name:          "invalid - negative slot",
			containerName: "coi-abcdef12--1",
			wantErr:       true,
		},
		{
			name:          "invalid - empty slot",
			containerName: "coi-abcdef12-",
			wantErr:       true,
		},
		{
			name:          "custom prefix - matches",
			prefix:        "coi.test+",
			containerName: "coi.test+abc12345-1",
			wantHash:      "abc12345",
			wantSlot:      1,
		},
		{
			name:          "custom prefix - matched literally, not as a regexp",
			prefix:        "coi.test+",
			containerName: "coiXtest+abc12345-1",
			wantErr:       true,
		},
		{
			name:          "custom prefix - default prefix rejected",
			prefix:        "coi.test+",
			containerName: "coi-abc12345-1",
			wantErr:       true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("COI_CONTAINER_PREFIX", tt.prefix)
			hash, slot, err := ParseContainerName(tt.containerName)

			if tt.wantErr {
				if err == nil {
					t.Errorf("ParseContainerName() expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("ParseContainerName() unexpected error: %v", err)
				return
			}

			if hash != tt.wantHash {
				t.Errorf("ParseContainerName() hash = %s, want %s", hash, tt.wantHash)
			}

			if slot != tt.wantSlot {
				t.Errorf("ParseContainerName() slot = %d, want %d", slot, tt.wantSlot)
			}
		})
	}
}

func TestIsContainerName(t *testing.T) {
	tests := []struct {
		prefix        string
		containerName string
		want          bool
	}{
		{"", "coi-abc12345-1", true},
		{"", "coi-abcdef12-10", true},
		{"", "coi-abc1234-1", false},
		{"", "coi-abc123456-1", false},
		{"", "coi-abc12345", false},
		{"", "container-abc12345-1", false},
		{"", "abcdef12-1", false},
		{"coi.test+", "coi.test+abc12345-1", true},
		{"coi.test+", "coiXtest+abc12345-1", false},
		{"coi.test+", "coi-abc12345-1", false},
	}

	for _, tt := range tests {
		t.Setenv("COI_CONTAINER_PREFIX", tt.prefix)
		if got := IsContainerName(tt.containerName); got != tt.want {
			t.Errorf("IsContainerName(%q) = %v, want %v", tt.containerName, got, tt.want)
		}
	}
}

// stubSlotInstances makes listSlotInstances return list and err for the
// rest of the test.
func stubSlotInstances(t *testing.T, list []container.ContainerStatus, err error) {
	t.Helper()
	orig := listSlotInstances
	t.Cleanup(func() { listSlotInstances = orig })
	listSlotInstances = func(string, string) ([]container.ContainerStatus, error) { return list, err }
}

func TestAllocateSlot(t *testing.T) {
	const ws = "/tmp/ws-slots"
	allStopped := make([]container.ContainerStatus, 0, MaxSlots)
	for slot := 1; slot <= MaxSlots; slot++ {
		allStopped = append(allStopped, container.ContainerStatus{Name: ContainerName(ws, "", slot), Status: "STOPPED"})
	}

	tests := []struct {
		name        string
		workspace   string
		sessionName string
		instances   []container.ContainerStatus
		want        int
		wantErr     string
	}{
		{
			name:      "stopped container occupies its slot",
			workspace: ws,
			instances: []container.ContainerStatus{
				{Name: ContainerName(ws, "", 1), Status: "RUNNING"},
				{Name: ContainerName(ws, "", 2), Status: "STOPPED"},
				{Name: ContainerName("/tmp/other", "", 3), Status: "RUNNING"},
				{Name: ContainerName(ws, "", 3) + "x", Status: "RUNNING"},
			},
			want: 3,
		},
		{name: "all slots used", workspace: ws, instances: allStopped, wantErr: "all 10 slots are in use"},
		{
			name:      "slot above the maximum does not block",
			workspace: ws,
			instances: []container.ContainerStatus{{Name: ContainerName(ws, "", 11), Status: "RUNNING"}},
			want:      1,
		},
		{
			name:        "named session from another path",
			workspace:   "/b",
			sessionName: "proj",
			instances:   []container.ContainerStatus{{Name: ContainerName("/a", "proj", 1), Status: "RUNNING"}},
			want:        2,
		},
		{
			name:      "unnamed session ignores a named one",
			workspace: "/b",
			instances: []container.ContainerStatus{{Name: ContainerName("/a", "proj", 1), Status: "RUNNING"}},
			want:      1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubSlotInstances(t, tt.instances, nil)
			got, err := AllocateSlot(tt.workspace, tt.sessionName, 0)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("AllocateSlot() = %d, %v; want error %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("AllocateSlot() = %d, %v; want %d", got, err, tt.want)
			}
		})
	}
}

func TestAllocateSlot_ListError(t *testing.T) {
	stubSlotInstances(t, nil, errors.New("incus down"))
	if _, err := AllocateSlot("/tmp/ws-slots", "", 0); err == nil {
		t.Fatal("AllocateSlot() = nil error, want the list error")
	}
}

func TestContainerPattern(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "coi.test+")
	if got := ContainerPattern(); got != `^coi\.test\+` {
		t.Errorf("ContainerPattern() = %q, want %q", got, `^coi\.test\+`)
	}
	t.Setenv("COI_CONTAINER_PREFIX", "")
	if got := ContainerPattern(); got != "^coi-" {
		t.Errorf("ContainerPattern() = %q, want %q", got, "^coi-")
	}
}

func TestAllocateSlotFrom(t *testing.T) {
	const workspace = "/workspace/project"

	tests := []struct {
		name    string
		used    []int
		start   int
		want    int
		wantErr string
	}{
		{name: "free slot above start", used: []int{8}, start: 9, want: 9},
		{name: "skips used slots above start", used: []int{8, 9}, start: 9, want: 10},
		{name: "start above max wraps to lowest free", used: []int{10}, start: 11, want: 1},
		{name: "slot above max wraps to lowest free", used: []int{1, 12}, start: 13, want: 2},
		{name: "start to max used wraps to lowest free", used: []int{8, 9, 10}, start: 9, want: 1},
		{name: "wraps to slot 10 when it is the only free slot", used: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 12}, start: 13, want: 10},
		{name: "all slots used", used: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, start: 9, wantErr: "all 10 slots are in use"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orig := listSlotInstances
			t.Cleanup(func() { listSlotInstances = orig })
			listSlotInstances = func(string, string) ([]container.ContainerStatus, error) {
				out := []container.ContainerStatus{{Name: ContainerName("/other", "", 1), Status: "RUNNING"}}
				for _, n := range tt.used {
					out = append(out, container.ContainerStatus{Name: ContainerName(workspace, "", n), Status: "RUNNING"})
				}
				return out, nil
			}

			got, err := AllocateSlotFrom(workspace, "", tt.start, MaxSlots)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("AllocateSlotFrom() = %d, %v; want error %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("AllocateSlotFrom() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("AllocateSlotFrom() = %d, want %d", got, tt.want)
			}
		})
	}
}

// fakeListIncus puts an `incus` on PATH that prints listOut and logs its
// arguments, and returns the log path.
func fakeListIncus(t *testing.T, listOut string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "list.out")
	if err := os.WriteFile(out, []byte(listOut), 0o644); err != nil {
		t.Fatal(err)
	}
	logPath = filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$*\" >> " + logPath + "\ncat " + out + "\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func TestListWorkspaceSessions(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	hash := IdentityHash("/home/u/proj", "")
	prefix := "coi-" + hash + "-"
	logPath := fakeListIncus(t, prefix+"1\n"+prefix+"10\n"+prefix+"x\n"+prefix+"2-backup\n")

	got, err := ListWorkspaceSessions("/home/u/proj", "")
	if err != nil {
		t.Fatal(err)
	}
	if want := map[int]string{1: prefix + "1", 10: prefix + "10"}; !reflect.DeepEqual(got, want) {
		t.Errorf("sessions = %v, want %v", got, want)
	}
	b, _ := os.ReadFile(logPath)
	if call := strings.TrimSpace(string(b)); call != "--project default list ^"+prefix+" --format=csv --columns=n" {
		t.Errorf("incus call = %q", call)
	}
}

func TestFindReusablePersistentSlot(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	prefix := "coi-" + IdentityHash("/home/u/proj", "") + "-"
	logPath := fakeListIncus(t, prefix+"1,RUNNING\n"+prefix+"3,STOPPED\n"+
		prefix+"2,STOPPED\ncoi-other-1,STOPPED\n")

	if slot, ok := FindReusablePersistentSlot("/home/u/proj", "", MaxSlots); !ok || slot != 2 {
		t.Errorf("FindReusablePersistentSlot() = %d, %v; want 2, true", slot, ok)
	}
	b, _ := os.ReadFile(logPath)
	if call := strings.TrimSpace(string(b)); call != "--project default list ^"+prefix+`\d+$ --format=csv --columns=ns,`+PersistentConfigKey {
		t.Errorf("incus call = %q", call)
	}
}

// Every slot listing asks Incus only for this identity's slot instances
// (an anchored, quoted name filter), and the Go-side name match still
// decides: a listing that also holds other names gives the same answer.
func TestSlotListings_FilterToTheIdentity(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "coi.t+")
	prefix := "coi.t+" + IdentityHash("/home/u/proj", "team") + "-"
	wantFilter := "^" + regexp.QuoteMeta(prefix) + `\d+$`
	if got := slotListFilter("/home/u/proj", "team"); got != wantFilter {
		t.Fatalf("slotListFilter() = %q, want %q", got, wantFilter)
	}
	// The filter selects exactly the names slotNameRegexp accepts.
	re := slotNameRegexp("/home/u/proj", "team")
	f := regexp.MustCompile(wantFilter)
	names := []string{
		prefix + "1", prefix + "10", prefix + "x", prefix + "2-backup",
		"coiXtt" + prefix[6:] + "1", "x" + prefix + "1", "coi-" + IdentityHash("/home/u/proj", "team") + "-1",
	}
	for _, name := range names {
		if f.MatchString(name) != re.MatchString(name) {
			t.Errorf("%q: filter match %v, slotNameRegexp match %v", name, f.MatchString(name), re.MatchString(name))
		}
	}

	// The listing holds other identities' names too (as an unfiltered Incus
	// would return): results are those of the unfiltered parse.
	rows := prefix + "1,RUNNING,false\n" + prefix + "2,STOPPED,true\n" + prefix + "3,STOPPED,false\n" +
		"coi.t+other-1,STOPPED,true\n" + prefix + "4-backup,STOPPED,true\n"
	for name, call := range map[string]func() string{
		"AllocateSlot": func() string {
			n, err := AllocateSlot("/home/u/proj", "team", MaxSlots)
			return fmt.Sprint(n, err)
		},
		"AllocateSlotFrom": func() string {
			n, err := AllocateSlotFrom("/home/u/proj", "team", 2, MaxSlots)
			return fmt.Sprint(n, err)
		},
		"FindReusablePersistentSlot": func() string {
			n, ok := FindReusablePersistentSlot("/home/u/proj", "team", MaxSlots)
			return fmt.Sprint(n, ok)
		},
		"AllocateSlotPreferPersisted": func() string {
			n, kept, err := AllocateSlotPreferPersisted("/home/u/proj", "team", MaxSlots)
			return fmt.Sprint(n, kept, err)
		},
	} {
		want := map[string]string{
			"AllocateSlot":                "4 <nil>",
			"AllocateSlotFrom":            "4 <nil>",
			"FindReusablePersistentSlot":  "2 true",
			"AllocateSlotPreferPersisted": "2 true <nil>",
		}[name]
		logPath := fakeListIncus(t, rows)
		if got := call(); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
		b, _ := os.ReadFile(logPath)
		if c := strings.TrimSpace(string(b)); c != "--project default list "+wantFilter+" --format=csv --columns=ns,"+PersistentConfigKey {
			t.Errorf("%s: incus call = %q, want the identity filter", name, c)
		}
	}
}
