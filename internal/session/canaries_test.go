package session

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
)

var testCanaryPaths = []string{"password.txt", ".aws/credentials.bak", ".ssh/id_rsa_prod"}

// canaryShell runs the guest scripts on the host.
type canaryShell struct {
	fakeShellManager
	scripts int   // scripts run
	execErr error // returned instead of running a script
}

func (m *canaryShell) ExecScript(script string, opts container.ExecCommandOptions) (string, error) {
	m.scripts++
	if m.execErr != nil {
		return "", m.execErr
	}
	return m.ExecCommand(script, opts)
}

// canaryEnv is a fake container: a home on the host, a mount table and an
// incus that stores the canary record.
type canaryEnv struct {
	t        *testing.T
	home     string
	name     string
	mgr      *canaryShell
	incusLog string
	// mountinfo is the file read in place of /proc/self/mountinfo.
	mountinfo string
	// setprivLog lists the arguments of each setpriv call.
	setprivLog string
	log        []string
}

func newCanaryEnv(t *testing.T) *canaryEnv {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fakeChownOnPath(t)
	e := &canaryEnv{t: t, home: home, name: "canary-" + strings.ReplaceAll(filepath.Base(filepath.Dir(home)), "_", "-")}
	e.incusLog = fakeLimitsIncusCases(t, e.name, "config:\n  security.guestapi: \"false\"\n", "", `  *"config set "*user.coi.canaries=*) v="$*"; v="${v#*user.coi.canaries=}"; [ -f "$d/fail-set" ] && exit 1; printf "config:\n  security.guestapi: 'false'\n  user.coi.canaries: '%s'\n" "$v" > "$d/config.yaml" ;;
  *"config unset "*user.coi.canaries) printf "config:\n  security.guestapi: 'false'\n" > "$d/config.yaml" ;;
`)
	e.mgr = &canaryShell{}
	bin := t.TempDir()
	e.mountinfo, e.setprivLog = filepath.Join(bin, "mountinfo"), filepath.Join(bin, "setpriv.log")
	e.mounts()
	// A setpriv that cannot switch users in a test, and swaps the mount table
	// in the script on its stdin.
	script := "#!/bin/sh\necho \"$*\" >> '" + e.setprivLog + "'\nwhile [ \"${1#--}\" != \"$1\" ]; do shift; done\n" +
		"sed 's#/proc/self/mountinfo#" + e.mountinfo + "#' | \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "setpriv"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return e
}

// mounts makes the container's mount table list / and points, given as the
// kernel prints them.
func (e *canaryEnv) mounts(points ...string) {
	e.t.Helper()
	var b strings.Builder
	for _, p := range append([]string{"/"}, points...) {
		b.WriteString("36 35 98:0 /src " + p + " rw,noatime master:1 - ext4 /dev/root rw\n")
	}
	if err := os.WriteFile(e.mountinfo, []byte(b.String()), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

// plant runs one launch's planting as the last op of a batch, as the launch
// paths do. The container has run before this launch if running, else it was
// restarted.
func (e *canaryEnv) plant(running bool, paths ...string) error {
	e.log = nil
	ctx := context.Background()
	plan, err := PlanCanaries(ctx, e.name, e.home, CanaryOptions{Enabled: true, Paths: paths}, false, running)
	if err != nil {
		return err
	}
	out := ""
	if ops := plan.ops(); len(ops) > 0 {
		out, _ = runGuestOpsOutput(e.mgr, append([]guestOp{guestCmd("true")}, ops...), container.ExecCommandOptions{})
	}
	return plan.finish(ctx, out, func(m string) { e.log = append(e.log, m) })
}

func (e *canaryEnv) mustPlant(running bool, paths ...string) {
	e.t.Helper()
	if err := e.plant(running, paths...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *canaryEnv) path(rel string) string { return filepath.Join(e.home, rel) }

func (e *canaryEnv) write(rel, content string) {
	e.t.Helper()
	if err := os.MkdirAll(filepath.Dir(e.path(rel)), 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(e.path(rel), []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *canaryEnv) read(rel string) []byte {
	e.t.Helper()
	b, err := os.ReadFile(e.path(rel))
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// assertRecorded checks that the record is exactly paths, each with the hash
// of the file there now.
func (e *canaryEnv) assertRecorded(paths ...string) {
	e.t.Helper()
	var want []container.Canary
	for _, p := range paths {
		sum := sha256.Sum256(e.read(p))
		want = append(want, container.Canary{Path: e.path(p), SHA256: hex.EncodeToString(sum[:])})
	}
	got, err := container.RecordedCanaries(context.Background(), e.name)
	if err != nil {
		e.t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		e.t.Errorf("recorded = %+v, want %+v", got, want)
	}
}

func (e *canaryEnv) assertLogged(want string) {
	e.t.Helper()
	if got := strings.Join(e.log, "\n"); !strings.Contains(got, want) {
		e.t.Errorf("log = %q, want it to contain %q", got, want)
	}
}

func TestPlantCanaries_FreshContainer(t *testing.T) {
	e := newCanaryEnv(t)
	e.mustPlant(false, testCanaryPaths...)

	e.assertRecorded(testCanaryPaths...)
	now := time.Now()
	for _, p := range testCanaryPaths {
		e.assertLogged("Planted canary file " + e.path(p))
		fi, err := os.Lstat(e.path(p))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode() != 0o600 {
			t.Errorf("%s mode = %v, want 0600", p, fi.Mode())
		}
		if age := now.Sub(fi.ModTime()); age < 30*24*time.Hour || age > 200*24*time.Hour+time.Minute {
			t.Errorf("%s is %v old, want 30-200 days", p, age)
		}
	}
	for _, d := range []string{".aws", ".ssh"} {
		if fi, err := os.Stat(e.path(d)); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s = %v, %v, want mode 0700", d, fi, err)
		}
	}
	if got, err := os.ReadFile(e.setprivLog); err != nil || string(got) != "--reuid=1000 --regid=1000 --clear-groups bash -s\n" {
		t.Errorf("setpriv calls = %q, %v, want one as the code user", got, err)
	}
	calls, err := os.ReadFile(e.incusLog)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(calls, []byte("AKIA")) {
		t.Errorf("decoy content on an incus command line:\n%s", calls)
	}
	if n := bytes.Count(calls, []byte("config set ")); n != 1 {
		t.Errorf("%d config writes, want 1:\n%s", n, calls)
	}
}

func TestPlantCanaries_LeavesOtherPathsAlone(t *testing.T) {
	const own = "the user's own"
	tests := map[string]struct {
		setup  func(t *testing.T, e *canaryEnv)
		reason string
		check  func(t *testing.T, e *canaryEnv)
	}{
		"file": {
			setup:  func(_ *testing.T, e *canaryEnv) { e.write(".aws/credentials.bak", own) },
			reason: ": a file exists there",
			check: func(t *testing.T, e *canaryEnv) {
				if got := string(e.read(".aws/credentials.bak")); got != own {
					t.Errorf("content = %q, want %q", got, own)
				}
			},
		},
		"dangling symlink": {
			setup: func(t *testing.T, e *canaryEnv) {
				e.write(".aws/other", own)
				if err := os.Symlink(e.path("target"), e.path(".aws/credentials.bak")); err != nil {
					t.Fatal(err)
				}
			},
			reason: ": it is or lies below a symlink",
			check:  assertNothingAt("target"),
		},
		"symlinked parent": {
			setup: func(t *testing.T, e *canaryEnv) {
				e.write("elsewhere/other", own)
				if err := os.Symlink(e.path("elsewhere"), e.path(".aws")); err != nil {
					t.Fatal(err)
				}
			},
			reason: ": it is or lies below a symlink",
			check:  assertNothingAt("elsewhere/credentials.bak"),
		},
		"parent is a mount": {
			setup: func(_ *testing.T, e *canaryEnv) {
				e.write(".aws/other", own)
				e.mounts(e.path(".aws"))
			},
			reason: ": it is on a mount",
			check:  assertNothingAt(".aws/credentials.bak"),
		},
		"home is a mount": {
			setup:  func(_ *testing.T, e *canaryEnv) { e.mounts(e.home) },
			reason: ": it is on a mount",
			check:  assertNothingAt(".aws"),
		},
		"parent is a file": {
			setup:  func(_ *testing.T, e *canaryEnv) { e.write(".aws", own) },
			reason: ": it could not be written",
			check: func(t *testing.T, e *canaryEnv) {
				if got := string(e.read(".aws")); got != own {
					t.Errorf(".aws = %q, want %q", got, own)
				}
			},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			e := newCanaryEnv(t)
			tt.setup(t, e)
			e.mustPlant(false, ".aws/credentials.bak")
			tt.check(t, e)
			e.assertRecorded()
			e.assertLogged("Skipped canary file " + e.path(".aws/credentials.bak") + ": ")
			e.assertLogged(tt.reason)
		})
	}
}

// assertNothingAt checks that no file was made at rel.
func assertNothingAt(rel string) func(*testing.T, *canaryEnv) {
	return func(t *testing.T, e *canaryEnv) {
		t.Helper()
		if _, err := os.Lstat(e.path(rel)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Lstat(%s) = %v, want nothing there", rel, err)
		}
	}
}

// A file made between the check and the write is not overwritten: the fake
// mkdir makes one after the check.
func TestPlantCanaries_FileAppearsAfterCheck(t *testing.T) {
	e := newCanaryEnv(t)
	bin := t.TempDir()
	target := e.path(".aws/credentials.bak")
	script := "#!/bin/sh\nPATH=/usr/bin:/bin\nmkdir \"$@\" && printf mine > '" + target + "'\n"
	if err := os.WriteFile(filepath.Join(bin, "mkdir"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	e.mustPlant(false, ".aws/credentials.bak")
	if got := string(e.read(".aws/credentials.bak")); got != "mine" {
		t.Errorf("content = %q, want the file left alone", got)
	}
	e.assertRecorded()
	e.assertLogged("could not be written")
}

// A decoy that is not written completely is removed: left behind, it would
// pass for the user's own file on the next launch.
func TestPlantCanaries_FailedWriteLeavesNoFile(t *testing.T) {
	base64Path, err := exec.LookPath("base64")
	if err != nil {
		t.Fatal(err)
	}
	mark := filepath.Join(t.TempDir(), "mark")
	for tool, script := range map[string]string{
		"touch": "exit 1",
		// The first call decodes the guest script itself.
		"base64": "if [ -e '" + mark + "' ]; then echo partial; exit 1; fi\n: > '" + mark + "'\nexec '" + base64Path + "' \"$@\"",
	} {
		t.Run(tool, func(t *testing.T) {
			e := newCanaryEnv(t)
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			e.mustPlant(false, "password.txt")
			assertNothingAt("password.txt")(t, e)
			e.assertRecorded()
			e.assertLogged("could not be written")
		})
	}
}

// The kernel escapes blanks in mountinfo paths.
func TestPlantCanaries_MountWithBlankInPath(t *testing.T) {
	e := newCanaryEnv(t)
	e.write("my creds/other", "x")
	e.mounts(strings.ReplaceAll(e.path("my creds"), " ", `\040`))
	e.mustPlant(false, "my creds/note", "password.txt")
	assertNothingAt("my creds/note")(t, e)
	e.assertRecorded("password.txt")
}

// Without a mount table nothing is known to be safe to write.
func TestPlantCanaries_NoMountTable(t *testing.T) {
	e := newCanaryEnv(t)
	if err := os.WriteFile(e.mountinfo, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.plant(false, "password.txt"); err == nil {
		t.Error("err = nil, want a failure")
	}
	assertNothingAt("password.txt")(t, e)
	e.assertRecorded()
}

// What a restarted container's recorded decoy becomes.
func TestPlantCanaries_Restarted(t *testing.T) {
	const p = "password.txt"
	replace := func(t *testing.T, e *canaryEnv, with func(path string) error) {
		t.Helper()
		if err := os.Remove(e.path(p)); err != nil {
			t.Fatal(err)
		}
		if err := with(e.path(p)); err != nil {
			t.Fatal(err)
		}
	}
	tests := map[string]struct {
		change    func(t *testing.T, e *canaryEnv)
		paths     []string
		recorded  bool
		replanted bool
		reason    string
	}{
		"unchanged":             {paths: []string{p}, recorded: true},
		"unchanged, not named":  {recorded: true},
		"edited":                {change: func(_ *testing.T, e *canaryEnv) { e.write(p, "mine") }, paths: []string{p}, reason: ": its content changed"},
		"deleted":               {change: func(t *testing.T, e *canaryEnv) { replace(t, e, func(string) error { return nil }) }, paths: []string{p}, recorded: true, replanted: true},
		"deleted, not named":    {change: func(t *testing.T, e *canaryEnv) { replace(t, e, func(string) error { return nil }) }, reason: ": it was deleted"},
		"replaced by a symlink": {change: func(t *testing.T, e *canaryEnv) { replace(t, e, func(q string) error { return os.Symlink("x", q) }) }, paths: []string{p}, reason: ": it is or lies below a symlink"},
		"replaced by a FIFO": {change: func(t *testing.T, e *canaryEnv) {
			replace(t, e, func(q string) error { return syscall.Mkfifo(q, 0o600) })
		}, paths: []string{p}, reason: ": a file exists there"},
		"now on a mount":              {change: func(_ *testing.T, e *canaryEnv) { e.mounts(e.home) }, paths: []string{p}, reason: ": it is on a mount"},
		"grown past the read limit":   {change: func(_ *testing.T, e *canaryEnv) { e.write(p, string(e.read(p))+strings.Repeat("x", canaryReadLimit)) }, paths: []string{p}, reason: ": its content changed"},
		"grown within the read limit": {change: func(_ *testing.T, e *canaryEnv) { e.write(p, string(e.read(p))+"x") }, paths: []string{p}, reason: ": its content changed"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			e := newCanaryEnv(t)
			e.mustPlant(false, p)
			first := e.read(p)
			writes := len(limitWrites(t, e.incusLog))
			if tt.change != nil {
				tt.change(t, e)
			}
			e.mustPlant(false, tt.paths...)

			if tt.recorded {
				e.assertRecorded(p)
				if same := bytes.Equal(first, e.read(p)); same == tt.replanted {
					t.Errorf("content kept = %v, want %v", same, !tt.replanted)
				}
			} else {
				e.assertRecorded()
				e.assertLogged(tt.reason)
			}
			if got, want := len(limitWrites(t, e.incusLog)) > writes, tt.replanted || !tt.recorded; got != want {
				t.Errorf("record written = %v, want %v", got, want)
			}
		})
	}
}

// A running container's monitor may watch the recorded decoys: they are not
// opened, so even a changed one stays recorded until the next start.
func TestPlantCanaries_RunningContainer(t *testing.T) {
	e := newCanaryEnv(t)
	e.mustPlant(false, "password.txt")
	before, err := container.RecordedCanaries(context.Background(), e.name)
	if err != nil {
		t.Fatal(err)
	}
	e.write("password.txt", "edited")

	e.mgr.scripts = 0
	e.mustPlant(true, "password.txt")
	if e.mgr.scripts != 0 {
		t.Errorf("%d guest scripts with nothing to plant, want none", e.mgr.scripts)
	}

	e.mustPlant(true, "password.txt", ".ssh/id_rsa_prod")
	if got := string(e.read("password.txt")); got != "edited" {
		t.Errorf("password.txt = %q, want it left alone", got)
	}
	after, err := container.RecordedCanaries(context.Background(), e.name)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 2 || after[0] != before[0] || after[1].Path != e.path(".ssh/id_rsa_prod") {
		t.Errorf("recorded = %+v, want %+v and the new decoy", after, before)
	}
}

func TestPlantCanaries_ExecFails(t *testing.T) {
	e := newCanaryEnv(t)
	e.mustPlant(false, "password.txt")
	e.mgr.execErr = errors.New("boom")
	if err := e.plant(false, "password.txt", ".ssh/id_rsa_prod"); err == nil || !strings.Contains(err.Error(), "did not finish, unknown: "+e.path("password.txt")+", "+e.path(".ssh/id_rsa_prod")) {
		t.Errorf("err = %v, want both paths", err)
	}
	e.assertRecorded("password.txt")
}

func TestPlantCanaries_RecordFails(t *testing.T) {
	e := newCanaryEnv(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(e.incusLog), "fail-set"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.plant(false, "password.txt"); err == nil || !strings.Contains(err.Error(), "record the planted canary files") {
		t.Errorf("err = %v, want the failed record", err)
	}
}

// An unreadable record could name decoys, so nothing is planted or replaced.
func TestPlantCanaries_UnreadableRecord(t *testing.T) {
	e := newCanaryEnv(t)
	cfg := filepath.Join(filepath.Dir(e.incusLog), "config.yaml")
	if err := os.WriteFile(cfg, []byte("config:\n  user.coi.canaries: edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.plant(false, "password.txt"); err == nil || !strings.Contains(err.Error(), "no canary files planted: read the ones planted before") {
		t.Errorf("err = %v, want the unreadable record", err)
	}
	if e.mgr.scripts != 0 || len(limitWrites(t, e.incusLog)) != 0 {
		t.Error("an unreadable record must stop the planting")
	}
}

// setConfig replaces the container's config: its own keys, and those with its
// profiles' added.
func (e *canaryEnv) setConfig(local, expanded string) {
	e.t.Helper()
	dir := filepath.Dir(e.incusLog)
	script, err := os.ReadFile(filepath.Join(dir, "incus"))
	if err != nil {
		e.t.Fatal(err)
	}
	const marker = "case \"$*\" in *\"config show --expanded \"*) cat \"$d/expanded.yaml\"; exit ;; esac\n"
	if !bytes.Contains(script, []byte(marker)) {
		head, tail, _ := bytes.Cut(script, []byte("case "))
		script = append(append(append([]byte{}, head...), marker+"case "...), tail...)
	}
	for name, content := range map[string]string{"config.yaml": local, "expanded.yaml": expanded, "incus": string(script)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil {
			e.t.Fatal(err)
		}
	}
	// Any write drops coi's cached copy.
	if err := container.IncusExecQuietContext(context.Background(), "config", "set", e.name, "user.test=1"); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(e.incusLog, nil, 0o644); err != nil {
		e.t.Fatal(err)
	}
}

// Decoys are only planted where the container's processes cannot read the
// record, for which the config with its profiles counts.
func TestPlantCanaries_GuestAPI(t *testing.T) {
	const guestAPIOn = "the container has the Incus guest API on"
	config := func(guestAPI string) string {
		if guestAPI == "" {
			return "config:\n  user.other: x\n"
		}
		return "config:\n  security.guestapi: \"" + guestAPI + "\"\n"
	}
	for name, tt := range map[string]struct {
		local, expanded string
		wantErr         string
	}{
		"unset":                   {wantErr: guestAPIOn},
		"true":                    {local: "true", expanded: "true", wantErr: guestAPIOn},
		"false":                   {local: "false", expanded: "false"},
		"off, in another case":    {local: "OFF", expanded: "OFF"},
		"false through a profile": {expanded: "false"},
		"true through a profile":  {expanded: "true", wantErr: guestAPIOn},
	} {
		t.Run(name, func(t *testing.T) {
			e := newCanaryEnv(t)
			e.setConfig(config(tt.local), config(tt.expanded))
			err := e.plant(false, "password.txt")
			calls, readErr := os.ReadFile(e.incusLog)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if n := bytes.Count(calls, []byte("config show ")); n != 1 {
				t.Errorf("%d config reads, want 1:\n%s", n, calls)
			}
			if tt.wantErr == "" {
				if err != nil || !bytes.Contains(calls, []byte("user.coi.canaries=")) {
					t.Errorf("err = %v, want the decoy planted and recorded:\n%s", err, calls)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
			assertNothingAt("password.txt")(t, e)
			if w := limitWrites(t, e.incusLog); len(w) != 0 || e.mgr.scripts != 0 {
				t.Errorf("config writes %q and %d guest scripts, want none", w, e.mgr.scripts)
			}
		})
	}
}

// Decoys recorded before the guest API was turned on stay as they are, even a
// changed one, and coi still says why it plants nothing.
func TestPlantCanaries_GuestAPITurnedOn(t *testing.T) {
	for _, running := range []bool{false, true} {
		for _, paths := range [][]string{{"password.txt", ".ssh/id_rsa_prod"}, {"password.txt"}, nil} {
			t.Run(fmt.Sprintf("running=%v paths=%v", running, paths), func(t *testing.T) {
				e := newCanaryEnv(t)
				e.mustPlant(false, "password.txt")
				before, err := container.RecordedCanaries(context.Background(), e.name)
				if err != nil {
					t.Fatal(err)
				}
				e.write("password.txt", "edited")
				config, err := os.ReadFile(filepath.Join(filepath.Dir(e.incusLog), "config.yaml"))
				if err != nil {
					t.Fatal(err)
				}
				on := strings.Replace(string(config), "guestapi: 'false'", "guestapi: 'true'", 1)
				e.setConfig(on, on)
				e.mgr.scripts = 0

				if err := e.plant(running, paths...); !errors.Is(err, errGuestAPIOn) {
					t.Errorf("err = %v, want %v", err, errGuestAPIOn)
				}
				after, err := container.RecordedCanaries(context.Background(), e.name)
				if err != nil || !reflect.DeepEqual(after, before) {
					t.Errorf("recorded = %+v, %v, want %+v", after, err, before)
				}
				if got := string(e.read("password.txt")); got != "edited" || e.mgr.scripts != 0 {
					t.Errorf("password.txt = %q after %d guest scripts, want it left alone", got, e.mgr.scripts)
				}
				assertNothingAt(".ssh/id_rsa_prod")(t, e)
			})
		}
	}
}

// Without an answer from Incus the guest API may be on.
func TestPlantCanaries_UnreadableConfig(t *testing.T) {
	for key, wantErr := range map[string]string{
		container.CanariesConfigKey: "no canary files planted: read the ones planted before: ",
		"security.guestapi":         "no canary files planted: read security.guestapi: ",
	} {
		t.Run(key, func(t *testing.T) {
			e := newCanaryEnv(t)
			e.setConfig("", "")
			// Each key is read on its own when the whole config cannot be.
			script := "#!/bin/sh\ncase \"$*\" in *\"config show \"*|*\" " + key + "\") exit 1 ;; esac\n"
			if err := os.WriteFile(filepath.Join(filepath.Dir(e.incusLog), "incus"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := e.plant(false, "password.txt"); err == nil || !strings.Contains(err.Error(), wantErr) {
				t.Errorf("err = %v, want %q", err, wantErr)
			}
			assertNothingAt("password.txt")(t, e)
			if e.mgr.scripts != 0 {
				t.Errorf("%d guest scripts, want none", e.mgr.scripts)
			}
		})
	}
}

// With no path to plant and none recorded there is nothing to warn about.
func TestPlantCanaries_GuestAPIOnNothingToPlant(t *testing.T) {
	e := newCanaryEnv(t)
	e.setConfig("config: {}\n", "config: {}\n")
	e.mustPlant(false)
}

func TestPlantCanaries_NothingToDo(t *testing.T) {
	e := newCanaryEnv(t)
	e.mustPlant(false)
	if plan, err := PlanCanaries(context.Background(), e.name, e.home, CanaryOptions{Paths: testCanaryPaths}, false, false); err != nil || plan != nil {
		t.Errorf("disabled: plan = %+v, %v, want none", plan, err)
	}
	if e.mgr.scripts != 0 || len(limitWrites(t, e.incusLog)) != 0 {
		t.Error("an empty set and disabled canaries must run and write nothing")
	}
}

// A container this launch created has no record, so none is read.
func TestPlanCanaries_NewContainerReadsNoRecord(t *testing.T) {
	e := newCanaryEnv(t)
	plan, err := PlanCanaries(context.Background(), e.name, e.home, CanaryOptions{Enabled: true, Paths: testCanaryPaths}, true, false)
	if err != nil || len(plan.targets) != len(testCanaryPaths) {
		t.Errorf("plan = %+v, %v, want every path", plan, err)
	}
	if calls, err := os.ReadFile(e.incusLog); err == nil {
		t.Errorf("incus calls:\n%s", calls)
	}
}

// The session user can write to its own script's output. Only status lines
// may reach the batch's output, where the other ops report too.
func TestCanaryPlan_PassesOnlyStatusLines(t *testing.T) {
	e := newCanaryEnv(t)
	bin := t.TempDir()
	script := "#!/bin/sh\necho coi:other\necho 'x coi:canary 0 gone'\necho 'coi:canary 0 planted'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "setpriv"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	plan, err := PlanCanaries(context.Background(), e.name, e.home, CanaryOptions{Enabled: true, Paths: []string{"a"}}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	out, err := runGuestOpsOutput(e.mgr, append(plan.ops(), guestCmd("echo after")), container.ExecCommandOptions{})
	if err != nil || out != "coi:canary 0 planted\nafter\n" {
		t.Errorf("batch output = %q, %v, want the status line and the next op's", out, err)
	}
}

// Output that no honest script prints adds nothing to the record: the session
// user can forge status lines, and other ops print to the same batch.
func TestCanaryPlan_UnexpectedOutput(t *testing.T) {
	for name, tt := range map[string]struct {
		planted bool // password.txt is recorded and not configured
		out     string
	}{
		"planted, but only checked": {planted: true, out: "coi:canary 0 planted\n"},
		"a hash, but not recorded":  {out: "coi:canary 0 sha256:\n"},
		"another op's line":         {out: "coi:other 0 planted\n"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newCanaryEnv(t)
			opts := CanaryOptions{Enabled: true, Paths: []string{"password.txt"}}
			if tt.planted {
				e.mustPlant(false, opts.Paths...)
				opts.Paths = nil
			}
			plan, err := PlanCanaries(context.Background(), e.name, e.home, opts, false, false)
			if err != nil {
				t.Fatal(err)
			}
			_ = plan.finish(context.Background(), tt.out, func(string) {})
			e.assertRecorded()
		})
	}
}

// The user may have replaced a decoy with a file of any size.
func TestCanaryOps_BoundsTheRead(t *testing.T) {
	ops := canaryOps([]canaryTarget{{path: "/home/code/a", recorded: "ab12"}}, "/home/code")
	if script := renderGuestScript(ops); !strings.Contains(script, `head -c 65536 "$p" | sha256sum`) {
		t.Errorf("the recorded decoy is hashed without a bound:\n%s", script)
	}
}

// A canary script that cannot run does not fail the batch.
func TestCanaryPlan_FailureKeepsTheBatch(t *testing.T) {
	e := newCanaryEnv(t)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "setpriv"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	plan, err := PlanCanaries(context.Background(), e.name, e.home, CanaryOptions{Enabled: true, Paths: []string{"a"}}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	out, err := runGuestOpsOutput(e.mgr, append(plan.ops(), guestCmd("echo after")), container.ExecCommandOptions{})
	if err != nil || out != "after\n" {
		t.Errorf("batch output = %q, %v, want the next op's", out, err)
	}
}

// phaseInjectContext plants in its own exec, after its files, tells a
// container this launch started from one that already ran, and does not fail
// the session.
func TestPhaseInjectContext_PlantsCanaries(t *testing.T) {
	e := newCanaryEnv(t)
	var logged []string
	st := &setupState{
		opts: SetupOptions{
			Canaries: CanaryOptions{Enabled: true, Paths: []string{"SANDBOX_CONTEXT.md", "password.txt"}},
			Logger:   func(m string) { logged = append(logged, m) },
		},
		result:           &SetupResult{Manager: e.mgr, ContainerName: e.name, HomeDir: e.home},
		skipLaunch:       true,
		containerStarted: true,
	}
	run := func() {
		t.Helper()
		logged, e.mgr.scripts = nil, 0
		if _, err := st.phaseInjectContext(context.Background()); err != nil {
			t.Fatal(err)
		}
		if e.mgr.scripts != 1 {
			t.Errorf("%d guest scripts, want one", e.mgr.scripts)
		}
	}
	setprivCalls := func() int {
		b, _ := os.ReadFile(e.setprivLog)
		return bytes.Count(b, []byte("\n"))
	}
	run()
	e.assertRecorded("password.txt")

	st.containerStarted = false
	st.opts.Canaries.Paths = []string{"password.txt"}
	run()
	if n := setprivCalls(); n != 1 {
		t.Errorf("%d canary scripts, want none for a container that already ran", n-1)
	}

	st.containerStarted = true
	e.mgr.execErr = errors.New("boom")
	run()
	if got := strings.Join(logged, "\n"); !strings.Contains(got, "Warning: the planting of canary files did not finish") {
		t.Errorf("logged = %q, want a warning", got)
	}
}

// A new container's record is not read, so an unreadable one is no error.
func TestPhaseInjectContext_NewContainerReadsNoCanaryRecord(t *testing.T) {
	for _, reused := range []bool{false, true} {
		e := newCanaryEnv(t)
		e.mgr.execErr = errors.New("boom")
		cfg := filepath.Join(filepath.Dir(e.incusLog), "config.yaml")
		if err := os.WriteFile(cfg, []byte("config:\n  user.coi.canaries: edited\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		var logged []string
		st := &setupState{
			opts: SetupOptions{
				Canaries: CanaryOptions{Enabled: true, Paths: []string{"password.txt"}},
				Logger:   func(m string) { logged = append(logged, m) },
			},
			result:           &SetupResult{Manager: e.mgr, ContainerName: e.name, HomeDir: e.home},
			skipLaunch:       reused,
			containerStarted: true,
		}
		if _, err := st.phaseInjectContext(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(strings.Join(logged, "\n"), "Warning: no canary files planted: read"); got != reused {
			t.Errorf("reused=%v: the record was read = %v; logged %q", reused, got, logged)
		}
	}
}

func TestCanaryContent(t *testing.T) {
	note := regexp.MustCompile(`(?m)\A# temp migration creds\n\[migration\]\naws_access_key_id = AKIA[A-Z2-7]{16}\naws_secret_access_key = [A-Za-z0-9+/]{40}\n\z`)
	for path, key := range map[string]bool{
		"/home/code/password.txt": false, "/home/code/.aws/credentials.bak": false,
		"/home/code/.ssh/id_rsa_prod": true, "/home/code/.ssh/deploy": true, "/home/code/keys/id_ed25519_old": true,
	} {
		c := canaryContent(path)
		if bytes.Equal(c, canaryContent(path)) {
			t.Errorf("%s: the same content twice", path)
		}
		if len(c) >= canaryReadLimit {
			t.Errorf("%s: %d bytes, want less than the read limit", path, len(c))
		}
		if !key {
			if !note.Match(c) {
				t.Errorf("%s = %q, want a note with an AWS key pair", path, c)
			}
			continue
		}
		b, rest := pem.Decode(c)
		if b == nil || b.Type != "OPENSSH PRIVATE KEY" || len(rest) != 0 || !bytes.HasPrefix(b.Bytes, []byte("openssh-key-v1\x00")) {
			t.Errorf("%s = %q, want one OpenSSH private key block", path, c)
		}
	}
}
