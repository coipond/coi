package session

import (
	"context"
	"sort"
	"strings"
	"testing"
)

func TestPlanGitIdentityEnv_LockedSetsFourKeys(t *testing.T) {
	id := GitIdentity{Name: testBotName, Email: testBotEmail}
	plan := planGitIdentityEnv("", id, true)

	want := map[string]string{
		"GIT_AUTHOR_NAME":     id.Name,
		"GIT_AUTHOR_EMAIL":    id.Email,
		"GIT_COMMITTER_NAME":  id.Name,
		"GIT_COMMITTER_EMAIL": id.Email,
	}
	if len(plan.set) != len(want) {
		t.Fatalf("set = %v, want %d keys", plan.set, len(want))
	}
	for k, v := range want {
		if plan.set[k] != v {
			t.Errorf("%s = %q, want %q", k, plan.set[k], v)
		}
	}
	// setKeys sorted (deterministic apply order) and reflected in the marker.
	if !sort.StringsAreSorted(plan.setKeys) {
		t.Errorf("setKeys not sorted: %v", plan.setKeys)
	}
	if plan.marker != strings.Join(plan.setKeys, ",") {
		t.Errorf("marker %q != joined setKeys %v", plan.marker, plan.setKeys)
	}
}

func TestPlanGitIdentityEnv_NotLockedOrIncompleteSetsNothing(t *testing.T) {
	id := GitIdentity{Name: "bot", Email: "b@x"}
	if p := planGitIdentityEnv("", id, false); len(p.set) != 0 || p.marker != "" {
		t.Errorf("unlocked must set nothing, got %v marker=%q", p.set, p.marker)
	}
	if p := planGitIdentityEnv("", GitIdentity{Name: "bot"}, true); len(p.set) != 0 {
		t.Errorf("incomplete identity must set nothing, got %v", p.set)
	}
}

// Turning the lock OFF on a reused container must unset exactly the keys the
// previous (locked) setup recorded in the marker.
func TestPlanGitIdentityEnv_UnsetsStaleKeysWhenDisabled(t *testing.T) {
	prev := "GIT_AUTHOR_EMAIL,GIT_AUTHOR_NAME,GIT_COMMITTER_EMAIL,GIT_COMMITTER_NAME"
	plan := planGitIdentityEnv(prev, GitIdentity{Name: "bot", Email: "b@x"}, false)
	if len(plan.set) != 0 {
		t.Fatalf("disabled lock must set nothing, got %v", plan.set)
	}
	want := []string{"GIT_AUTHOR_EMAIL", "GIT_AUTHOR_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_NAME"}
	if strings.Join(plan.unset, ",") != strings.Join(want, ",") {
		t.Errorf("unset = %v, want %v", plan.unset, want)
	}
	if plan.marker != "" {
		t.Errorf("marker must clear when nothing is set, got %q", plan.marker)
	}
}

// An unsafe value (newline) is skipped, not applied.
func TestPlanGitIdentityEnv_SkipsUnsafeValue(t *testing.T) {
	plan := planGitIdentityEnv("", GitIdentity{Name: "bad\nname", Email: "b@x"}, true)
	// The two NAME keys carry the newline and must be skipped; the two EMAIL keys apply.
	if _, ok := plan.set["GIT_AUTHOR_NAME"]; ok {
		t.Error("newline-bearing name must be skipped, not set")
	}
	if plan.set["GIT_AUTHOR_EMAIL"] != "b@x" {
		t.Errorf("safe email should still be set, got %q", plan.set["GIT_AUTHOR_EMAIL"])
	}
	if len(plan.skipped) != 2 {
		t.Errorf("expected 2 skipped keys (both NAME), got %v", plan.skipped)
	}
}

// The locked identity reaches Incus on stdin only: no incus argv carries the
// e-mail, and the four GIT_* keys plus the marker are in the config written in
// one edit.
func TestApplyGitIdentityContainerEnv_ValuesOffArgv(t *testing.T) {
	logPath, editPath := fakeEnvIncus(t, "gi-argv", "config:\n  limits.memory: 2GiB\ndevices: {}\n")

	var warnings []string
	ApplyGitIdentityContainerEnv(context.Background(), "gi-argv",
		GitIdentity{Name: testBotName, Email: testBotEmail}, true, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	logged := mustRead(t, logPath)
	if strings.Contains(logged, testBotEmail) {
		t.Errorf("an incus argv carries the identity:\n%s", logged)
	}
	if strings.Contains(logged, "config set ") || strings.Contains(logged, "config unset ") {
		t.Errorf("per-key writes still run:\n%s", logged)
	}
	body := mustRead(t, editPath)
	for _, want := range []string{
		"GIT_AUTHOR_NAME: " + testBotName,
		"GIT_AUTHOR_EMAIL: " + testBotEmail,
		"GIT_COMMITTER_NAME: " + testBotName,
		"GIT_COMMITTER_EMAIL: " + testBotEmail,
		"user.coi.git_env_keys: GIT_AUTHOR_EMAIL,GIT_AUTHOR_NAME,GIT_COMMITTER_EMAIL,GIT_COMMITTER_NAME",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("edit body misses %q:\n%s", want, body)
		}
	}
}

// Turning the lock off removes the pinned GIT_* keys and the marker from a
// reused container: that plan sets nothing, it only unsets.
func TestApplyGitIdentityContainerEnv_LockOffUnsetsKeys(t *testing.T) {
	logPath, editPath := fakeEnvIncus(t, "gi-off", "config:\n  environment.GIT_AUTHOR_NAME: bot\n"+
		"  environment.GIT_AUTHOR_EMAIL: bot@example\n  environment.GIT_COMMITTER_NAME: bot\n"+
		"  environment.GIT_COMMITTER_EMAIL: bot@example\n"+
		"  user.coi.git_env_keys: GIT_AUTHOR_EMAIL,GIT_AUTHOR_NAME,GIT_COMMITTER_EMAIL,GIT_COMMITTER_NAME\ndevices: {}\n")

	var warnings []string
	ApplyGitIdentityContainerEnv(context.Background(), "gi-off",
		GitIdentity{Name: testBotName, Email: testBotEmail}, false, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	if !strings.Contains(mustRead(t, logPath), "config edit ") {
		t.Errorf("no config edit ran:\n%s", mustRead(t, logPath))
	}
	body := mustRead(t, editPath)
	for _, gone := range []string{"GIT_", "git_env_keys"} {
		if strings.Contains(body, gone) {
			t.Errorf("%s still in the PUT:\n%s", gone, body)
		}
	}
}

// A failed write is one warning naming the phase, not a silent no-op.
func TestApplyGitIdentityContainerEnv_WriteFailureWarns(t *testing.T) {
	name := "gi-write-fail"
	fakeLimitsIncusCases(t, name, "config: {}\ndevices: {}\n", "",
		`  *"config edit "*`+name+`) exit 1 ;;
`)

	var warnings []string
	ApplyGitIdentityContainerEnv(context.Background(), name,
		GitIdentity{Name: testBotName, Email: testBotEmail}, true, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 1 || !strings.Contains(warnings[0], "failed to set git identity env") {
		t.Errorf("warnings = %v, want one naming the git identity env phase", warnings)
	}
}
