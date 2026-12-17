package container

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// Env values never go on the incus argv: any host user can read a process's
// argv in /proc/<pid>/cmdline for as long as it runs, and an interactive or
// streamed exec runs for the whole session. The values reach the command
// through a shell script that exports them, read from the exec's stdin or
// from a 0600 file staged over stdin; only the wrapper below is on argv.
const (
	// envFromStdinScript runs "$@" with the env read from stdin, for an exec
	// whose command reads no stdin (reading leaves stdin at EOF). It reads fd 0
	// with cat: opening /dev/stdin fails with "Permission denied" in an incus
	// exec, also as root.
	envFromStdinScript = `eval "$(cat)" && exec "$@"`
	// envFromFileScript runs "$@" with the env from the staged file "$1",
	// deleting the file before the command starts. It opens the file, deletes
	// it and only then reads it, and keeps the path in "$1": the env may set
	// any variable, PATH included, so it is applied last.
	envFromFileScript = `{ rm -f -- "$1" && eval "$(cat)"; } <"$1" && shift && exec "$@"`
)

// envNameRe matches the names a POSIX shell can export.
var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ShellQuote quotes s as one single-quoted POSIX shell word.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ShellQuoteArgs renders argv as shell words that a POSIX shell parses back to
// the same argv: arguments made only of safe characters are left bare, anything
// else is single-quoted (a multi-line sh -c script would otherwise read as
// several words, and a plain space-join mangles it).
func ShellQuoteArgs(argv []string) string {
	quoted := make([]string, len(argv))
	for i, a := range argv {
		// A leading '=' stays quoted: zsh expands =cmd to the path of cmd.
		if a != "" && a[0] != '=' && strings.Trim(a, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-") == "" {
			quoted[i] = a
			continue
		}
		quoted[i] = ShellQuote(a)
	}
	return strings.Join(quoted, " ")
}

// EnvScript returns a shell script that exports env, in sorted key order.
func EnvScript(env map[string]string) (string, error) {
	keys := make([]string, 0, len(env))
	for k := range env {
		if !envNameRe.MatchString(k) {
			return "", fmt.Errorf("invalid environment variable name %q: use letters, digits and _, not starting with a digit", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "export %s=%s\n", k, ShellQuote(env[k]))
	}
	return b.String(), nil
}

// envFromStdin returns the argv words that run a command with env and the
// stdin that carries env, for an exec whose command needs no stdin. With no
// env it returns nothing and the exec runs the command as it is.
func envFromStdin(env map[string]string) ([]string, io.Reader, error) {
	if len(env) == 0 {
		return nil, nil, nil
	}
	script, err := EnvScript(env)
	if err != nil {
		return nil, nil, err
	}
	return []string{"sh", "-c", envFromStdinScript, "sh"}, strings.NewReader(script), nil
}

// StageExecEnv pushes env, as an EnvScript, from stdin to a new file in
// containerName that only the exec user (user and group as for
// appendExecOpts; nil is root) can read, and returns the argv words that run
// a command with that env (EnvFileArgs). The words go after the exec's "--",
// before the command; the file is deleted before the command starts. For an
// exec whose stdin stays free for the command: interactive and streamed
// sessions. A push, not an exec writing the file, because a push costs a
// fraction of an incus exec. With no env it returns nothing and runs nothing.
func StageExecEnv(ctx context.Context, containerName string, user, group *int, env map[string]string) ([]string, error) {
	if len(env) == 0 {
		return nil, nil
	}
	script, err := EnvScript(env)
	if err != nil {
		return nil, err
	}
	uid, gid := 0, 0
	if user != nil {
		uid, gid = *user, *user
	}
	if group != nil {
		gid = *group
	}
	name := make([]byte, 16)
	if _, err := rand.Read(name); err != nil {
		return nil, fmt.Errorf("failed to stage environment in container: %w", err)
	}
	path := "/tmp/coi-env-" + hex.EncodeToString(name)
	if err := incusFilePushWithOwnerInput(ctx, strings.NewReader(script), "-", containerName+path, uid, gid, "0600"); err != nil {
		return nil, fmt.Errorf("failed to stage environment in container: %w", err)
	}
	return EnvFileArgs(path), nil
}

// EnvFileArgs returns the argv words that run a command with the env script
// (EnvScript) in the container file path, deleting the file before the
// command starts.
func EnvFileArgs(path string) []string {
	return []string{"sh", "-c", envFromFileScript, "sh", path}
}
