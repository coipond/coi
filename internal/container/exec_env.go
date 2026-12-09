package container

import (
	"context"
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
	// whose command reads no stdin (sourcing leaves stdin at EOF).
	envFromStdinScript = `. /dev/stdin && exec "$@"`
	// envFromFileScript runs "$@" with the env from the staged file "$1",
	// deleting the file before the command starts.
	envFromFileScript = `f=$1; shift; . "$f" && rm -f -- "$f" && exec "$@"`
	// envStageScript writes its stdin to a new file only the exec user can
	// read (mktemp creates it 0600) and prints the file's path.
	envStageScript = `f=$(mktemp) && cat > "$f" && printf %s "$f"`
)

// envNameRe matches the names a POSIX shell can export.
var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ShellQuote quotes s as one single-quoted POSIX shell word.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// envScript returns a shell script that exports env, in sorted key order.
func envScript(env map[string]string) (string, error) {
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
	script, err := envScript(env)
	if err != nil {
		return nil, nil, err
	}
	return []string{"sh", "-c", envFromStdinScript, "sh"}, strings.NewReader(script), nil
}

// StageExecEnv writes env to a file in containerName that only the exec user
// (user and group as for appendExecOpts; nil runs as root) can read, and
// returns the argv words that run a command with that env. The words go after
// the exec's "--", before the command; the file is deleted before the command
// starts. For an exec whose stdin stays free for the command: interactive and
// streamed sessions. With no env it returns nothing and runs no exec.
func StageExecEnv(ctx context.Context, containerName string, user, group *int, env map[string]string) ([]string, error) {
	if len(env) == 0 {
		return nil, nil
	}
	script, err := envScript(env)
	if err != nil {
		return nil, err
	}
	args := appendExecOpts([]string{"exec", containerName}, ExecCommandOptions{User: user, Group: group})
	args = append(args, "--", "sh", "-c", envStageScript)
	path, err := incusOutputInput(ctx, strings.NewReader(script), args...)
	if err != nil {
		return nil, fmt.Errorf("failed to stage environment in container: %w", err)
	}
	if path == "" {
		return nil, fmt.Errorf("failed to stage environment in container: no file path returned")
	}
	return []string{"sh", "-c", envFromFileScript, "sh", path}, nil
}
