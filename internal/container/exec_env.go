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
	// whose command reads no stdin (reading leaves stdin at EOF). It reads fd 0
	// with cat: opening /dev/stdin fails with "Permission denied" in an incus
	// exec, also as root.
	envFromStdinScript = `eval "$(cat)" && exec "$@"`
	// envFromFileScript runs "$@" with the env from the staged file "$1",
	// deleting the file before the command starts.
	envFromFileScript = `f=$1; shift; . "$f" && rm -f -- "$f" && exec "$@"`
	// envStageScript first writes each StagedFile, named by its argument, from
	// a line with its byte count and the bytes that follow (sh's read takes
	// one byte at a time from a pipe, so head gets the rest). It then writes
	// the rest of its stdin to a new file only the exec user can read (mktemp
	// creates it 0600) and prints the file's path.
	envStageScript = `for p; do IFS= read -r n && (umask 077 && head -c "$n" > "$p") || exit 1; done; ` +
		`f=$(mktemp) && cat > "$f" && printf %s "$f"`
)

// envNameRe matches the names a POSIX shell can export.
var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ShellQuote quotes s as one single-quoted POSIX shell word.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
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

// StagedFile is a file StageExecEnv writes in the container, mode 0600 and
// owned by the exec user, in the same exec as the env.
type StagedFile struct {
	Path    string
	Content string
}

// StageExecEnv writes env to a file in containerName that only the exec user
// (user and group as for appendExecOpts; nil runs as root) can read, and
// returns the argv words that run a command with that env (EnvFileArgs). The
// words go after the exec's "--", before the command; the file is deleted
// before the command starts. For an exec whose stdin stays free for the
// command: interactive and streamed sessions. The same exec writes files, so
// a caller that needs a file for the command pays no further exec. With no
// env and no files it returns nothing and runs no exec.
func StageExecEnv(ctx context.Context, containerName string, user, group *int, env map[string]string, files ...StagedFile) ([]string, error) {
	if len(env) == 0 && len(files) == 0 {
		return nil, nil
	}
	script, err := EnvScript(env)
	if err != nil {
		return nil, err
	}
	var in strings.Builder
	args := appendExecOpts([]string{"exec", containerName}, ExecCommandOptions{User: user, Group: group})
	args = append(args, "--", "sh", "-c", envStageScript, "sh")
	for _, f := range files {
		fmt.Fprintf(&in, "%d\n%s", len(f.Content), f.Content)
		args = append(args, f.Path)
	}
	in.WriteString(script)
	path, err := incusOutputInput(ctx, strings.NewReader(in.String()), args...)
	if err != nil {
		return nil, fmt.Errorf("failed to stage environment in container: %w", err)
	}
	if path == "" {
		return nil, fmt.Errorf("failed to stage environment in container: no file path returned")
	}
	return EnvFileArgs(path), nil
}

// EnvFileArgs returns the argv words that run a command with the env script
// (EnvScript) in the container file path, deleting the file before the
// command starts.
func EnvFileArgs(path string) []string {
	return []string{"sh", "-c", envFromFileScript, "sh", path}
}
