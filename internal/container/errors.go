package container

import (
	"errors"
	"os/exec"
	"strings"
)

// Sentinel errors classify the incus failures that callers act on. The incus
// CLI exits 1 for every failure and distinguishes them only in stderr text, so
// classification necessarily starts from that text — but it is done in exactly
// one place (ClassifyIncusErr) and exposed as sentinels, so the rest of the
// codebase matches with errors.Is instead of re-scanning stderr.
var (
	// ErrContainerNotFound means an incus operation targeted an instance that
	// does not exist.
	ErrContainerNotFound = errors.New("container not found")

	// ErrIncusUnavailable means the incus binary is not installed (not on PATH)
	// or the incus daemon cannot be reached.
	ErrIncusUnavailable = errors.New("incus is unavailable")

	// ErrContainerNotRunning means an incus operation needed the instance to
	// be running and found it stopped.
	ErrContainerNotRunning = errors.New("container is not running")

	// ErrDeleteProtected means an incus delete was refused because the
	// instance has security.protection.delete enabled.
	ErrDeleteProtected = errors.New("container is delete-protected")

	// ErrAddressPoolExhausted means the container's incus network had no free
	// address to hand it and every start retry failed the same way.
	ErrAddressPoolExhausted = errors.New("incus network address pool exhausted")

	// ErrNoIPv4Address means a running container had no IPv4 address: the
	// address wait asked for a new DHCP lease (and restarted the container
	// once, where that was allowed) and the address still never arrived.
	ErrNoIPv4Address = errors.New("container has no IPv4 address")
)

// ClassifyIncusErr wraps err with a sentinel (ErrContainerNotFound,
// ErrContainerNotRunning or ErrIncusUnavailable) when err — or the
// subprocess stderr captured alongside it — identifies a known incus
// failure, so callers can match it with errors.Is. Errors it does not
// recognize are returned unchanged, and errors already carrying a sentinel
// are returned as-is (no double wrapping). Pass "" for stderr when none was
// captured separately.
func ClassifyIncusErr(err error, stderr string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrContainerNotFound) || errors.Is(err, ErrContainerNotRunning) ||
		errors.Is(err, ErrIncusUnavailable) {
		return err
	}

	haystack := strings.ToLower(err.Error() + " " + stderr)
	switch {
	case strings.Contains(haystack, "instance not found"):
		// The exact phrase Incus emits, matched narrowly so an unrelated failure
		// that merely mentions an instance is not miscategorised as not-found.
		return wrap(ErrContainerNotFound, err)
	case strings.Contains(haystack, "is not running"):
		// "Instance is not running" — what `incus exec` reports for a stopped
		// instance. Callers that watch a container (its logs, its state) treat
		// a stopped container as benign, not as a failure to report per poll.
		return wrap(ErrContainerNotRunning, err)
	case strings.Contains(haystack, "delete protection enabled"),
		// "Instance is protected" — the same refusal in Incus 6.0 through
		// 7.0.1; the wording became "Instance has delete protection
		// enabled" in 7.0.2. Match both: coi supports 6.0+.
		strings.Contains(haystack, "instance is protected"):
		return wrap(ErrDeleteProtected, err)
	case errors.Is(err, exec.ErrNotFound),
		strings.Contains(haystack, "executable file not found"),
		strings.Contains(haystack, "connect to incus"), // "cannot connect to incus", "failed to connect to incusd"
		strings.Contains(haystack, "connection refused"),
		strings.Contains(haystack, "is the daemon running"),
		// The two texts the incus client prints when the local unix socket
		// connect fails (incus shared/cliconfig/remote.go, v6.1.0 through
		// main): a stopped daemon (refused or missing socket) and a socket
		// the user may not open. Matched up to the socket path, which
		// differs per host.
		strings.Contains(haystack, "the incus daemon doesn't appear to be started"),
		strings.Contains(haystack, "permissions to talk to the incus daemon"):
		return wrap(ErrIncusUnavailable, err)
	}
	return err
}

// classifyKeepText is ClassifyIncusErr for callers that must keep the error's
// own text (streamed-output paths, where the incus message already reached the
// terminal and the error is only a status). The result matches the recognized
// sentinel with errors.Is and the underlying *ExitError with errors.As, while
// Error() still returns err's original message. Errors ClassifyIncusErr does
// not recognize, and nil, are returned unchanged.
func classifyKeepText(err error, stderr string) error {
	classified := ClassifyIncusErr(err, stderr)
	if classified == err {
		return err
	}
	return &classifiedError{orig: err, classified: classified}
}

// classifiedError matches a sentinel while keeping another error's text.
type classifiedError struct {
	orig       error
	classified error
}

// Error returns the original error's text, so classifying never changes what
// a caller prints.
func (e *classifiedError) Error() string { return e.orig.Error() }

// Unwrap exposes the classified error, so errors.Is matches the sentinel and
// errors.As still reaches the underlying *ExitError.
func (e *classifiedError) Unwrap() error { return e.classified }

// SentinelError is an error with its own message that matches a sentinel with
// errors.Is, for failures coi detects itself (not from incus stderr): the user
// sees msg alone, and the CLI still maps the sentinel to its exit code.
func SentinelError(sentinel error, msg string) error {
	return &sentinelError{sentinel: sentinel, msg: msg}
}

type sentinelError struct {
	sentinel error
	msg      string
}

func (e *sentinelError) Error() string { return e.msg }

func (e *sentinelError) Unwrap() error { return e.sentinel }

// wrap joins a sentinel to the underlying error so both errors.Is(result,
// sentinel) and errors.As(result, &target) (e.g. *ExitError, preserving its
// exit code) keep working.
func wrap(sentinel, err error) error {
	return errors.Join(sentinel, err)
}

// IsNotFoundErr reports whether an Incus error means the instance is not there.
// It is the errors.Is form of the ErrContainerNotFound classification, kept as
// a named predicate for the several call sites that read more clearly with it.
//
// For anything whose goal is "this container should be gone", not-found is
// success, not failure. Deletion races are routine: stopping a container ends
// the session that owns it, and that session then deletes its own ephemeral
// container — so a concurrent `coi kill` can find the instance already removed
// between checking that it exists and deleting it. Treating that as an error
// made `coi kill` report "No containers were killed" and exit non-zero about a
// container that had, in fact, been killed.
func IsNotFoundErr(err error) bool {
	return errors.Is(ClassifyIncusErr(err, ""), ErrContainerNotFound)
}

// IsDeleteProtectedErr reports whether an Incus error means the delete was
// refused because the instance has delete protection on. Like IsNotFoundErr,
// it is the errors.Is form of the classification, named for the call sites
// that read more clearly with it.
func IsDeleteProtectedErr(err error) bool {
	return err != nil && errors.Is(ClassifyIncusErr(err, ""), ErrDeleteProtected)
}
