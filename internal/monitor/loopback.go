package monitor

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/coipond/coi/internal/container"
)

// This file recognizes commands that only ever reach literal loopback
// addresses: local development tooling (a database client, a health probe,
// a port forward to 127.0.0.1) rather than a reverse shell. Each checker
// fails closed: a command is exempt only when every part of it is on the
// small allowlist here; anything else keeps the alert it gets today.

// isLoopbackOnlyCommand reports whether a command reaches only literal
// loopback addresses: a socat whose every network address is loopback, or a
// python -c whose every socket endpoint is a quoted loopback host. cmd is
// the command being scoped and pos the offset of its first argument; prog
// and name are the program word and the kernel process name, isInterp says
// whether either names an interpreter, fromCode says whether cmd keeps
// shell word boundaries, depth is the shell nesting, and env is the
// environment the command runs with as far as the command line shows it:
// the assignments in front of the program and the exports of the payload
// around it.
func isLoopbackOnlyCommand(cmd string, pos int, prog, name string, isInterp, fromCode bool, depth int, env []string) bool {
	switch {
	case prog == "socat" && (name == "" || name == "socat"):
		return isLoopbackSocat(cmd, pos, depth > 0)
	case isInterp && fromCode && pythonFamily(prog, name):
		code, ok := pyDashC(cmd, pos)
		return ok && isLoopbackSocketCode(code) && !pyInspectSet(env)
	}
	return false
}

// pyDashC returns the code a python run carries as a bare -c in its first
// option word, and ok. Any other first word is not exempted: -i and -ic run
// the code and then drop into an interactive prompt, and a bundled -ic hides
// that behind a word this file would have to split the way python does.
func pyDashC(cmd string, pos int) (string, bool) {
	w, _, end, ok := nextShellWord(cmd, pos)
	if !ok || w != "-c" {
		return "", false
	}
	code, _, _, ok := nextShellWord(cmd, end)
	return code, ok
}

// pyInspectSet reports whether the environment env carries PYTHONINSPECT,
// which makes python drop into an interactive prompt after the -c code has
// run. Only the environment the command line shows is read: an environment
// set outside the command is invisible to this check, exactly as it is to a
// monitor without ptrace over the process.
func pyInspectSet(env []string) bool {
	for _, kv := range env {
		if strings.HasPrefix(kv, "PYTHONINSPECT=") {
			return true
		}
	}
	return false
}

// pythonFamily reports whether prog names CPython or PyPy and the kernel
// process name agrees. An empty name (a command inside a shell payload) has
// no kernel name to disagree with. A program word and a kernel name that
// disagree keep the alert: which program ran is not readable.
func pythonFamily(prog, name string) bool {
	base, ok := pythonBase(prog)
	if !ok {
		return false
	}
	if name == "" {
		return true
	}
	other, ok := pythonBase(name)
	return ok && other == base
}

// isLoopbackOnlyExec reports whether an exec'd program, given as the argv
// words the kernel recorded and its kernel process name, only reaches
// literal loopback addresses: the reading isLoopbackOnlyCommand makes of a
// command line, on argv quoted back into shell words so the word boundaries
// are the real ones. An empty name means the kernel name could not be read,
// and an unreadable process is not exempt. The exec watcher reads no
// environment: /proc/<pid>/environ needs ptrace access the monitor does not
// have over container processes, so the python exemption runs on the code
// alone, as it does in the poll check.
func isLoopbackOnlyExec(argv []string, name string) bool {
	if len(argv) == 0 || argv[0] == "" || name == "" {
		return false
	}
	prog := programName(argv[0])
	_, isInterp := interpreterFor(prog)
	if !isInterp {
		_, isInterp = interpreterFor(name)
	}
	cmd := container.ShellQuoteArgs(argv)
	_, _, pos, ok := nextShellWord(cmd, 0)
	if !ok {
		return false
	}
	return isLoopbackOnlyCommand(cmd, pos, prog, name, isInterp, true, 0, nil)
}

// pythonBase returns the interpreters key of a python program name without
// its version suffix (python3.12 is python), and ok.
func pythonBase(prog string) (string, bool) {
	switch base := strings.TrimRight(prog, "0123456789."); base {
	case "python", "pypy":
		return base, true
	}
	return "", false
}

// loopbackSocatOptions lists the socat command-line options that carry no
// value, in socat's own case (-d logs, -D analyzes descriptors): an exempted
// socat may carry only these. Options whose value is a file, a facility or a
// name (-r, -L, -ly, -lp, ...) are left out: reading their values would
// widen the exemption past what this file recognizes.
var loopbackSocatOptions = map[string]bool{
	"-d": true, "-dd": true, "-ddd": true, "-dddd": true,
	"-d0": true, "-d1": true, "-d2": true, "-d3": true, "-d4": true,
	"-D": true, "-v": true, "-x": true, "-u": true, "-U": true,
	"-s": true, "-g": true, "-4": true, "-6": true, "-0": true,
	"-ls": true, "-lh": true, "-lu": true,
}

// loopbackSocatNumOptions lists the socat options that take a number, glued
// to the option or as the next word.
var loopbackSocatNumOptions = map[string]bool{"-t": true, "-T": true, "-b": true}

// socatNumberRe is a socat numeric option value: an integer or a timeout in
// fractional seconds.
var socatNumberRe = regexp.MustCompile(`^[0-9.]+$`)

// socatAddressChars restricts an exempted socat address word to the bytes a
// plain address is made of. A quote, a backslash, a $, a backtick or a !
// (socat's address-group separator) is outside the class and keeps the alert,
// so this file never has to read socat's quote-pair and escape stripping, and
// an address option value cannot carry a shell or socat metacharacter.
var socatAddressChars = regexp.MustCompile(`^[a-z0-9:.,=/_\[\]-]+$`)

// socatPortRe is a socat port: a number or a service name.
var socatPortRe = regexp.MustCompile(`^[a-z0-9-]+$`)

// loopbackSocatAddrOpts lists socat address options that carry no value and
// cannot redirect a connection. The line-discipline and shutdown ones (crnl,
// crlf, cr, icrnl, raw, echo, shut-none, shut-null) only shape bytes on an
// address that is already read; each was checked against socat 1.8.1.1, and
// a name socat does not know stays off this list so its command keeps the
// alert rather than being read as something socat would reject.
var loopbackSocatAddrOpts = map[string]bool{
	"fork": true, "reuseaddr": true, "so-reuseaddr": true,
	"reuseport": true, "so-reuseport": true, "nodelay": true,
	"keepalive": true, "so-keepalive": true, "forever": true,
	"unlink-early": true, "unlink-close": true,
	"crnl": true, "crlf": true, "cr": true, "icrnl": true,
	"raw": true, "echo": true, "ignoreeof": true,
	"shut-none": true, "shut-null": true,
}

// loopbackSocatAddrOptValues lists socat address options that take a value
// which cannot name an endpoint: a count, a timeout, a size, a mode or an
// owner. The word's character class already restricts the value's bytes.
var loopbackSocatAddrOptValues = map[string]bool{
	"retry": true, "interval": true, "connect-timeout": true,
	"max-children": true, "backlog": true, "mode": true,
	"user": true, "group": true,
}

// isLoopbackSocat reports whether the socat arguments at cmd[pos:] connect
// or listen only to literal loopback addresses. payload is true inside a
// shell payload, where a redirection belongs to the shell and not to socat;
// at top level a redirection word is an argument socat would reject, so it
// keeps the alert. The command is exempt only when it carries exactly two
// addresses and at least one of them is TCP or UDP: a listener needs a
// loopback bind= option, and an option, address form or address option not
// on the lists here — an EXEC:/SYSTEM: address above all — keeps the alert.
func isLoopbackSocat(cmd string, pos int, payload bool) bool {
	var addrs []string
	options := true
	for from := pos; ; {
		w, _, end, ok := nextShellWord(cmd, from)
		if !ok {
			break
		}
		from = end
		if payload {
			if glued, isRedirect := socatRedirect(w); isRedirect {
				if !glued {
					if _, _, next, ok := nextShellWord(cmd, from); ok {
						from = next
					}
				}
				continue
			}
		}
		if options && strings.HasPrefix(w, "-") && w != "-" {
			if !loopbackSocatOption(w, cmd, &from) {
				return false
			}
			continue
		}
		options = false
		addrs = append(addrs, w)
		if len(addrs) > 2 {
			return false
		}
	}
	if len(addrs) != 2 {
		return false
	}
	network := false
	for _, addr := range addrs {
		lower := strings.ToLower(addr)
		if !socatAddressChars.MatchString(lower) {
			return false
		}
		isNet, _, ok := loopbackSocatAddr(lower)
		if !ok {
			return false
		}
		network = network || isNet
	}
	return network
}

// loopbackSocatOption reports whether w is an exempted socat option,
// advancing *from past a number carried as the next word.
func loopbackSocatOption(w, cmd string, from *int) bool {
	if loopbackSocatOptions[w] {
		return true
	}
	for opt := range loopbackSocatNumOptions {
		if !strings.HasPrefix(w, opt) {
			continue
		}
		num := w[len(opt):]
		if num == "" {
			var next string
			var end int
			var ok bool
			if next, _, end, ok = nextShellWord(cmd, *from); !ok {
				return false
			}
			*from = end
			num = next
		}
		return socatNumberRe.MatchString(num)
	}
	return false
}

// socatRedirect reports whether w is a shell redirection operator with an
// optional leading fd number (<, >, >>, >|, <>, <<<, maybe with a glued
// target), and whether its target is glued rather than the next word. A
// cut-off operator (2>&1 split at the & by splitShellCommands) has no
// target.
func socatRedirect(w string) (glued, ok bool) {
	i := 0
	for i < len(w) && w[i] >= '0' && w[i] <= '9' {
		i++
	}
	if i >= len(w) || (w[i] != '<' && w[i] != '>') {
		return false, false
	}
	op := w[i]
	i++
	switch {
	case i < len(w) && w[i] == op:
		i++
		if op == '<' && i < len(w) && w[i] == '<' {
			i++ // <<<: a here-string, its word is the next one or glued
		}
	case i < len(w) && op == '>' && w[i] == '|':
		i++
	case i < len(w) && op == '<' && w[i] == '>':
		i++ // <>: read-write, its target is the next word or glued
	}
	return i < len(w), true
}

// loopbackSocatAddr parses one lower-cased socat address word and reports
// whether it is a TCP or UDP address. ok is false unless the address is on
// the forms this file recognizes and every host in it is a literal loopback
// one: a data sink (-, stdio, ...), a file address (a plain path, OPEN:), a
// unix address, a connect address (tcp:host:port, udp4-connect:host:port,
// ...) or a listener (tcp-listen:port, tcp-l:port, ...). listen reports
// whether the address listens, which its options must bind to a loopback
// address.
func loopbackSocatAddr(word string) (network, listen, ok bool) {
	head, opts, _ := strings.Cut(word, ",")
	switch head {
	case "-", "stdio", "stdin", "stdout", "stderr":
		return false, false, loopbackSocatAddrOptsOk(false, opts)
	}
	if strings.HasPrefix(head, "/") {
		// A plain path is a file address: socat opens it as a data sink or
		// source (/dev/null, /tmp/f) and never reads it as an endpoint.
		return false, false, loopbackSocatAddrOptsOk(false, opts)
	}
	kind, val, ok := strings.Cut(head, ":")
	if !ok || val == "" {
		return false, false, false
	}
	switch kind {
	case "unix", "unix-connect", "unix-client", "unix-listen", "unix-l":
		return false, false, loopbackSocatAddrOptsOk(false, opts)
	case "open": // OPEN:<path>, a file address like a plain path
		return false, false, loopbackSocatAddrOptsOk(false, opts)
	}
	base := kind
	if b, cut := strings.CutSuffix(base, "-connect"); cut {
		base = b
	} else if b, cut := strings.CutSuffix(base, "-listen"); cut {
		base, listen = b, true
	} else if b, cut := strings.CutSuffix(base, "-l"); cut {
		base, listen = b, true
	}
	if b, cut := strings.CutSuffix(base, "4"); cut {
		base = b
	} else if b, cut := strings.CutSuffix(base, "6"); cut {
		base = b
	}
	if base != "tcp" && base != "udp" {
		return false, false, false
	}
	if listen {
		if !socatPortRe.MatchString(val) {
			return false, false, false
		}
		return true, true, loopbackSocatAddrOptsOk(true, opts)
	}
	host, port, ok := cutSocatHostPort(val)
	if !ok || !socatPortRe.MatchString(port) || !isStrictLoopbackHost(host) {
		return false, false, false
	}
	return true, false, loopbackSocatAddrOptsOk(false, opts)
}

// cutSocatHostPort splits the tail of a socat connect address into host and
// port. An IPv6 host is bracketed ([::1]) and its colons are not separators.
func cutSocatHostPort(val string) (host, port string, ok bool) {
	if strings.HasPrefix(val, "[") {
		end := strings.IndexByte(val, ']')
		if end < 0 {
			return "", "", false
		}
		port, ok = strings.CutPrefix(val[end+1:], ":")
		if !ok || port == "" {
			return "", "", false
		}
		return val[:end+1], port, true
	}
	return strings.Cut(val, ":")
}

// loopbackSocatAddrOptsOk checks the comma-separated options of a socat
// address word: every option name must be on the lists here, a bind= must
// name a literal loopback host, and a listener needs at least one bind=.
// The caller has already restricted the word's characters.
func loopbackSocatAddrOptsOk(listen bool, opts string) bool {
	bind := false
	for opts != "" {
		var opt string
		opt, opts, _ = strings.Cut(opts, ",")
		name, val, hasVal := strings.Cut(opt, "=")
		switch {
		case name == "bind":
			if !hasVal || !isStrictLoopbackHost(val) {
				return false
			}
			bind = true
		case hasVal && loopbackSocatAddrOptValues[name]:
		case !hasVal && loopbackSocatAddrOpts[name]:
		default:
			return false
		}
	}
	return !listen || bind
}

// pyEndpointRe matches the argument part of a socket endpoint call: a tuple
// whose first item is a quoted host without a backslash and whose second is
// a port, with the optional numeric IPv6 flowinfo and scope id after it,
// closed by the call's paren or by create_connection's next argument. The
// method name is read in front of the match by pyReadEndpoints: keeping the
// regex on a literal '(' lets the engine skip whole runs of other bytes on
// a long one-liner.
var pyEndpointRe = regexp.MustCompile(
	`\(\s*\(\s*(?:"([^"'\\]*)"|'([^'\\]*)')\s*,\s*\w+\s*(?:,\s*\d+\s*)*\)\s*[,)]`)

// pyEndpointNames are the socket calls that take an address tuple, longest
// first so a name is read whole.
var pyEndpointNames = []string{"connect_ex", "connect", "bind", "create_connection"}

// pyImportRe matches one allowlisted import after the word import: a[, b],
// each with an optional as name.
var pyImportRe = regexp.MustCompile(
	`^import\s+(?:socket|sys|time|json|struct|select|errno)(?:\s+as\s+[a-z][a-z0-9_]*)?(?:\s*,\s*(?:socket|sys|time|json|struct|select|errno)(?:\s+as\s+[a-z][a-z0-9_]*)?)*`)

// pyAttrWords lists the attributes a loopback socket one-liner may read,
// lower-cased like the code it is matched against: the socket module and
// its constants, socket and file-object methods, and the few names of sys,
// time, json, struct, select and errno that carry no argument of their own.
// The errno constants are the connection errors a probe prints; errno has no
// callable, so its constants are all a one-liner can read from it.
var pyAttrWords = map[string]bool{
	"socket": true, "af_inet": true, "af_inet6": true,
	"sock_stream": true, "sock_dgram": true, "sol_socket": true,
	"so_reuseaddr": true, "setsockopt": true, "settimeout": true,
	"send": true, "sendall": true, "recv": true, "listen": true,
	"accept": true, "close": true, "shutdown": true, "shut_rd": true,
	"shut_wr": true, "shut_rdwr": true, "getsockname": true,
	"getpeername": true, "error": true, "timeout": true, "exit": true,
	"argv": true, "time": true, "sleep": true, "decode": true,
	"encode": true, "strip": true, "dumps": true, "loads": true,
	"pack": true, "select": true, "stdout": true, "stderr": true,
	"write": true, "read": true, "readline": true, "makefile": true,
	"econnrefused": true, "econnreset": true, "econnaborted": true,
	"etimedout": true, "eaddrinuse": true, "ehostunreach": true,
	"enetunreach": true, "eacces": true, "eperm": true, "eintr": true,
}

// pyForbiddenWords lists the whole words that must not remain in a loopback
// socket one-liner once its endpoint calls, string literals and allowlisted
// imports are read: the calls that reach the network, run code or hand a
// prompt to the terminal — help and input, like -i, turn the run around and
// let the terminal drive from here — and the names that could build them at
// runtime. A call to connect, connect_ex, bind or create_connection that the
// endpoint pattern did not read (a variable host, an unquoted one) leaves
// its name behind here, so it keeps the alert. A module left behind by a
// comma-import (import socket,os) is caught here too; calls of bare names
// are gated separately by pyCallableWords.
var pyForbiddenWords = map[string]bool{
	"connect": true, "connect_ex": true, "bind": true,
	"create_connection": true, "create_server": true, "sendto": true,
	"sendmsg": true, "exec": true, "eval": true, "compile": true,
	"getattr": true, "setattr": true, "delattr": true, "vars": true,
	"globals": true, "locals": true, "open": true, "breakpoint": true,
	"match": true, "case": true, "os": true, "from": true,
	"help": true, "input": true, "fileno": true, "dup": true,
	"detach": true, "dir": true, "system": true, "popen": true,
	"environ": true, "getenv": true, "environb": true, "getcwd": true,
	"chdir": true, "kill": true, "remove": true, "unlink": true,
	"spawnl": true, "spawnv": true, "pty": true, "tty": true,
	"termios": true, "fcntl": true, "ctypes": true, "signal": true,
	"threading": true, "multiprocessing": true, "subprocess": true,
	"asyncio": true, "selectors": true, "socketserver": true,
	"ssl": true, "urllib": true, "http": true, "ftplib": true,
	"smtplib": true, "telnetlib": true, "base64": true,
	"codecs": true, "pickle": true, "marshal": true, "shutil": true,
	"pathlib": true, "tempfile": true, "resource": true, "gc": true,
}

// isLoopbackSocketCode reports whether python -c code only ever reaches
// literal loopback addresses: exactly one socket created, every endpoint
// call — connect or bind — on a quoted loopback host, every listen on that
// socket after a loopback bind, and nothing else the check cannot read.
// Strings and comments are read as data first, so an endpoint or a bind
// hidden inside one is not code; a string form the check does not read
// (an f-string, a t-string, an unterminated literal) keeps the alert, and so
// does any call of a bare name off the small list below.
func isLoopbackSocketCode(code string) bool {
	lower := strings.ToLower(code)
	masked, ok := pyMaskStrings(lower)
	if !ok {
		return false
	}
	if !pySocketShape(masked) || !pyBareCallsOk(masked) {
		return false
	}
	rest, ok := pyReadEndpoints(lower, masked)
	if !ok {
		return false
	}
	if rest, ok = pyReadImports(rest); !ok {
		return false
	}
	return isLoopbackSocketRest(rest)
}

// pySocketShape reports whether the masked code has the shape of one
// loopback socket: exactly one socket created, and every listen on a name
// that an earlier statement bound. A listen on a socket that was never
// bound — or bound only after the listen, or on a receiver this scan cannot
// name — waits on every interface of the machine, and a second socket is
// past the one socket this exemption is scoped to.
func pySocketShape(masked string) bool {
	if pySocketCreates(masked) != 1 {
		return false
	}
	for from := 0; ; {
		i := strings.Index(masked[from:], ".listen(")
		if i < 0 {
			return true
		}
		i += from
		end := i
		for i > 0 && isWordByte(masked[i-1]) {
			i--
		}
		if i == end || !pyBoundBefore(masked, masked[i:end], end) {
			return false
		}
		from = end + len(".listen(")
	}
}

// pySocketCreates counts the sockets the masked code creates: a call of
// socket, create_connection or create_server on a named receiver. A bare
// create_connection — one imported out of the module — is not counted, and
// code that creates no socket cannot reach one.
func pySocketCreates(masked string) int {
	n := 0
	for _, name := range []string{".socket(", ".create_connection(", ".create_server("} {
		for from := 0; ; {
			i := strings.Index(masked[from:], name)
			if i < 0 {
				break
			}
			i += from
			if i > 0 && isWordByte(masked[i-1]) {
				n++
			}
			from = i + 1
		}
	}
	return n
}

// pyBoundBefore reports whether the masked code before at carries a bind
// call on the named receiver. The bind's own endpoint is read by
// pyReadEndpoints: a bind off the loopback list keeps the alert there.
func pyBoundBefore(masked, recv string, at int) bool {
	target := recv + ".bind("
	for from := 0; from < at; {
		k := strings.Index(masked[from:at], target)
		if k < 0 {
			return false
		}
		k += from
		if k == 0 || !isWordByte(masked[k-1]) {
			return true
		}
		from = k + 1
	}
	return false
}

// pyCallableWords lists the bare names a loopback one-liner may call: print,
// for a probe's output, and socket, for a socket made from a name imported
// out of the module. Every other call of a bare name — type, eval, open,
// input, help, license, __import__ and the rest of the builtins — keeps the
// alert: anything could be run through such a call.
var pyCallableWords = map[string]bool{"print": true, "socket": true}

// pyBareCallsOk reports whether every call of a bare name in the masked code
// is on the list above. A call on a dotted receiver is an attribute call and
// is read by the attribute list instead.
func pyBareCallsOk(masked string) bool {
	for i := 0; i < len(masked); i++ {
		if masked[i] != '(' || i == 0 || !isWordByte(masked[i-1]) {
			continue
		}
		start := i - 1
		for start > 0 && isWordByte(masked[start-1]) {
			start--
		}
		if start > 0 && masked[start-1] == '.' {
			continue
		}
		if !pyCallableWords[masked[start:i]] {
			return false
		}
	}
	return true
}

// pyMaskStrings replaces the contents of every string literal and every
// comment with spaces, keeping the length and the line breaks of the code,
// and reports ok: text inside a string or a comment is data, not code — a
// message that prints "open" or "from os" runs nothing, an "import" inside
// a message is not an import, and a bind inside either is not a bind. Only
// a plain, raw or byte literal is read: an f-string runs the code inside its
// braces and a t-string interpolates it, so any other prefix keeps the
// alert, and so does a quote glued to a word. An unterminated literal is
// not readable either, and neither is a single-quoted literal that runs past
// a newline: python ends a comment at the newline and rejects such a
// literal, so code after either could hide behind the quote.
func pyMaskStrings(s string) (string, bool) {
	if !strings.ContainsAny(s, "'\"#") {
		return s, true
	}
	b := []byte(s)
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == '#':
			for ; i < len(s) && s[i] != '\n'; i++ {
				b[i] = ' '
			}
		case c != '\'' && c != '"':
			i++
		default:
			if !pyStringStartOk(s, i) {
				return "", false
			}
			triple := i+2 < len(s) && s[i+1] == c && s[i+2] == c
			open := 1
			if triple {
				open = 3
			}
			for k := 0; k < open; k++ {
				b[i] = ' '
				i++
			}
			for closed := false; !closed; {
				if i >= len(s) {
					return "", false
				}
				switch {
				case s[i] == '\\':
					b[i] = ' '
					if i+1 < len(s) {
						b[i+1] = ' '
					}
					i += 2
				case s[i] == '\n' && !triple:
					return "", false
				case s[i] == c && (!triple || (i+2 < len(s) && s[i+1] == c && s[i+2] == c)):
					for k := 0; k < open; k++ {
						b[i] = ' '
						i++
					}
					closed = true
				default:
					if s[i] != '\n' {
						b[i] = ' '
					}
					i++
				}
			}
		}
	}
	return string(b), true
}

// pyStringStartOk reports whether the quote at i opens a string this file
// reads: a plain, raw or byte literal. An f- or t-string runs or
// interpolates code, a u-literal or a two-byte prefix like rb is a form
// this file does not read, and neither does it read a quote glued to the
// word before it.
func pyStringStartOk(s string, i int) bool {
	if i == 0 {
		return true
	}
	switch p := s[i-1]; {
	case p == 'b' || p == 'B' || p == 'r' || p == 'R':
		return i < 2 || !isWordByte(s[i-2])
	case isWordByte(p):
		return false
	}
	return true
}

// pyReadEndpoints reads the socket endpoint calls of a lower-cased
// one-liner: it returns the masked code with every call — its method name
// included — replaced by a space, and ok. ok is false when the code carries
// no call or a call whose host is not a literal loopback one. A call whose
// name and paren the masking left untouched is code; one that sits inside a
// string or a comment is data and is not read, so a bind or connect written
// in a message neither counts nor exempts.
func pyReadEndpoints(lower, masked string) (string, bool) {
	mb := []byte(masked)
	calls := 0
	for _, m := range pyEndpointRe.FindAllStringSubmatchIndex(lower, -1) {
		if masked[m[0]] != lower[m[0]] {
			continue
		}
		start := pyEndpointNameBefore(lower, m[0])
		if start < 0 {
			return "", false
		}
		if masked[start] != lower[start] {
			continue
		}
		var host string
		if m[2] >= 0 {
			host = lower[m[2]:m[3]]
		} else {
			host = lower[m[4]:m[5]]
		}
		if !isStrictLoopbackHost(host) {
			return "", false
		}
		for k := start; k < m[1]; k++ {
			mb[k] = ' '
		}
		calls++
	}
	if calls == 0 {
		return "", false
	}
	return string(mb), true
}

// pyEndpointNameBefore returns the start of the endpoint method name that
// the call parenthesis at paren belongs to — its attribute dot included —
// or -1 when no recognized name ends there on its own word.
func pyEndpointNameBefore(lower string, paren int) int {
	for _, name := range pyEndpointNames {
		if !strings.HasSuffix(lower[:paren], name) {
			continue
		}
		start := paren - len(name)
		if start > 0 && isWordByte(lower[start-1]) {
			continue
		}
		if start > 0 && lower[start-1] == '.' {
			start--
		}
		return start
	}
	return -1
}

// pyReadImports replaces every allowlisted import with a space and reports
// ok. An import of another module, a glued name or a leftover use of the
// word import keeps the alert.
func pyReadImports(lower string) (string, bool) {
	var b strings.Builder
	last := 0
	for from := 0; ; {
		i := strings.Index(lower[from:], "import")
		if i < 0 {
			break
		}
		i += from
		m := pyImportRe.FindStringIndex(lower[i:])
		if m == nil || m[0] != 0 || (i > 0 && isWordByte(lower[i-1])) {
			return "", false
		}
		end := i + m[1]
		if end < len(lower) && isWordByte(lower[end]) {
			return "", false
		}
		b.WriteString(lower[last:i])
		b.WriteString(" ")
		last = end
		from = end
	}
	b.WriteString(lower[last:])
	return b.String(), true
}

// isLoopbackSocketRest reports whether what is left of a python one-liner
// after its endpoint calls and allowlisted imports carry nothing that could
// reach the network or run code: plain ASCII without a $, a backtick or a
// dunder, only allowlisted attributes after a dot, and no forbidden word.
func isLoopbackSocketRest(rest string) bool {
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case c >= utf8.RuneSelf, c < 0x20 && c != '\n' && c != '\t',
			c == '$', c == '`':
			return false
		case c == '.':
			if !pyAttrAfterDot(rest, i+1) {
				return false
			}
		case isWordByte(c) && (i == 0 || !isWordByte(rest[i-1])):
			end := i + 1
			for end < len(rest) && isWordByte(rest[end]) {
				end++
			}
			word := rest[i:end]
			if pyForbiddenWords[word] || strings.Contains(word, "__") {
				return false
			}
			i = end - 1
		}
	}
	return true
}

// pyAttrAfterDot reports whether the attribute after the dot at i is a digit
// (a number) or an allowlisted attribute name.
func pyAttrAfterDot(rest string, i int) bool {
	if i >= len(rest) {
		return false
	}
	if rest[i] >= '0' && rest[i] <= '9' {
		return true
	}
	end := i
	for end < len(rest) && isWordByte(rest[end]) {
		end++
	}
	return pyAttrWords[rest[i:end]]
}
