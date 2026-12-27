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
// and name are the program word and the kernel process name, interp the
// interpreter options of prog when it is an interpreter, fromCode says
// whether cmd keeps shell word boundaries, and depth is the shell nesting.
func isLoopbackOnlyCommand(cmd string, pos int, prog, name string, interp interpreterOptions, isInterp, fromCode bool, depth int) bool {
	switch {
	case prog == "socat" && (name == "" || name == "socat"):
		return isLoopbackSocat(cmd, pos, depth > 0)
	case isInterp && fromCode && pythonFamily(prog, name):
		code, ok := codeOption(cmd, pos, interp)
		return ok && isLoopbackSocketCode(code)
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
// and an unreadable process is not exempt.
func isLoopbackOnlyExec(argv []string, name string) bool {
	if len(argv) == 0 || argv[0] == "" || name == "" {
		return false
	}
	prog := programName(argv[0])
	interp, isInterp := interpreterFor(prog)
	if !isInterp {
		interp, isInterp = interpreterFor(name)
	}
	cmd := container.ShellQuoteArgs(argv)
	_, _, pos, ok := nextShellWord(cmd, 0)
	if !ok {
		return false
	}
	return isLoopbackOnlyCommand(cmd, pos, prog, name, interp, isInterp, true, 0)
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
// cannot redirect a connection.
var loopbackSocatAddrOpts = map[string]bool{
	"fork": true, "reuseaddr": true, "so-reuseaddr": true,
	"reuseport": true, "so-reuseport": true, "nodelay": true,
	"keepalive": true, "so-keepalive": true, "forever": true,
	"unlink-early": true, "unlink-close": true,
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
// optional leading fd number (<, >, >>, >|, <>, maybe with a glued target),
// and whether its target is glued rather than the next word. A cut-off
// operator (2>&1 split at the & by splitShellCommands) has no target.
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
	case i < len(w) && op == '>' && w[i] == '|':
		i++
	}
	return i < len(w), true
}

// loopbackSocatAddr parses one lower-cased socat address word and reports
// whether it is a TCP or UDP address. ok is false unless the address is on
// the forms this file recognizes and every host in it is a literal loopback
// one: a data sink (-, stdio, ...), a unix address, a connect address
// (tcp:host:port, udp4-connect:host:port, ...) or a listener
// (tcp-listen:port, tcp-l:port, ...). listen reports whether the address
// listens, which its options must bind to a loopback address.
func loopbackSocatAddr(word string) (network, listen, ok bool) {
	head, opts, _ := strings.Cut(word, ",")
	switch head {
	case "-", "stdio", "stdin", "stdout", "stderr":
		return false, false, loopbackSocatAddrOptsOk(false, opts)
	}
	kind, val, ok := strings.Cut(head, ":")
	if !ok || val == "" {
		return false, false, false
	}
	switch kind {
	case "unix", "unix-connect", "unix-client", "unix-listen", "unix-l":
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
// its constants, socket methods, and the few names of sys, time and json
// that carry no argument of their own.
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
}

// pyForbiddenWords lists the whole words that must not remain in a loopback
// socket one-liner once its endpoint calls are read: the calls that reach
// the network or run code, and the names that could build them at runtime.
// A call to connect, connect_ex, bind or create_connection that the endpoint
// pattern did not read (a variable host, an unquoted one) leaves its name
// behind here, so it keeps the alert.
var pyForbiddenWords = map[string]bool{
	"connect": true, "connect_ex": true, "bind": true,
	"create_connection": true, "create_server": true, "sendto": true,
	"sendmsg": true, "exec": true, "eval": true, "compile": true,
	"getattr": true, "setattr": true, "delattr": true, "vars": true,
	"globals": true, "locals": true, "open": true, "breakpoint": true,
	"match": true, "case": true, "os": true, "from": true,
}

// isLoopbackSocketCode reports whether python -c code only ever reaches
// literal loopback addresses: at least one quoted loopback endpoint call and
// nothing else the check cannot read. Every import must be of an
// allowlisted module, every attribute of an allowlisted name, and no word
// that reaches the network or runs code may remain.
func isLoopbackSocketCode(code string) bool {
	lower := strings.ToLower(code)
	rest, ok := pyReadEndpoints(lower)
	if !ok {
		return false
	}
	if rest, ok = pyReadImports(rest); !ok {
		return false
	}
	return isLoopbackSocketRest(rest)
}

// pyReadEndpoints reads the socket endpoint calls of a lower-cased
// one-liner: it returns the code with every call — its method name included
// — replaced by a space, and ok. ok is false when the code carries no call,
// a call whose host is not a literal loopback one, or a tuple that no
// recognized method call precedes.
func pyReadEndpoints(lower string) (string, bool) {
	var b strings.Builder
	last := 0
	calls := 0
	for _, m := range pyEndpointRe.FindAllStringSubmatchIndex(lower, -1) {
		start := pyEndpointNameBefore(lower, m[0])
		if start < 0 || start < last {
			return "", false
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
		b.WriteString(lower[last:start])
		b.WriteString(" ")
		last = m[1]
		calls++
	}
	if calls == 0 {
		return "", false
	}
	b.WriteString(lower[last:])
	return b.String(), true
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
