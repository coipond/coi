package monitor

import (
	"net"
	"regexp"
	"strings"
)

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
		isNet, ok := loopbackSocatAddr(lower)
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
// ...) or a listener (tcp-listen:port, tcp-l:port, ...), which its options
// must bind to a loopback address.
func loopbackSocatAddr(word string) (network, ok bool) {
	head, opts, _ := strings.Cut(word, ",")
	switch head {
	case "-", "stdio", "stdin", "stdout", "stderr":
		return false, loopbackSocatAddrOptsOk(false, opts)
	}
	if strings.HasPrefix(head, "/") {
		// A plain path is a file address: socat opens it as a data sink or
		// source (/dev/null, /tmp/f) and never reads it as an endpoint.
		return false, loopbackSocatAddrOptsOk(false, opts)
	}
	kind, val, ok := strings.Cut(head, ":")
	if !ok || val == "" {
		return false, false
	}
	switch kind {
	case "unix", "unix-connect", "unix-client", "unix-listen", "unix-l":
		return false, loopbackSocatAddrOptsOk(false, opts)
	case "open": // OPEN:<path>, a file address like a plain path
		return false, loopbackSocatAddrOptsOk(false, opts)
	}
	base, listen := kind, false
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
		return false, false
	}
	if listen {
		if !socatPortRe.MatchString(val) {
			return false, false
		}
		return true, loopbackSocatAddrOptsOk(true, opts)
	}
	host, port, ok := cutSocatHostPort(val)
	if !ok || !socatPortRe.MatchString(port) || !isStrictLoopbackHost(host) {
		return false, false
	}
	return true, loopbackSocatAddrOptsOk(false, opts)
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
		if !ok {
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

// pythonURLHostRe finds the host of a URL: what follows "://" up to the first
// quote, escape or space. A URL names a host with or without a port and with or
// without a dot, so `urlopen("http://localhost/health")` and
// `urlopen("http://evil.example/x")` both show one; the caller cuts the path.
var pythonURLHostRe = regexp.MustCompile(`://([^"'\\\s]+)`)

// pythonAddrCallRe is a call whose first argument is a socket address. The
// literal that opens it names a host whatever it looks like: a socket address
// is neither a file name nor a printed label, so `connect(("evil.sh", 4444))`
// and `connect(("attacker", 4444))` name hosts a pattern could not pick out,
// while `print("open:", 1)` prints a label.
var pythonAddrCallRe = regexp.MustCompile(`(?:connect|connect_ex|bind|sendto|create_connection)\(\s*\(?\s*["']([^"',()]+)["']`)

// pythonStringHostRe finds a string literal that reads as a whole host: host
// bytes with a dot or a colon, or the word localhost, so a bare word, a path or
// a sentence is not read as an address. Reading only host bytes keeps a quote
// that a wrapper mispaired from turning a whole payload into one host.
var pythonStringHostRe = regexp.MustCompile(`["']([a-z0-9._:\[\]-]*[.:][a-z0-9._:\[\]-]*|localhost)["']`)

// pythonWildcardBindRe finds an empty host in a socket address: `bind(("",
// 8000))`, `bind(host="")`, `f(port=80, host="")`. An empty host listens on
// every interface, so it is not this machine only.
var pythonWildcardBindRe = regexp.MustCompile(`["']['"]\s*[,\)]`)

// pythonShellUnquotes undoes the shell quoting that hides a literal's quotes
// from a reader of /proc/<pid>/cmdline. An agent's own wrapper re-quotes the
// command it evals, so `'127.0.0.1'` arrives as `'"'"'127.0.0.1'"'"'` or
// `'\'127.0.0.1'\'`, and a payload in double quotes carries `\"`. Left as they
// are, the quote pairs before a port read as a wildcard bind and the address
// itself is not read at all, which is the false alarm this is for.
var pythonShellUnquotes = strings.NewReplacer(
	`'"'"'`, `'`,
	`'\''`, `'`,
	`\"`, `"`,
	`\'`, `'`,
)

// pythonHostOf reads the host a piece of a Python one-liner names: a path is
// cut where it starts, a colon with nothing after it labels a value
// (`print("README.md:", 12)`) rather than naming an endpoint, and a bare host
// keeps itself without a numeric port. ok is false when the piece names no
// host, which the caller then leaves out of the list.
func pythonHostOf(piece string) (string, bool) {
	if j := strings.IndexAny(piece, "/?#@"); j >= 0 {
		piece = piece[:j]
	}
	if piece == "" || strings.HasSuffix(piece, ":") {
		return "", false
	}
	if h, _, err := net.SplitHostPort(piece); err == nil {
		piece = h
	}
	return piece, piece != ""
}

// pythonVisibleHosts returns the hosts a Python one-liner shows: every
// host:port endpoint in the line, the host of every URL, the literal that opens
// a socket-address call, and every other literal that reads as host bytes. A
// literal that is not a socket address whose last label is a source or data
// extension is a file name, as the network gate already reads it, and one whose
// colon carries no port labels a value rather than naming an endpoint. A
// wildcard bind is returned as "", so the caller sees an address that is not
// loopback.
func pythonVisibleHosts(cmdLower string) []string {
	cmd := pythonUnquoteShell(cmdLower)
	hosts := hostPortHosts(cmd)
	for _, m := range pythonURLHostRe.FindAllStringSubmatch(cmd, -1) {
		if host, ok := pythonHostOf(m[1]); ok {
			hosts = append(hosts, host)
		}
	}
	for _, m := range pythonAddrCallRe.FindAllStringSubmatch(cmd, -1) {
		if host, ok := pythonHostOf(m[1]); ok {
			hosts = append(hosts, host)
		}
	}
	for _, m := range pythonStringHostRe.FindAllStringSubmatch(cmd, -1) {
		host, ok := pythonHostOf(m[1])
		if !ok || hostIsFileName(host) {
			continue
		}
		hosts = append(hosts, host)
	}
	if pythonWildcardBindRe.MatchString(cmd) {
		hosts = append(hosts, "")
	}
	return hosts
}

// pythonUnquoteShell rewrites the shell quoting pythonShellUnquotes knows. One
// pass is enough: the pairs it knows never recombine into a new one, so a
// wrapper that quotes a payload twice is read as far as one layer of it.
func pythonUnquoteShell(cmd string) string {
	return pythonShellUnquotes.Replace(cmd)
}

// isLoopbackPython reports whether a Python one-liner shows at least one
// address and every address it shows is a literal loopback one: a probe of the
// agent's own services. The answer is false, which keeps the CRITICAL level,
// when no address is visible, when one is not loopback (a remote name or IP, a
// wildcard bind) or when one does not read as a host: what the command line
// cannot be shown to reach is treated as reachable, because the check only ever
// lowers the level and a name it cannot read is a name it cannot rule out.
func isLoopbackPython(cmdLower string) bool {
	hosts := pythonVisibleHosts(cmdLower)
	if len(hosts) == 0 {
		return false
	}
	for _, host := range hosts {
		if !isStrictLoopbackHost(host) {
			return false
		}
	}
	return true
}
