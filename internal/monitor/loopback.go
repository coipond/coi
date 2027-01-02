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
// `urlopen("http://evil.example/x")` both show one.
var pythonURLHostRe = regexp.MustCompile(`://([^"'\\\s]+)`)

// pythonStringPrefix is the letters a Python string literal can carry before
// its quote — b, r, u, f and the two-letter pairs — so a byte or format string
// in an address is read as the literal it is.
const pythonStringPrefix = `[a-z]{0,2}`

// pythonTupleHostRe finds the literal that opens a tuple: a `(` with no name in
// front of it, so it groups values instead of calling something, and a comma
// after the literal. A tuple is how Python writes a socket address, so that
// literal names a host whatever it looks like — `connect(("evil.sh", 4444))`,
// `a=("attacker",4444)` and `sendto(b"x",("attacker",53))` all name one — while
// the first argument of a call is not a tuple, so `print("ok", 1)` prints a
// label. An empty literal there is the wildcard host.
var pythonTupleHostRe = regexp.MustCompile(`(?:^|[^a-z0-9_])\(\s*` + pythonStringPrefix + `["']([^"'()]*)["']\s*,`)

// pythonKeywordHostRe finds the value of the keyword that names a host or a
// socket address: `redis.Redis(host="attacker",port=6379)`,
// `create_connection(address=("attacker",4444))`, `bind(host="")`.
var pythonKeywordHostRe = regexp.MustCompile(`(?:host|address)\s*=\s*` + pythonStringPrefix + `["']([^"'()]*)["']`)

// pythonBareHostCallRe is a call whose first argument is a host or an address
// given directly: `socket.connect("evil.sh:4444")`,
// `http.client.HTTPConnection("attacker", 4444)`,
// `asyncio.open_connection("attacker", 4444)`, `socket.gethostbyname("evil")`.
// `sendto` is not one of them: its first argument is the data.
var pythonBareHostCallRe = regexp.MustCompile(`(?:connect|connect_ex|bind|create_connection|httpconnection|` +
	`httpsconnection|open_connection|create_server|getaddrinfo|gethostbyname)\(\s*` +
	pythonStringPrefix + `["']([^"'()]*)["']`)

// pythonAddressPositions are the places a literal names an address whatever it
// holds, because an address is neither a file name nor a printed label. Each
// keeps its literal in the first group.
var pythonAddressPositions = []*regexp.Regexp{
	pythonTupleHostRe, pythonKeywordHostRe, pythonBareHostCallRe,
}

// pythonStringHostRe finds a string literal that reads as a whole host: host
// bytes with a dot or a colon, or the word localhost, so a bare word, a path or
// a sentence is not read as an address. Reading only host bytes keeps a quote
// that a wrapper mispaired from turning a whole payload into one host.
var pythonStringHostRe = regexp.MustCompile(`["']([a-z0-9._:\[\]-]*[.:][a-z0-9._:\[\]-]*|localhost)["']`)

// pythonShellUnquotes undoes the shell quoting that hides a literal's quotes
// from a reader of /proc/<pid>/cmdline. An agent's own wrapper re-quotes the
// command it evals, so `'127.0.0.1'` arrives as `'"'"'127.0.0.1'"'"'` or
// with the quote escaped inside single quotes, and a payload in double quotes
// carries `\"`. Left as they are, the address is not read at all, which is
// the false alarm this is for.
var pythonShellUnquotes = strings.NewReplacer(
	`'"'"'`, `'`,
	`'\''`, `'`,
	`\"`, `"`,
	`\'`, `'`,
)

// pythonHostOf reads the host a plain literal names: a colon with nothing after
// it labels a value (`print("README.md:", 12)`) rather than naming an endpoint,
// and a bare host keeps itself without a numeric port. ok is false when the
// piece names no host, which the caller then leaves out of the list. Only a
// literal that reads as host bytes reaches this, so a path never does.
func pythonHostOf(piece string) (string, bool) {
	if piece == "" || strings.HasSuffix(piece, ":") {
		return "", false
	}
	if h, _, err := net.SplitHostPort(piece); err == nil {
		piece = h
	}
	return piece, piece != ""
}

// pythonURLHostOf reads the host a URL names: the scheme is left out, the path
// is cut where it starts, credentials come before the host so what follows the
// last `@` is kept (`http://127.0.0.1@evil.example/` reaches evil.example), and
// a colon with nothing after it is an empty port, not a label: `http.client`
// connects to the scheme's default port then.
func pythonURLHostOf(piece string) (string, bool) {
	if i := strings.Index(piece, "://"); i >= 0 {
		piece = piece[i+3:]
	}
	if j := strings.IndexAny(piece, "/?#"); j >= 0 {
		piece = piece[:j]
	}
	if i := strings.LastIndexByte(piece, '@'); i >= 0 {
		piece = piece[i+1:]
	}
	if piece == "" {
		return "", false
	}
	// SplitHostPort takes an empty port too: `evil.example.com:` is a host.
	if h, _, err := net.SplitHostPort(piece); err == nil {
		piece = h
	}
	return piece, piece != ""
}

// pythonAddrHostOf reads the host a literal in an address position names: a URL
// gives its host, a numeric port is cut from a bare host, and nothing else is
// asked of it, because an address is neither a file name nor a printed label.
// An empty literal is the wildcard host, which listens on every interface and
// so is not this machine only. A literal that starts where a path starts is a
// Unix socket address: it crosses no network, so it names no host and ok is
// false, which leaves it out of the caller's list.
func pythonAddrHostOf(lit string) (string, bool) {
	if lit == "" {
		return "", true
	}
	if strings.Contains(lit, "://") {
		return pythonURLHostOf(lit)
	}
	if j := strings.IndexAny(lit, "/?#"); j >= 0 {
		lit = lit[:j]
	}
	// Only a host without another colon has a port to cut: `::1` and
	// `fe80::1%eth0` are hosts whole.
	if i := strings.LastIndexByte(lit, ':'); i > 0 &&
		!strings.Contains(lit[:i], ":") && pythonAllDigits(lit[i+1:]) {
		lit = lit[:i]
	}
	return lit, lit != ""
}

// pythonAllDigits reports whether s is a non-empty run of digits: the port of a
// `host:port` literal.
func pythonAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// pythonVisibleHosts returns the hosts a Python one-liner shows, read from the
// line after the wrapper's quoting is undone: every host:port endpoint, the
// host of every URL, every literal in an address position (the one that opens a
// tuple, the value of `host=` or `address=`, the first argument of a call that
// takes a bare host), and every other literal that reads as host bytes. A
// literal outside an address position whose last label is a source or data
// extension is a file name, as the network gate already reads it, and one whose
// colon carries no port labels a value rather than naming an endpoint; a
// literal in an address position that is a path names no host. A bare word
// outside an address position is not read at all, because it cannot be told
// from a printed label. A wildcard bind is returned as "", so the caller sees
// an address that is not loopback.
func pythonVisibleHosts(cmdLower string) []string {
	cmd := pythonUnquoteShell(cmdLower)
	hosts := hostPortHosts(cmd)
	for _, m := range pythonURLHostRe.FindAllStringSubmatch(cmd, -1) {
		if host, ok := pythonURLHostOf(m[1]); ok {
			hosts = append(hosts, host)
		}
	}
	for _, re := range pythonAddressPositions {
		for _, m := range re.FindAllStringSubmatch(cmd, -1) {
			if host, ok := pythonAddrHostOf(m[1]); ok {
				hosts = append(hosts, host)
			}
		}
	}
	for _, m := range pythonStringHostRe.FindAllStringSubmatch(cmd, -1) {
		host, ok := pythonHostOf(m[1])
		if !ok || hostIsFileName(host) {
			continue
		}
		hosts = append(hosts, host)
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
