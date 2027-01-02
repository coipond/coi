package monitor

import (
	"regexp"
	"slices"
	"strings"

	"github.com/coipond/coi/internal/container"
)

// maxShellNesting bounds how deep commandScope follows `sh -c` and eval
// payloads. A deeper command is matched as a whole, so nesting can't hide one.
const maxShellNesting = 4

// commandScope holds the parts of a command line, stored lower-cased as
// newCommandScope describes, that the reverse-shell patterns are matched in.
// Arguments of other programs (grep patterns, commit messages, prompts passed
// to an agent) are left out: they are text, not code the process runs. A
// command that a shell payload runs is also a process of its own, so a pattern
// this scope misses in the payload is matched in that child's command line.
// A socat that only reaches loopback addresses (isLoopbackSocat) is left out
// too: it is local tooling, not a reverse shell.
type commandScope struct {
	// heads holds "<program> <first argument>" of each command: the program as
	// its base name, and also as the kernel process name when that differs.
	heads []string
	// bodies holds whole commands whose arguments are code or socat addresses:
	// an interpreter run with an inline-code flag, powershell or socat.
	bodies []string
	// unreadable is set once a shell payload carries an expansion or names a
	// shell network path: what a word then expands to, what a quoted
	// substitution runs, and where a redirection then leads, is not readable
	// from the simple commands splitShellCommands returns.
	unreadable bool
	// renamedSocat is set when some scoped command has a socat network
	// address and an EXEC:/SYSTEM: address as its first two non-option
	// arguments: the scope read that itself, word by word, so the EXEC: and
	// SYSTEM: patterns need no whole-line socat check beside it.
	renamedSocat bool
}

// interpreterOptions describes the command-line options of an interpreter
// that runs inline code.
type interpreterOptions struct {
	// code lists the letters of options whose value is inline code.
	code string
	// value lists the letters of options that take a value, which may be the
	// next word.
	value string
	// longValue lists the long options that take the next word as their value.
	longValue []string
	// stop lists the letters after which the remaining words are arguments of
	// a module (python -m), not interpreter options.
	stop string
}

// interpreters maps an interpreter, by name without its version suffix
// (python3.12 is python), to its options.
var interpreters = map[string]interpreterOptions{
	"python": {code: "c", value: "WX", longValue: []string{"--check-hash-based-pycs"}, stop: "m"},
	"pypy":   {code: "c", value: "WX", longValue: []string{"--check-hash-based-pycs"}, stop: "m"},
	"perl":   {code: "e", value: "I"},
	"ruby":   {code: "e", value: "ICEr"},
	// php -B, -R and -E run code before, for each and after input lines.
	"php": {code: "rBRE", value: "cdzfFSt"},
}

// interpreterFor returns the options of the interpreter prog names, ignoring a
// version suffix (python3.12, php8.3, perl5.36).
func interpreterFor(prog string) (interpreterOptions, bool) {
	o, ok := interpreters[strings.TrimRight(prog, "0123456789.")]
	return o, ok
}

// foldHeadArg lower-cases a head argument for pattern matching. Its first
// option letter keeps its case when the interpreter takes that option as a
// value: folding it would read a value option as a code option (ruby -E takes
// an encoding, -e runs code).
func foldHeadArg(arg string, o interpreterOptions) string {
	lowered := strings.ToLower(arg)
	if len(arg) < 2 || arg[0] != '-' || arg[1] == '-' {
		return lowered
	}
	if c := arg[1]; c >= 'A' && c <= 'Z' && strings.IndexByte(o.value, c) >= 0 {
		return "-" + string(c) + lowered[2:]
	}
	return lowered
}

// wholeArgvPrograms run every argument as code or a network address.
var wholeArgvPrograms = map[string]bool{
	"socat": true, "powershell": true, "pwsh": true,
}

// commandPrefixWords are shell keywords and exec wrappers that come before the
// program a simple command runs.
var commandPrefixWords = map[string]bool{
	"if": true, "then": true, "elif": true, "else": true, "do": true,
	"while": true, "until": true, "!": true, "{": true, "time": true,
	"exec": true, "nohup": true, "setsid": true, "command": true,
	"builtin": true, "env": true,
}

// newCommandScope builds the scope of a process from its argv, or from its
// command line and kernel process name when argv is missing or a single word.
// A process started with an empty argv[0] carries no program word: the
// command is scoped once more with an empty quoted first word, so the
// remaining words are read as its arguments and the kernel process name
// still records the program.
// Options are parsed in their original case (python -W takes a value, -w does
// not); heads and bodies are stored lower-cased, except an interpreter's
// value-option letters in a head (foldHeadArg).
//
// The words after argv[0] are quoted as shell words and read as shell code: a
// shell then takes only the word after -c as code, as it does in reality, and
// the words after it are the payload's positional arguments. A program that
// carries a quote, a backslash or a space is scoped twice: once with those
// bytes escaped, so a quote cannot open a shell quote that swallows the rest
// of the line and a space cannot split the program word, and once as shell
// code, so a process that renames itself to read as a reverse-shell command —
// also one wrapped in quotes, sh -c "nc -e ..." — is matched on purpose.
func newCommandScope(proc Process) commandScope {
	var s commandScope
	if len(proc.Argv) > 1 {
		rest := container.ShellQuoteArgs(proc.Argv[1:])
		name := programName(proc.Name)
		if proc.Argv[0] == "" {
			s.addCommand("'' "+rest, name, 0, true)
		}
		esc := escapeArgv0(proc.Argv[0])
		s.addCommand(esc+" "+rest, name, 0, true)
		if esc != proc.Argv[0] {
			s.addCommand(proc.Argv[0]+" "+rest, name, 0, true)
		}
		return s
	}
	esc := escapeLeadingProgram(proc.Command)
	s.addCommand(esc, programName(proc.Name), 0, false)
	if esc != proc.Command {
		s.addCommand(proc.Command, programName(proc.Name), 0, false)
	}
	return s
}

// escapeArgv0 backslash-escapes the quote, backslash and whitespace bytes of
// argv[0] so the joined command line keeps the word boundaries the collector
// recorded: a binary renamed to carry a quote — an evasion — then cannot open
// a shell quote that swallows the rest of the line, and a binary whose path
// carries a space stays the one program word the collector saw. nextShellWord
// undoes the escapes, so the program name is read unchanged. newCommandScope
// also scopes the unescaped argv[0], so the escaping never hides a renamed
// reverse shell.
func escapeArgv0(s string) string {
	if !strings.ContainsAny(s, "\"'\\ \t\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '"' || c == '\'' || c == '\\' || isShellSpace(c) {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// escapeLeadingProgram backslash-escapes the quote and backslash bytes of the
// first whitespace-word of a command line — the program — for the same reason
// escapeArgv0 does for argv. The words after it are left as shell code for
// nextShellWord to read, and newCommandScope also scopes the unescaped line.
func escapeLeadingProgram(cmd string) string {
	end := strings.IndexAny(cmd, " \t\n")
	if end < 0 {
		end = len(cmd)
	}
	esc := escapeArgv0(cmd[:end])
	if esc == cmd[:end] {
		return cmd
	}
	return esc + cmd[end:]
}

// contains reports whether pat starts a head or occurs at a token start in a
// body.
func (s *commandScope) contains(pat string) bool {
	for _, h := range s.heads {
		if strings.HasPrefix(h, pat) {
			return true
		}
	}
	for _, b := range s.bodies {
		if containsAtTokenStart(b, pat) {
			return true
		}
	}
	return false
}

// addCommand adds one command: a process's argv quoted as shell words or
// joined by spaces, or a simple command from a shell payload. name is the
// kernel process name, "" inside a payload. fromCode is true when cmd is text
// a shell parses — shell code, or argv quoted as shell words — rather than
// words split by spaces.
func (s *commandScope) addCommand(cmd, name string, depth int, fromCode bool) {
	if depth > maxShellNesting {
		s.bodies = append(s.bodies, strings.ToLower(cmd))
		return
	}
	var w string
	pos := 0
	bare := true // no assignment or wrapper option in front of the program
	for afterWrapper := false; ; {
		var start int
		var ok bool
		w, start, pos, ok = nextShellWord(cmd, pos)
		if !ok {
			return
		}
		if lw := strings.ToLower(w); commandPrefixWords[lw] {
			afterWrapper = lw != "{" && lw != "!"
			continue
		}
		if isShellAssignment(w) || afterWrapper && strings.HasPrefix(w, "-") {
			bare = false
			continue
		}
		if strings.EqualFold(w, "eval") {
			s.addShellCode(joinShellWords(cmd[pos:]), depth+1)
			return
		}
		cmd, pos = cmd[start:], pos-start
		break
	}
	prog := programName(w)
	interp, isInterp := interpreterFor(prog)
	if !isInterp {
		interp, isInterp = interpreterFor(name)
	}

	// A program word and a kernel name that disagree leave open which program
	// runs, so only a socat by both is exempt. Its head is left out as well:
	// "socat -" matches there.
	if prog == "socat" && (name == "" || name == "socat") &&
		bare && !s.unreadable && isLoopbackSocat(cmd, pos, depth > 0) {
		return
	}

	arg1, _, _, _ := nextShellWord(cmd, pos)
	arg1 = foldHeadArg(arg1, interp)
	s.heads = append(s.heads, prog+" "+arg1)

	// busybox runs the applet named by argv[0], or by its first argument when
	// argv[0] is busybox, in the same process: the kernel name stays busybox,
	// so the applet's own command line is the one to scope.
	if prog == "busybox" {
		s.addCommand(cmd[pos:], "", depth+1, fromCode)
		return
	}
	if name == "busybox" {
		name = ""
	}
	if name != "" && name != prog {
		s.heads = append(s.heads, name+" "+arg1)
	}

	switch {
	case shellArgv0[prog] || shellArgv0[name]:
		if payload, ok := shellPayload(cmd, pos); ok {
			// A shell runs only the first word of its -c payload as code, with
			// its quotes removed; the rest are the payload's positional args.
			// Shell code and quoted argv carry those word boundaries; a
			// space-joined command line has lost them, so all of it is read.
			if fromCode {
				payload, _, _, _ = nextShellWord(payload, 0)
			}
			s.addShellCode(payload, depth+1)
		}
	case wholeArgvPrograms[prog] || wholeArgvPrograms[name]:
		body := strings.ToLower(cmd)
		if prog == "socat" || name == "socat" {
			body = stripSocatEscapesShell(body)
		}
		s.bodies = append(s.bodies, body)
	case isInterp:
		if hasCodeOption(cmd, pos, interp) {
			s.bodies = append(s.bodies, strings.ToLower(cmd))
		}
	case isRenamedSocat(cmd, pos):
		s.renamedSocat = true
		s.bodies = append(s.bodies, stripSocatEscapesShell(strings.ToLower(cmd)))
	}
}

// stripSocatEscapesShell strips socat's quote pairs and backslash escapes from
// each shell word of a socat command separately, the way socat strips them
// within one address argument. Stripping per word, not over the whole line,
// keeps a quote in one word — argv0, an option value, or a shell-quoted
// argument — from pairing with a quote in another and mangling both, which is
// how a single-quoted exec keyword or a quote in argv0 hid the alert.
// nextShellWord first undoes the shell quoting the collector added, so each
// word is read as socat sees it.
func stripSocatEscapesShell(cmd string) string {
	if !strings.ContainsAny(cmd, "\"'\\") {
		return cmd
	}
	var b strings.Builder
	for pos := 0; ; {
		w, _, end, ok := nextShellWord(cmd, pos)
		if !ok {
			break
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(stripSocatEscapes(w))
		pos = end
	}
	return b.String()
}

// addShellCode adds each simple command of a shell payload.
func (s *commandScope) addShellCode(code string, depth int) {
	s.unreadable = s.unreadable || strings.ContainsAny(code, "$`") || namesShellNetPath(code)
	for _, c := range splitShellCommands(code) {
		s.addCommand(c, "", depth, true)
	}
}

// shellQuotingBytes removes the bytes a shell uses to quote or escape words:
// a line continuation, a backslash escape, and the quote characters.
var shellQuotingBytes = strings.NewReplacer("\\\n", "", "\\", "", `"`, "", "'", "")

// namesShellNetPath reports whether a shell payload names a bash network
// path (/dev/tcp/ or /dev/udp/) once its quoting is removed: a redirection
// through such a path reaches the network whatever the spelling. Stripping
// the quoting bytes over the whole payload refuses every word a per-word
// reading refuses, and also the ones a quote opened in a comment or a nested
// sh -c would leave half-read, with less code.
func namesShellNetPath(code string) bool {
	s := shellQuotingBytes.Replace(code)
	return strings.Contains(s, "/dev/tcp/") || strings.Contains(s, "/dev/udp/")
}

// shellPayload returns the code of a shell run as `sh [options] -c <code>`:
// everything after the options. ok is false without a -c option (an
// interactive shell or a script file).
func shellPayload(cmd string, pos int) (string, bool) {
	hasC := false
	for {
		w, start, end, ok := nextShellWord(cmd, pos)
		if !ok {
			return "", false
		}
		switch {
		case w == "--":
			pos = end
			continue
		case w == "-o" || w == "+o" || w == "-O" || w == "+O":
			_, _, pos, _ = nextShellWord(cmd, end) // the option's value
			continue
		case len(w) > 1 && (w[0] == '-' || w[0] == '+') && w[1] != '-':
			hasC = hasC || strings.IndexByte(w[1:], 'c') >= 0
			pos = end
			continue
		case strings.HasPrefix(w, "--"):
			pos = end
			continue
		}
		if !hasC {
			return "", false
		}
		return cmd[start:], true
	}
}

// hasCodeOption reports whether the interpreter options after pos include the
// inline-code option (python -c, perl -le, php -r). The options end at the
// first other word: the script, whose own arguments are not code.
func hasCodeOption(cmd string, pos int, o interpreterOptions) bool {
	for {
		w, _, end, ok := nextShellWord(cmd, pos)
		if !ok || w == "--" || len(w) < 2 || w[0] != '-' {
			return false
		}
		pos = end
		if w[1] == '-' {
			if slices.Contains(o.longValue, w) {
				_, _, pos, _ = nextShellWord(cmd, pos)
			}
			continue
		}
		for i := 1; i < len(w); i++ {
			switch c := w[i]; {
			case strings.IndexByte(o.code, c) >= 0:
				return true
			case strings.IndexByte(o.stop, c) >= 0:
				return false
			case strings.IndexByte(o.value, c) >= 0:
				if i == len(w)-1 {
					_, _, pos, _ = nextShellWord(cmd, pos)
				}
				i = len(w)
			}
		}
	}
}

// isRenamedSocat reports whether a program's first two non-option arguments
// are socat addresses: a network address and an EXEC:/SYSTEM: one, in either
// order. It catches a copied or renamed socat binary.
func isRenamedSocat(cmd string, pos int) bool {
	var addrs []string
	for len(addrs) < 2 {
		w, _, end, ok := nextShellWord(cmd, pos)
		if !ok {
			return false
		}
		pos = end
		if !strings.HasPrefix(w, "-") {
			addrs = append(addrs, strings.ToLower(w))
		}
	}
	isExec := func(a string) bool {
		a = stripSocatEscapes(a)
		return strings.HasPrefix(a, "exec:") || strings.HasPrefix(a, "system:")
	}
	return (isSocatNetAddr(addrs[0]) && isExec(addrs[1])) ||
		(isExec(addrs[0]) && isSocatNetAddr(addrs[1]))
}

// isSocatNetAddr reports whether a whole argument is a socat network address.
// Unlike the whole-line match in looksLikeSocat, it takes one argv word, which
// may carry spaces: text that only mentions an address (`printf 'db at
// tcp:h:p'`, `'tcp:h:p is up'`) is not one. The shape checked is socat's own:
// it refuses whitespace in the address and in its first option name, except
// before a numeric port, where socat's number parser skips whitespace and a
// single '+' and reads their `\t`-style escapes there too (probed with socat
// 1.8.1.1); past that socat parses the value itself, which may carry spaces
// and nest commas at `\x`, in quotes or in brackets
// (`tcp:h:p,setsockopt-string=1:7:x\, y`).
func isSocatNetAddr(arg string) bool {
	addr, opts, _ := strings.Cut(arg, ",")
	stripped := stripSocatEscapes(addr)
	// socat reads a numeric port past whitespace, a single '+' and the
	// escapes of both (probed with socat 1.8.1.1): drop those bytes —
	// stripSocatEscapes has already turned an escape into its bare letter and
	// may leave a quote unmatched — before refusing whitespace in the address.
	if strings.ContainsAny(stripped, " \t\n") &&
		strings.ContainsAny(socatPortLeadRe.ReplaceAllString(stripped, ":$1"), " \t\n") {
		return false
	}
	loc := socatNetAddrRe.FindStringIndex(stripped)
	if loc == nil || loc[0] != 0 {
		return false
	}
	// The first option name ends at its '=' or the next comma; splitting the
	// rest would mean repeating socat's nesting rules, and a missed reverse
	// shell costs more than an alert on a command socat itself would reject.
	name, _, _ := strings.Cut(opts, "=")
	if name, _, _ = strings.Cut(name, ","); strings.ContainsAny(name, " \t\n") {
		return false
	}
	return true
}

// socatPortLeadRe is the lead socat's number parser skips before a numeric
// port (probed with socat 1.8.1.1): whitespace, then optionally a single '+'.
// The letters t, r, v, f and n are what stripSocatEscapes leaves of socat's
// `\t`-style escapes for the whitespace bytes, and a leftover quote is what
// it leaves of a quote pair split by another pair; isSocatNetAddr drops
// exactly these bytes before refusing whitespace in the address.
var socatPortLeadRe = regexp.MustCompile(`:[ \t\n\v\f\rtrvfn'"]+\+?([0-9])`)

// isShellAssignment reports whether w is a NAME=value prefix of a command.
func isShellAssignment(w string) bool {
	eq := strings.IndexByte(w, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		if !isWordByte(w[i]) || (i == 0 && w[i] >= '0' && w[i] <= '9') {
			return false
		}
	}
	return true
}

// joinShellWords returns the words of s with quotes removed, joined by
// spaces: the code eval runs.
func joinShellWords(s string) string {
	var words []string
	for pos := 0; ; {
		w, _, end, ok := nextShellWord(s, pos)
		if !ok {
			return strings.Join(words, " ")
		}
		words = append(words, w)
		pos = end
	}
}

// nextShellWord returns the next shell word of s at or after from, with its
// quotes and backslash escapes removed, and its start and end offsets in s.
// ok is false when only whitespace is left. An unclosed quote runs to the end.
// A backslash-newline is a line continuation: it joins the words around it,
// exactly as a shell reads it.
func nextShellWord(s string, from int) (word string, start, end int, ok bool) {
	i := from
	for {
		for i < len(s) && isShellSpace(s[i]) {
			i++
		}
		if i+1 < len(s) && s[i] == '\\' && s[i+1] == '\n' {
			i += 2
			continue
		}
		break
	}
	if i >= len(s) {
		return "", i, i, false
	}
	start = i
	var b strings.Builder
	for i < len(s) && !isShellSpace(s[i]) {
		switch c := s[i]; c {
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				j = len(s) - i - 1
			}
			b.WriteString(s[i+1 : i+1+j])
			i += j + 2
		case '"':
			i++
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("\"\\$`", s[i+1]) >= 0 {
					i++
				}
				b.WriteByte(s[i])
				i++
			}
			i++
		case '\\':
			if i+1 < len(s) {
				if s[i+1] == '\n' {
					i += 2
					continue
				}
				b.WriteByte(s[i+1])
			}
			i += 2
		default:
			b.WriteByte(c)
			i++
		}
	}
	if i > len(s) {
		i = len(s)
	}
	return b.String(), start, i, true
}

// isShellSpace reports whether c separates shell words.
func isShellSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n'
}

// splitShellCommands splits shell code into simple commands at the unquoted
// separators ; & | ( ) ` and newlines. Quoted text, and the commands of a
// substitution inside double quotes, stay in their word. Comments and
// here-document bodies are left out: they are text, and a body that a shell
// reads as code runs each command as a process of its own. Inside [ ], ${ },
// $[ ] and (( )), << is a shift or text, not a here-document operator.
func splitShellCommands(code string) []string {
	var cmds []string
	var heredocs []heredoc // opened on the current line, in order
	// closers holds the byte that ends each open [ ], ${ }, $[ ] or (( ))
	// (arithClose for "))"), and each ( nested in one, innermost last. A {
	// inside ${ } is not pushed: bash ends ${x:-{a} at the first }.
	var closers []byte
	inExpr := func() bool { return len(closers) > 0 }
	start := 0
	wordStart := true
	cut := func(i int) {
		if c := strings.TrimSpace(code[start:i]); c != "" {
			cmds = append(cmds, c)
		}
		start = i + 1
	}
	for i := 0; i < len(code); i++ {
		atWordStart := wordStart
		wordStart = false
		switch c := code[i]; c {
		case '\\':
			i++
		case '\'':
			if j := strings.IndexByte(code[i+1:], '\''); j >= 0 {
				i += j + 1
			} else {
				i = len(code)
			}
		case '"':
			for i++; i < len(code) && code[i] != '"'; i++ {
				if code[i] == '\\' {
					i++
				}
			}
		case '#':
			if atWordStart {
				cut(i)
				if j := strings.IndexByte(code[i:], '\n'); j >= 0 {
					i += j - 1 // the newline still ends the line
				} else {
					i = len(code)
				}
				start = i + 1
			}
		case '<':
			if !strings.HasPrefix(code[i:], "<<") {
				break
			}
			if strings.HasPrefix(code[i:], "<<<") || inExpr() {
				i += 2
				break
			}
			h, end := readHeredocOperator(code, i)
			heredocs = append(heredocs, h)
			i = end
		case '$':
			if i+1 < len(code) && (code[i+1] == '{' || code[i+1] == '[') {
				closers = append(closers, closerOf(code[i+1]))
				i++
			}
		case '[':
			// bash reads << in an array subscript (a[1<<2]=x) as a shift.
			closers = append(closers, ']')
		case '}', ']':
			if inExpr() && closers[len(closers)-1] == c {
				closers = closers[:len(closers)-1]
			}
		case '(':
			cut(i)
			wordStart = true
			// dash reads (( as two subshells, so the commands inside are
			// still split.
			if strings.HasPrefix(code[i:], "((") {
				closers = append(closers, arithClose)
				i++
				cut(i)
			} else if inExpr() {
				closers = append(closers, ')')
			}
		case ')':
			cut(i)
			wordStart = true
			if !inExpr() {
				break
			}
			switch top := closers[len(closers)-1]; {
			case top == ')':
				closers = closers[:len(closers)-1]
			case top == arithClose && strings.HasPrefix(code[i:], "))"):
				closers = closers[:len(closers)-1]
				i++
				cut(i)
			}
		case '\n':
			cut(i)
			wordStart = true
			for _, h := range heredocs {
				i = h.bodyEnd(code, i+1)
			}
			heredocs = heredocs[:0]
			start = i + 1
		case ';', '&', '|', '`':
			cut(i)
			wordStart = true
		case ' ', '\t':
			wordStart = true
		}
	}
	if start < len(code) {
		cut(len(code))
	}
	return cmds
}

// arithClose stands for "))" in the closers of splitShellCommands.
const arithClose = 0

// closerOf returns the bracket that closes the opening bracket { or [.
func closerOf(open byte) byte {
	if open == '{' {
		return '}'
	}
	return ']'
}

// heredoc is a here-document operator (<<WORD or <<-WORD) whose body starts
// on the line after it.
type heredoc struct {
	// delim is the delimiter word with its quotes removed.
	delim string
	// stripTabs is set for <<-, which strips leading tabs from body lines.
	stripTabs bool
}

// readHeredocOperator reads the here-document operator at code[i:], which
// starts with "<<", and returns it with the offset of its last byte.
func readHeredocOperator(code string, i int) (heredoc, int) {
	var h heredoc
	i += 2
	if i < len(code) && code[i] == '-' {
		h.stripTabs = true
		i++
	}
	for i < len(code) && (code[i] == ' ' || code[i] == '\t') {
		i++
	}
	start := i
	for i < len(code) && !isShellSpace(code[i]) && strings.IndexByte(";&|()<>`", code[i]) < 0 {
		switch code[i] {
		case '\\':
			i++
		case '\'', '"':
			if j := strings.IndexByte(code[i+1:], code[i]); j >= 0 {
				i += j + 1
			} else {
				i = len(code)
			}
		}
		i++
	}
	i = min(i, len(code))
	h.delim, _, _, _ = nextShellWord(code[start:i], 0)
	return h, i - 1
}

// bodyEnd returns the offset of the newline that ends the delimiter line of
// h's body, which starts at from. A body without a delimiter line runs to the
// end of code.
func (h heredoc) bodyEnd(code string, from int) int {
	for from < len(code) {
		end := strings.IndexByte(code[from:], '\n')
		if end < 0 {
			end = len(code)
		} else {
			end += from
		}
		line := code[from:end]
		if h.stripTabs {
			line = strings.TrimLeft(line, "\t")
		}
		if line == h.delim {
			return end
		}
		from = end + 1
	}
	return len(code)
}
