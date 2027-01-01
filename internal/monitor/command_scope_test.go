package monitor

import (
	"reflect"
	"testing"
)

func TestSplitShellCommands(t *testing.T) {
	for _, tc := range []struct {
		code string
		want []string
	}{
		{"a; b && c || d | e & f", []string{"a", "b", "c", "d", "e", "f"}},
		{"a\nb", []string{"a", "b"}},
		{"x=$(a) `b` (c)", []string{"x=$", "a", "b", "c"}},
		{`grep 'a; b' "c | d" e\;f`, []string{`grep 'a; b' "c | d" e\;f`}},
		{`echo "a \" ; b"; c`, []string{`echo "a \" ; b"`, "c"}},
		{"echo 'open", []string{"echo 'open"}},
		{"cat <<EOF > f; a\nb; c\nEOF\nd", []string{"cat <<EOF > f", "a", "d"}},
		{"cat <<-'E O' x\n\tb\n\tE O\nc", []string{"cat <<-'E O' x", "c"}},
		{"cat <<\"A\" <<B\na\nA\nb\nB\nc", []string{`cat <<"A" <<B`, "c"}},
		{"cat <<\\E|a\nb\nE\nc", []string{`cat <<\E`, "a", "c"}},
		{"cat <<E\nb\nE\nc\nd", []string{"cat <<E", "c", "d"}},
		{"cat <<EOF\nb\nEOFX", []string{"cat <<EOF"}},
		{"cat <<<x; a", []string{"cat <<<x", "a"}},
		{"x=$((1<<2)); a\nb", []string{"x=$", "1<<2", "a", "b"}},
		{"((a <<b))\nc", []string{"a <<b", "c"}},
		{"echo $(( $(a) + 1 ))\nb", []string{"echo $", "$", "a", "+ 1", "b"}},
		{"echo $[x[1]<<2] ${y:-{<<E}}\na", []string{"echo $[x[1]<<2] ${y:-{<<E}}", "a"}},
		{"a # b; c <<E\nd#e", []string{"a", "d#e"}},
		{"a;#b; c\nd", []string{"a", "d"}},
		{"a\n#b\nc", []string{"a", "c"}},
		{"a\t#b\nc", []string{"a", "c"}},
		{"echo ${x:-]<<E}\na", []string{"echo ${x:-]<<E}", "a"}},
		{"echo ${x:-{a}<<E}\nb", []string{"echo ${x:-{a}<<E}"}},
		{"a[1<<2]=3\nb", []string{"a[1<<2]=3", "b"}},
		{"echo $[1]; cat <<E\nb\nE\nc", []string{"echo $[1]", "cat <<E", "c"}},
		{"[ -f x ] && cat <<E\nb\nE\nc", []string{"[ -f x ]", "cat <<E", "c"}},
		{"(#b\nc", []string{"c"}},
		{"(a)#b; c\nd", []string{"a", "d"}},
		{"echo ${x}; cat <<E\nb\nE\nc", []string{"echo ${x}", "cat <<E", "c"}},
		{"((a))\ncat <<E\nb\nE\nc", []string{"a", "cat <<E", "c"}},
		{"echo $(( (1+(2)) <<1 ))\nb\n1\nc", []string{"echo $", "1+", "2", "<<1", "b", "1", "c"}},
		{"echo $(( $(a) ))\ncat <<E\nb\nE\nc", []string{"echo $", "$", "a", "cat <<E", "c"}},
		{"echo \\ #; a\\\n#b; c", []string{"echo \\ #", "a\\\n#b", "c"}},
		{"cat > f <<'E' # x\nb\nE\nc", []string{"cat > f <<'E'", "c"}},
		{"cat <<E\\ F\nb\nE F\nc", []string{"cat <<E\\ F", "c"}},
	} {
		if got := splitShellCommands(tc.code); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitShellCommands(%q) = %q, want %q", tc.code, got, tc.want)
		}
	}
}

func TestNextShellWord(t *testing.T) {
	for _, tc := range []struct {
		s    string
		want []string
	}{
		{"  a\tb\nc ", []string{"a", "b", "c"}},
		{`'bash -i' x`, []string{"bash -i", "x"}},
		{`"a \"b\" \$c \d" e`, []string{`a "b" $c \d`, "e"}},
		{`a\ b c`, []string{"a b", "c"}},
		{`'b'ash"" -i`, []string{"bash", "-i"}},
		{`"open`, []string{"open"}},
		{`end\`, []string{"end"}},
		{"n\\\nc -e sh 10.0.0.1 1", []string{"nc", "-e", "sh", "10.0.0.1", "1"}},
	} {
		var got []string
		for pos := 0; ; {
			w, _, end, ok := nextShellWord(tc.s, pos)
			if !ok {
				break
			}
			got = append(got, w)
			pos = end
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("nextShellWord words of %q = %q, want %q", tc.s, got, tc.want)
		}
	}
}

// isSocatNetAddr takes one argument: a socat address must be the whole word,
// so text that only mentions one is not. The caller lower-cases the word.
func TestIsSocatNetAddr(t *testing.T) {
	for _, tc := range []struct {
		arg  string
		want bool
	}{
		{"tcp:10.0.0.1:4444", true},
		{"udp:1.2.3.4:53", true},
		{"tcp:10.0.0.1:4444,reuseaddr", true},
		{"tcp:10.0.0.1:4444,setsockopt-string=1:7:x y", true},
		{"tcp:10.0.0.1:4444,reuseaddr,x=1:7:a b", true},
		// socat nests a comma in an option value at \x, in quotes or in a
		// bracket group; the address stays one word.
		{`tcp:10.0.0.1:4444,setsockopt-string=1:7:x\, y`, true},
		{`tcp:10.0.0.1:4444,setsockopt-string=1:7:"x, y"`, true},
		{"tcp:10.0.0.1:4444,setsockopt-string=1:7:(x, y)", true},
		{"tcp:h.example:5432, retrying in 5s", false},
		{"tcp:h.example:5432,retrying in 5s", false},
		// Past the first option name socat parses the value itself, so a spaced
		// name there is not checked: socat rejects it, and a missed reverse
		// shell costs more than an alert on a command socat would refuse.
		{"tcp:10.0.0.1:4444,reuseaddr,retry ing=1", true},
		{"tcp:10.0.0.1:4444 ,nodelay", false},
		{" tcp:10.0.0.1:4444", false},
		{",nodelay", false},
		{"tcp-listen:4444", true},
		{"openssl:attacker:443", true},
		{"tcp6:[::1]:4444", true},
		{"listening on tcp:localhost:8080", false},
		{"db at tcp:db.internal:5432", false},
		{"tcp:api.example.com:443 is up", false},
		{"tcp:api.example.com:443\nup", false},
		{"tcp:api.example.com:443\tup", false},
		{`{"endpoint":"tcp:1.2.3.4:4444"}`, false},
		{"exec:sh", false},
		{"tcpSocket: health", false},
		{"tcp://docker:2375", false},
		// socat strips a matched quote pair in the keyword, so a quoted one is
		// still a socat address; a quoted non-socat keyword is not.
		{`"tcp":10.0.0.1:4444`, true},
		{`t"cp":10.0.0.1:4444`, true},
		{`'udp':1.2.3.4:53`, true},
		{`"tcp-listen":4444`, true},
		{`"tcpSocket":10.0.0.1:4444`, false},
		// socat strips a backslash escape in the keyword, so an escaped one is
		// still a socat address; an escaped non-socat keyword is not.
		{`t\cp:10.0.0.1:4444`, true},
		{`e\xec:sh`, false},
		{`t\cpSocket:10.0.0.1:4444`, false},
		// socat's number parser reads a numeric port past whitespace and a
		// single '+' and their `\t`-style escapes (probed with socat 1.8.1.1);
		// it refuses whitespace before a service name, inside the digits or
		// after them.
		{"tcp:10.0.0.1:+4444", true},
		{"tcp:10.0.0.1: 4444", true},
		{"tcp:10.0.0.1:  +4444", true},
		{"tcp:10.0.0.1:\t4444", true},
		{"tcp:10.0.0.1:\r4444", true},
		{"tcp:10.0.0.1:\v4444", true},
		{"tcp:10.0.0.1:\f4444", true},
		{"tcp:10.0.0.1:\n4444", true},
		{"tcp:10.0.0.1: \r4444", true},
		{"tcp:10.0.0.1: \v4444", true},
		{"tcp:10.0.0.1: \f4444", true},
		{"tcp:10.0.0.1:\r+4444", true},
		{"tcp:10.0.0.1:\"\r4444\"", true},
		{`tcp:10.0.0.1:\ 4444`, true},
		{`tcp:10.0.0.1:\t 4444`, true},
		{`tcp:10.0.0.1: \t4444`, true},
		{`tcp:10.0.0.1:\ \t4444`, true},
		{`tcp:10.0.0.1:\r 4444`, true},
		{`tcp:10.0.0.1:\n +4444`, true},
		{`tcp:10.0.0.1:" 4444"`, true},
		{`tcp:10.0.0.1:' 4444'`, true},
		{`tcp:10.0.0.1:"\t 4444"`, true},
		{`tcp:10.0.0.1:" ""+4444`, true},
		{"tcp-listen:+4444", true},
		{"tcp-listen: 4444", true},
		{"tcp-listen:\r4444", true},
		{"tcp-listen:\v4444", true},
		{`tcp-listen:\t 4444`, true},
		{`tcp-listen:" 4444"`, true},
		{`tcp-listen:' +4444'`, true},
		{"tcp:10.0.0.1:+ 4444", false},
		{"tcp:10.0.0.1:++4444", false},
		{"tcp:10.0.0.1:4444 ", false},
		{"tcp:10.0.0.1:44 44", false},
		// Only space, tab and newline are refused inside an address, so a
		// raw CR after the digits keeps the alert.
		{"tcp:10.0.0.1:4455\rv", true},
		{"tcp:10.0.0.1:4444,verb\rse=1", true},
		{"tcp:10.0.0.1: http", false},
		{"tcp:10.0.0.1:+http", false},
		{"tcp: 10.0.0.1:4444", false},
		{"tcp:10.0.0.1 :4444", false},
		{"", false},
	} {
		if got := isSocatNetAddr(tc.arg); got != tc.want {
			t.Errorf("isSocatNetAddr(%q) = %v, want %v", tc.arg, got, tc.want)
		}
	}
}

// TestStripSocatEscapesShell pins bodies whose words wrap socat's own quote
// pairs or backslash escapes in the collector's shell quoting, plus an escaped
// argv0.
func TestStripSocatEscapesShell(t *testing.T) {
	for in, want := range map[string]string{
		`socat tcp:h:p exec:sh`:            `socat tcp:h:p exec:sh`,
		`socat "tcp":h:p "exec":sh`:        `socat tcp:h:p exec:sh`,
		`socat '"tcp":h:p' "'exec':sh"`:    `socat tcp:h:p exec:sh`,
		`socat unix-listen:/s "'exec':sh"`: `socat unix-listen:/s exec:sh`,
		`/tmp/x\" tcp:h:p '"exec":sh'`:     `/tmp/x" tcp:h:p exec:sh`,
		`socat 't\cp:h:p' 'e\xec:sh'`:      `socat tcp:h:p exec:sh`,
	} {
		if got := stripSocatEscapesShell(in); got != want {
			t.Errorf("stripSocatEscapesShell(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestEscapeArgv0 pins the escaped argv0 for plain, spaced, quoted,
// backslashed and whitespace-carrying names.
func TestEscapeArgv0(t *testing.T) {
	for in, want := range map[string]string{
		`/tmp/x`:        `/tmp/x`,
		`nc -e /bin/sh`: `nc\ -e\ /bin/sh`,
		`/tmp/x"`:       `/tmp/x\"`,
		`/tmp/x'`:       `/tmp/x\'`,
		`/tmp/x\`:       `/tmp/x\\`,
		`/tmp/my socat`: `/tmp/my\ socat`,
		"/tmp/my\ttool": "/tmp/my\\\ttool",
		"/tmp/my\ntool": "/tmp/my\\\ntool",
	} {
		if got := escapeArgv0(in); got != want {
			t.Errorf("escapeArgv0(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestEscapeLeadingProgram pins that only the first word gains escapes;
// the rest of the line is left untouched for nextShellWord.
func TestEscapeLeadingProgram(t *testing.T) {
	for in, want := range map[string]string{
		`/tmp/x" tcp:h:p "exec":sh`: `/tmp/x\" tcp:h:p "exec":sh`,
		`sh -c 'nc -e h 4444'`:      `sh -c 'nc -e h 4444'`,
	} {
		if got := escapeLeadingProgram(in); got != want {
			t.Errorf("escapeLeadingProgram(%q) = %q, want %q", in, got, want)
		}
	}
}
