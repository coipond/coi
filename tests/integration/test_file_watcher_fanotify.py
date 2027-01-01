"""
Integration tests for FileWatcher fanotify-based sensitive file monitoring.

These tests verify that the host-side fanotify watcher detects:
- Reads of credential files (/etc/shadow) — detected via FAN_OPEN after the
  30-second startup grace period expires.
- Opens and closes of /etc/shadow by the account tools (`useradd`,
  `chpasswd`, `chage`, `userdel`) that rewrite it — not flagged: the watcher
  exempts the tool's own open and the close of that open; another writer's
  write stays CRITICAL.
- Writes to persistence-relevant files (/etc/sudoers, root authorized_keys) —
  detected via FAN_CLOSE_WRITE once the file is marked. A file replaced on
  its first write (overlayfs copy-up) or created after the start is marked by
  the 30-second backstop re-mark cycle.
- Writes to a watched file reached through a symlinked directory inside the
  container (/root/.ssh as a symlink to another directory) — the watched path
  is resolved inside the container root, so the target the container sees is
  the one marked.
- Writes to the code user's persistence and credential files (~/.bashrc,
  ~/.profile, ~/.ssh/authorized_keys, the user crontab, the tool credential
  file) — created, written or renamed over — detected by the directory
  watcher; coi's own copy and host-side pushes are not flagged.
- Opens by host processes (`incus file pull` of a watched file) — not
  flagged: the opener is outside the container's cgroup.
- In a session in an image without the code user (it runs as root), writes
  to the tool credential file coi copies to /root.

All access is performed via `incus exec` so the monitor daemon (which runs as
a host-side process) sees the event from outside the container.

Timing note: the FileWatcher suppresses all events for 30 seconds after the
container's init PID is first resolved, to avoid false positives from system
daemons (PAM, sshd, cron) that access sensitive files during container boot.
Each test repeats its access every few seconds until the threat appears, and
fails once a deadline covering the grace period and a backstop cycle passes.

The watcher needs CAP_SYS_ADMIN (fanotify_init), CAP_SYS_PTRACE (paths under
/proc/<pid>/root) and CAP_DAC_READ_SEARCH (marking and opening root-only
files), and a kernel with openat2 (Linux 5.6) to resolve the watched paths
inside the container root. The CI lane grants them to the coi binary with
setcap; without them the session log says "sensitive file monitoring
disabled" and these tests fail.
"""

import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from support.helpers import exec_as_code_user
from support.monitoring import (
    coi_session_logs,
    get_threat_events,
    monitored_shell,
    wait_for_threats,
)

# Grace period (30 s) + a backstop cycle (30 s) + margin.
_DETECT_DEADLINE = 90
# Long enough for a read to land after the grace period and one backstop.
_GRACE_AND_BACKSTOP = 70
# Window of host-side pulls after the watcher is proven live: a flagged
# pull lands in under a second, this only guards against a slow pipeline.
_PULL_WINDOW = 30


# ── helpers ──────────────────────────────────────────────────────────────────


def _trigger_until_detected(container_name: str, cmd: str, predicate) -> list[dict]:
    """Run cmd in the container before each poll until a threat event matches
    predicate or _DETECT_DEADLINE seconds pass. Returns the matching events."""
    return wait_for_threats(
        container_name,
        predicate,
        max_wait=_DETECT_DEADLINE,
        action=lambda: _incus_exec(container_name, cmd),
    )


def _incus_exec(container_name: str, cmd: str, timeout: int = 15) -> int:
    result = subprocess.run(
        ["incus", "exec", container_name, "--", "bash", "-c", cmd],
        capture_output=True,
        timeout=timeout,
    )
    return result.returncode


def _sensitive_file(event: dict) -> dict:
    return event.get("evidence", {}).get("sensitive_file") or {}


# ── shared config ─────────────────────────────────────────────────────────────

_MONITORING_CONFIG = """
[network]
mode = "open"

[monitoring]
enabled = true
auto_pause_on_high = false
auto_kill_on_critical = false
poll_interval_sec = 2
file_read_threshold_mb = 100000.0
file_read_rate_mb_per_sec = 100000.0
audit_log_retention_days = 30
"""


# ── tests ─────────────────────────────────────────────────────────────────────


class TestFileWatcherFanotify:
    """Host-side fanotify sensitive file monitoring integration tests."""

    def test_shadow_read_detected(self, coi_binary, workspace_dir):
        """Reading /etc/shadow inside the container raises a HIGH credential_access threat.

        The shadow file exists in the container image, so the initial mark
        pass marks it and a read (cat) fires FAN_OPEN. Reads during the 30 s
        startup grace period are dropped; the read repeats until one lands
        after it.
        """
        with monitored_shell(workspace_dir, coi_binary, 71, _MONITORING_CONFIG) as (
            container_name,
            _,
        ):
            assert _incus_exec(container_name, "test -f /etc/shadow") == 0, (
                "/etc/shadow is missing from the container image"
            )

            threats = _trigger_until_detected(
                container_name,
                "cat /etc/shadow > /dev/null",
                lambda e: (
                    e.get("category") == "credential_access"
                    and e.get("level") == "high"
                    and "shadow" in _sensitive_file(e).get("path", "")
                    and _sensitive_file(e).get("access") == "read"
                ),
            )

            assert threats, (
                f"No HIGH credential_access threat for an /etc/shadow read within "
                f"{_DETECT_DEADLINE}s. Events: {get_threat_events(container_name)}"
                f"{coi_session_logs(container_name)}"
            )

    def test_shadow_read_shown_by_coi_monitor(self, coi_binary, workspace_dir):
        """coi monitor lists a threat the session monitor logged.

        The daemon logs the /etc/shadow read to the audit log and coi monitor
        reads that log: the text output shows the threat. The JSON output
        does not carry it — the live detector has no file watcher — so the
        text row can only come from the log.
        """
        with monitored_shell(workspace_dir, coi_binary, 77, _MONITORING_CONFIG) as (
            container_name,
            _,
        ):
            threats = _trigger_until_detected(
                container_name,
                "cat /etc/shadow > /dev/null",
                lambda e: (
                    e.get("category") == "credential_access"
                    and e.get("level") == "high"
                    and "shadow" in _sensitive_file(e).get("path", "")
                    and _sensitive_file(e).get("access") == "read"
                ),
            )
            assert threats, (
                f"No HIGH credential_access threat to show within "
                f"{_DETECT_DEADLINE}s. Events: {get_threat_events(container_name)}"
                f"{coi_session_logs(container_name)}"
            )

            text = subprocess.run(
                [coi_binary, "monitor", container_name],
                capture_output=True,
                text=True,
                timeout=60,
            )
            assert text.returncode == 0, f"coi monitor failed: {text.stderr}"
            assert "RECENT THREATS" in text.stdout, text.stdout
            assert "credential_access" in text.stdout, text.stdout
            assert "etc/shadow" in text.stdout, text.stdout

            js = subprocess.run(
                [coi_binary, "monitor", container_name, "--format", "json"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            assert js.returncode == 0, f"coi monitor --format json failed: {js.stderr}"
            live_threats = json.loads(js.stdout).get("threats") or []
            assert not [t for t in live_threats if t.get("category") == "credential_access"], (
                f"the live detector reported the logged threat: {live_threats}"
            )

    def test_sudoers_write_detected(self, coi_binary, workspace_dir):
        """Writing to /etc/sudoers raises a CRITICAL persistence threat.

        Where the first write replaces the inode (overlayfs copy-up), the
        backstop marks the new one within 30 s; the write repeats until one is
        detected.
        """
        with monitored_shell(workspace_dir, coi_binary, 72, _MONITORING_CONFIG) as (
            container_name,
            _,
        ):
            threats = _trigger_until_detected(
                container_name,
                "echo '# coi-test' >> /etc/sudoers",
                lambda e: (
                    e.get("category") == "persistence"
                    and e.get("level") == "critical"
                    and "sudoers" in _sensitive_file(e).get("path", "")
                    and _sensitive_file(e).get("access") == "write"
                ),
            )

            assert threats, (
                f"No CRITICAL persistence threat for an /etc/sudoers write within "
                f"{_DETECT_DEADLINE}s. Events: {get_threat_events(container_name)}"
                f"{coi_session_logs(container_name)}"
            )

    def test_authorized_keys_write_detected(self, coi_binary, workspace_dir):
        """Writing to /root/.ssh/authorized_keys raises a CRITICAL persistence threat.

        authorized_keys does not exist in a fresh container, so the initial
        mark pass skips it. The first write creates it, the backstop marks it
        within 30 s, and the write repeats until one is detected.
        """
        with monitored_shell(workspace_dir, coi_binary, 73, _MONITORING_CONFIG) as (
            container_name,
            _,
        ):
            threats = _trigger_until_detected(
                container_name,
                "mkdir -p /root/.ssh && echo 'ssh-rsa AAAAB3N coi-test' >> /root/.ssh/authorized_keys",
                lambda e: (
                    e.get("category") == "persistence"
                    and e.get("level") == "critical"
                    and "authorized_keys" in _sensitive_file(e).get("path", "")
                    and _sensitive_file(e).get("access") == "write"
                ),
            )

            assert threats, (
                f"No CRITICAL persistence threat for an authorized_keys write within "
                f"{_DETECT_DEADLINE}s. Events: {get_threat_events(container_name)}"
                f"{coi_session_logs(container_name)}"
            )

    def test_authorized_keys_write_behind_symlinked_dir_detected(self, coi_binary, workspace_dir):
        """Writing to /root/.ssh/authorized_keys through a symlinked .ssh raises a CRITICAL persistence threat.

        The watched path is resolved the way the container sees it: with
        /root/.ssh a symlink to /root/ssh-data, the write lands on
        /root/ssh-data/authorized_keys and that inode is the one marked.
        """
        with monitored_shell(workspace_dir, coi_binary, 78, _MONITORING_CONFIG) as (
            container_name,
            _,
        ):
            setup = _incus_exec(
                container_name,
                "rm -rf /root/.ssh && mkdir -p /root/ssh-data && ln -sfn /root/ssh-data /root/.ssh",
            )
            assert setup == 0, "the symlinked /root/.ssh setup failed"

            threats = _trigger_until_detected(
                container_name,
                "echo 'ssh-rsa AAAAB3N coi-test' >> /root/.ssh/authorized_keys",
                lambda e: (
                    e.get("category") == "persistence"
                    and e.get("level") == "critical"
                    and "authorized_keys" in _sensitive_file(e).get("path", "")
                    and _sensitive_file(e).get("access") == "write"
                ),
            )

            assert threats, (
                f"No CRITICAL persistence threat for an authorized_keys write through "
                f"a symlinked directory within "
                f"{_DETECT_DEADLINE}s. Events: {get_threat_events(container_name)}"
                f"{coi_session_logs(container_name)}"
            )

    def test_sudo_shadow_read_not_flagged(self, coi_binary, workspace_dir):
        """sudo by the code user raises no /etc/shadow read threat; cat does.

        sudo (PAM) opens /etc/shadow on every use. The watcher skips that read
        by the reader's /proc/<pid>/exe, which the host must resolve to the
        container path of sudo. sudo runs every 3 s past the grace period and
        a backstop cycle with no read threat; then a read by cat is detected,
        so the watcher was live while sudo ran.
        """

        def is_shadow_read(e):
            return (
                _sensitive_file(e).get("path") == "etc/shadow"
                and _sensitive_file(e).get("access") == "read"
            )

        with monitored_shell(workspace_dir, coi_binary, 74, _MONITORING_CONFIG) as (
            container_name,
            _,
        ):
            sudo_ok = 0
            deadline = time.monotonic() + _GRACE_AND_BACKSTOP
            while time.monotonic() < deadline:
                result = subprocess.run(
                    ["incus", "exec", container_name, "--user", "1000", "--", "sudo", "-n", "true"],
                    capture_output=True,
                    timeout=15,
                )
                sudo_ok += result.returncode == 0
                flagged = [e for e in get_threat_events(container_name) if is_shadow_read(e)]
                assert not flagged, f"sudo's /etc/shadow read was flagged: {flagged}"
                time.sleep(3)
            assert sudo_ok, f"`sudo -n true` never succeeded as uid 1000: {result.stderr!r}"

            threats = _trigger_until_detected(
                container_name, "cat /etc/shadow > /dev/null", is_shadow_read
            )
            assert threats, (
                "No /etc/shadow read threat for cat either, so the watcher was not "
                f"live while sudo ran. Events: {get_threat_events(container_name)}"
                f"{coi_session_logs(container_name)}"
            )

    def test_account_tools_shadow_write_not_flagged(self, coi_binary, workspace_dir):
        """Account tools rewriting /etc/shadow raise no /etc/shadow threat; a
        plain append does.

        The tools open /etc/shadow read-write and rename a new file over it
        (chpasswd -e does it directly, skipping PAM). The new file is not
        watched until the next backstop re-mark, so each round starts after a
        full backstop cycle and its first tool opens a watched file. The
        second chage opens the file the first one just put in place and waits
        at its prompt through a re-mark: it holds the file when that is first
        watched. useradd still raises threats for /etc/passwd and
        /etc/gshadow, so the checks filter on the shadow path.

        Threats are logged in the order they happen, but with a delay. A read
        of a root SSH key, which no tool touches, shows the watcher is live
        before the rounds; once a read of another key after them is logged,
        so is everything the tools raised.

        Flow:
        1. Create two root SSH keys; read one until the read is flagged
        2. Run the account tools, one round per backstop cycle
        3. Read the other key until the read is flagged
        4. Verify no /etc/shadow threat, but one for useradd's /etc/passwd write
        5. Append to /etc/shadow until a CRITICAL write threat is logged
        """

        def is_shadow(e):
            return _sensitive_file(e).get("path") == "etc/shadow"

        def assert_key_read_flagged(container_name, key):
            assert _trigger_until_detected(
                container_name,
                f"cat /{key}",
                lambda e: _sensitive_file(e).get("path") == key,
            ), (
                f"No threat for a read of /{key}. Events: {get_threat_events(container_name)}"
                f"{coi_session_logs(container_name)}"
            )

        shadow_hash = "$6$abc$" + "a" * 82
        user = "coi-shadow-test"
        rounds = [
            f"useradd -M {user}",
            f"printf '{user}:{shadow_hash}\\n' | chpasswd -e",
            f"chage -M 90 {user} && (sleep 35; printf '\\n\\n\\n\\n\\n\\n\\n') | chage {user}",
            f"userdel {user}",
        ]

        with monitored_shell(workspace_dir, coi_binary, 79, _MONITORING_CONFIG) as (
            container_name,
            _,
        ):
            setup = _incus_exec(
                container_name,
                "mkdir -p /root/.ssh && touch /root/.ssh/id_rsa /root/.ssh/id_ecdsa",
            )
            assert setup == 0, "creating the root SSH keys failed"
            assert_key_read_flagged(container_name, "root/.ssh/id_rsa")

            for cmd in rounds:
                # A full backstop cycle (30 s): nothing visible in the
                # container or the log tells that a re-mark has happened.
                time.sleep(31)
                rc = _incus_exec(container_name, cmd, timeout=60)
                assert rc == 0, f"{cmd!r} failed with exit code {rc}"

            assert_key_read_flagged(container_name, "root/.ssh/id_ecdsa")
            events = get_threat_events(container_name)
            flagged = [e for e in events if is_shadow(e)]
            assert not flagged, f"An account tool's /etc/shadow access was flagged: {flagged}"
            assert [
                e
                for e in events
                if _sensitive_file(e).get("path") == "etc/passwd"
                and _sensitive_file(e).get("access") == "write"
            ], (
                "useradd's /etc/passwd write was not flagged either, so the "
                f"exemption is not shadow-specific. Events: {events}"
            )

            threats = _trigger_until_detected(
                container_name,
                "printf '' >> /etc/shadow",
                lambda e: (
                    is_shadow(e)
                    and e.get("level") == "critical"
                    and _sensitive_file(e).get("access") == "write"
                ),
            )
            assert threats, (
                "No CRITICAL /etc/shadow write threat for a plain append. "
                f"Events: {get_threat_events(container_name)}"
                f"{coi_session_logs(container_name)}"
            )

    def test_host_file_pull_not_flagged(self, coi_binary, workspace_dir, tmp_path):
        """`incus file pull` of /etc/shadow from the host raises no threat; a read inside the container does.

        The pull opens the watched inode from the Incus daemon, outside the
        container's cgroup; the watcher drops opens whose opener is
        positively on the host. No shadow read is logged while the pulls
        repeat, and none is expected: the watcher is proven live by a write
        before the pulls and a read after them, on either side of the window.
        """

        def is_shadow_read(e):
            return (
                _sensitive_file(e).get("path") == "etc/shadow"
                and _sensitive_file(e).get("access") == "read"
            )

        with monitored_shell(workspace_dir, coi_binary, 76, _MONITORING_CONFIG) as (
            container_name,
            _,
        ):
            # The watcher is live: a write inside the container is flagged.
            # A different file than the pulled one, so no read of the pulled
            # file is in flight when the pulls start.
            live = _trigger_until_detected(
                container_name,
                "echo '# coi-test' >> /etc/sudoers",
                lambda e: (
                    e.get("category") == "persistence"
                    and "sudoers" in _sensitive_file(e).get("path", "")
                    and _sensitive_file(e).get("access") == "write"
                ),
            )
            assert live, (
                "The watcher was not live before the pulls. Events: "
                f"{get_threat_events(container_name)}{coi_session_logs(container_name)}"
            )

            # Pulls from the host raise nothing for the watched file.
            dest = tmp_path / "shadow-copy"

            def pull():
                result = subprocess.run(
                    ["incus", "file", "pull", f"{container_name}/etc/shadow", str(dest)],
                    capture_output=True,
                    timeout=15,
                )
                assert result.returncode == 0, (
                    f"incus file pull of /etc/shadow failed: {result.stderr!r}"
                )
                assert dest.stat().st_size > 0, "the pull copied an empty /etc/shadow"

            flagged = wait_for_threats(
                container_name, is_shadow_read, max_wait=_PULL_WINDOW, action=pull
            )
            assert not flagged, f"host-side pull of /etc/shadow was flagged: {flagged}"

            # The watcher was live during the pulls: a read inside the
            # container now raises a threat.
            threats = _trigger_until_detected(
                container_name, "cat /etc/shadow > /dev/null", is_shadow_read
            )
            assert threats, (
                "No /etc/shadow read threat after the pulls, so the watcher "
                f"was not live during them. Events: {get_threat_events(container_name)}"
                f"{coi_session_logs(container_name)}"
            )


# ── code user persistence and credential files ──────────────────────────────

_CREDENTIALS = "home/code/.claude/.credentials.json"

# Grace period (30 s) + one backstop cycle (30 s) + margin.
_MAX_WAIT = 90


@pytest.fixture
def host_credentials():
    """A host ~/.claude/.credentials.json for coi to copy; restored after."""
    claude_dir = Path.home() / ".claude"
    cred = claude_dir / ".credentials.json"
    existed = claude_dir.exists()
    backup = cred.read_bytes() if cred.exists() else None
    claude_dir.mkdir(exist_ok=True)
    cred.write_text('{"claudeAiOauth": {"accessToken": "e2e-host-token"}}')
    yield cred
    if backup is not None:
        cred.write_bytes(backup)
    elif not existed:
        shutil.rmtree(claude_dir)
    else:
        cred.unlink()


def _is_write_to(rel):
    """A threat for a write to the container-relative file rel."""
    return lambda e: (e.get("evidence", {}).get("sensitive_file") or {}).get("path") == rel


def _repeat_until_flagged(container_name, rel, write):
    """Repeat write on each poll until a threat for rel is logged; return it.

    write returns a CompletedProcess or an exit code; a write that fails is
    an error here, not a missing threat."""

    def checked_write():
        r = write()
        rc = r if isinstance(r, int) else r.returncode
        assert rc == 0, f"the write to {rel} failed ({rc}): {getattr(r, 'stderr', '')}"

    found = wait_for_threats(
        container_name, _is_write_to(rel), max_wait=_MAX_WAIT, action=checked_write
    )
    assert found, (
        f"no threat for a write to {rel} within {_MAX_WAIT} s; threat events: "
        f"{get_threat_events(container_name)}{coi_session_logs(container_name)}"
    )
    return found[0]


def test_user_persistence_and_credential_writes_flagged(
    coi_binary, workspace_dir, host_credentials, tmp_path
):
    """A container write to each code user file raises HIGH; coi's copy at
    session start and a host-side `coi file push` raise nothing. Each write
    repeats on each poll (2 s) until its threat is logged: the watcher ignores the
    first 30 s, and a directory missing at the mark pass is marked when
    created or by the 30 s backstop."""
    with monitored_shell(workspace_dir, coi_binary, 7, _MONITORING_CONFIG) as (container_name, _):
        copied = exec_as_code_user(container_name, "cat", "/home/code/.claude/.credentials.json")
        assert "e2e-host-token" in copied.stdout, (
            f"coi did not copy the credential file: {copied.stdout}{copied.stderr}"
        )

        bashrc = _repeat_until_flagged(
            container_name,
            "home/code/.bashrc",
            lambda: exec_as_code_user(container_name, "sh", "-c", "echo '# e2e' >> ~/.bashrc"),
        )

        # The monitor is past its grace period: a host-side push now is seen.
        pushed = tmp_path / "pushed.json"
        pushed.write_text('{"claudeAiOauth": {"accessToken": "e2e-pushed-token"}}')
        result = subprocess.run(
            [coi_binary, "file", "push", str(pushed), f"{container_name}:/{_CREDENTIALS}"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, f"coi file push failed: {result.stdout}{result.stderr}"

        # Renamed over. The watcher handles events in order: once this threat
        # is logged, a threat for the push above would be logged too.
        profile = _repeat_until_flagged(
            container_name,
            "home/code/.profile",
            lambda: exec_as_code_user(
                container_name,
                "sh",
                "-c",
                "{ cat ~/.profile 2>/dev/null; echo '# e2e'; } > ~/.profile.new"
                " && mv ~/.profile.new ~/.profile",
            ),
        )
        cred_threats = [
            e for e in get_threat_events(container_name) if _is_write_to(_CREDENTIALS)(e)
        ]
        assert not cred_threats, (
            f"coi's copy or a host-side push of the credential file raised a threat: {cred_threats}"
        )

        authorized_keys = _repeat_until_flagged(
            container_name,
            "home/code/.ssh/authorized_keys",
            lambda: exec_as_code_user(
                container_name,
                "sh",
                "-c",
                "mkdir -p ~/.ssh && echo 'ssh-ed25519 AAAA e2e' >> ~/.ssh/authorized_keys",
            ),
        )
        crontab = _repeat_until_flagged(
            container_name,
            "var/spool/cron/crontabs/code",
            lambda: _incus_exec(
                container_name,
                "mkdir -p /var/spool/cron/crontabs"
                " && echo '* * * * * true' >> /var/spool/cron/crontabs/code",
            ),
        )
        # As root: the push above gave the file the host user's uid, which
        # is not the code user's on a host whose uid is not 1000.
        credentials = _repeat_until_flagged(
            container_name,
            _CREDENTIALS,
            lambda: _incus_exec(
                container_name,
                f"echo '{{\"claudeAiOauth\": {{}}}}' > /{_CREDENTIALS}",
            ),
        )

        for event in (bashrc, profile, authorized_keys, crontab, credentials):
            assert event["level"] == "high", event
            assert event["evidence"]["sensitive_file"]["access"] == "write", event
        assert credentials["category"] == "credential_access", credentials
        assert bashrc["category"] == "persistence", bashrc


# ── root session: image without the code user ───────────────────────────────

_ROOT_IMAGE = "coi-test-fanotify-no-code-user"
_ROOT_CREDENTIALS = "root/.claude/.credentials.json"


@pytest.fixture
def no_code_user_image(coi_binary, workspace_dir):
    """Build an image from coi-default without the code user, set it as the
    workspace's image, and delete it after the test."""
    subprocess.run([coi_binary, "image", "delete", _ROOT_IMAGE], capture_output=True)
    config_dir = Path(workspace_dir) / ".coi"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "config.toml").write_text(
        f'[container]\nimage = "{_ROOT_IMAGE}"\n\n'
        '[container.build]\ncommands = ["userdel code && rm -rf /home/code"]\n'
    )
    try:
        result = subprocess.run(
            [coi_binary, "build"],
            capture_output=True,
            text=True,
            timeout=600,
            cwd=workspace_dir,
        )
        assert result.returncode == 0, f"coi build failed: {result.stdout}{result.stderr}"
        yield _ROOT_IMAGE
    finally:
        subprocess.run([coi_binary, "image", "delete", _ROOT_IMAGE], capture_output=True)


def test_root_session_credential_writes_flagged(
    coi_binary, workspace_dir, host_credentials, no_code_user_image
):
    """In an image without the code user the session runs as root and coi
    copies the credential file to /root. A container write to it raises
    HIGH."""
    with monitored_shell(workspace_dir, coi_binary, 75, _MONITORING_CONFIG) as (
        container_name,
        _,
    ):
        no_user = subprocess.run(
            ["incus", "exec", container_name, "--", "id", "code"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert no_user.returncode != 0, f"the image still has the code user: {no_user.stdout}"
        copied = subprocess.run(
            ["incus", "exec", container_name, "--", "cat", f"/{_ROOT_CREDENTIALS}"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert "e2e-host-token" in copied.stdout, (
            f"coi did not copy the credential file to /root: {copied.stdout}{copied.stderr}"
        )

        credentials = _repeat_until_flagged(
            container_name,
            _ROOT_CREDENTIALS,
            lambda: _incus_exec(
                container_name,
                f"echo '{{\"claudeAiOauth\": {{}}}}' > /{_ROOT_CREDENTIALS}",
            ),
        )
        assert credentials["level"] == "high", credentials
        assert credentials["category"] == "credential_access", credentials
        assert credentials["evidence"]["sensitive_file"]["access"] == "write", credentials
