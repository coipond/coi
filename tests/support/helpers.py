"""
Helper utilities for pexpect-based CLI tests.
"""

import contextlib
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path

import pytest
from pexpect import EOF, TIMEOUT, spawn

try:
    import pyte

    HAS_PYTE = True
except ImportError:
    HAS_PYTE = False


def write_trusted_coi_config(content):
    """Write `content` to a temp TOML file and return an env dict (a copy of
    os.environ) with COI_CONFIG pointing at it, so the config is loaded in
    TRUSTED scope. Pass the result to subprocess.run(..., env=env).

    Protection-weakening toggles (security.disable_protection / protected_paths /
    host_immutable, git.writable_hooks) and the trusted-scope-only sections and
    keys ([incus], forward_env, env_commands, [ssh] forward_agent) are honored
    ONLY from trusted-scope config
    (~/.coi/config.toml or $COI_CONFIG), never from an untrusted project
    .coi/config.toml — so tests that exercise those toggles must configure them
    this way. The temp file persists for the duration of the test process (it
    lives under the system temp dir, which the CI runner cleans up).
    """
    fd, path = tempfile.mkstemp(suffix=".toml", prefix="coi-trusted-")
    with os.fdopen(fd, "w") as f:
        f.write(content)
    return {**os.environ, "COI_CONFIG": path}


PORT_SENTINEL = "PORT_SENTINEL_9917"

# Node one-liner for `sh -c` in a container: an HTTP server on
# 0.0.0.0:$PORT replying with PORT_SENTINEL, exits after 60s.
NODE_PORT_SERVER = (
    'node -e \'require("http").createServer((q,s)=>s.end("' + PORT_SENTINEL + '"))'
    '.listen(process.env.PORT,"0.0.0.0");setTimeout(()=>process.exit(0),60000)\''
)


def expected_pool_port(workspace_dir, slot=1, index=0):
    """Replicate session.AllocateHostPort: 20000 + (hash%400)*100 + (slot-1)*10 + index.

    The hash is the first 4 hex chars of sha256(abs workspace path) — the same
    identity container names use (support.helpers.calculate_container_name).
    """
    abs_path = os.path.abspath(workspace_dir)
    h = hashlib.sha256(abs_path.encode()).hexdigest()[:4]
    return 20000 + (int(h, 16) % 400) * 100 + (slot - 1) * 10 + index


def free_host_port(addr="127.0.0.1", family=socket.AF_INET):
    """Return a TCP port that is free on the host address `addr` (of `family`)."""
    with socket.socket(family) as s:
        s.bind((addr, 0))
        return s.getsockname()[1]


def fetch_host_port(port, host="127.0.0.1", timeout_total=30):
    """Poll http://<host>:<port>/ from the host until it answers; return the body."""
    deadline = time.time() + timeout_total
    last_err = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://{host}:{port}/", timeout=2) as r:
                return r.read().decode()
        except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
            last_err = e
            time.sleep(1)
    raise AssertionError(f"nothing answered on host {host}:{port}: {last_err}")


_FAKE_LAN_LISTENER = """
import socket, sys, threading

def serve(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(64)
    while True:
        conn, _ = s.accept()
        # Hold each connection until the client closes it, so a test can keep an
        # ESTABLISHED connection open for the monitor to observe.
        threading.Thread(target=lambda c=conn: (c.recv(1), c.close()), daemon=True).start()

for port in map(int, sys.argv[1:]):
    threading.Thread(target=serve, args=(port,), daemon=True).start()
threading.Event().wait()
"""


@contextlib.contextmanager
def fake_lan(subnet, hosts=(20, 21), ports=(443, 8080)):
    """A throwaway "LAN" reachable from containers through the host's FORWARD
    path, so Coi's per-container nft rules apply to it exactly as to a real LAN.

    A network namespace joined to the host by a veth pair: the host side is
    `<subnet>.1/24`, and each of `hosts` is an address `<subnet>.<n>` in the
    namespace, where a TCP listener accepts on every port in `ports` on all of
    them. Yields the list of host IPs. Use a distinct `subnet` per test (e.g.
    "192.168.201") so concurrent tests never share a route.
    """
    tag = subnet.replace(".", "")[-6:]
    ns, host_if, peer_if = f"coilan{tag}", f"cl{tag}h", f"cl{tag}p"
    ips = [f"{subnet}.{n}" for n in hosts]

    def sh(*cmd, check=True):
        return subprocess.run(["sudo", "-n", *cmd], capture_output=True, text=True, check=check)

    listener = None
    try:
        sh("ip", "netns", "add", ns)
        sh("ip", "link", "add", host_if, "type", "veth", "peer", "name", peer_if, "netns", ns)
        sh("ip", "addr", "add", f"{subnet}.1/24", "dev", host_if)
        sh("ip", "link", "set", host_if, "up")
        for ip in ips:
            sh("ip", "netns", "exec", ns, "ip", "addr", "add", f"{ip}/24", "dev", peer_if)
        sh("ip", "netns", "exec", ns, "ip", "link", "set", peer_if, "up")
        sh("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
        sh("ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", f"{subnet}.1")
        listener = subprocess.Popen(
            ["sudo", "-n", "ip", "netns", "exec", ns, sys.executable, "-c", _FAKE_LAN_LISTENER]
            + [str(p) for p in ports],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            out = sh("ip", "netns", "exec", ns, "ss", "-ltnH", check=False).stdout
            if all(f":{p} " in out for p in ports):
                break
            time.sleep(0.2)
        else:
            raise RuntimeError(f"fake LAN listeners on {ports} did not come up in {ns}")
        yield ips
    finally:
        # Deleting the namespace kills the listener's sockets and removes the
        # veth pair (both ends) with it.
        if listener is not None:
            subprocess.run(
                ["sudo", "-n", "sh", "-c", f"ip netns pids {ns} | xargs -r kill"],
                capture_output=True,
            )
            listener.wait(timeout=10)
        sh("ip", "netns", "del", ns, check=False)
        sh("ip", "link", "del", host_if, check=False)


@contextlib.contextmanager
def host_ssh_agent(key_comment):
    """Run a throwaway ssh-agent holding a fresh ed25519 key (comment
    `key_comment`) and yield its socket path. The socket lives in a short /tmp
    dir: AF_UNIX paths are capped at ~108 bytes."""
    agent_dir = tempfile.mkdtemp(prefix="coiagent")
    sock = os.path.join(agent_dir, "agent.sock")
    key = os.path.join(agent_dir, "id_ed25519")
    agent = None
    try:
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", key_comment, "-f", key],
            check=True,
            timeout=30,
        )
        agent = subprocess.Popen(["ssh-agent", "-D", "-a", sock], stdout=subprocess.DEVNULL)
        deadline = time.time() + 10
        while not os.path.exists(sock):
            assert time.time() < deadline, "ssh-agent did not create its socket"
            time.sleep(0.1)
        subprocess.run(
            ["ssh-add", "-q", key],
            check=True,
            timeout=30,
            env={**os.environ, "SSH_AUTH_SOCK": sock},
        )
        yield sock
    finally:
        if agent is not None:
            agent.terminate()
            agent.wait(timeout=10)
        shutil.rmtree(agent_dir, ignore_errors=True)


def write_workspace_container_config(workspace_dir, persistent=None, image=None, alias=None):
    """Write [container] settings into <workspace>/.coi/config.toml.

    Replaces the removed --persistent / --image CLI flags: persistence and image
    selection are config-driven ([container] persistent / image), and both are
    honored from project scope (they are not protection-weakening fields, so
    the untrusted-config sanitizer leaves them alone).

    Appends to an existing config file if present (assumes it does not already
    contain a [container] section — TOML forbids duplicate tables).
    """
    lines = ["[container]"]
    if alias is not None:
        lines.append(f'alias = "{alias}"')
    if persistent is not None:
        lines.append(f"persistent = {'true' if persistent else 'false'}")
    if image is not None:
        lines.append(f'image = "{image}"')
    coi_dir = Path(workspace_dir) / ".coi"
    coi_dir.mkdir(parents=True, exist_ok=True)
    config_path = coi_dir / "config.toml"
    with open(config_path, "a") as f:
        f.write("\n" + "\n".join(lines) + "\n")
    return config_path


if HAS_PYTE:

    class _Screen(pyte.Screen):
        """pyte.Screen that ignores private DSR queries (CSI ? Ps n).

        pyte 0.8.2 passes private=True to report_device_status, which does not
        accept it, so a query such as tmux 3.6's CSI ? 996 n raises TypeError.
        """

        def report_device_status(self, mode, private=False):
            if not private:
                super().report_device_status(mode)


class TerminalEmulator:
    """
    Terminal emulator using pyte that properly handles ANSI escape sequences.

    This provides the actual rendered screen content, handling:
    - ANSI color codes
    - Cursor movements
    - Text overwrites
    - Screen clearing
    """

    def __init__(self, columns=80, lines=20, verbose=False, show_screen_updates=None):
        if not HAS_PYTE:
            raise ImportError(
                "pyte is required for terminal emulation. Install with: pip install pyte"
            )

        self.screen = _Screen(columns, lines)
        self.stream = pyte.Stream(self.screen)
        self.raw_output = []
        self.verbose = verbose

        # Whether to show screen updates (defaults to verbose mode)
        if show_screen_updates is None:
            show_screen_updates = verbose
        self.show_screen_updates = show_screen_updates

        # Track last screen state to only print on changes
        self.last_screen_hash = None
        self.update_counter = 0
        self.feed_counter = 0  # Count feeds for periodic updates
        self.last_print_time = 0  # For debouncing prints

        # Debug: Show we're initialized
        if verbose:
            import sys

            sys.stderr.write(
                f"[TerminalEmulator initialized: {columns}x{lines}, verbose={verbose}, screen_updates={show_screen_updates}]\n"
            )
            sys.stderr.flush()

    def feed(self, data):
        """Feed data to the terminal emulator."""
        # DEBUG: Print that we received data
        if self.verbose and len(data) > 0:
            import sys

            sys.stderr.write(f"[FEED: {len(data)} bytes]\n")
            sys.stderr.flush()

        self.raw_output.append(data)

        # Feed to terminal emulator FIRST (so screen is updated)
        self.stream.feed(data)

        # Print raw data if verbose (after feeding to emulator)
        if self.verbose:
            print(data, end="", flush=True)

        # Show screen updates if enabled (only when screen meaningfully changes)
        if self.show_screen_updates:
            self._maybe_print_screen()

    def write(self, data):
        """Alias for feed() to match file-like interface."""
        self.feed(data)

    def flush(self):
        """No-op for file-like interface."""
        pass

    def get_display(self):
        """Get the current terminal display as a string."""
        return "\n".join(self.screen.display)

    def get_display_stripped(self):
        """Get the display with trailing whitespace removed from each line."""
        return "\n".join(line.rstrip() for line in self.screen.display)

    def get_raw_output(self):
        """Get the raw output (with ANSI codes)."""
        return "".join(self.raw_output)

    def _maybe_print_screen(self):
        """
        Print the current screen state if it has changed meaningfully.

        Uses debouncing to avoid printing too rapidly during data streaming.
        """
        import time as _time

        self.feed_counter += 1
        current_display = self.get_display_stripped()
        current_hash = hash(current_display)

        # Check if we should print
        # Only print if screen changed AND enough time passed (debounce)
        now = _time.time()
        time_since_last = now - self.last_print_time

        if current_hash != self.last_screen_hash and time_since_last >= 0.3:
            # Screen changed and debounce passed
            self.last_screen_hash = current_hash
            self.last_print_time = now
            self.update_counter += 1

            print(f"\n\n{'=' * 80}")
            print(f"SCREEN UPDATE #{self.update_counter}")
            print(f"{'=' * 80}")
            print(current_display)
            print(f"{'=' * 80}\n")
            import sys

            sys.stdout.flush()


def spawn_coi(
    binary_path,
    args,
    timeout=30,
    env=None,
    cwd=None,
    verbose=None,
    use_terminal_emulator=True,
    show_screen_updates=None,
):
    """
    Spawn a coi command with the given arguments.

    Args:
        binary_path: Path to coi binary
        args: List of arguments (e.g., ["shell", "--slot", "2"])
        timeout: Default timeout for expect operations
        env: Optional environment variables dict
        cwd: Optional working directory
        verbose: If True, print all output in real-time. If None, check COI_TEST_VERBOSE env var.
        use_terminal_emulator: If True, use pyte terminal emulator for proper ANSI handling
        show_screen_updates: If True, show rendered screen updates. If None, check COI_TEST_SHOW_SCREEN env var or defaults to verbose.

    Returns:
        pexpect.spawn object
    """
    # Build command
    cmd_args = [binary_path, *args]

    # Merge environment
    env = os.environ.copy() if env is None else {**os.environ.copy(), **env}

    # Check verbose mode - default to False now that we have LiveScreenMonitor
    if verbose is None:
        verbose = os.environ.get("COI_TEST_VERBOSE", "0") == "1"

    # Check show_screen_updates mode
    # Enable via COI_TEST_SHOW_SCREEN env var
    if show_screen_updates is None:
        show_screen_updates = os.environ.get("COI_TEST_SHOW_SCREEN", "0") == "1"

    # Spawn process
    child = spawn(
        cmd_args[0],
        cmd_args[1:],
        timeout=timeout,
        env=env,
        cwd=cwd,
        encoding="utf-8",
        dimensions=(20, 80),  # Set terminal size
    )

    # Enable logging with terminal emulator or basic capture
    if use_terminal_emulator and HAS_PYTE:
        child.logfile_read = TerminalEmulator(
            columns=80, lines=20, verbose=verbose, show_screen_updates=show_screen_updates
        )
    else:
        if use_terminal_emulator:
            print(
                "Warning: pyte not available, falling back to basic logging. Install with: pip install pyte"
            )
        child.logfile_read = LogCapture(verbose=verbose)

    if verbose:
        print(f"\n{'=' * 60}")
        print(f"SPAWNING: {' '.join(cmd_args)}")
        print(f"CWD: {cwd}")
        if use_terminal_emulator and HAS_PYTE:
            print("MODE: Terminal Emulator (pyte)")
            if show_screen_updates:
                print("SCREEN UPDATES: Enabled (will show pyte rendered view)")
            else:
                print("SCREEN UPDATES: Disabled")
        else:
            print("MODE: Raw Capture")
        print(f"{'=' * 60}\n")
        print("--- BEGIN LIVE OUTPUT ---\n")

    return child


class LogCapture:
    """Captures output for debugging when tests fail."""

    def __init__(self, verbose=False):
        self.lines = []
        self.verbose = verbose

    def write(self, data):
        self.lines.append(data)
        # Print in real-time if verbose mode is enabled
        if self.verbose:
            print(data, end="", flush=True)

    def flush(self):
        pass

    def get_output(self):
        return "".join(self.lines)


def wait_for(predicate, timeout=60, poll_interval=1.0):
    """
    Poll predicate() until it is true or the deadline passes.
    Returns the last predicate() value; never raises.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not predicate():
        time.sleep(poll_interval)
    return predicate()


def wait_for_prompt(child, timeout=90):
    """
    Wait for Claude's prompt to appear.
    Returns when ready for user input.

    Automatically uses terminal emulator if available, otherwise falls back to raw expect().
    """
    # Check for any valid prompt: real CLI shows "Tips for getting started", dummy shows "You:"
    prompt_patterns = ["Tips for getting started", "You:", "bypass"]

    if isinstance(child.logfile_read, TerminalEmulator):
        # Use screen-based detection - check for any prompt pattern
        try:
            wait_for_any_text_on_screen(child, prompt_patterns, timeout=timeout)
            return True
        except TimeoutError:
            display = child.logfile_read.get_display_stripped()
            raise TimeoutError(
                f"Timeout waiting for prompt.\n\nScreen display:\n{display}"
            ) from None
    else:
        # Fallback to raw expect() for non-emulator mode
        patterns = [r"Tips for getting started", r"You:", TIMEOUT]

        index = child.expect(patterns, timeout=timeout)

        if index == len(patterns) - 1:  # TIMEOUT
            output = (
                child.logfile_read.get_output() if hasattr(child.logfile_read, "get_output") else ""
            )
            raise TimeoutError(f"Timeout waiting for prompt. Output:\n{output}")

        return True


def wait_for_container_ready(child, timeout=60):
    """
    Wait for container setup messages to complete.
    Looks for "Starting session..." message (tool-agnostic).

    Automatically uses terminal emulator if available, otherwise falls back to raw expect().
    """
    if isinstance(child.logfile_read, TerminalEmulator):
        # tmux can clear "Starting session..." off the screen within the same
        # read that delivered it, so match the raw output too.
        try:
            wait_for_text_on_screen(child, "Starting session", timeout=timeout, include_raw=True)
            return True
        except TimeoutError:
            display = child.logfile_read.get_display_stripped()
            raise TimeoutError(f"Container setup timeout.\n\nScreen display:\n{display}") from None
    else:
        # Fallback to raw expect()
        try:
            child.expect(r"Starting session\.\.\.", timeout=timeout)
            return True
        except TIMEOUT:
            output = (
                child.logfile_read.get_output() if hasattr(child.logfile_read, "get_output") else ""
            )
            raise TimeoutError(f"Container setup timeout. Output:\n{output}") from None


def send_command(child, command, line_ending="\x0d", expect_response=True, timeout=60):
    """
    Send a command to Claude and optionally wait for response.

    Args:
        child: pexpect.spawn object
        command: Command string to send
        line_ending: Line ending to use. Options:
                     '\\x0d' - Ctrl+M (default, works with Claude Code)
                     '\\n'   - newline (Linux/Unix)
                     '\\r'   - carriage return
                     '\\r\\n' - both (Windows)
        expect_response: Whether to wait for a response
        timeout: Timeout for response

    Returns:
        Response text if expect_response=True, None otherwise
    """
    # Send command with line ending
    child.send(command + line_ending)

    if expect_response:
        # Wait for response (before next prompt)
        # This is tricky - we just wait a bit for output
        time.sleep(1)
        return child.before

    return None


def send_keys(child, keys):
    """
    Send keys to the terminal without Enter.

    For sending raw keystrokes. Use send_command() to send a command with Enter.

    Args:
        child: pexpect.spawn object
        keys: Keys to send (will be sent as-is)
    """
    child.send(keys)


def press_enter(child, line_ending="\x0d"):
    """
    Press Enter key in the terminal.

    Args:
        child: pexpect.spawn object
        line_ending: Line ending to use:
                     '\\x0d' - Ctrl+M (default, works with Claude Code)
                     '\\n'   - newline (Linux/Unix)
                     '\\r'   - carriage return
                     '\\r\\n' - both (Windows)
    """
    child.send(line_ending)


def exit_cli_to_bash(child):
    """Type `exit` into the tool so the coi shell drops to its bash pane.
    Returns at once: wait for bash with a command that prints a marker."""
    child.send("exit")
    time.sleep(0.3)
    child.send("\x0d")


def send_prompt(child, prompt, delay=0.2):
    """
    Send a prompt to Claude Code with proper timing.

    Claude Code requires the prompt text and Ctrl+M to be sent separately
    with a small delay between them for proper recognition.

    Args:
        child: pexpect.spawn object
        prompt: The prompt text to send
        delay: Delay in seconds between text and Ctrl+M (default: 0.2)

    Example:
        send_prompt(child, "What is 2+2?")
        # Equivalent to:
        # child.send("What is 2+2?")
        # time.sleep(0.2)
        # child.send("\\x0d")
    """
    child.send(prompt)
    time.sleep(delay)
    child.send("\x0d")
    time.sleep(delay)


def exit_claude(child, timeout=60, use_ctrl_c=False):
    """
    Exit CLI cleanly using /exit command or Ctrl+C.

    Args:
        child: pexpect.spawn object
        timeout: How long to wait for exit (default: 60 seconds)
        use_ctrl_c: Use Ctrl+C instead of /exit (useful for persistent containers)

    Returns:
        True if CLI exited cleanly, False if timeout/force kill occurred

    Note:
        After this function returns True, child.exitstatus will be set.
        Call child.close() is done internally to wait for process termination.
    """
    # Check if we're in verbose mode
    verbose = getattr(child.logfile_read, "verbose", False)

    if verbose:
        if use_ctrl_c:
            print("\n\n--- SENDING CTRL+C (INTERRUPT) ---")
        else:
            print("\n\n--- SENDING EXIT COMMAND ---")

    if use_ctrl_c:
        # Send Ctrl+C twice to interrupt
        child.sendcontrol("c")
        time.sleep(0.5)
        child.sendcontrol("c")
        time.sleep(0.5)
    else:
        child.send("/exit")
        time.sleep(1)
        child.send("\x0d")  # Ctrl+M

    try:
        child.expect(EOF, timeout=timeout)

        # Give monitor/output time to capture cleanup messages
        # The coi process prints cleanup messages before exiting,
        # but we need to give the monitor thread time to read and display them
        time.sleep(2)

        # Wait for process to fully exit and populate exitstatus
        # This is required - expect(EOF) only means we got EOF from the process,
        # but the process may not have fully terminated yet.
        child.close(force=False)  # Wait for clean exit

        if verbose:
            print("\n--- END LIVE OUTPUT ---")
            print(f"{'=' * 60}\n")
        return True
    except TIMEOUT:
        if verbose:
            print("\n--- EXIT TIMEOUT - FORCE KILLING ---")
            print(f"{'=' * 60}\n")
        # Force kill if graceful exit fails
        child.kill(9)
        child.close(force=True)  # Force close after kill
        return False


def wait_for_specific_container_deletion(container_name, timeout=30, poll_interval=0.5):
    """
    Wait for a specific container to be deleted.

    Args:
        container_name: Exact container name to wait for
        timeout: Maximum time to wait in seconds (default: 30)
        poll_interval: How often to check in seconds (default: 0.5)

    Returns:
        True if container deleted, False if timeout
    """
    start_time = time.time()
    transitions = []

    while time.time() - start_time < timeout:
        state = incus_status(container_name)
        if not state:
            return True
        if not transitions or transitions[-1][1] != state:
            transitions.append((time.time() - start_time, state))
        time.sleep(poll_interval)

    # Shows whether the delete was late (still Stopping/Stopped) or never
    # started (Running again).
    print(
        f"{container_name} not deleted after {timeout}s, incus states: "
        + ", ".join(f"{t:.1f}s {state}" for t, state in transitions),
        file=sys.stderr,
    )
    return False


def run_without_incus(coi_binary, args, tmp_path, workspace_dir):
    """Run `coi_binary args` with a PATH that has no incus binary and a
    throwaway HOME, so no user config is read. Incus queries must then exit
    3 (failed check), not the 1 that answers "no". Returns the
    CompletedProcess."""
    empty_bin = tmp_path / "bin"
    empty_bin.mkdir(exist_ok=True)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    return subprocess.run(
        [coi_binary, *args],
        capture_output=True,
        text=True,
        timeout=30,
        cwd=workspace_dir,
        env={"PATH": str(empty_bin), "HOME": str(home)},
    )


def exec_as_code_user(container_name, *argv, timeout=30, cwd=None):
    """Run a command in the container as the code user (UID/GID 1000, HOME
    /home/code), in cwd if given, and return the CompletedProcess."""
    return subprocess.run(
        [
            "incus",
            "exec",
            container_name,
            "--user",
            "1000",
            "--group",
            "1000",
            *(["--cwd", cwd] if cwd else []),
            "--env",
            "HOME=/home/code",
            "--",
            *argv,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def child_output(child):
    """Return everything a spawn_coi child printed: the raw terminal output
    (TerminalEmulator) or the captured log (LogCapture), else ""."""
    lf = child.logfile_read
    for attr in ("get_raw_output", "get_output"):
        if hasattr(lf, attr):
            return getattr(lf, attr)()
    return ""


def spawn_shell_ready(coi_binary, workspace_dir, env, *args):
    """Spawn `coi shell` in workspace_dir with env and extra args, and wait
    until the container is ready and the prompt has appeared. Returns the
    child."""
    child = spawn_coi(coi_binary, ["shell", *args], cwd=workspace_dir, env=env, timeout=120)
    wait_for_container_ready(child, timeout=60)
    wait_for_prompt(child, timeout=90)
    return child


def child_output_text(child):
    """child_output with ANSI stripped and unwrapped: the pty breaks long
    lines, so collapse whitespace before searching."""
    return " ".join(re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", child_output(child)).split())


def memory_tools(marker):
    """The claude and codex seed/memory map shared by the fresh-memory resume
    tests. Each seed file carries the marker so a test can tell its own
    memory from another session's; memory is the file the test plants and
    reads back to see whose conversation the container holds."""
    return {
        "claude": {
            "seed": {".claude/.credentials.json": f'{{"marker": "{marker}"}}'},
            "memory": "/home/code/.claude/history.jsonl",
        },
        "codex": {
            "seed": {".codex/auth.json": f'{{"tokens": {{"access_token": "{marker}"}}}}'},
            "memory": "/home/code/.codex/history.jsonl",
        },
    }


def wait_for_bash_ready(child, timeout=30):
    """Poll until the pane's bash runs a command: the echoed input holds
    "4100+23", only bash prints 4123 (the dummy echoes input back). Return
    whether bash answered before the deadline."""
    deadline = time.monotonic() + timeout
    with with_live_screen(child) as monitor:
        while time.monotonic() < deadline:
            child.send("echo $((4100+23))")
            time.sleep(0.3)
            child.send("\x0d")
            if wait_for_text_in_monitor(monitor, "4123", timeout=3):
                return True
    return False


def exit_tool_to_bash(child, timeout=30):
    """Send `exit` to the tool, then wait_for_bash_ready. Return whether bash
    answered before the deadline."""
    exit_cli_to_bash(child)
    return wait_for_bash_ready(child, timeout=timeout)


def leave_session(child, command, timeout=60, require_exit=False):
    """Run command (`sudo poweroff`, or `exit` to leave the container running)
    in the coi shell's bash pane, wait for coi to exit and close the child.
    With require_exit, fail when coi has not exited by the timeout. Return
    what the child printed (child_output)."""
    child.send(command)
    time.sleep(0.3)
    child.send("\x0d")
    try:
        child.expect(EOF, timeout=timeout)
        exited = True
    except TIMEOUT:
        exited = False
    output = child_output(child)
    try:
        child.close(force=False)
    except Exception:
        child.close(force=True)
    assert exited or not require_exit, f"coi shell did not exit after {command!r}"
    return output


def poweroff_session(child, timeout=60):
    """Run `sudo poweroff` in the coi shell's bash pane (which saves the
    session), wait for coi to exit and close the child. Return what the
    child printed (child_output)."""
    return leave_session(child, "sudo poweroff", timeout=timeout)


def exit_tool_and_poweroff(child, timeout=60):
    """Exit the tool to bash first (a poweroff typed into the focused tool is
    eaten as tool input), then poweroff_session. Return what the child
    printed (child_output)."""
    assert exit_tool_to_bash(child), "the tool should exit to bash"
    return poweroff_session(child, timeout=timeout)


def poweroff_and_wait(child, coi_binary, container_name, timeout=60):
    """poweroff_session, then wait for the container to go, and force-delete
    it if it stays. Return whether it went without the force-delete."""
    poweroff_session(child, timeout=timeout)
    deleted = wait_for_specific_container_deletion(container_name, timeout=timeout)
    if not deleted:
        subprocess.run(
            [coi_binary, "container", "delete", container_name, "--force"],
            capture_output=True,
            timeout=30,
        )
    return deleted


def kill_coi_and_stop_container(child, container_name, timeout=60):
    """SIGKILL the coi process of child and force-stop its container, so the
    container is left Stopped with its session data unsaved (as after a host
    reboot or a killed coi). Return whether it reached STOPPED in timeout.
    A coi that already exited is fine: the container is still stopped."""
    try:
        os.kill(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        child.expect(EOF, timeout=30)
    except TIMEOUT:
        pass
    child.close(force=True)
    subprocess.run(
        ["incus", "stop", container_name, "--force"],
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if incus_status(container_name) == "STOPPED":
            return True
        time.sleep(1)
    return False


def wait_for_container_deletion(prefix=None, timeout=30, poll_interval=0.5):
    """
    Wait for all containers matching prefix to be deleted.

    This is useful after exit_claude() to ensure the container cleanup
    completes before the monitor stops. The coi process exits quickly,
    but Incus container deletion happens asynchronously.

    Uses the same clear-screen technique as LiveScreenMonitor to provide
    a seamless visual experience.

    Args:
        prefix: Container name prefix to wait for (default: this run's prefix)
        timeout: Maximum time to wait in seconds (default: 30)
        poll_interval: How often to check in seconds (default: 0.5)

    Returns:
        True if all containers deleted, False if timeout

    Example:
        clean_exit = exit_claude(child)
        wait_for_container_deletion()  # Wait for cleanup
        assert_clean_exit(clean_exit, child)
    """
    import sys

    if prefix is None:
        prefix = container_prefix()
    start_time = time.time()
    last_display = None

    while time.time() - start_time < timeout:
        containers = get_container_list()
        matching = [c for c in containers if c.startswith(prefix)]

        if len(matching) == 0:
            # All containers deleted - clear screen and show completion
            print("\033[2J\033[H", end="", file=sys.stderr)  # Clear screen
            print("✓ Container cleanup complete\n", file=sys.stderr)
            sys.stderr.flush()
            time.sleep(0.5)  # Brief pause so user can see the message
            return True

        # Build status display (like monitor does)
        elapsed = int(time.time() - start_time)
        status = f"""
Container Cleanup Status
{"=" * 40}

⏳ Waiting for container deletion...

Containers remaining: {len(matching)}
Elapsed time: {elapsed}s / {timeout}s

{chr(10).join(f"  - {c}" for c in matching)}
"""

        # Only update display if it changed (like monitor does)
        if status != last_display:
            print("\033[2J\033[H", end="", file=sys.stderr)  # Clear screen
            print(status, file=sys.stderr)
            sys.stderr.flush()
            last_display = status

        time.sleep(poll_interval)

    # Timeout - some containers still exist
    containers = get_container_list()
    matching = [c for c in containers if c.startswith(prefix)]
    if matching:
        print("\033[2J\033[H", end="", file=sys.stderr)  # Clear screen
        print(
            f"⚠️ Timeout: {len(matching)} container(s) still exist:\n{chr(10).join(f'  - {c}' for c in matching)}\n",
            file=sys.stderr,
        )
        sys.stderr.flush()

    return False


def assert_clean_exit(clean_exit, child):
    """
    Assert that Claude exited cleanly with exit code 0.

    This is a common pattern for checking successful test completion.
    Verifies both clean exit (no timeout/force kill) and zero exit status.

    Args:
        clean_exit: Boolean returned from exit_claude()
        child: pexpect.spawn object (already exited)

    Raises:
        AssertionError: If exit was not clean or exit code is not 0

    Example:
        clean_exit = exit_claude(child)
        wait_for_container_deletion()  # Optional: wait for cleanup
        assert_clean_exit(clean_exit, child)
    """
    assert clean_exit, "Claude did not exit cleanly (timeout/force kill)"
    assert child.exitstatus == 0, f"Expected exit code 0, got {child.exitstatus}"


def get_container_list():
    """
    Get list of all running containers.
    Returns list of container names.
    """
    try:
        result = subprocess.run(
            ["incus", "list", "--format=csv", "-c", "n"],
            capture_output=True,
            text=True,
            check=True,
        )
        containers = [line.strip() for line in result.stdout.strip().split("\n") if line.strip()]
        return containers
    except subprocess.CalledProcessError as e:
        print(f"Warning: Failed to list containers: {e}")
        return []


def cleanup_all_test_containers(pattern=None):
    """
    Clean up all containers matching pattern.
    Default cleans this run's containers ONLY (its prefix; not user's active sessions).

    IMPORTANT: This should NEVER clean up containers with 'claude-' prefix
    to avoid interfering with user's active sessions.
    """
    if pattern is None:
        pattern = container_prefix()
    containers = get_container_list()
    test_containers = [c for c in containers if c.startswith(pattern)]

    if not test_containers:
        print("No test containers to clean up")
        return

    print(f"Cleaning up {len(test_containers)} test containers...")

    for container in test_containers:
        try:
            subprocess.run(
                ["incus", "delete", "-f", container],
                capture_output=True,
                timeout=10,
            )
            print(f"  Deleted: {container}")
        except Exception as e:
            print(f"  Warning: Failed to delete {container}: {e}")


def get_session_id_from_output(output):
    """
    Extract session ID from coi output.
    Looks for "Session ID: <uuid>" pattern.
    """
    import re

    match = re.search(r"Session ID: ([a-f0-9\-]{36})", output)
    if match:
        return match.group(1)
    return None


def wait_for_text(child, text, timeout=30):
    """
    Wait for specific text to appear in output.
    """
    try:
        child.expect(text, timeout=timeout)
        return True
    except TIMEOUT:
        raise TimeoutError(
            f"Timeout waiting for text: {text}\nOutput:\n{child_output(child)}"
        ) from None


def expect_pattern(child, pattern, timeout=30):
    """
    Wait for regex pattern to match in output.
    Returns the matched text.
    """
    try:
        child.expect(pattern, timeout=timeout)
        return child.match.group(0)
    except TIMEOUT:
        raise TimeoutError(
            f"Timeout waiting for pattern: {pattern}\nOutput:\n{child_output(child)}"
        ) from None


def expect_and_show(child, pattern, timeout=30, description=None):
    """
    Wrapper around expect() that shows what was matched and the context.
    Useful for debugging pattern matching issues.

    Args:
        child: pexpect.spawn object
        pattern: Pattern to match (string or regex)
        timeout: Timeout in seconds
        description: Optional description of what we're looking for

    Returns:
        The index of the matched pattern (same as child.expect())
    """
    verbose = getattr(child.logfile_read, "verbose", False)

    if verbose and description:
        print(f"\n{'=' * 60}")
        print(f">>> WAITING FOR: {description}")
        print(f">>> PATTERN: {pattern}")
        print(f"{'=' * 60}\n")

    index = child.expect(pattern, timeout=timeout)

    if verbose:
        print(f"\n{'=' * 60}")
        print(">>> PATTERN MATCHED!")
        print(f"{'=' * 60}")

        # Show what was before the match (last 300 chars)
        before_text = child.before if child.before else ""
        print("\n>>> BEFORE MATCH (last 300 chars):")
        print("--- START BEFORE ---")
        print(repr(before_text[-300:]))  # Use repr to show escape sequences
        print("--- END BEFORE ---\n")

        # Show what was matched
        after_text = child.after if child.after else ""
        print(">>> MATCHED TEXT:")
        print("--- START MATCHED ---")
        print(repr(after_text))  # Use repr to show escape sequences
        print("--- END MATCHED ---\n")

        # If it's a regex match, show the actual matched group
        if child.match:
            print(f">>> MATCH OBJECT: {child.match.group(0)}")

        print(f"{'=' * 60}\n")

    return index


def wait_for_text_on_screen(child, text, timeout=30, poll_interval=0.1, include_raw=False):
    """
    Wait for text to appear on the rendered terminal screen (not raw output,
    unless include_raw is set).

    This function works with TerminalEmulator to check the actual displayed text,
    properly handling ANSI codes, cursor movements, etc.

    Args:
        child: pexpect.spawn object with TerminalEmulator as logfile_read
        text: Text to search for in the rendered display
        timeout: Timeout in seconds
        poll_interval: How often to check the screen (seconds)
        include_raw: Also match the raw output read since the call, for text
                     that is cleared off the screen in the read that delivered it

    Returns:
        True when text is found

    Raises:
        TimeoutError: If text not found within timeout
        TypeError: If logfile_read is not a TerminalEmulator
    """
    if not isinstance(child.logfile_read, TerminalEmulator):
        raise TypeError(
            "wait_for_text_on_screen requires TerminalEmulator. Use wait_for_text for raw output."
        )

    verbose = child.logfile_read.verbose
    raw_start = len(child.logfile_read.raw_output)
    start_time = time.time()

    if verbose:
        print(f"\n{'=' * 60}")
        print(f">>> WAITING FOR TEXT ON SCREEN: {text}")
        print(f"{'=' * 60}\n")
        import sys

        sys.stdout.flush()

    while time.time() - start_time < timeout:
        # CRITICAL: Read from child process to trigger data flow
        # This makes pexpect read from the subprocess and feed it to our TerminalEmulator
        try:
            child.read_nonblocking(size=4096, timeout=poll_interval)
            # Data is automatically fed to logfile_read by pexpect
        except TIMEOUT:
            # No data available right now, that's okay
            pass
        except EOF:
            # Process ended
            break

        # Get the rendered screen display
        display = child.logfile_read.get_display_stripped()

        if text in display or (
            include_raw and text in "".join(child.logfile_read.raw_output[raw_start:])
        ):
            if verbose:
                print(f"\n{'=' * 60}")
                print(">>> TEXT FOUND ON SCREEN!")
                print(f"{'=' * 60}")
                print("\n>>> CURRENT SCREEN DISPLAY:")
                print("--- START DISPLAY ---")
                print(display)
                print("--- END DISPLAY ---\n")
                import sys

                sys.stdout.flush()
            return True

    # Timeout - show what we did see
    display = child.logfile_read.get_display_stripped()
    error_msg = f"Timeout waiting for text on screen: {text}\n\nCurrent display:\n{display}"

    if verbose:
        print(f"\n{'=' * 60}")
        print(">>> TIMEOUT - TEXT NOT FOUND")
        print(f"{'=' * 60}")
        print("\n>>> FINAL SCREEN DISPLAY:")
        print("--- START DISPLAY ---")
        print(display)
        print("--- END DISPLAY ---\n")

    raise TimeoutError(error_msg)


def wait_for_any_text_on_screen(child, texts, timeout=30, poll_interval=0.1):
    """
    Wait for any of the given texts to appear on the rendered terminal screen.

    Args:
        child: pexpect.spawn object with TerminalEmulator as logfile_read
        texts: List of text strings to search for
        timeout: Timeout in seconds
        poll_interval: How often to check the screen (seconds)

    Returns:
        The text that was found

    Raises:
        TimeoutError: If none of the texts found within timeout
        TypeError: If logfile_read is not a TerminalEmulator
    """
    if not isinstance(child.logfile_read, TerminalEmulator):
        raise TypeError("wait_for_any_text_on_screen requires TerminalEmulator.")

    start_time = time.time()

    while time.time() - start_time < timeout:
        try:
            child.read_nonblocking(size=4096, timeout=poll_interval)
        except TIMEOUT:
            pass
        except EOF:
            break

        display = child.logfile_read.get_display_stripped()

        for text in texts:
            if text in display:
                return text

    display = child.logfile_read.get_display_stripped()
    raise TimeoutError(
        f"Timeout waiting for any of {texts} on screen.\n\nCurrent display:\n{display}"
    )


def wait_for_pattern_on_screen(child, pattern, timeout=30, poll_interval=0.1):
    """
    Wait for a regex pattern to match on the rendered terminal screen.

    Args:
        child: pexpect.spawn object with TerminalEmulator as logfile_read
        pattern: Regex pattern (compiled or string)
        timeout: Timeout in seconds
        poll_interval: How often to check the screen (seconds)

    Returns:
        Match object when pattern is found

    Raises:
        TimeoutError: If pattern not found within timeout
        TypeError: If logfile_read is not a TerminalEmulator
    """
    if not isinstance(child.logfile_read, TerminalEmulator):
        raise TypeError("wait_for_pattern_on_screen requires TerminalEmulator.")

    verbose = child.logfile_read.verbose
    start_time = time.time()

    # Compile pattern if it's a string
    if isinstance(pattern, str):
        pattern = re.compile(pattern)

    if verbose:
        print(f"\n{'=' * 60}")
        print(f">>> WAITING FOR PATTERN ON SCREEN: {pattern.pattern}")
        print(f"{'=' * 60}\n")
        import sys

        sys.stdout.flush()

    while time.time() - start_time < timeout:
        # CRITICAL: Read from child process to trigger data flow
        try:
            child.read_nonblocking(size=4096, timeout=poll_interval)
            # Data is automatically fed to logfile_read by pexpect
        except TIMEOUT:
            # No data available right now, that's okay
            pass
        except EOF:
            # Process ended
            break

        display = child.logfile_read.get_display_stripped()
        match = pattern.search(display)

        if match:
            if verbose:
                print(f"\n{'=' * 60}")
                print(">>> PATTERN MATCHED ON SCREEN!")
                print(f"{'=' * 60}")
                print(f">>> Matched text: {match.group(0)}")
                print("\n>>> CURRENT SCREEN DISPLAY:")
                print("--- START DISPLAY ---")
                print(display)
                print("--- END DISPLAY ---\n")
                import sys

                sys.stdout.flush()
            return match

    # Timeout
    display = child.logfile_read.get_display_stripped()
    error_msg = (
        f"Timeout waiting for pattern on screen: {pattern.pattern}\n\nCurrent display:\n{display}"
    )

    if verbose:
        print(f"\n{'=' * 60}")
        print(">>> TIMEOUT - PATTERN NOT FOUND")
        print(f"{'=' * 60}")
        print("\n>>> FINAL SCREEN DISPLAY:")
        print("--- START DISPLAY ---")
        print(display)
        print("--- END DISPLAY ---\n")

    raise TimeoutError(error_msg)


def refresh_screen(child, timeout=0.5, clear_buffer=False):
    """
    Force reading from child process to update the terminal emulator screen.

    This is necessary because pexpect only reads (and thus updates the terminal
    emulator) when we explicitly call read methods. After sending data, call
    this to update the screen display.

    Args:
        child: pexpect.spawn object
        timeout: How long to keep reading (in seconds)
        clear_buffer: If True, clear the pyte screen buffer before reading new data
    """
    # Clear the pyte screen buffer if requested
    if clear_buffer and isinstance(child.logfile_read, TerminalEmulator):
        child.logfile_read.screen.reset()

    # Read whatever is available with a short timeout
    # Timeout or EOF is fine - just means nothing more to read
    with contextlib.suppress(BaseException):
        child.read_nonblocking(size=65536, timeout=timeout)


class LiveScreenMonitor:
    """
    Background monitor that continuously reads from child and shows live screen updates.

    Can be used as a context manager:
        with LiveScreenMonitor(child):
            # Your test code here
            # Screen updates automatically in background

    Or manually:
        monitor = LiveScreenMonitor(child)
        monitor.start()
        # ... test code ...
        monitor.stop()
    """

    def __init__(self, child, update_interval=0.5, show_startup=True):
        self.child = child
        self.update_interval = update_interval
        self.show_startup = show_startup
        self.running = False
        self.thread = None
        self.last_display = ""

    def __enter__(self):
        """Context manager entry - start monitoring."""
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - stop monitoring."""
        # Don't print "Monitor stopped" message - it's confusing when
        # we're still waiting for container cleanup
        self.stop(show_message=False)
        return False  # Don't suppress exceptions

    def start(self):
        """Start the background monitor thread."""
        self.running = True
        self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.thread.start()
        if self.show_startup:
            print("\n🔴 Live monitor started\n", file=sys.stderr)

    def stop(self, show_message=True):
        """Stop the background monitor thread."""
        self.running = False
        if self.thread:
            self.thread.join(timeout=2)
        if self.show_startup and show_message:
            print("\n⚫ Monitor stopped\n", file=sys.stderr)

    def get_current_screen(self):
        """Get the current screen content as a string."""
        return self.last_display

    def _monitor_loop(self):
        """Background loop that continuously reads and displays screen."""
        while self.running:
            try:
                # Read from child process
                # Timeout is fine - suppress all exceptions
                with contextlib.suppress(BaseException):
                    self.child.read_nonblocking(size=65536, timeout=0.1)

                # Get current screen
                if isinstance(self.child.logfile_read, TerminalEmulator):
                    current_display = self.child.logfile_read.get_display_stripped()

                    # Only update last_display if screen changed
                    # (screen printing is handled by TerminalEmulator._maybe_print_screen)
                    if current_display != self.last_display:
                        self.last_display = current_display

                time.sleep(self.update_interval)

            except Exception as e:
                print(f"\n⚠️ Monitor error: {e}\n", file=sys.stderr)
                break


def with_live_screen(child, update_interval=0.5):
    """
    Helper function to create a LiveScreenMonitor context manager.

    Usage in tests:
        child = spawn_coi(...)

        with with_live_screen(child):
            # Send commands and interact
            child.send('some command')
            time.sleep(2)
            # Screen updates automatically in background

    Args:
        child: pexpect.spawn object
        update_interval: How often to check for screen updates (seconds)

    Returns:
        LiveScreenMonitor context manager
    """
    return LiveScreenMonitor(child, update_interval=update_interval)


def wait_for_text_in_monitor(monitor, text, timeout=30, poll_interval=0.5):
    """
    Poll the monitor's display until text appears or timeout occurs.

    This is useful when you have a LiveScreenMonitor running and want to wait
    for specific text to appear with early exit (doesn't wait full timeout if found).

    Args:
        monitor: LiveScreenMonitor instance
        text: Text string to search for in monitor.last_display
        timeout: Maximum time to wait in seconds (default: 30)
        poll_interval: How often to check in seconds (default: 0.5)

    Returns:
        True if text found, False if timeout

    Example:
        with with_live_screen(child) as monitor:
            child.send('What is 2+2?\\x0d')
            if wait_for_text_in_monitor(monitor, '4', timeout=20):
                print("Found answer!")
    """
    start_time = time.time()

    while time.time() - start_time < timeout:
        if text in monitor.last_display:
            return True
        time.sleep(poll_interval)

    return False


def wait_for_pattern_in_monitor(monitor, pattern, timeout=30, poll_interval=0.5):
    """
    Poll the monitor's display until regex pattern matches or timeout occurs.

    Similar to wait_for_text_in_monitor but uses regex pattern matching.

    Args:
        monitor: LiveScreenMonitor instance
        pattern: Regex pattern (string or compiled) to search for
        timeout: Maximum time to wait in seconds (default: 30)
        poll_interval: How often to check in seconds (default: 0.5)

    Returns:
        Match object if found, None if timeout

    Example:
        with with_live_screen(child) as monitor:
            child.send('What is the answer?\\x0d')
            match = wait_for_pattern_in_monitor(monitor, r'\\d+', timeout=20)
            if match:
                print(f"Found number: {match.group(0)}")
    """
    if isinstance(pattern, str):
        pattern = re.compile(pattern)

    start_time = time.time()

    while time.time() - start_time < timeout:
        match = pattern.search(monitor.last_display)
        if match:
            return match
        time.sleep(poll_interval)

    return None


def run_incus(*args, timeout=120):
    """Run the raw `incus` CLI with args and return the CompletedProcess
    (text-captured); the caller checks returncode and output itself."""
    return subprocess.run(["incus", *args], capture_output=True, text=True, timeout=timeout)


def incus_status(container_name):
    """Return the container's status from `incus list` in upper case
    (RUNNING, STOPPED, FROZEN), or "" when it does not exist."""
    r = subprocess.run(
        ["incus", "list", f"^{re.escape(container_name)}$", "--format=csv", "-c", "s"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    return r.stdout.strip().upper()


def wait_for_incus_status(container_name, want, timeout=60, poll_interval=0.5):
    """Poll incus_status until the container has status want (e.g. STOPPED);
    return the last status seen."""
    deadline = time.monotonic() + timeout
    status = incus_status(container_name)
    while status != want and time.monotonic() < deadline:
        time.sleep(poll_interval)
        status = incus_status(container_name)
    return status


def container_config_get(container_name, key):
    """Return `incus config get <container> <key>`, or None."""
    r = subprocess.run(
        ["incus", "config", "get", container_name, key],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if r.returncode != 0:
        return None
    return r.stdout.strip()


def wait_for_secrets_rehidden(container_name, timeout=60):
    """Poll until coi has hidden a replaced secret_paths file again and the
    container runs; fail after timeout."""
    deadline = time.monotonic() + timeout
    while not container_config_get(container_name, "user.coi.secrets_rehidden_at"):
        assert time.monotonic() < deadline, (
            f"the replaced file in {container_name} was not hidden again within {timeout}s"
        )
        time.sleep(0.2)
    status = wait_for_incus_status(container_name, "RUNNING", timeout=30, poll_interval=0.2)
    assert status == "RUNNING", f"{container_name} is {status} after its file was hidden again"


def assert_env_masked(coi_binary, container_name):
    """Assert that /workspace/.env reads empty in the container and refuses a
    write."""
    rc, out = exec_in(coi_binary, container_name, 'echo "env=[$(cat /workspace/.env)]"')
    assert rc == 0 and "env=[]" in out, f"/workspace/.env is readable in the container: {out}"
    rc, out = exec_in(coi_binary, container_name, "echo changed > /workspace/.env")
    assert rc != 0, f"/workspace/.env is writable in the container: {out}"
    assert_read_only_error(out, "/workspace/.env")


NIC_SECURITY_KEYS = ("security.ipv4_filtering", "security.mac_filtering", "security.port_isolation")


def container_device_get(container_name, device, key):
    """Return `incus config device get <container> <device> <key>`, or None."""
    r = subprocess.run(
        ["incus", "config", "device", "get", container_name, device, key],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if r.returncode != 0:
        return None
    return r.stdout.strip()


def container_devices(container_name):
    """Return the container's own devices from `incus query`, keyed by name."""
    r = subprocess.run(
        ["incus", "query", f"/1.0/instances/{container_name}"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r.returncode == 0, f"incus query {container_name} failed: {r.stderr}"
    return json.loads(r.stdout).get("devices") or {}


def devices_on_path(devices, path):
    """Return the sorted names of the devices mounted at container path."""
    return sorted(n for n, d in devices.items() if d.get("path") == path)


def rename_container_device(container_name, old, new):
    """Move device old of a stopped container to name new, same config."""
    device = container_devices(container_name)[old]
    for argv in (
        ["incus", "config", "device", "remove", container_name, old],
        ["incus", "config", "device", "add", container_name, new, device["type"]]
        + [f"{k}={v}" for k, v in device.items() if k != "type"],
    ):
        r = subprocess.run(argv, capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, f"{argv} failed: {r.stderr}"


def hashed_protect_device_name(path):
    """Return the hashed Incus device name coi gives protected path."""
    return "protect-" + hashlib.sha256(path.encode()).hexdigest()[:16]


# sh -c script: for each workspace-relative dir given as an argument, create
# <dir>/probe and print "<dir> => WROTE" or "<dir> => <touch error>".
TOUCH_PROBE_SCRIPT = (
    'for p in "$@"; do '
    'if err=$(touch "/workspace/$p/probe" 2>&1); then echo "$p => WROTE"; '
    'else echo "$p => $err"; fi; done'
)


def touch_probe_results(output):
    """Parse TOUCH_PROBE_SCRIPT output into {dir: "WROTE" or the error}."""
    return dict(line.split(" => ", 1) for line in output.splitlines() if " => " in line)


def container_ipv4(container_name):
    """Return the container's eth0 IPv4 address from `incus list`, or None."""
    r = subprocess.run(
        ["incus", "list", container_name, "--format=json"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if r.returncode != 0 or not r.stdout.strip():
        return None
    for c in json.loads(r.stdout):
        # `incus list <name>` also lists containers whose name starts with <name>.
        if c.get("name") != container_name:
            continue
        # A stopped container has "network": null.
        network = (c.get("state") or {}).get("network") or {}
        for a in (network.get("eth0") or {}).get("addresses") or []:
            if a.get("family") == "inet":
                return a["address"]
    return None


def has_immutable_capability(coi_binary):
    """Check if the coi binary has CAP_LINUX_IMMUTABLE via getcap."""
    try:
        result = subprocess.run(
            ["getcap", coi_binary],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return "cap_linux_immutable" in result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def exec_in(coi_binary, container_name, cmd, user=None, timeout=60):
    """Run cmd with bash -c in the container; return (returncode, combined output).

    coi container exec does not keep the command's stdout and stderr apart
    when not attached to a terminal, so callers match on both together.
    """
    argv = [coi_binary, "container", "exec", container_name]
    if user is not None:
        argv += ["--user", str(user), "--group", str(user), "--env", "HOME=/home/code"]
    argv += ["--", "bash", "-c", cmd]
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return result.returncode, result.stdout + result.stderr


def exec_status(coi_binary, container_name, cmd, timeout=60):
    """Return (the command's own exit status, combined output) for `bash -c cmd`
    in the container; None status when the command did not run at all.

    coi container exec passes the command's exit code through, but a failed
    exec exits 1 (or 255 from Incus 7.8 clients) — codes a command can return
    itself, so the bare exit code cannot tell "the command said no" from "the
    command never ran". The command echoes its own status and the caller reads
    that. The echoed marker, not coi's exit code, is what proves the command
    ran."""
    _, out = exec_in(coi_binary, container_name, f"{cmd}; echo cmd_rc=$?", timeout=timeout)
    match = re.search(r"cmd_rc=(\d+)", out)
    return (int(match.group(1)) if match else None), out


def getent_lookup(coi_binary, container_name, db, host, timeout=60):
    """Return (getent's exit status, combined output) for `getent <db> <host>`
    in the container: 0 when it resolves, 2 when it does not, None when the
    command did not run at all."""
    return exec_status(coi_binary, container_name, f"getent {db} {host}", timeout=timeout)


def getent_hosts(coi_binary, container_name, host, timeout=60):
    """Return (getent's exit status, combined output) for `getent hosts host`."""
    return getent_lookup(coi_binary, container_name, "hosts", host, timeout=timeout)


def dns_wait_script(host="archive.ubuntu.com", tries=30):
    """Return bash that polls `getent hosts <host>` up to `tries` times, one
    second apart, breaking as soon as it resolves.

    Not ping: Azure runners drop ICMP, so each ping waits 10 s for a reply and
    the loop outlasts the step it guards."""
    return f"""for i in {{1..{tries}}}; do
    if timeout 5 getent hosts {host} >/dev/null; then
        break
    fi
    sleep 1
done"""


def import_nested_docker_image(coi_binary, container_name):
    """Wait for Docker in the container and import the image `coi-usr` offline
    (symlinks to /usr, no registry pull); run it with `-v /usr:/usr:ro`.
    Returns (returncode, combined output)."""
    return exec_in(
        coi_binary,
        container_name,
        """
set -e
timeout 90 sh -c 'until docker info >/dev/null 2>&1; do sleep 1; done'
mkdir -p ~/rootfs && cd ~/rootfs
ln -sfn usr/bin bin && ln -sfn usr/lib lib && ln -sfn usr/lib64 lib64
tar -c bin lib lib64 | docker import - coi-usr >/dev/null
""",
        timeout=180,
    )


def container_cat(coi_binary, container_name, path, user=None):
    """Return (ok, content) of a file in the container; ok is False when cat fails."""
    rc, out = exec_in(coi_binary, container_name, f"cat {path}", user=user)
    return rc == 0, out


def container_path_exists(coi_binary, container_name, path, user=None):
    """Return whether path exists in the container."""
    rc, _ = exec_in(coi_binary, container_name, f"test -e {path}", user=user)
    return rc == 0


def wait_for_firewall_rules(container_name, timeout=30, poll_interval=0.5, match=None):
    """
    Poll nftables until the default-deny rule is active for a container.

    Queries ``sudo nft -a list chain ip coi forward`` and looks for a rule
    whose source matches the container's IP (and, with match, contains it).
    Returns ``True`` once the rule appears, or ``False`` on timeout. A chain
    that does not exist yet reads as no rules and keeps the wait polling;
    any other failed nft listing raises (see container_forward_rules).

    Args:
        container_name: Incus container name (used to look up the IP).
        timeout: Maximum seconds to wait (default 30).
        poll_interval: Seconds between polls (default 0.5).
        match: Text the rule must contain (default: any rule of the IP).
    """
    container_ip = container_ipv4(container_name)
    if not container_ip:
        return False

    start = time.time()
    while time.time() - start < timeout:
        if any(
            match is None or match in text
            for _, text in container_forward_rules(container_ip, missing_chain_ok=True)
        ):
            return True
        time.sleep(poll_interval)

    return False


def nft_chain_absent(stderr):
    """True when nft failed because the table or chain does not exist yet:
    the state a wait sees before coi (or the monitor) creates it."""
    return "No such file or directory" in stderr


def container_forward_rules(container_ip, missing_chain_ok=False):
    """Return (handle, text) for each ip coi forward rule whose source is
    container_ip, in chain order; text is the rule without its handle.

    A failed nft listing raises: an empty list means the container has no
    rules, never that the listing could not be read. missing_chain_ok=True
    is for waits that can start before the chain is created: a missing
    chain then reads as no rules; every other nft error still raises."""
    result = subprocess.run(
        ["sudo", "-n", "nft", "-a", "list", "chain", "ip", "coi", "forward"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if result.returncode != 0:
        if missing_chain_ok and nft_chain_absent(result.stderr):
            return []
        raise AssertionError(f"nft list chain ip coi forward failed: {result.stderr}")
    src_re = re.compile(r"\bip saddr " + re.escape(container_ip) + r"(?![\d.])")
    rules = []
    for line in result.stdout.splitlines():
        m = re.match(r"\s*(.*?)\s+# handle (\d+)$", line)
        if m and src_re.search(m.group(1)):
            rules.append((int(m.group(2)), m.group(1)))
    return rules


def container_forward_rule_count(container_ip, missing_chain_ok=False):
    """Number of forward rules of container_ip (see container_forward_rules).
    A failed nft listing raises there, so a "rules are gone" check cannot
    pass without having looked; an empty IP raises for the same reason.
    Pass missing_chain_ok=True only in waits for the rules to appear."""
    assert container_ip, "no container IP: capture it while the container runs"
    return len(container_forward_rules(container_ip, missing_chain_ok=missing_chain_ok))


def _get_container_ip(coi_binary, container_name):
    """The container's IPv4 read inside the container: `hostname -I` through
    `coi container exec --capture`; the first 10.x address, else the first
    one; None when the exec fails or no address is assigned yet."""
    r = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--capture", "--", "hostname", "-I"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if r.returncode != 0:
        return None
    try:
        stdout = json.loads(r.stdout).get("stdout", "").strip()
    except json.JSONDecodeError:
        stdout = r.stdout.strip()
    for ip in stdout.split():
        if ip.startswith("10."):
            return ip
    parts = stdout.split()
    return parts[0] if parts else None


def wait_for_rules_for_ip(coi_binary, container_name, timeout=20):
    """Poll until the container has a DHCP IP and >=1 ip coi forward rule
    references it; return (ip, count). ip is "" when none was assigned in
    time, so callers guard on it. The chain may not exist yet when the wait
    starts, so a missing chain keeps the poll going; any other failed nft
    listing raises (see container_forward_rule_count)."""
    deadline = time.time() + timeout
    ip, count = "", 0
    while time.time() < deadline:
        if not ip:
            ip = _get_container_ip(coi_binary, container_name) or ""
        if ip:
            count = container_forward_rule_count(ip, missing_chain_ok=True)
            if count > 0:
                return ip, count
        time.sleep(0.5)
    return ip, count


NET_APPLIED_MARKER = "Network isolation applied"


def wait_for_marker(stderr_path, proc, timeout=150):
    """Poll a `coi run`'s stderr file until the network-applied marker appears.

    The marker prints after SetupForContainer returns, so it pins checks to
    after network setup has applied its rules. Returns True once the marker is
    seen; False when the process exits without it or the timeout passes."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            text = Path(stderr_path).read_text(errors="replace")
        except FileNotFoundError:
            text = ""
        if NET_APPLIED_MARKER in text:
            return True
        if proc.poll() is not None:
            return NET_APPLIED_MARKER in text
        time.sleep(1)
    return False


def forward_accept_rules(container_ip, dest_ip):
    """Return the ip coi forward-rule texts of container_ip that accept traffic
    to dest_ip: the targeted forward accept of a private (LAN) host entry
    ([[network.hosts]] or `coi hosts add`). Allowlist set elements and the
    host-address input accept are not forward rules and do not match. The
    destination is matched as a whole address, so 10.0.0.5 does not match a
    rule for 10.0.0.50 or for a wider prefix."""
    dst_re = re.compile(r"ip daddr " + re.escape(dest_ip) + r"(?![\d./])")
    return [
        text
        for _, text in container_forward_rules(container_ip)
        if "accept" in text and dst_re.search(text)
    ]


def count_forward_rules(container_ip, match):
    """Replace each forward rule of container_ip containing match with the same
    rule plus a counter before its verdict; return how many were replaced.
    Read the counts with forward_rule_packets."""
    replaced = 0
    for handle, text in container_forward_rules(container_ip):
        if match not in text or " counter " in text:
            continue
        counted, n = re.subn(r"\s(accept|reject)\b", r" counter \1", text, count=1)
        if not n:
            continue
        result = subprocess.run(
            ["sudo", "-n", "nft", "-f", "-"],
            input=f"replace rule ip coi forward handle {handle} {counted}\n",
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert result.returncode == 0, f"nft replace rule failed: {result.stderr}"
        replaced += 1
    return replaced


def forward_rule_packets(container_ip, match):
    """Sum the counter packets of the forward rules of container_ip containing
    match (see count_forward_rules)."""
    total = 0
    for _, text in container_forward_rules(container_ip):
        if match in text:
            m = re.search(r"\bcounter packets (\d+)", text)
            total += int(m.group(1)) if m else 0
    return total


def get_screen_display(child, refresh=False, clear_buffer=False):
    """
    Get the current rendered screen display.

    Args:
        child: pexpect.spawn object with TerminalEmulator as logfile_read
        refresh: If True, force read from child first to update screen
        clear_buffer: If True, clear the pyte screen buffer before refreshing

    Returns:
        String of the rendered terminal display

    Raises:
        TypeError: If logfile_read is not a TerminalEmulator
    """
    if refresh:
        refresh_screen(child, clear_buffer=clear_buffer)

    if isinstance(child.logfile_read, TerminalEmulator):
        return child.logfile_read.get_display_stripped()
    elif hasattr(child.logfile_read, "get_output"):
        # Fallback to raw output
        return child.logfile_read.get_output()
    else:
        return ""


def container_prefix():
    """Return this run's container name prefix (set by tests/conftest.py).

    A missing COI_CONTAINER_PREFIX raises KeyError: no default prefix exists.
    """
    return os.environ["COI_CONTAINER_PREFIX"]


def calculate_container_name(workspace_dir, slot, session_name=None):
    """
    Calculate the expected container name for a given session identity and slot.

    This replicates the identity-keyed naming logic from
    internal/session/naming.go (Identity/IdentityHash/ContainerName): the hash
    input is the workspace's absolute path, or "session-name:<name>" when a
    [container] session_name is configured.

    Args:
        workspace_dir: Path to workspace directory
        slot: Slot number
        session_name: Optional [container] session_name keying the identity

    Returns:
        Expected container name under this run's prefix (e.g., "coi-t1a2b3c-85918044-1")
    """
    import hashlib

    prefix = container_prefix()

    # For the path case, use os.path.abspath (not Path.resolve) to match Go's
    # filepath.Abs behavior (abspath doesn't follow symlinks, resolve does).
    identity = f"session-name:{session_name}" if session_name else os.path.abspath(workspace_dir)
    hash_bytes = hashlib.sha256(identity.encode()).digest()

    # Take first 8 hex characters
    identity_id = hash_bytes.hex()[:8]

    # Format: {prefix}{hash}-{slot}
    return f"{prefix}{identity_id}-{slot}"


def tmux_as_code_user(coi_binary, container_name, *args):
    """Run `tmux <args>` in the container as the code user (owner of the
    session's tmux server), assert it succeeded, and return stdout + stderr."""
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--user", "1000", "--", "tmux", *args],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"tmux {args[0]} should succeed. stderr: {result.stderr}"
    return result.stdout + result.stderr


def tmux_pane_in_mode(coi_binary, container_name, target):
    """Return `#{pane_in_mode}` of the target pane ("1" in copy mode, else "0")."""
    return tmux_as_code_user(
        coi_binary, container_name, "display", "-p", "-t", target, "#{pane_in_mode}"
    ).strip()


# Where coi saves claude sessions (the dummy tool runs as claude).
CLAUDE_SESSIONS_DIR = Path.home() / ".coi" / "sessions-claude"


def create_session_metadata(container_name, workspace_dir, persistent=False):
    """Create a session metadata file for a container."""
    CLAUDE_SESSIONS_DIR.mkdir(parents=True, exist_ok=True)

    session_id = str(uuid.uuid4())
    session_dir = CLAUDE_SESSIONS_DIR / session_id
    session_dir.mkdir(parents=True, exist_ok=True)

    metadata = {
        "session_id": session_id,
        "container_name": container_name,
        "persistent": persistent,
        "workspace": str(workspace_dir),
        "saved_at": datetime.now().isoformat() + "Z",
    }

    metadata_path = session_dir / "metadata.json"
    with open(metadata_path, "w") as f:
        json.dump(metadata, f, indent=2)

    return metadata_path


def _find_saved_session(sessions_dir, container_name):
    """Return (session id, metadata) of the first saved session in sessions_dir
    whose metadata names container_name, or (None, None)."""
    for metadata_path in Path(sessions_dir).glob("*/metadata.json"):
        metadata = json.loads(metadata_path.read_text())
        if metadata.get("container_name") == container_name:
            return metadata_path.parent.name, metadata
    return None, None


def session_for_container(sessions_dir, container_name):
    """Return the id of the saved session in sessions_dir whose metadata names
    container_name, or None."""
    session_id, _ = _find_saved_session(sessions_dir, container_name)
    return session_id


def metadata_for_container(sessions_dir, container_name):
    """Return the metadata of the saved session in sessions_dir whose metadata
    names container_name, or None."""
    _, metadata = _find_saved_session(sessions_dir, container_name)
    return metadata


def saved_sessions(sessions_dir, workspace_dir, match_realpath=False):
    """Map of saved session id to metadata for the sessions in sessions_dir
    whose metadata names workspace_dir. With match_realpath, also match
    sessions whose metadata names the realpath of workspace_dir."""
    wanted = {workspace_dir}
    if match_realpath:
        wanted.add(os.path.realpath(workspace_dir))
    sessions = {}
    for metadata_path in Path(sessions_dir).glob("*/metadata.json"):
        metadata = json.loads(metadata_path.read_text())
        if metadata.get("workspace") in wanted:
            sessions[metadata_path.parent.name] = metadata
    return sessions


def session_log_path(container_name, stream="stdout"):
    """Host path of coi's session log for container_name:
    ~/.coi/logs/<container>.<stream>.log (stream: "stdout" or "stderr")."""
    return Path.home() / ".coi" / "logs" / f"{container_name}.{stream}.log"


def tool_data_dir(workspace_dir, tool, name):
    """Host dir backing one of a tool's data dirs for a workspace (#929):
    ~/.coi/tool-data/<tool>/<workspace-hash>/<name>, mirroring
    session.ToolDataBaseDir (keyed by the workspace path, like
    calculate_container_name without a session name)."""
    import hashlib

    digest = hashlib.sha256(os.path.abspath(workspace_dir).encode()).hexdigest()[:8]
    return Path.home() / ".coi" / "tool-data" / tool / digest / name


def extract_container_name(result):
    """Extract the container name a `coi shell --background` launch reported.

    Complements calculate_container_name (which derives the EXPECTED name from
    workspace+slot); this reads the ACTUAL name from the launch output. Handles
    both the `--debug` line ("Container name: <n>") and the plain "Container: <n>"
    line, searching stderr then stdout. Returns the name, or None if not found.

    result: a subprocess.CompletedProcess from `coi shell --background` (text mode).
    """
    for stream in (result.stderr or "", result.stdout or ""):
        for line in stream.splitlines():
            if "Container name:" in line:
                return line.split("Container name:")[-1].strip()
            if "Container: " in line:
                return line.split("Container: ")[-1].strip()
    return None


def start_background_shell(
    coi_binary,
    workspace_dir,
    env=None,
    *,
    profile=None,
    slot=None,
    debug=True,
    timeout=120,
    extra_args=(),
    cwd=None,
):
    """Start `coi shell --background` for the workspace and assert it started.

    Returns (container_name, result). With slot, passes `--slot` and derives the
    name with calculate_container_name; otherwise reads it from the launch output
    (extract_container_name). With profile, passes `--profile` and runs from the
    workspace, as project profiles are discovered under <cwd>/.coi/profiles.
    cwd, when given, is the directory coi runs from instead.
    extra_args are appended to the argv. env None inherits os.environ.
    """
    argv = [coi_binary, "shell", "--workspace", workspace_dir]
    if profile is not None:
        argv += ["--profile", profile]
    if slot is not None:
        argv += ["--slot", str(slot)]
    argv.append("--background")
    if debug:
        argv.append("--debug")
    argv += extra_args
    if cwd is None and profile is not None:
        cwd = workspace_dir
    result = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        cwd=cwd,
    )
    assert result.returncode == 0, f"background shell should start. stderr: {result.stderr}"
    if slot is not None:
        name = calculate_container_name(workspace_dir, slot)
    else:
        name = extract_container_name(result)
        assert name, f"could not find container name. output: {result.stdout + result.stderr}"
    return name, result


def launch_recorded_tool(coi_binary, workspace_dir, env, marker, *extra_args, marker_timeout=60):
    """Start `coi shell --background` in slot 1 and return what a recorder
    `[tool] binary` wrote at launch.

    The recorder writes `key=value` lines to marker (a Path in the workspace);
    a stale marker is removed first. Waits up to marker_timeout seconds for it,
    as the tool starts inside tmux after the container is ready. extra_args are
    appended to the argv (e.g. "--resume"). Returns the lines as a dict.
    """
    if marker.exists():
        marker.unlink()
    _, result = start_background_shell(
        coi_binary, workspace_dir, env, slot=1, debug=False, timeout=180, extra_args=extra_args
    )

    deadline = time.monotonic() + marker_timeout
    while time.monotonic() < deadline and not marker.exists():
        time.sleep(1)
    assert marker.exists(), f"the tool was not launched (no marker). coi stderr:\n{result.stderr}"

    recorded = {}
    for line in marker.read_text().splitlines():
        key, _, value = line.partition("=")
        recorded[key] = value
    return recorded


def wait_for_container_started(coi_binary, container_name, timeout=90):
    """Poll until the container is up AND systemd's bus is reachable.

    `coi container launch` returning does not mean the guest has finished
    booting, and a bare `exec -- true` succeeding only proves the incus agent is
    up — systemd's D-Bus can still be initializing. `poweroff`/`close` talk to
    systemd over that bus, so issuing them in that window fails with
    "Failed to connect to bus".

    Gate on `systemctl is-system-running` reporting any *live* state. We
    deliberately do NOT require a fully-booted `running`/`degraded`: a Coi
    container can sit in `starting`/`initializing` for a long time under CI's
    restricted network (waiting on network units), but the systemd bus is already
    up in those states — which is all `poweroff`/`close` need. `offline` (no
    systemd), an empty reply, or a "Failed to connect to bus" stderr (bus not up
    yet) are treated as not-ready. `is-system-running` exits non-zero for several
    of these states, so the reported state *text* is what matters, not the exit
    code.
    """
    live_states = ("running", "degraded", "starting", "initializing", "maintenance")
    deadline = time.monotonic() + timeout
    last_output = "<never probed>"
    while time.monotonic() < deadline:
        running = subprocess.run(
            [coi_binary, "container", "running", container_name],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if running.returncode == 0:
            probe = subprocess.run(
                [
                    coi_binary,
                    "container",
                    "exec",
                    container_name,
                    "--",
                    "systemctl",
                    "is-system-running",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            # `coi container exec` surfaces the guest command's output on stderr,
            # not stdout, so inspect BOTH streams. is-system-running prints just the
            # state word (running/degraded/starting/...); "Failed to connect to bus"
            # (bus not up yet) contains no live-state token and so keeps us waiting.
            tokens = (probe.stdout + " " + probe.stderr).split()
            last_output = " ".join(tokens)[:100] or "<empty>"
            if any(state in tokens for state in live_states):
                return True
        else:
            last_output = f"not running ({(running.stderr or running.stdout).strip()[:60]})"
        time.sleep(1)
    # Surface the last observed output so a future timeout is diagnosable rather
    # than a bare "did not become ready" (pytest prints captured stdout on fail).
    print(f"wait_for_container_started({container_name}) timed out; last output: {last_output}")
    return False


def wait_for_container_stopped(coi_binary, container_name, timeout=120):
    """Poll until `coi container running` reports the container is no longer up.

    Returns (stopped, last_result). A graceful systemd shutdown runs to stock
    stop budgets (~90s) and can take longer on a loaded CI runner, so the default
    budget is generous; the last `running` CompletedProcess is returned so the
    caller can surface it in a failure message.
    """
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = subprocess.run(
            [coi_binary, "container", "running", container_name],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if last.returncode != 0:
            return True, last
        time.sleep(1)
    return False, last


def is_incus_permission_error(stderr):
    """Heuristic: was an incus admin operation (e.g. `incus storage create`)
    rejected because the caller does not have Incus admin access? Anything
    else (name collision, backend error, transient failure) should fail the
    test loud, not skip."""
    lowered = stderr.lower()
    return (
        "permission denied" in lowered
        or "not authorized" in lowered
        or "forbidden" in lowered
        or "access denied" in lowered
    )


def create_storage_pool(name, driver="dir"):
    """Create a storage pool for a test. Returns (ok, stderr). Callers should
    treat ok=False as a hard failure unless is_incus_permission_error(stderr),
    in which case the test should pytest.skip."""
    result = subprocess.run(
        ["incus", "storage", "create", name, driver],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result.returncode == 0, result.stderr


def delete_storage_pool(name):
    """Best-effort deletion of a test storage pool."""
    subprocess.run(
        ["incus", "storage", "delete", name],
        capture_output=True,
        timeout=30,
    )


def create_kernel_surface_refusal_project():
    """Create a throwaway Incus project whose own default profile pins
    security.nesting=true, so every new container in it carries a kernel surface
    that defeats [security] reduce_kernel_surface; the shared default profile is
    never touched. features.images=false shares the default project's images (so
    coi-default is visible); features.profiles=true (the default) gives the
    project its own default profile, which is where the key is pinned.

    Skips the test when coi-default is absent or the caller may not create a
    project. Returns the project name; clean up with
    delete_kernel_surface_refusal_project in a finally.
    """
    if run_incus("image", "info", "coi-default").returncode != 0:
        pytest.skip("coi-default base image not present")
    project = f"coi-test-ks-{os.urandom(4).hex()}"
    create = run_incus("project", "create", project, "-c", "features.images=false")
    if create.returncode != 0:
        if is_incus_permission_error(create.stderr):
            pytest.skip(f"No permission to create incus project: {create.stderr}")
        pytest.fail(f"Failed to create project {project}: {create.stderr}")
    pin = run_incus("profile", "set", "default", "security.nesting", "true", "--project", project)
    assert pin.returncode == 0, f"Failed to pin nesting: {pin.stderr}"
    # The project's own default profile starts with no devices, and Incus picks a
    # pool by itself only when the host has exactly one, so give it the host's
    # root disk. The pool is read from the shared default profile (no --project):
    # that is the one that carries a root device; the project's own profile has
    # none yet.
    pool = run_incus("profile", "device", "get", "default", "root", "pool").stdout.strip()
    if pool:
        disk = run_incus(
            "profile",
            "device",
            "add",
            "default",
            "root",
            "disk",
            "path=/",
            f"pool={pool}",
            "--project",
            project,
        )
        assert disk.returncode == 0, f"Failed to add a root disk: {disk.stderr}"
    return project


def delete_kernel_surface_refusal_project(project):
    """Delete every container left in a throwaway kernel-surface project and the
    project itself. Best-effort, safe to call from a finally."""
    listing = run_incus("list", "--project", project, "--format=json")
    try:
        leftovers = [c["name"] for c in json.loads(listing.stdout)]
    except (json.JSONDecodeError, KeyError):
        leftovers = []
    for name in leftovers:
        run_incus("delete", name, "--project", project, "--force")
    run_incus("project", "delete", project)


def assert_kernel_surface_refusal(result):
    """Assert a coi command refused to boot under a defeating Incus profile:
    exit 1, the kernel-surface refusal, naming security.nesting=true."""
    assert result.returncode == 1, (
        f"coi must refuse with exit 1; got {result.returncode}.\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
    assert "kernel-surface policy cannot be enforced" in result.stderr, (
        f"expected the kernel-surface refusal; stderr:\n{result.stderr}"
    )
    assert "security.nesting=true" in result.stderr, (
        f"the refusal must name the pinned key; stderr:\n{result.stderr}"
    )


def write_profile(workspace_dir, name, content):
    """Write a project profile to <workspace>/.coi/profiles/<name>/config.toml."""
    profile_dir = Path(workspace_dir) / ".coi" / "profiles" / name
    profile_dir.mkdir(parents=True, exist_ok=True)
    (profile_dir / "config.toml").write_text(content)


def write_trusted_profile(name, content):
    """Write a profile to <dir>/profiles/<name>/config.toml of a temp dir whose
    config.toml COI_CONFIG points at, so the profile is read in TRUSTED scope
    (a project profile may not weaken [monitoring] or [limits.runtime]). Returns
    an env dict (a copy of os.environ) for subprocess.run(..., env=env)."""
    root = Path(tempfile.mkdtemp(prefix="coi-trusted-profile-"))
    profile_dir = root / "profiles" / name
    profile_dir.mkdir(parents=True)
    (profile_dir / "config.toml").write_text(content)
    (root / "config.toml").write_text("")
    return {**os.environ, "COI_CONFIG": str(root / "config.toml")}


def run_and_show_config(coi_binary, workspace_dir, env=None, extra_args=(), timeout=240):
    """Run `coi run [extra_args] echo test` and return the slot-1 container's
    expanded `incus config show` output. Asserts both commands succeed.
    """
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, *extra_args, "echo", "test"],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=workspace_dir,
        env=env,
    )
    assert result.returncode == 0, f"Command should succeed. stderr: {result.stderr}"

    result = subprocess.run(
        ["incus", "config", "show", "--expanded", calculate_container_name(workspace_dir, 1)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Should be able to read container config"
    return result.stdout


def run_coi_in_workspace(coi_binary, workspace_dir, argv, env=None, timeout=120, slot=None):
    """Run `coi run [--slot N] -- <argv>` from workspace_dir, capturing output.

    Shared by the protection test family (tests/mount, tests/git_hooks), which
    previously each carried an identical private copy (hoisted per the same
    convention as the storage-pool helpers, see the #684 CHANGELOG entry).
    """
    return subprocess.run(
        [coi_binary, "run", *(["--slot", str(slot)] if slot else []), "--", *argv],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=workspace_dir,
        env=env,
    )


def make_workspace_writable(workspace_dir):
    """Make the workspace world-writable so the container user (UID 1000) can write.

    In CI, the test runner UID (1001) differs from the container user UID (1000).
    With shift=true on the Incus disk device, host UIDs map directly — so the
    container user can only write to files with 'other' write permission. Used by
    protection tests so that ONLY a read-only mount (not file permissions) can
    stop a write, preventing false passes.
    """
    subprocess.run(["chmod", "-R", "a+rwX", workspace_dir], check=True, capture_output=True)


def has_read_only_error(output):
    """True when output carries the error of a write to a read-only path.

    Whitespace is stripped from the compared text: a monitor display wraps
    long error lines mid-message and splits these strings.
    """
    # EPERM: coi also sets the host immutable bit where allowed (CI), checked first
    flat = "".join(output.lower().split())
    return any(m in flat for m in ("read-onlyfilesystem", "operationnotpermitted"))


def assert_read_only_error(output, what):
    """Assert that output carries the error of a write to a read-only path."""
    assert has_read_only_error(output), f"{what}: expected read-only error, got: {output}"


def foreign_container_state(names):
    """Snapshot what coi must never change on non-coi containers: status,
    user.* config, profiles, devices and snapshots, keyed by name."""
    r = subprocess.run(
        ["incus", "list", "--format=json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r.returncode == 0, f"incus list failed: {r.stderr}"
    state = {}
    for c in json.loads(r.stdout):
        if c.get("name") not in names:
            continue
        state[c["name"]] = {
            "status": c.get("status"),
            "config": {k: v for k, v in c.get("config", {}).items() if k.startswith("user.")},
            "profiles": c.get("profiles"),
            "devices": c.get("devices"),
            "expanded_devices": c.get("expanded_devices"),
            "snapshots": [s.get("name") for s in c.get("snapshots") or []],
        }
    return state


def incus_host_state():
    """Snapshot the host-wide Incus objects coi must never change: profiles,
    networks and storage pools. `used_by` is dropped: it lists coi's own
    containers too."""
    state = {}
    for kind in ("profile", "network", "storage"):
        r = subprocess.run(
            ["incus", kind, "list", "--format=json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert r.returncode == 0, f"incus {kind} list failed: {r.stderr}"
        state[kind] = sorted(
            ({k: v for k, v in o.items() if k != "used_by"} for o in json.loads(r.stdout)),
            key=lambda o: o.get("name", ""),
        )
    return state


# git with a throwaway identity and the file protocol allowed, for local submodules.
GIT = ["git", "-c", "user.email=t@t", "-c", "user.name=t", "-c", "protocol.file.allow=always"]


def git(*args, cwd=None, check=True):
    """Run git with the throwaway GIT identity, captured: for local repos and
    worktrees a test creates on the host."""
    return subprocess.run([*GIT, *args], cwd=cwd, check=check, capture_output=True, text=True)


def init_repo_with_submodule(workspace_dir, tmp_path):
    """Make workspace_dir a repo with submodule `lib`, cloned from tmp_path/lib."""
    lib = tmp_path / "lib"
    lib.mkdir()
    for repo in (lib, Path(workspace_dir)):
        subprocess.run([*GIT, "init", "-q"], cwd=repo, check=True, capture_output=True)
        subprocess.run(
            [*GIT, "commit", "-q", "--allow-empty", "-m", "init"],
            cwd=repo,
            check=True,
            capture_output=True,
        )
    subprocess.run(
        [*GIT, "submodule", "add", "-q", str(lib), "lib"],
        cwd=workspace_dir,
        check=True,
        capture_output=True,
    )


def workspace_containers(workspace_dir):
    """Names of the existing containers of workspace_dir (slots 1-10)."""
    names = {calculate_container_name(workspace_dir, slot) for slot in range(1, 11)}
    return names & set(get_container_list())


def kill_workspace_containers(coi_binary, workspace_dir, env):
    """`coi kill --force` every container of workspace_dir; assert there is one."""
    running = workspace_containers(workspace_dir)
    assert running, "the session started no container for the workspace"
    for name in running:
        result = subprocess.run(
            [coi_binary, "kill", "--force", name],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        assert result.returncode == 0, f"coi kill {name} failed:\n{result.stderr}"


def launch_container(coi_binary, container_name, image="coi-default"):
    """`coi container launch <image> <name>`; assert it succeeds and the guest is ready."""
    result = subprocess.run(
        [coi_binary, "container", "launch", image, container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Launch should succeed. stderr: {result.stderr}"
    assert wait_for_container_started(coi_binary, container_name), (
        f"Container {container_name} did not become ready to accept exec"
    )


def run_audit(coi_binary, *args, cwd=None, timeout=60):
    """Run `coi audit <args>`, capturing output."""
    return subprocess.run(
        [coi_binary, "audit", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=cwd,
    )


def run_coi_command(coi_binary, *args, timeout=60):
    """Run `coi <args>`, capturing output."""
    return subprocess.run(
        [coi_binary, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def image_fingerprint(alias):
    """Return the fingerprint of the image `alias` points to, or None."""
    r = subprocess.run(
        ["incus", "image", "list", "--format=json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if r.returncode != 0:
        return None
    for img in json.loads(r.stdout):
        if any(a["name"] == alias for a in img.get("aliases") or []):
            return img["fingerprint"]
    return None


def delete_image_alias(alias, check=False):
    """`incus image alias delete <alias>`; with check, assert it succeeds."""
    subprocess.run(
        ["incus", "image", "alias", "delete", alias], check=check, capture_output=True, timeout=30
    )


def set_image_alias(alias, fingerprint):
    """Point image alias `alias` at the image with `fingerprint`."""
    delete_image_alias(alias)
    subprocess.run(
        ["incus", "image", "alias", "create", alias, fingerprint],
        check=True,
        capture_output=True,
        timeout=30,
    )


@contextlib.contextmanager
def stale_ubuntu_cache_alias(alias, target="coi-default"):
    """Add `alias` (a superseded coi-ubuntu-<ver> cache name) to the `target`
    image for the block, and remove it afterwards if coi left it. Yields the
    target's fingerprint, or None when the alias can't be staged (no target,
    or an instance was created from it, so coi would rightly keep it)."""
    fingerprint = image_fingerprint(target)
    if fingerprint is None:
        yield None
        return
    r = subprocess.run(
        ["incus", "list", "--all-projects", "--format=json"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    in_use = r.returncode != 0 or any(
        (inst.get("config") or {}).get("volatile.base_image") == fingerprint
        for inst in json.loads(r.stdout)
    )
    if in_use:
        yield None
        return
    set_image_alias(alias, fingerprint)
    try:
        yield fingerprint
    finally:
        delete_image_alias(alias)


def coi_list_entry(coi_binary, container_name):
    """Return container_name's entry in `coi list --format=json`, or None."""
    result = run_coi_command(coi_binary, "list", "--format=json")
    assert result.returncode == 0, f"coi list failed: {result.stderr}"
    for c in json.loads(result.stdout)["active_containers"]:
        if c["name"] == container_name:
            return c
    return None


@contextlib.contextmanager
def rebuildable_image_alias(alias, target="coi-default"):
    """Create image alias `alias` on the `target` image for the block. Yields
    a function that moves `alias` to a new minimal image (as `coi build
    --force` moves an alias to the rebuilt image) and returns its fingerprint.
    Removes `alias` and the minimal images afterwards."""
    fingerprint = image_fingerprint(target)
    assert fingerprint, f"image {target} not found"
    set_image_alias(alias, fingerprint)
    imported = []

    def rebuild():
        work = tempfile.mkdtemp(prefix="coi-test-image-")
        try:
            # A unique description gives each import its own fingerprint.
            metadata = (
                f"architecture: {os.uname().machine}\n"
                f"creation_date: {int(time.time())}\n"
                f"properties:\n  description: coi test image {os.urandom(8).hex()}\n"
            )
            Path(work, "metadata.yaml").write_text(metadata)
            Path(work, "rootfs").mkdir()
            tarball = Path(work, "image.tar")
            subprocess.run(
                ["tar", "-cf", str(tarball), "-C", work, "metadata.yaml", "rootfs"],
                check=True,
                capture_output=True,
                timeout=30,
            )
            # Incus fingerprints a unified image as the sha256 of its tarball.
            new = hashlib.sha256(tarball.read_bytes()).hexdigest()
            subprocess.run(
                ["incus", "image", "import", str(tarball)],
                check=True,
                capture_output=True,
                timeout=60,
            )
        finally:
            shutil.rmtree(work, ignore_errors=True)
        imported.append(new)
        set_image_alias(alias, new)
        return new

    try:
        yield rebuild
    finally:
        delete_image_alias(alias)
        for fp in imported:
            subprocess.run(["incus", "image", "delete", fp], capture_output=True, timeout=60)


def netdev_coi(missing_ok=False):
    """The host's `nft list table netdev coi` (coi's drop chains).

    A failed listing raises: an empty table means coi installed no drop
    chains, never that the listing could not be read. missing_ok=True is
    for checks that may run before any setup created the table: a missing
    table then reads as empty; every other nft error still raises."""
    r = subprocess.run(
        ["sudo", "-n", "nft", "list", "table", "netdev", "coi"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if r.returncode != 0:
        if missing_ok and nft_chain_absent(r.stderr):
            return ""
        raise AssertionError(f"nft list table netdev coi failed: {r.stderr}")
    return r.stdout


def legacy_ip6_chain():
    """The host's `nft list chain ip6 coi forward` (the legacy per-container
    drop rules older coi versions installed).

    A failed listing raises: an empty chain means coi left no rules, never
    that the listing could not be read. Tests plant the chain themselves, so
    a missing chain is a broken setup, not an absence to read as empty."""
    r = subprocess.run(
        ["sudo", "-n", "nft", "list", "chain", "ip6", "coi", "forward"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if r.returncode != 0:
        raise AssertionError(f"nft list chain ip6 coi forward failed: {r.stderr}")
    return r.stdout


def get_bridge_name():
    """Get the Incus bridge name.

    Mirrors the Go helper network.GetIncusBridgeName(): reads the eth0
    device from the default profile and returns its "network:" value.
    This matches what the production code actually adds bridge FORWARD
    rules for, which is important when the host also has other bridges
    managed by Incus (e.g. docker0 when Docker is installed).

    A failed read, or an eth0 that names no network, raises like the Go
    error: a default bridge name would send the readers looking at the
    wrong bridge, where absent rules would read as "gone"."""
    try:
        result = subprocess.run(
            ["incus", "profile", "device", "show", "default"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        raise AssertionError(f"incus profile device show default failed: {exc}")
    if result.returncode != 0:
        raise AssertionError(f"incus profile device show default failed: {result.stderr}")
    in_eth0 = False
    for line in result.stdout.split("\n"):
        if line.strip() == "eth0:":
            in_eth0 = True
            continue
        if in_eth0:
            stripped = line.strip()
            # Next top-level key ends the eth0 block
            if line and not line.startswith(" ") and not line.startswith("\t"):
                in_eth0 = False
                continue
            if stripped.startswith("network:"):
                return stripped.split(":", 1)[1].strip()
    raise AssertionError("the default profile's eth0 names no network")


def iptables_forward_listing():
    """The host's `iptables -S FORWARD`; raises when the listing fails:
    absent rules mean coi added none, never that the listing could not be read."""
    r = subprocess.run(
        ["sudo", "-n", "iptables", "-S", "FORWARD"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if r.returncode != 0:
        raise AssertionError(f"iptables -S FORWARD failed: {r.stderr}")
    return r.stdout


def bridge_has_forward_rules(bridge_name):
    """True when the coi-bridge-forward iptables FORWARD rules exist for the bridge."""
    out = iptables_forward_listing()
    return "coi-bridge-forward" in out and bridge_name in out


def forward_policy_is_drop():
    """True when the iptables FORWARD chain policy is DROP; a failed listing raises."""
    for line in iptables_forward_listing().splitlines():
        if line.startswith("-P FORWARD "):
            return "DROP" in line
    return False


def remove_bridge_forward_rules(bridge_name):
    """Remove the coi-bridge-forward iptables FORWARD rules for the bridge
    (simulates the broken state); True when at least one rule was removed.
    A failed listing raises."""
    # Get all FORWARD rules and delete the ones matching coi-bridge-forward for this bridge
    removed = False
    for line in iptables_forward_listing().splitlines():
        if "coi-bridge-forward" in line and bridge_name in line and line.startswith("-A "):
            # Convert -A to -D and execute
            delete_rule = line.replace("-A FORWARD", "-D FORWARD", 1).split()
            del_result = subprocess.run(
                ["sudo", "-n", "iptables", *delete_rule],
                capture_output=True,
                timeout=10,
            )
            if del_result.returncode == 0:
                removed = True
    return removed


@contextlib.contextmanager
def dummy_netdev_chains(*chains, legacy_ip6=()):
    """Plant coi drop chains as a dead container leaves them, for orphan tests.

    Each name in chains becomes a `netdev coi` chain hooked on a dummy device
    (as coi installs them on a veth; kernels that delete such a chain with its
    device leave nothing to reap after a real stop). Each name in legacy_ip6
    becomes a coi6-<name> rule in `ip6 coi forward`, as older coi versions
    installed it. The dummy device goes away on exit; the chains are left to
    the code under test.
    """
    dev = "coiorphdummy0"
    script = [
        "add table netdev coi",
        "add table ip6 coi",
        "add chain ip6 coi forward { type filter hook forward priority 10 ; policy accept ; }",
    ]
    for chain in chains:
        script += [
            f'add chain netdev coi {chain} {{ type filter hook ingress device "{dev}" priority -500 ; policy accept ; }}',
            f'add rule netdev coi {chain} meta protocol ip6 counter drop comment "{chain}"',
        ]
    for name in legacy_ip6:
        script.append(f'add rule ip6 coi forward iifname "{dev}" drop comment "coi6-{name}"')
    subprocess.run(
        ["sudo", "-n", "ip", "link", "add", dev, "type", "dummy"], check=True, timeout=10
    )
    try:
        r = subprocess.run(
            ["sudo", "-n", "nft", "-f", "-"],
            input="\n".join(script) + "\n",
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert r.returncode == 0, f"could not plant drop chains: {r.stderr}"
        yield
    finally:
        subprocess.run(["sudo", "-n", "ip", "link", "del", dev], capture_output=True, timeout=10)


# Shared by the veth drop e2e tests (tests/network/network_veth_*.py,
# network_boot_block_*.py): a bridge IPv6 address, a routed "outside" host in a
# netns, counting listeners and the coi drop chain counters.
BRIDGE_V6 = "fd42:c015:7e57::1"
CTR_V6 = "fd42:c015:7e57::2"
OUT_NS = "coi-e2e-out"
OUT_HOST_IF, OUT_NS_IF = "coie2eh", "coie2eo"
OUT_GW_V4, OUT_V4 = "172.31.254.1", "172.31.254.2"
OUT_GW_V6, OUT_V6 = "fd42:c016:7e57::1", "fd42:c016:7e57::2"
OUT_PORT = 18443

# Accepts TCP on OUT_V4 and OUT_V6 at argv[1], appending each peer to argv[2].
OUT_SERVER = """
import select, socket, sys
port, log = int(sys.argv[1]), sys.argv[2]
socks = []
for fam, addr in ((socket.AF_INET, sys.argv[3]), (socket.AF_INET6, sys.argv[4])):
    s = socket.socket(fam)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(64)
    socks.append(s)
open(log, "w").close()
while True:
    for s in select.select(socks, [], [])[0]:
        c, peer = s.accept()
        with open(log, "a") as f:
            f.write(peer[0] + "\\n")
        c.close()
"""


def host_veth(container_name):
    """The host-side veth of the container's eth0, or ""."""
    return container_config_get(container_name, "volatile.eth0.host_name") or ""


def veth_bridge(veth):
    out = subprocess.run(
        ["ip", "-o", "link", "show", veth], capture_output=True, text=True, timeout=10
    ).stdout
    m = re.search(r"\bmaster (\S+)", out)
    assert m, f"veth {veth} has no bridge master: {out}"
    return m.group(1)


def sudo_run(*argv, check=True, input=None, timeout=30):
    r = subprocess.run(
        ["sudo", "-n", *argv], capture_output=True, text=True, timeout=timeout, input=input
    )
    if check:
        assert r.returncode == 0, f"{' '.join(argv)} failed: {r.stderr}"
    return r


def sudo_ok(*argv):
    """True if `sudo -n <argv>` exits 0; False on failure, timeout, or missing sudo."""
    try:
        return sudo_run(*argv, check=False, timeout=10).returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


def read_root_file(path):
    """Return the bytes of a root-owned file, or None if it doesn't exist."""
    r = subprocess.run(["sudo", "-n", "cat", path], capture_output=True)
    return r.stdout if r.returncode == 0 else None


def write_root_file(path, content: bytes):
    """Write content to a root-owned file."""
    subprocess.run(["sudo", "-n", "tee", path], input=content, capture_output=True, check=True)


def restore_root_file(path, original):
    """Put back a file read with read_root_file: remove it if it was absent."""
    if original is None:
        subprocess.run(["sudo", "-n", "rm", "-f", path], capture_output=True)
    else:
        write_root_file(path, original)


def drop_chain_packets(chain):
    """Packets counted by the drop rule of netdev coi chain, or -1 if absent."""
    r = sudo_run("nft", "list", "chain", "netdev", "coi", chain, check=False)
    m = re.search(r"counter packets (\d+) bytes \d+ drop", r.stdout)
    return int(m.group(1)) if m else -1


@contextlib.contextmanager
def bridge_v6(bridge):
    """Give the bridge BRIDGE_V6, restoring its IPv6 state afterwards."""
    key = f"net.ipv6.conf.{bridge}.disable_ipv6"
    old = sudo_run("sysctl", "-n", key).stdout.strip()
    sudo_run("sysctl", "-w", f"{key}=0")
    added = (
        sudo_run(
            "ip", "-6", "addr", "add", f"{BRIDGE_V6}/64", "dev", bridge, "nodad", check=False
        ).returncode
        == 0
    )
    try:
        yield
    finally:
        if added:
            sudo_run("ip", "-6", "addr", "del", f"{BRIDGE_V6}/64", "dev", bridge, check=False)
        sudo_run("sysctl", "-w", f"{key}={old}", check=False)


@contextlib.contextmanager
def counting_listener(family, addr, port):
    """A TCP listener on the host; yields the list of peer addresses it accepted."""
    peers = []
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((addr, port))
    srv.listen(64)
    srv.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, peer = srv.accept()
            except (TimeoutError, OSError):
                continue
            peers.append(peer[0])
            conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        yield peers
    finally:
        stop.set()
        t.join(timeout=5)
        srv.close()


@contextlib.contextmanager
def outside_host(bridge):
    """A host beyond the bridge: a netns behind a routed veth on the test host.

    Yields (port, peers), where peers() lists the addresses that connected to
    OUT_V4/OUT_V6 on port. Restores forwarding and removes everything after.
    """
    fwd = "net.ipv6.conf.all.forwarding"
    old_fwd = sudo_run("sysctl", "-n", fwd).stdout.strip()
    allow = [
        ("iptables", "FORWARD", "-i", bridge, "-o", OUT_HOST_IF, "-j", "ACCEPT"),
        ("iptables", "FORWARD", "-i", OUT_HOST_IF, "-o", bridge, "-j", "ACCEPT"),
        ("ip6tables", "FORWARD", "-i", bridge, "-o", OUT_HOST_IF, "-j", "ACCEPT"),
        ("ip6tables", "FORWARD", "-i", OUT_HOST_IF, "-o", bridge, "-j", "ACCEPT"),
    ]
    # The root server creates the log in a private dir: with fs.protected_regular,
    # root may not open a file in sticky /tmp that another user owns.
    logdir = tempfile.mkdtemp(prefix="coi-e2e-out-")
    log = os.path.join(logdir, "peers")
    port = OUT_PORT
    server = None
    try:
        sudo_run("ip", "netns", "add", OUT_NS)
        sudo_run("ip", "link", "add", OUT_HOST_IF, "type", "veth", "peer", "name", OUT_NS_IF)
        sudo_run("ip", "link", "set", OUT_NS_IF, "netns", OUT_NS)
        sudo_run("ip", "addr", "add", f"{OUT_GW_V4}/24", "dev", OUT_HOST_IF)
        sudo_run("ip", "-6", "addr", "add", f"{OUT_GW_V6}/64", "dev", OUT_HOST_IF, "nodad")
        sudo_run("ip", "link", "set", OUT_HOST_IF, "up")
        ns = ("ip", "netns", "exec", OUT_NS)
        sudo_run(*ns, "ip", "link", "set", "lo", "up")
        sudo_run(*ns, "ip", "addr", "add", f"{OUT_V4}/24", "dev", OUT_NS_IF)
        sudo_run(*ns, "ip", "-6", "addr", "add", f"{OUT_V6}/64", "dev", OUT_NS_IF, "nodad")
        sudo_run(*ns, "ip", "link", "set", OUT_NS_IF, "up")
        sudo_run(*ns, "ip", "route", "add", "default", "via", OUT_GW_V4)
        sudo_run(*ns, "ip", "-6", "route", "add", "default", "via", OUT_GW_V6)
        sudo_run("sysctl", "-w", f"{fwd}=1")
        for tool, chain, *rule in allow:
            sudo_run(tool, "-I", chain, *rule, check=False)
        server = subprocess.Popen(
            ["sudo", "-n", *ns, "python3", "-I", "-c", OUT_SERVER, str(port), log, OUT_V4, OUT_V6],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 10
        while (
            not os.path.exists(log)
            or sudo_run(*ns, "ss", "-ltn", check=False).stdout.count(f":{port} ") < 2
        ):
            assert time.monotonic() < deadline, "outside listener did not come up"
            time.sleep(0.2)

        def peers():
            with open(log) as f:
                return f.read().split()

        yield port, peers
    finally:
        if server is not None:
            pids = sudo_run("ip", "netns", "pids", OUT_NS, check=False).stdout.split()
            if pids:
                sudo_run("kill", *pids, check=False)
            server.wait(timeout=10)
        for tool, chain, *rule in allow:
            sudo_run(tool, "-D", chain, *rule, check=False)
        sudo_run("sysctl", "-w", f"{fwd}={old_fwd}", check=False)
        sudo_run("ip", "link", "del", OUT_HOST_IF, check=False)
        sudo_run("ip", "netns", "del", OUT_NS, check=False)
        shutil.rmtree(logdir, ignore_errors=True)


def launch_with_network(coi_binary, workspace_dir, network_toml, persistent=False):
    """Start a background shell with network_toml (and persistent) as trusted
    config; return (container name, env)."""
    toml = ("[container]\npersistent = true\n" if persistent else "") + network_toml
    env = write_trusted_coi_config(toml)
    name, _ = start_background_shell(coi_binary, workspace_dir, env, debug=False)
    return name, env


# Run as the code user in a session without sudo ([security] passwordless_sudo
# = false, the hardened profile): every sudo use and the /etc/crontab write
# must fail and leave /etc/crontab unchanged. The output must hold every
# NO_SUDO_PROBE_MARKERS entry.
NO_SUDO_PROBE = """
sudo -n true && echo SUDO_TRUE_OK || echo SUDO_TRUE_DENIED
sudo -n sysctl -w net.ipv6.conf.all.disable_ipv6=0 && echo SYSCTL_OK || echo SYSCTL_DENIED
sudo -n sh -c 'echo "# coi-e2e-no-sudo" >> /etc/crontab' && echo CRONTAB_SUDO_OK || echo CRONTAB_SUDO_DENIED
{ echo '# coi-e2e-no-sudo' >> /etc/crontab; } 2>/dev/null && echo CRONTAB_OK || echo CRONTAB_DENIED
echo "CRONTAB_LINES=$(grep -c coi-e2e-no-sudo /etc/crontab)"
"""
NO_SUDO_PROBE_MARKERS = (
    "SUDO_TRUE_DENIED",
    "SYSCTL_DENIED",
    "CRONTAB_SUDO_DENIED",
    "CRONTAB_DENIED",
    "CRONTAB_LINES=0",
)


def type_keys_until(child, container_name, until, interval=3):
    """Type a key and erase it every interval seconds until the monotonic time
    until, asserting the container keeps running meanwhile: user input into
    the tool's tmux session (for [limits.runtime] stop_idle_wait)."""
    while time.monotonic() < until:
        send_keys(child, "x")
        time.sleep(0.2)
        send_keys(child, "\x7f")
        assert incus_status(container_name) == "RUNNING", (
            "the container was stopped while the user was typing"
        )
        time.sleep(interval)


def write_idle_wait_config(
    max_duration, idle_wait, idle_max_wait="5m", persistent=False, restart=True
):
    """Write max_duration and the stop_idle_wait settings to a trusted
    COI_CONFIG file and return the env that selects it. A project
    .coi/config.toml cannot lengthen stop_idle_wait or stop_idle_max_wait:
    the untrusted-config sanitizer drops it."""
    container = "[container]\npersistent = true\n" if persistent else ""
    return write_trusted_coi_config(
        f"""
{container}
[limits.runtime]
max_duration = "{max_duration}"
restart_on_max_duration = {"true" if restart else "false"}
stop_idle_wait = "{idle_wait}"
stop_idle_max_wait = "{idle_max_wait}"
"""
    )


# Debian's PATH for a regular user (login.defs ENV_PATH, minus the games
# directories): no /usr/sbin or /sbin, where nft and iptables live (#1370).
DEBIAN_USER_PATH = "/usr/local/bin:/usr/bin:/bin"


def without_sbin_on_path(env, coi_binary):
    """Return (env with DEBIAN_USER_PATH as PATH, coi_binary runnable with it)."""
    if os.sep in coi_binary:
        coi_binary = os.path.abspath(coi_binary)
    return {**env, "PATH": DEBIAN_USER_PATH}, coi_binary


class HostSocket:
    """A bound, listening host Unix socket in a short /tmp dir (AF_UNIX paths are
    capped at ~108 bytes, too short for pytest's tmp_path)."""

    def __init__(self, name):
        self.dir = tempfile.mkdtemp(prefix="coigr")
        self.path = os.path.join(self.dir, name)
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(1)

    def close(self):
        self.srv.close()
        shutil.rmtree(self.dir, ignore_errors=True)


def parse_grants_report(output):
    """Parse the text grants report into {label: [lines]}; continuation lines
    (blank label) belong to the label above them."""
    assert "Effective grants:" in output, f"no grants report in output:\n{output}"
    rows = {}
    label = None
    for line in output[output.index("Effective grants:") :].splitlines()[1:]:
        if not line.startswith("  ") or not line.strip():
            break
        body = line[2:]
        if body[0] != " ":
            # Labels may hold one space ("Tool config"); the column gap is two+.
            label, value = re.split(r"\s{2,}", body, maxsplit=1)
            rows[label] = [value.strip()]
        else:
            rows[label].append(body.strip())
    return rows


def parse_grants_json_report(output):
    """The --json grants report: the one stderr line holding the JSON object."""
    for line in output.splitlines():
        if line.startswith('{"workspace":'):
            return json.loads(line)
    raise AssertionError(f"no JSON grants report in output:\n{output}")


def seed_claude_credentials_home(tmp_path):
    """Create tmp_path/home holding only Claude's credentials
    (~/.claude/.credentials.json) and return the home. Unlike
    seed_claude_login_home there is no ~/.claude.json on the host, so coi
    creates that state file in the container instead of copying a host one."""
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / ".credentials.json").write_text('{"token": "test"}')
    return home


def seed_claude_login_home(tmp_path):
    """Create tmp_path/home holding Claude's login and state files
    (~/.claude/.credentials.json and ~/.claude.json) and return the home.
    Only those two, so the grants report names exactly them."""
    home = seed_claude_credentials_home(tmp_path)
    (home / ".claude.json").write_text("{}")
    return home
