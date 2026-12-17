"""Helpers for the VM-backend tests (tests/vm): a trusted config that selects
[container] backend = "vm", and `coi run` against it."""

import contextlib
import re
import socket
import subprocess
import threading

from support.helpers import write_trusted_coi_config

# The image the VM tests launch: `coi build` with backend = "vm" stores it under
# this alias. The lane builds it before the tests run.
VM_IMAGE = "coi-default-vm"


def vm_env(network="restricted", protect=False, container="", security="", extra=""):
    """An env dict whose COI_CONFIG selects the VM backend.

    protect=False sets disable_protection (trusted scope only), so tests that are
    not about the protected paths do not depend on the coi binary holding
    CAP_LINUX_IMMUTABLE; the one test about protection passes protect=True.
    container / security are extra lines inside those tables, extra whole tables.
    """
    toml = (
        f'[container]\nbackend = "vm"\n{container}\n[network]\nmode = "{network}"\n\n[security]\n'
    )
    if not protect:
        toml += "disable_protection = true\n"
    return write_trusted_coi_config(toml + security + "\n" + extra)


@contextlib.contextmanager
def host_listener():
    """A TCP listener on every host address; yields its port. Each connection
    gets an empty HTTP 200 and is closed, so an HTTP client sees it succeed."""
    server = socket.socket()
    server.bind(("0.0.0.0", 0))
    server.listen(16)

    def accept_loop():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n")
            conn.close()

    threading.Thread(target=accept_loop, daemon=True).start()
    try:
        yield server.getsockname()[1]
    finally:
        server.close()


def coi_run(coi_binary, workspace, env, script, timeout=300):
    """`coi run --workspace <workspace> sh -c <script>` as a CompletedProcess."""
    return subprocess.run(
        [coi_binary, "run", "--workspace", workspace, "sh", "-c", script],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def launched_instance(result):
    """The instance name a `coi run` launched, from its 'Launching container' line."""
    m = re.search(r"Launching container (\S+) from image", result.stderr + result.stdout)
    assert m, f"no 'Launching container' line in the output:\n{result.stderr}"
    return m.group(1)
