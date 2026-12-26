"""
Test that 'coi run' with network isolation properly cleans up nft rules
when interrupted with SIGINT.

Bug: applyNetworkRunPhase used `func(_ context.Context)` and called
applyNetworkIsolation(context.Background(), ...). After the fix, the phase
receives and forwards the caller's context so cancellation is respected
during setup, while the teardown always uses a fresh context.Background()
so firewall rules are removed even after SIGINT.
"""

import re
import signal
import subprocess
import time
from pathlib import Path

from support.helpers import (
    container_forward_rule_count,
    container_forward_rules,
    sudo_ok,
    wait_for_rules_for_ip,
)


def test_run_restricted_nft_cleanup_on_sigint(
    coi_binary, workspace_dir, cleanup_containers, tmp_path
):
    """
    coi run with restricted mode should remove nft rules even when SIGINT is
    sent while the command is running.

    Verifies that the context is properly propagated through the network phase
    so that the teardown closure (which uses context.Background() intentionally)
    always fires and removes the rules.
    """
    import pytest

    if not sudo_ok("nft", "list", "ruleset"):
        pytest.skip("nft not available")

    config_dir = Path(workspace_dir) / ".coi"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "config.toml").write_text('[network]\nmode = "restricted"\n')

    # coi run names its container in the launch log line; stderr goes to a file
    # so the line can be read while the run is still in flight.
    run_stderr = tmp_path / "coi-run-stderr.log"
    with run_stderr.open("w") as err_file:
        proc = subprocess.Popen(
            [
                coi_binary,
                "run",
                "--workspace",
                str(workspace_dir),
                "sleep",
                "60",
            ],
            stdout=subprocess.PIPE,
            stderr=err_file,
            text=True,
        )

    # Poll the launch log for "Launching container <name> ..." — the launch
    # phase prints it before network isolation applies. A fixed sleep is not
    # used because container startup time varies widely across CI runners.
    container_name = None
    deadline = time.time() + 60
    while container_name is None:
        match = re.search(r"Launching container (\S+) from image", run_stderr.read_text())
        if match:
            container_name = match.group(1)
        elif proc.poll() is not None or time.time() >= deadline:
            break
        time.sleep(0.5)

    stderr_text = run_stderr.read_text()
    assert container_name, (
        f"coi run never reported a container (exit {proc.poll()}).\nstderr:\n{stderr_text}"
    )

    # The container's own IP and rule count, read while it runs: the IP comes
    # from the container itself, so rules of other containers are never
    # mistaken for this run's. A failed nft listing raises out of the wait;
    # only a chain that does not exist yet keeps it polling.
    container_ip, rules_before = wait_for_rules_for_ip(coi_binary, container_name, timeout=60)
    assert container_ip, f"Container {container_name} never got an IP.\nstderr:\n{stderr_text}"
    assert rules_before > 0, f"Expected nft rules for {container_ip} before SIGINT, found none"

    # Send SIGINT to simulate Ctrl+C.
    proc.send_signal(signal.SIGINT)

    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        pytest.fail("coi run did not exit within 30s after SIGINT")

    # Retry for up to 20s: the scan-delete loop in Go can take up to ~2s per
    # teardown; on loaded CI runners rule deletion may lag further behind
    # process exit.  20s gives comfortable headroom.
    deadline = time.time() + 20
    rules_after = container_forward_rule_count(container_ip)
    while rules_after > 0 and time.time() < deadline:
        time.sleep(1)
        rules_after = container_forward_rule_count(container_ip)

    if rules_after > 0:
        # Capture the container's own rules for diagnosis before failing.
        orphaned = "\n".join(text for _, text in container_forward_rules(container_ip))
        coi_stdout = proc.stdout.read() if proc.stdout else ""
        pytest.fail(
            f"Found {rules_after} orphaned nft rules for {container_ip} after SIGINT.\n"
            f"container rules:\n{orphaned}\n"
            f"coi stdout:\n{coi_stdout}\n"
            f"coi stderr:\n{run_stderr.read_text()}"
        )
