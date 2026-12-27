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
    wait_for_marker,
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

    # coi run logs its launch and the applied network isolation to stderr;
    # the file is read while the run is in flight.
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

    try:
        # Wait for the isolation marker before reading any rule: the container
        # IP is readable before apply-network runs, so a rule a previous
        # container left on a recycled IP would otherwise be counted as this
        # run's own, and a SIGINT before apply-network leaves that rule behind.
        assert wait_for_marker(run_stderr, proc), (
            f"network isolation was not applied (exit {proc.poll()}).\n"
            f"stderr:\n{run_stderr.read_text()}"
        )
        match = re.search(r"Launching container (\S+) from image", run_stderr.read_text())
        assert match, f"launch log lacks the container name.\nstderr:\n{run_stderr.read_text()}"
        container_name = match.group(1)

        # The container's own IP and rule count, read while it runs: the IP
        # comes from the container itself, so rules of other containers are
        # never mistaken for this run's. A failed nft listing raises out of
        # the wait.
        container_ip, rules_before = wait_for_rules_for_ip(coi_binary, container_name)
        assert container_ip, (
            f"Container {container_name} never got an IP (exit {proc.poll()}).\n"
            f"stderr:\n{run_stderr.read_text()}"
        )
        assert rules_before > 0, (
            f"Expected nft rules for {container_ip} before SIGINT, found none "
            f"(exit {proc.poll()}).\nstderr:\n{run_stderr.read_text()}"
        )

        # Send SIGINT to simulate Ctrl+C.
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            pytest.fail("coi run did not exit within 30s after SIGINT")
    finally:
        # Stop the run on every path: a failed check above must not leave
        # coi run alive while the fixture deletes its container.
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    # Retry for up to 20s: the scan-delete loop in Go can take up to ~2s per
    # teardown; on loaded CI runners rule deletion may lag further behind
    # process exit.  20s gives comfortable headroom.
    deadline = time.time() + 20
    rules_after = container_forward_rule_count(container_ip)
    while rules_after > 0 and time.time() < deadline:
        time.sleep(1)
        rules_after = container_forward_rule_count(container_ip)

    if rules_after > 0:
        orphaned = "\n".join(text for _, text in container_forward_rules(container_ip))
        coi_stdout = proc.stdout.read() if proc.stdout else ""
        pytest.fail(
            f"Found {rules_after} orphaned nft rules for {container_ip} after SIGINT.\n"
            f"container rules:\n{orphaned}\n"
            f"coi stdout:\n{coi_stdout}\n"
            f"coi stderr:\n{run_stderr.read_text()}"
        )
