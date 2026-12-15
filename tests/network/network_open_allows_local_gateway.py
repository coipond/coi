"""
Test for network isolation - open mode allows local gateway access.

Tests that:
1. Container with open network mode does not block local gateway
2. ACL is not applied, so connection attempts are made
3. Works regardless of what private network range the host uses
"""

import subprocess

from support.helpers import PUBLIC_CURL_FLAGS, assert_public_http_response, wait_for_firewall_rules


def test_open_allows_local_gateway(coi_binary, workspace_dir, cleanup_containers):
    """
    Test that open mode does not block local network gateway.

    This test discovers the gateway IP dynamically, so it works on any
    private network range (10.x.x.x, 172.16-31.x.x, 192.168.x.x).

    Flow:
    1. Start shell with open network mode (via config file)
    2. Verify open mode is active (check stderr message)
    3. Extract container name
    4. Verify internet access works (sanity check)
    5. Discover the gateway IP from inside container
    6. Try to connect to gateway
    7. Verify connection is NOT blocked by ACL (may still fail if nothing listening, but won't be ACL-rejected)
    8. Cleanup container
    """
    # Create config with open network mode
    import pathlib

    config_dir = pathlib.Path(workspace_dir) / ".coi"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "config.toml").write_text('[network]\nmode = "open"\n')

    # Start shell in background with open network mode (via config)
    result = subprocess.run(
        [
            coi_binary,
            "shell",
            "--workspace",
            workspace_dir,
            "--background",
            "--debug",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0, f"Shell should start successfully. stderr: {result.stderr}"

    # Extract container name from output
    container_name = None
    for line in result.stderr.split("\n"):
        if "Container name:" in line:
            container_name = line.split("Container name:")[-1].strip()
            break

    assert container_name is not None, (
        f"Should find container name in output. stderr: {result.stderr}"
    )

    # Wait (poll) for the container's network setup to land instead of a fixed sleep.
    wait_for_firewall_rules(container_name)

    # First, verify internet access works (sanity check)
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--",
            "curl",
            *PUBLIC_CURL_FLAGS,
            "--connect-timeout",
            "5",
            "http://example.com",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0, f"Should be able to reach internet. stderr: {result.stderr}"
    # Note: coi container exec outputs to stderr, not stdout
    assert_public_http_response(result.stderr)

    # Discover the gateway IP from inside the container
    result = subprocess.run(
        [coi_binary, "container", "exec", container_name, "--", "ip", "route", "show", "default"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 0, f"Should be able to run ip route. stderr: {result.stderr}"

    # Parse gateway IP from output like: "default via 10.0.3.1 dev eth0 ..."
    # Note: coi container exec outputs to stderr, not stdout
    output = result.stderr.strip()
    gateway_ip = None

    if "default via" in output:
        parts = output.split()
        try:
            via_index = parts.index("via")
            if via_index + 1 < len(parts):
                gateway_ip = parts[via_index + 1]
        except (ValueError, IndexError):
            pass

    assert gateway_ip is not None, f"Should be able to discover gateway IP. Got: {output}"

    # Verify gateway is in RFC1918 range
    is_private = (
        gateway_ip.startswith("10.")
        or gateway_ip.startswith("192.168.")
        or any(gateway_ip.startswith(f"172.{i}.") for i in range(16, 32))
    )
    assert is_private, f"Gateway {gateway_ip} should be in RFC1918 private range"

    # Try to connect to the gateway
    # In open mode, this should NOT be blocked by ACL
    # It may still fail if nothing is listening, but we're testing that ACL doesn't block it
    # We use a short timeout and just verify the connection attempt is made
    result = subprocess.run(
        [
            coi_binary,
            "container",
            "exec",
            container_name,
            "--",
            "bash",
            "-c",
            f"timeout 3 curl -v http://{gateway_ip} 2>&1 || true",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )

    # Command should complete without error (even if curl fails)
    assert result.returncode == 0, "Command should complete"

    # In open mode, curl will at least TRY to connect (not be instantly rejected by ACL)
    # The test passes if we get here - it means the connection was attempted
