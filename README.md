<p align="center">
  <img src="misc/logo.png" alt="Coi (Code on Incus) logo" width="350">
</p>

# Coi (Code on Incus)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Go Version](https://img.shields.io/github/go-mod/go-version/coipond/coi)](https://golang.org/)
[![Latest Release](https://img.shields.io/github/v/release/coipond/coi)](https://github.com/coipond/coi/releases)
[![Join the chat at https://slack.karafka.io](https://raw.githubusercontent.com/karafka/misc/master/slack.svg)](https://slack.karafka.io)

**Give the agent a machine. Just not yours.**

`coi` runs your AI coding tool (Claude Code, Codex, opencode, opencode2, pi, omp, goose) inside its own isolated Linux system: a full-OS container with root access, systemd, Docker, and the freedom to install anything. The agent works like it would on a real server, but it cannot touch your host and cannot see your credentials. Turn on security monitoring and `coi` also pauses or kills the container on its own if the agent does something dangerous.

One command drops you into a coding session. Your project is mounted, file permissions just work, and your SSH keys, tokens, and environment variables never enter the container unless you explicitly say so.

<p align="center">
  <a href="https://www.youtube.com/watch?v=t78-JUnTK5Q">
    <img src="https://img.youtube.com/vi/t78-JUnTK5Q/maxresdefault.jpg" alt="BetterStack video about Coi" width="600">
  </a>
  <br>
  <em>Watch the BetterStack video about Coi</em>
</p>

![Demo](misc/demo.gif)

## Get Started in Three Commands

```bash
# 1. Install
curl -fsSL https://raw.githubusercontent.com/coipond/coi/master/install.sh | bash

# 2. Build the base image (first time only, ~5-10 min)
coi build

# 3. Start coding, from any project directory
cd your-project
coi shell
```

Your agent now runs in an isolated container with your project at `/workspace`, correct file ownership (no more `chown`), Docker and `gh` available inside, and every workspace change saved back to the host. It has no access to your host SSH keys, environment variables, or credentials.

> Requires Linux with [Incus](https://linuxcontainers.org/incus/docs/main/installing/). On macOS, see [Install on macOS](#install-on-macos).

### Install on macOS

Coi needs Linux, so on a Mac it runs in a [Lima](https://lima-vm.io) VM. One command sets it up, in about 10 minutes, and installs a `coi` command that runs Coi in the VM, in your current folder:

```bash
curl -fsSL https://raw.githubusercontent.com/coipond/coi/master/install-macos.sh | bash
```

- **Needs** macOS 13+, [Homebrew](https://brew.sh) and about 15 GB free disk (the install uses about 10 GB).
- **The VM shares your home folder read-write**, so your projects must be under it. The VM is not an extra security boundary: the container is, as on Linux.
- **The VM gets a quarter of your Mac's memory** (4 GB on a 16 GB Mac).
- **To remove everything:** `install-macos.sh uninstall`.

Options, disk and memory use, troubleshooting, and Colima or OrbStack instead: [macOS Setup Guide](https://github.com/coipond/coi/wiki/macOS-Setup-Guide).

## Who Coi Is For

- You run AI coding agents and want them to have full machine access (root, Docker, package managers, services) without risking your host.
- You want to know when an agent does something suspicious, not find out after the fact.
- You run several agents in parallel and need them isolated from each other.
- You want persistent dev environments that survive restarts, not throwaway containers that lose your setup every time.
- You care about your credentials never ending up inside an agent-controlled environment.

## Features

- **Real machine, not a locked box** — Incus system containers give the agent a full OS: root, systemd, native Docker, package managers, services.
- **Correct file ownership** — workspace edits land on the host owned by you, with no `chown` dance.
- **Credentials stay home** — SSH keys, tokens, `.env`, and host environment variables never enter the container unless you mount or forward them, and `coi shell` lists every grant at startup.
- **Active defense (opt-in)** — monitoring is off by default. Set `[monitoring] enabled = true` (and `[monitoring.nft] enabled = true` for the kernel-level network monitor) and coi catches reverse shells, C2, exfiltration, and DNS tunneling in real time, then auto-pauses on HIGH and auto-kills on CRITICAL (a persistent container is paused, not deleted). `coi shell` and `coi run` say so when a `restricted`, `allowlist` or `none` session runs without it.
- **Network isolation** — nftables egress control in five modes (open, learn, restricted, allowlist, none), DNS pinning, and per-host port scoping.
- **Container or VM** — `[container] backend = "vm"` runs the session in an Incus VM with its own kernel instead of a container; see [Running in a VM](#running-in-a-vm).
- **Parallel agents** — several slots per project, each with its own home directory, isolated from one another.
- **Persistent or ephemeral** — keep a box with its installed packages, or discard it on exit; workspace files and session history are always saved, and any session resumes with full history.
- **Profiles** — reusable named setups (image, tool, limits, network, build scripts, agent instructions) applied with a single flag, with inheritance.
- **Supply-chain guards** — git hooks and IDE configs mounted read-only, protected paths, and a branch guard that blocks direct commits and pushes to `main`.
- **Headless and auditable** — run prompts to completion for cron and CI (exit codes propagate; 124 when `max_duration` stops the run), stream a JSONL threat log to your SIEM (with monitoring on), and diagnose the setup with `coi health`.

## Running in a VM

By default a session runs in an Incus system container (shared host kernel). Set the backend to `vm` to run it in an Incus VM (QEMU/KVM) with its own guest kernel:

```toml
# ~/.coi/config.toml (a project .coi/config.toml may choose "vm" but cannot undo it)
[container]
backend = "vm"
```

```bash
coi build            # builds the VM image coi-default-vm
coi shell            # the session runs in a VM
```

**Linux setup:** `/dev/kvm` usable by your user, the `vhost_vsock` module (`sudo modprobe vhost_vsock`), `virtiofsd`, Incus 7.7 or newer (the only version verified; older, or one whose version cannot be read, is refused by `coi shell`, `coi run`, `coi build` and `coi container launch`, and fails the `coi health` Incus check), and for protected paths `sudo setcap cap_linux_immutable=ep $(which coi)`. `coi health` checks each requirement (`VM KVM`, `VM vhost-vsock`, `VM virtiofsd`); with `backend = "vm"` its image checks look at `coi-default-vm`, and the four container probes (connectivity, network restriction, secret masking, host credential isolation) are reported as warnings `Not run: backend = vm (container probe)`, never as OK. A missing one fails the session with the reason; coi never falls back to a container or to emulation. macOS and nested virtualization are not supported: when `/dev/kvm` is missing on a Colima, Lima or OrbStack guest, the error adds that nested virtualization must be enabled for that guest, which is advice for the error, not support.

**What the VM adds:** a hypervisor boundary and a separate kernel, so kernel-level escapes of a shared-kernel container do not apply, with the same network modes, workspace ownership and eth0 anti-spoofing. The guest has IPv6 disabled.

**What phase 1 does not have:** protected paths are enforced by the host-side immutable bit only (the workspace share is read-write in the guest; absent protected paths are created first so they are protected too). Everything below is refused with the key named, all offenders listed at once, before anything is created (the one exception is the capability probe for protected paths: it creates, then removes, a `.coi-immutable-probe-*` file in the workspace, because the bit must be tested on the workspace's own filesystem): `[ports]`, `[[sockets]]`, `[ssh] forward_agent`, `[monitoring] enabled`, `[git] readonly`, `[security] secret_paths`, `reduce_kernel_surface` and `reduce_kernel_surface_strict`, `protected_paths` without `host_immutable = true`, a container-only `[limits]` key you set (`limits.cpu.allowance`, `limits.cpu.priority`, `limits.memory.enforce`, `limits.memory.swap`, `limits.processes`; the shipped defaults are unset for a VM), a git worktree workspace, a file in `[[mounts]]` (only directories are shared), `shift` in `[[mounts]]`, and an explicit `[container] docker = false` or `[security] passwordless_sudo = false` (the guest always has Docker, whose socket gives root). The built-in `hardened` profile sets four of the refused keys, `[security] secret_paths`, `reduce_kernel_surface`, `passwordless_sudo = false` and `[monitoring] enabled = true`, so `backend = "vm"` with `--profile hardened` is refused in phase 1, listing all four.

**Docker:** the guest always has Docker (the code user is in its docker socket group), so `docker = false` cannot be honoured and is refused.

**Other commands:** `coi top` leaves VMs out and refuses a named VM; `coi audit --follow` refuses a VM (`coi audit <name>` shows the host-side policy records); `coi container launch` and `coi container start` apply the same boot block and hardening to a VM as `coi shell`.

**Persistent VMs:** stopping a persistent VM and resuming it on the same slot works; it was checked by hand on a live VM, there is no automated test of it. Creating, listing, restoring and deleting a snapshot (`coi snapshot`) was checked the same way. `--stateful` is not verified in phase 1: coi adds no VM check and passes it to `incus snapshot create` unchanged, so Incus decides.

**Images:** the VM image is `<image>-vm` (`coi-default-vm`), built by `coi build` under `backend = "vm"`; a container image and a VM image are never swapped for each other. A missing VM image is reported as `coi-default-vm` (`run 'coi build' first`); coi cannot build a custom image for a VM, so it says so instead of offering a build.

## Profiles: Your Setups, One Flag

A profile is a reusable, named container setup: image, tool, resource limits, mounts, network mode, build scripts, and AI-agent instructions bundled into one template you apply with a single flag.

```bash
coi shell --profile rust-dev        # spin up your Rust environment, ready to go
coi profile create rust-dev         # scaffold a new profile, then edit its config.toml
coi profile list                    # see what you have
```

A profile is just a `config.toml`:

```toml
# ~/.coi/profiles/rust-dev/config.toml
inherits = "hardened"        # optional: build on another profile

[container]
image = "coi-default"
persistent = true            # keep the box (and its installed packages) between sessions

[tool]
name = "claude"

[limits.cpu]
count = "4"

[limits.memory]
limit = "8GiB"

[network]
mode = "restricted"          # open / learn / restricted / allowlist / none
```

Profiles support inheritance, ship AI-agent context files, and can carry their own build scripts, so "my hardened Python box with these limits and these tools" becomes one word. A built-in `hardened` preset locks a session down for untrusted code. See the [Profiles](https://github.com/coipond/coi/wiki/Profiles) wiki page for the full reference, the `hardened` preset, and the schema. To have your coding agent write a profile for you, give it the [coi-profile skill](skills/coi-profile/SKILL.md): it checks its work against `coi schema profile` and `coi validate profile`.

## Supported AI Tools

- Claude Code (default)
- Codex CLI (opt-in at build time)
- opencode (OpenCode v1, opt-in at build time)
- opencode2 (OpenCode v2)
- pi
- omp (Oh My Pi, opt-in at build time)
- goose (opt-in at build time)

An opt-in tool must be in `[container.build] agents` (e.g. `agents = ["claude", "codex"]`) before `coi build`; a persistent container keeps the image it was created from. If the configured tool is not installed, `coi shell` and `coi run --prompt` print how to add it instead of bash's `command not found`.

Pick one in config or a profile:

```toml
# ~/.coi/config.toml or ./.coi/config.toml
[tool]
name = "claude"              # or "codex", "opencode", "opencode2", "pi", "omp", "goose"
permission_mode = "bypass"   # run autonomously ("bypass") or ask first ("interactive")
```

Aider and Cursor are on the way. See the [Supported Tools](https://github.com/coipond/coi/wiki/Supported-Tools) wiki page for per-tool auth, and [Container Lifecycle and Sessions](https://github.com/coipond/coi/wiki/Container-Lifecycle-and-Sessions#running-a-different-ai-tool-in-the-same-container) for running two tools in the same persistent container.

## Everyday Commands

```bash
coi shell                 # interactive AI session (Claude Code by default)
coi run -- npm test       # run any command in the sandbox (streams output, propagates exit code; 124 at max_duration)
coi run --prompt-name nightly   # run the agent headlessly from a predefined prompt
coi top                   # per-container CPU/memory/IO, resolved to workspace + alias
coi monitor               # real-time security dashboard
coi list --all            # active containers + saved sessions
coi attach                # attach to a running session
coi audit                 # stream the JSONL threat-event log (pipe into a SIEM or jq)
coi shutdown / coi kill   # stop or force-kill containers
coi clean                 # remove stopped containers, not persistent ones (add --orphans for orphaned resources)
```

Drop a `.coi/config.toml` in any repo to auto-configure `coi` for that project, so teams share one image, network mode, and limits. A `.coi` in the current directory owned by neither the current user nor root is skipped with a warning. Run `coi <command> --help` for any command. To run agents unattended with headless prompts and cron, see [Headless Orchestration](https://github.com/coipond/coi/wiki/Headless-Orchestration).

## Documentation

The README is the pitch; the wiki is the manual. Everything lives there in full:

- [Configuration](https://github.com/coipond/coi/wiki/Configuration) — the complete config reference, precedence, and per-repo setup
- [Profiles](https://github.com/coipond/coi/wiki/Profiles) — reusable setups, the `hardened` preset, inheritance, and the JSON schema
- [Supported Tools](https://github.com/coipond/coi/wiki/Supported-Tools) — per-tool auth and configuration
- [Headless Orchestration](https://github.com/coipond/coi/wiki/Headless-Orchestration) — `coi run --prompt`, predefined prompts, and cron
- [Network Isolation](https://github.com/coipond/coi/wiki/Network-Isolation) — restricted, allowlist, and open modes, DNS pinning, egress and per-host port controls
- [Security Monitoring](https://github.com/coipond/coi/wiki/Security-Monitoring) and [Audit Log](https://github.com/coipond/coi/wiki/Audit-Log) — threat detection, automated response, and the event format
- [Security Best Practices](https://github.com/coipond/coi/wiki/Security-Best-Practices) — protected paths, the trust model, hardening
- [Container Lifecycle and Sessions](https://github.com/coipond/coi/wiki/Container-Lifecycle-and-Sessions) — ephemeral vs. persistent, resume, aliases, running multiple tools in one box
- [Resource and Time Limits](https://github.com/coipond/coi/wiki/Resource-and-Time-Limits), [Snapshot Management](https://github.com/coipond/coi/wiki/Snapshot-Management), [Image Management](https://github.com/coipond/coi/wiki/Image-Management)
- [File Transfer](https://github.com/coipond/coi/wiki/File-Transfer), [Tmux Automation](https://github.com/coipond/coi/wiki/Tmux-Automation), [Container Operations](https://github.com/coipond/coi/wiki/Container-Operations)
- [macOS Setup Guide](https://github.com/coipond/coi/wiki/macOS-Setup-Guide) — running Coi on a Mac in a Lima VM: options, disk and memory use, troubleshooting
- [System Health Check](https://github.com/coipond/coi/wiki/System-Health-Check) — `coi health` diagnoses your setup end-to-end
- [Troubleshooting](https://github.com/coipond/coi/wiki/Troubleshooting), [FAQ](https://github.com/coipond/coi/wiki/FAQ), [Migration Guide](https://github.com/coipond/coi/wiki/Migration-Guide)

## Why Incus, Not Docker?

Incus (a modern LXD fork) gives you system containers, which behave like lightweight VMs (a real init system and full OS userspace) while sharing the host kernel, so they start in seconds, instead of Docker's application containers. That means one clean isolation layer running a full OS with native Docker inside, correct file ownership on the host by default, and no Docker Desktop, no vendor lock-in, and no opaque VM nesting. It is Linux-native and fully open source. More in the [FAQ](https://github.com/coipond/coi/wiki/FAQ).

## Coi vs. the Alternatives

| Capability | Coi | Docker Sandbox | Bare Metal |
|------------|-----|----------------|------------|
| Credential isolation | Default (never exposed) | Partial | None |
| Real-time threat detection | Kernel-level (nftables), opt-in | No | No |
| Reverse-shell / exfil response | Auto-kill / auto-pause, opt-in | No | No |
| Network isolation | nftables (3 modes) | Basic | No |
| Supply-chain protection | Git hooks / IDE configs read-only | No | No |
| Audit logging | JSONL forensics | No | No |
| Runs on Linux natively | Yes | microVM only on macOS/Windows | - |

## Getting Help

- Slack: [Join the Coi community](https://slack.karafka.io) to ask questions, report issues, and share feedback
- GitHub Issues: [Open an issue](https://github.com/coipond/coi/issues) for bugs and feature requests
- Wiki: [Browse the documentation](https://github.com/coipond/coi/wiki)
- Docs source: [coipond/coi-wiki](https://github.com/coipond/coi-wiki) — edit the docs by pull request
