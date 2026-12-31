<p align="center">
  <img src="misc/logo.png" alt="Coi (Code on Incus) logo" width="350">
</p>

# Coi (Code on Incus)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Go Version](https://img.shields.io/github/go-mod/go-version/coipond/coi)](https://golang.org/)
[![Latest Release](https://img.shields.io/github/v/release/coipond/coi)](https://github.com/coipond/coi/releases)
[![Join the chat at https://slack.karafka.io](https://raw.githubusercontent.com/karafka/misc/master/slack.svg)](https://slack.karafka.io)

**Give the agent a machine. Just not yours.**

`coi` runs your AI coding tool (Claude Code, Codex, opencode, opencode2, pi, omp, goose) inside its own isolated Linux system: a full-OS container with root access, systemd, Docker, and the freedom to install anything. The agent works like it would on a real server, but it cannot touch your host and cannot see your credentials beyond the AI tool's own and the project you mount. Turn on security monitoring and `coi` also pauses or kills the container on its own if the agent does something dangerous.

One command drops you into a coding session. Your project is mounted, file permissions just work, and your SSH keys, tokens, and environment variables from outside the project never enter the container unless you explicitly say so (only `TERM` passes). The agent can read every file in the mounted project, `.env` included, unless `[security] secret_paths` masks it; by default, only the AI tool's own credentials are copied in, and every process the agent starts can read them: see [Limits and Non-Goals](https://github.com/coipond/coi/wiki/Limits-and-Non-Goals).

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

Your agent now runs in an isolated container with your project at `/workspace`, correct file ownership (no more `chown`), Docker and `gh` available inside, and every workspace change saved back to the host. It has no access to your host SSH keys or environment variables (except `TERM`); by default, only the AI tool's own credentials are copied in.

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
- You care about your credentials never ending up inside an agent-controlled environment beyond the AI tool's own.

## Features

- **Real machine, not a locked box** — Incus system containers give the agent a full OS: root, systemd, native Docker, package managers, services.
- **Correct file ownership** — workspace edits land on the host owned by you, with no `chown` dance.
- **Credentials stay home** — SSH keys, tokens, `.env`, and host environment variables from outside your project never enter the container unless you mount or forward them (only `TERM` passes); by default, only the AI tool's own credentials are copied in, and `coi shell` lists every grant at startup.
- **Active defense (opt-in)** — monitoring is off by default. Set `[monitoring] enabled = true` (and `[monitoring.nft] enabled = true` for the kernel-level network monitor) and coi catches reverse shells, C2, exfiltration, and DNS tunneling in real time, then auto-pauses on HIGH (`auto_pause_on_high`) and auto-kills on CRITICAL (`auto_kill_on_critical`; a container the check before the kill sees as persistent is paused, not deleted). `coi shell` and `coi run` say so when a `restricted`, `allowlist` or `none` session runs without it.
- **Network isolation** — nftables egress control in five modes (open, learn, restricted, allowlist, none), DNS pinning, and per-host port scoping.
- **Parallel agents** — several slots per project, each with its own home directory, isolated from one another.
- **Persistent or ephemeral** — keep a box with its installed packages, or discard it on exit; workspace files and session history are always saved, and any session resumes with full history.
- **Profiles** — reusable named setups (image, tool, limits, network, build scripts, agent instructions) applied with a single flag, with inheritance.
- **Supply-chain guards** — git hooks and IDE configs mounted read-only, protected paths, and a branch guard that blocks direct commits and pushes to `main`.
- **Headless and auditable** — run prompts to completion for cron and CI (exit codes propagate; 124 when `max_duration` stops the run), stream a JSONL threat log to your SIEM (with monitoring on), and diagnose the setup with `coi health`.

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

An opt-in tool must be in `[container.build] agents` (e.g. `agents = ["claude", "codex"]`) before `coi build`; a persistent container keeps the image it was created from. If the configured tool is not installed, `coi shell` prints how to add it instead of bash's `command not found`. `coi run --prompt` prints the same hint for the tools it can run headlessly; for a tool it cannot run headlessly, it exits 2 before starting any container work.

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

Drop a `.coi/config.toml` in any repo to auto-configure `coi` for that project, so teams share one image, network mode, and limits. A `.coi` in the current directory or in the `-w`/alias workspace owned by neither the current user nor root is skipped with a warning. Run `coi <command> --help` for any command. To run agents unattended with headless prompts and cron, see [Headless Orchestration](https://github.com/coipond/coi/wiki/Headless-Orchestration).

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
| Credential isolation | Partial (by default, only the AI tool's own credentials are copied in) | Partial | None |
| Real-time threat detection | Kernel-level (nftables), opt-in | No | No |
| Reverse-shell / exfil response | Auto-kill / auto-pause, opt-in | No | No |
| Network isolation | nftables (3 modes) | Default-deny policy (3 presets) | No |
| Supply-chain protection | Git hooks / IDE configs read-only | Clone mode: host repo read-only, opt-in | No |
| Audit logging | JSONL forensics | Network policy log (sbx policy log) | No |
| Runs on Linux natively | Yes | Yes - microVM (Ubuntu 24.04+, KVM) | - |

## Getting Help

- Slack: [Join the Coi community](https://slack.karafka.io) to ask questions, report issues, and share feedback
- GitHub Issues: [Open an issue](https://github.com/coipond/coi/issues) for bugs and feature requests
- Wiki: [Browse the documentation](https://github.com/coipond/coi/wiki)
- Docs source: [coipond/coi-wiki](https://github.com/coipond/coi-wiki) — edit the docs by pull request
