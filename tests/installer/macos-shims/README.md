# macOS shims

Stand-ins for the macOS commands `install-macos.sh` asks about the machine
(`uname -s`, `sw_vers`, `sysctl hw.*`), so the installer runs on Linux as if on
a Mac. Put this folder first on `PATH`. Everything else (Lima, bash, coreutils)
stays real, which is what lets CI boot a real Lima VM on a Linux runner and run
the Mac installer end to end; only Apple's `vz` VM type has to be swapped for
`qemu` (`COI_VM_TYPE=qemu`).

Used by `internal/installer/install_macos_sh_test.go` and
`.github/workflows/install-macos.yml`.

Overrides: `FAKE_MAC_VERSION` (default 15.5), `FAKE_MAC_ARCH` (default: the real
`uname -m`, with `aarch64` reported as `arm64` like a Mac), `FAKE_MAC_NCPU`,
`FAKE_MAC_MEMSIZE` (bytes).
