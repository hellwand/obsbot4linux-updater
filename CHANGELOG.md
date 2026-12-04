# Changelog

All notable changes to obsbot4linux-updater. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] - 2026-12-04

First stable release: installs official OBSBOT firmware on the Tiny 2 Lite from Linux (tested
with firmware 6.2.8.1), as packages for Arch, Debian/Ubuntu and Fedora (x86_64 and aarch64).
Works on its own; with obsbot4linux 1.3.0 or newer running, the daemon lends the camera to the
updater for the flash. Verified by two real flashes on 2026-12-04, the second from the installed
0.1.0-rc.1 Arch package.

### Added

- `build`, `dry-run`, `flash` and `resume2` for the OBSBOT Tiny 2 Lite (tested with firmware 6.2.8.1): builds the phase-1 package from an official `.bin` and its reference `.ugsys`, and flashes in two phases in OBSBOT Center's sequence and timing.
- Safety gates: `--i-understand-the-risk` plus a typed confirmation, GetStorageInfo checks before each phase, bounded waits, Ctrl-C refused during a flash.
- Device lease from the obsbot4linux daemon (1.3 or newer; built against `obsbot-proto` 1.3.0), so the daemon need not be stopped.
- Plain-language output: plan, progress per phase and a one-line result by default; protocol detail (MTP operations, status words, interrupt events, status block) with `--verbose` (#9).
- Release packages: `.tar.gz`, `.deb`, `.rpm` and Arch packages for x86_64 and aarch64 with `SHA256SUMS` and build provenance attestations; they install the udev rule `70-obsbot-usbfs.rules` (#11).

### Fixed

- The flash warning and the timeout hints name "OBSBOT Center on Windows" as the recovery path (a VM with USB passthrough works) instead of one particular machine setup.
