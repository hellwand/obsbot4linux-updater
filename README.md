# obsbot4linux-updater

Firmware updater for the OBSBOT Tiny 2 Lite on Linux, in Rust: it flashes an official OBSBOT
firmware file without OBSBOT Center or Windows. It is the companion of
[obsbot4linux](https://github.com/hellwand/obsbot4linux) (camera control), but a separate tool.

**Unofficial.** This project is not affiliated with, endorsed by or supported by OBSBOT. Use it
at your own risk: a failed flash can leave the camera unusable. It has been tested only on the
Tiny 2 Lite with firmware 6.2.8.1. Other models and firmware versions are untested; do not use
it on them.

## Install

Download a package from the [releases](https://github.com/hellwand/obsbot4linux-updater/releases)
(x86_64 and aarch64; `SHA256SUMS` lists the checksums), then install it, with `VER` set to the
release's version (for example `VER=0.1.0`):

```sh
sudo apt install ./obsbot4linux-updater_${VER}_amd64.deb             # Debian, Ubuntu (arm64 too)
sudo dnf install ./obsbot4linux-updater-$VER-1.x86_64.rpm            # Fedora, openSUSE: zypper install
sudo pacman -U obsbot4linux-updater-$VER-1-x86_64.pkg.tar.zst        # Arch Linux, Arch Linux ARM (aarch64)
tar -xzf obsbot4linux-updater-$VER-x86_64-linux.tar.gz               # tarball, see below
```

Check the download first. The checksum and the build provenance attestation (made by the
release workflow) tie the file to this repository's workflow run:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify obsbot4linux-updater-$VER-1-x86_64.pkg.tar.zst --repo hellwand/obsbot4linux-updater
```

The Arch package of a release candidate is named without the "-" (`0.1.0rc.1`). The deb, rpm
and tarball binaries need glibc 2.34 or newer (Debian 12, Ubuntu 22.04, Fedora 35, RHEL 9 or
openSUSE Leap 15.6 and newer); the Arch package is built on current Arch.

The packages install `/usr/bin/obsbot4linux-updater` and the udev rule
`/usr/lib/udev/rules.d/70-obsbot-usbfs.rules` (see below). They run no script: replug the
camera, or run `sudo udevadm control --reload && sudo udevadm trigger`, for the rule to apply.
From the tarball, put the binary on your `PATH` and install the rule by hand (below).

Build from source (a Rust toolchain with 1.88 or newer), then install the udev rule by hand:

```sh
cargo build --release --locked      # target/release/obsbot4linux-updater
cd packaging/arch && makepkg -si    # Arch package of the committed HEAD
```

## Usage

```
obsbot4linux-updater build   <firmware.bin> <reference.ugsys> [out.ugsys]   # offline
obsbot4linux-updater dry-run <firmware.bin> <reference.ugsys>               # offline, opens no device
obsbot4linux-updater flash   <firmware.bin> <reference.ugsys> --i-understand-the-risk
obsbot4linux-updater resume2 <firmware.bin> <reference.ugsys> --i-understand-the-risk   # phase 2 only
```

- `<firmware.bin>`: an official OBSBOT `.bin`. `<reference.ugsys>`: OBSBOT Center's Ugsys
  package of the same version (supplies the 0x2000-byte header; the payload and all
  checksums come from the `.bin`). Neither file belongs in this repo. The `.bin` must carry
  its official name (`<model>_<region>_<hw>_<version>_<release>.bin`); object names come from
  the header strings, and a mislabelled file is refused. Region, hardware and release must
  match the reference, and its UPDATERFS descriptor must describe this firmware.
- `build` writes the phase-1 package; for 6.2.8.1 it is byte-identical to Center's.
- `dry-run` validates both files, builds the package and prints the plan: firmware file,
  model, the version it installs, and the expected duration. The camera's current version is
  not read before flashing, so only the new one is shown.
- `--verbose` (`-v`, any command) adds the protocol detail: the operation-level plan and
  timing table, the camera's storage figures, raw status words (`busy 01060601`) while it
  installs, the status block at the end, and the endpoint 0x86 events. Without it the output is
  plain language and fits on one screen. Progress redraws in place on a terminal; in a pipe
  or log file it prints one line per 10 %.
- `flash` follows OBSBOT Center's operation sequence and timing (`src/flash.rs` has the
  pauses, `src/transition.rs` the phase transitions). The flash runs in two phases: after
  each, the status is polled (every 2 s in phase 1, 3 s in phase 2, 2 s timeout) until the
  camera reports done; a timeout, empty read or MTP error is not completion. Then the tool
  waits for the camera to re-enumerate and opens the new device (new bus/device address; the
  old one is refused). Both phases print the gadget's capacity and check GetStorageInfo
  before sending: free space must hold the file, phase 1 requires exactly the stage-1
  capacity (50,331,648 bytes), phase 2 refuses it. Limits: `--phase1-cap` (180 s),
  `--phase2-cap` (600 s), `--webcam-wait` (240 s); exceeding one is an error.
- If phase 1 ends by the device vanishing without ever reporting done, the tool stops on
  purpose. `resume2` then continues at phase 2 when a stage-2 gadget is present (flag plus
  typed `resume2 <firmware name>`). It reads the gadget's storage and refuses one that looks
  like stage 1; only use it after a flash stopped between the phases.
- `build` and `dry-run` never open a USB or V4L2 device.

### Interruption

Ctrl-C is refused during `flash`/`resume2` (with a notice); Ctrl-Z, Ctrl-\ and a closed
terminal (SIGHUP) are ignored, because stopping in the middle of a flash is the dangerous
thing. SIGTERM is the emergency stop. Since Linux 5.17 the usbfs bulk ioctl waits killably,
so it should take effect at once (likely; not verified); on an older kernel it waits for the
transfer timeout (20 s). Never stop a run during send or poll unless you have to.

### udev rule

[`70-obsbot-usbfs.rules`](70-obsbot-usbfs.rules) gives the logged-in user usbfs access
(`uaccess`) and keeps MTP, gphoto2 and udisks off the camera. The packages install it; for a
tarball or a source build, install it with
`sudo install -m 644 70-obsbot-usbfs.rules /etc/udev/rules.d/`, then
`sudo udevadm control --reload && sudo udevadm trigger`. Only the updater needs it;
obsbot4linux works through `/dev/video0` without it.

If you installed the rule by hand before using the packages, remove
`/etc/udev/rules.d/70-obsbot-usbfs.rules`: a copy in `/etc` overrides the packaged one.

## Safety

`flash` can brick the camera. It prints the plan, needs `--i-understand-the-risk`, and then
the typed confirmation `flash <firmware name>`. Run `dry-run` first. Do not run
`flash`/`resume2` unless you can afford a camera that does not come back and have read the
recovery section below.

## Pre-flight checklist

1. Run `dry-run` with your two files; expect the plan (firmware, model, new version,
   expected duration; with `--verbose` also the operation list and timing table), and no
   error.
2. Have a way to recover ready: OBSBOT Center on Windows (a VM with USB passthrough works)
   with the same firmware file. See Recovery.
3. Stop everything else that talks to the camera. Stopping obsbot4linux is not needed with
   obsbot4linux 1.3 or newer: before the typed confirmation the updater takes a device lease
   from its daemon, which then leaves the camera alone until the updater exits. With an older
   daemon running the updater refuses and tells you to update it or stop
   `obsbot4linux.socket` and `obsbot4linux.service`; with no daemon running it goes on
   without a lease. Optionally stop `gvfs-mtp-volume-monitor.service`. Check that nothing
   other than obsbot4linuxd holds the camera's `/dev/video*` nodes (`fuser -v /dev/video*`).
4. Block sleep and shutdown for the duration, for example
   `systemd-inhibit --what=sleep:idle:shutdown --why="OBSBOT flash" sleep 3600`, and use a
   stable power supply and a direct USB port (no hub).
5. Optionally capture the USB traffic (`usbmon` and `tshark`) and run the tool under
   `script -q -c "..." log.txt` to keep a record; do not pipe it through `tee`, the
   confirmation prompt needs a real tty.
6. Run `flash`, then type `flash <firmware name>` when asked, and keep the window visible.

What to expect: the whole run takes about 2-3 minutes. The camera becomes an MTP gadget within
seconds (limit 45 s); phase 1 sends about 13 MB and is done after roughly 10 s; the camera
re-enumerates (about 20 s); phase 2 sends about 92 MB and is done after roughly a minute; the
webcam returns (limit 240 s) and the last line reads `Done. Firmware <version> is installed
and the camera is back.` (the raw status block is printed only with `--verbose`, or when
completion was not observed). If the tool stops with a timeout before anything is sent, the camera
is still a webcam and nothing has happened. Any other failure: do not retry blindly, keep
the log, replug the camera and use the recovery below. Phase 2 stopping after phase 1 is
what `resume2` is for.

## Recovery

Replug the camera, then run a manual firmware upgrade in OBSBOT Center on Windows (a VM with
the camera passed through is enough). Stuck gadget states have so far recovered this way.

## Development

```
OBSBOT_FW=/path/to/Obsbot_ty2lite_OA_E_PW103_6.2.8.1_release.bin \
OBSBOT_UGSYS=/path/to/Ugsys_Obsbot_ty2lite_OA_E_PW103_6.2.8.1_release.bin \
cargo test                   # offline suite
cargo test -- --ignored      # oracle tests, need the two files above
```

The oracle tests (byte-identical package, real header names) are `#[ignore]`d with a reason
and fail loudly if the variables are missing. Tests never use hardware. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

GPL-3.0-or-later, see [LICENSE](LICENSE).
