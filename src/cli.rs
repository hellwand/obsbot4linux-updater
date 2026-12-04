// SPDX-License-Identifier: GPL-3.0-or-later

//! Argument parsing and output.
//!
//! `build` and `dry-run` never touch a device. Only `flash` and `resume2`, each behind
//! `--i-understand-the-risk` and a typed confirmation, talk to the camera.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use obsbot4linux_updater::error::{Error, Result};
use obsbot4linux_updater::flash::{self, PhaseJob, Plan, Stage};
use obsbot4linux_updater::interrupt::SigintGuard;
use obsbot4linux_updater::lease::{self, Lease, Outcome};
use obsbot4linux_updater::mtp::{PollEnd, StorageInfo};
use obsbot4linux_updater::report::{self, PollMeter, SendMeter};
use obsbot4linux_updater::transition::{Bus, SysBus, Transition, with_next_step};
use obsbot4linux_updater::trigger::{self, Xu};

/// Output must never panic: once a flash has started, a closed terminal or a broken pipe
/// (`println!` panics on EPIPE/EIO) must not kill the process between two operations. Write
/// errors are ignored.
macro_rules! out {
    ($($a:tt)*) => {{
        let _ = writeln!(std::io::stdout(), $($a)*);
    }};
}

macro_rules! err {
    ($($a:tt)*) => {{
        let _ = writeln!(std::io::stderr(), $($a)*);
    }};
}

/// Like `err!` without the newline (progress lines that rewrite themselves).
macro_rules! err_inline {
    ($($a:tt)*) => {{
        let _ = write!(std::io::stderr(), $($a)*);
    }};
}

#[derive(Parser)]
#[command(
    name = "obsbot4linux-updater",
    version,
    about = "Update the OBSBOT Tiny 2 Lite firmware from Linux (private; can brick the camera)"
)]
struct Cli {
    /// Also print the protocol detail (MTP operations, raw status words, endpoint 0x86 events)
    #[arg(long, short, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write the phase-1 Ugsys package (offline, touches no device)
    Build {
        /// Official firmware .bin
        firmware: PathBuf,
        /// Known-good Ugsys package of the same version (header source)
        reference: PathBuf,
        /// Output file
        #[arg(default_value = "out.ugsys")]
        out: PathBuf,
    },
    /// Validate the inputs and print the plan; touches no device at all
    DryRun {
        firmware: PathBuf,
        reference: PathBuf,
        #[command(flatten)]
        transition: TransitionArgs,
    },
    /// Flash the camera over USB (DANGEROUS, no known automatic recovery)
    Flash {
        firmware: PathBuf,
        reference: PathBuf,
        /// Required. A failed flash can brick the camera; recovery is OBSBOT Center
        #[arg(long)]
        i_understand_the_risk: bool,
        #[command(flatten)]
        transition: TransitionArgs,
    },
    /// Continue at phase 2 on a stage-2 gadget that is already present (DANGEROUS: sends
    /// the full firmware)
    Resume2 {
        firmware: PathBuf,
        reference: PathBuf,
        /// Required, as for `flash`
        #[arg(long)]
        i_understand_the_risk: bool,
        #[command(flatten)]
        transition: TransitionArgs,
    },
}

/// The limits of the phase transitions (see `transition.rs`). The cadence itself follows
/// OBSBOT Center and is not configurable.
#[derive(Args)]
struct TransitionArgs {
    /// Give up polling phase 1 after this many seconds (an error, never success)
    #[arg(long, default_value_t = 180)]
    phase1_cap: u64,
    /// Give up polling phase 2 after this many seconds
    #[arg(long, default_value_t = 600)]
    phase2_cap: u64,
    /// Seconds to wait for the webcam after phase 2
    #[arg(long, default_value_t = 240)]
    webcam_wait: u64,
}

impl TransitionArgs {
    fn build(&self) -> Transition {
        let mut t = Transition {
            webcam_return: Duration::from_secs(self.webcam_wait),
            ..Default::default()
        };
        t.phase1_poll.cap = Duration::from_secs(self.phase1_cap);
        t.phase2_poll.cap = Duration::from_secs(self.phase2_cap);
        t
    }
}

pub fn run() -> i32 {
    let cli = Cli::parse();
    report::set_verbose(cli.verbose);
    let result = match cli.command {
        Cmd::Build {
            firmware,
            reference,
            out,
        } => build(&firmware, &reference, &out),
        Cmd::DryRun {
            firmware,
            reference,
            transition,
        } => dry_run(&firmware, &reference, &transition.build()),
        Cmd::Flash {
            firmware,
            reference,
            i_understand_the_risk,
            transition,
        } => flash(
            &firmware,
            &reference,
            i_understand_the_risk,
            &transition.build(),
        ),
        Cmd::Resume2 {
            firmware,
            reference,
            i_understand_the_risk,
            transition,
        } => resume2(
            &firmware,
            &reference,
            i_understand_the_risk,
            &transition.build(),
        ),
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            err!("error: {e}");
            1
        }
    }
}

fn build(firmware: &Path, reference: &Path, out: &Path) -> Result<()> {
    let plan = Plan::load(firmware, reference)?;
    std::fs::write(out, &plan.package)?;
    out!("wrote {} ({} bytes)", out.display(), plan.package.len());
    Ok(())
}

fn print_plan(plan: &Plan, transition: &Transition) {
    for line in plan.describe(transition, report::verbose()) {
        out!("{line}");
    }
}

fn dry_run(firmware: &Path, reference: &Path, transition: &Transition) -> Result<()> {
    let plan = Plan::load(firmware, reference)?;
    print_plan(&plan, transition);
    out!("Dry run: nothing was sent, no device was opened.");
    Ok(())
}

/// The first safety gate of every command that talks to the camera: the flag. Checked before
/// the lease, so a run without it does not disturb the daemon.
fn require_risk_flag(verb: &str, understood: bool) -> Result<()> {
    if !understood {
        return Err(Error::Invalid(format!(
            "refusing to {verb} without --i-understand-the-risk"
        )));
    }
    Ok(())
}

/// The lease on the camera's USB path, taken before the typed confirmation so that a refusal
/// shows before the user types the phrase. `None`: no daemon, nothing to lease from.
fn take_lease(socket: Option<&Path>, usb_path: &str) -> Result<Option<Lease>> {
    match lease::acquire(socket, usb_path)? {
        Outcome::Held(lease) => {
            out!("lease held on {}", lease.path());
            Ok(Some(*lease))
        }
        Outcome::NoDaemon(why) => {
            out!("{why}");
            Ok(None)
        }
    }
}

/// The second safety gate, after [`require_risk_flag`]: the exact typed phrase
/// `<verb> <firmware name>`.
fn confirm(plan: &Plan, verb: &str) -> Result<()> {
    err_inline!(
        "\nWARNING: this flashes the camera over USB. A failure can brick it; no automatic\n\
         recovery exists (OBSBOT Center on Windows is the fallback; a VM with USB\n\
         passthrough works). Only official firmware. The camera must stay connected and powered throughout.\n\n\
         Type EXACTLY '{verb} {}' to proceed: ",
        plan.firmware_name
    );
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if answer.trim() != format!("{verb} {}", plan.firmware_name) {
        return Err(Error::Invalid("aborted".into()));
    }
    Ok(())
}

fn flash(
    firmware: &Path,
    reference: &Path,
    understood: bool,
    transition: &Transition,
) -> Result<()> {
    let plan = Plan::load(firmware, reference)?;
    print_plan(&plan, transition);
    require_risk_flag("flash", understood)?;
    // Only reads /dev/v4l and sysfs links; sends nothing to the camera.
    let node = trigger::webcam_node().ok_or(Error::NoCamera)?;
    let usb_path = lease::usb_path_of_video(&node, Path::new("/sys/class/video4linux"))
        .ok_or_else(|| Error::Invalid(format!("cannot find the USB path of {}", node.display())))?;
    let socket = lease::socket_path();
    let mut lease = take_lease(socket.as_deref(), &usb_path)?;
    confirm(&plan, "flash")?;
    let _no_ctrl_c = SigintGuard::install()?;
    match lease.as_mut() {
        Some(lease) => lease.check_before_trigger()?,
        None => lease::check_still_no_daemon(socket.as_deref())?,
    }

    let bus = SysBus;
    if report::verbose() {
        out!("[1/7] trigger -> MTP gadget mode");
    } else {
        out!("Switching the camera into update mode...");
    }
    trigger::trigger()?;
    let gadget = transition.wait_gadget_appear(&bus)?;
    if report::verbose() {
        out!("      gadget at bus{} dev{}", gadget.busnum, gadget.devnum);
    }

    if report::verbose() {
        out!(
            "[2-5/7] phase 1: send {}, rename to {}, poll until done",
            plan.ugsys_name,
            plan.firmware_name
        );
    } else {
        out!("Phase 1 of 2: installing the update package...");
    }
    let end = flash::send_phase(
        &gadget,
        &PhaseJob {
            steps: &flash::phase1_steps(),
            filename: &plan.ugsys_name,
            blob: &plan.package,
            rename_to: Some(&plan.firmware_name),
            stage: Stage::One,
            poll: transition.phase1_poll,
            previous: None,
            on_storage: Some(&print_capacity),
        },
        &mut progress(1, &plan.ugsys_name),
        &mut flashing(1),
    )
    .map_err(|e| with_next_step(e, &bus))?;
    phase_end(end);
    // Without an observed `done` nothing is continued automatically.
    flash::require_done(end)?;

    if report::verbose() {
        out!("      device released; waiting for a freshly enumerated stage-2 gadget");
    } else {
        out!("Waiting for the camera to restart...");
    }
    let stage2 = transition
        .wait_next_gadget(&bus, &gadget)
        .map_err(|e| with_next_step(e, &bus))?;
    if report::verbose() {
        out!(
            "      stage 2 gadget at bus{} dev{}",
            stage2.busnum,
            stage2.devnum
        );
    }
    phase2(
        &plan,
        transition,
        &bus,
        &stage2,
        Some(&gadget),
        lease.as_mut(),
    )
}

/// Continue at phase 2 on the stage-2 gadget that is present right now. The gadget is only
/// assumed to be stage 2 until phase 2 reads its storage (GetStorageInfo) and refuses
/// anything that looks like stage 1.
fn resume2(
    firmware: &Path,
    reference: &Path,
    understood: bool,
    transition: &Transition,
) -> Result<()> {
    let plan = Plan::load(firmware, reference)?;
    print_plan(&plan, transition);
    let bus = SysBus;
    // Only looks at sysfs; if nothing is there, there is nothing to resume and no prompt.
    let gadget = bus.gadget().ok_or(Error::NoGadget)?;
    if report::verbose() {
        out!(
            "resume: phase 2 only, on the gadget at bus{} dev{} (must report the stage-2 storage)",
            gadget.busnum,
            gadget.devnum
        );
    } else {
        out!("Resuming at phase 2 of 2 on the camera that is already in update mode.");
    }
    require_risk_flag("resume2", understood)?;
    let usb_path = gadget.usb_path().ok_or_else(|| {
        Error::Invalid(format!(
            "cannot find the USB path of {}",
            gadget.sysfs.display()
        ))
    })?;
    let mut lease = take_lease(lease::socket_path().as_deref(), usb_path)?;
    confirm(&plan, "resume2")?;
    let _no_ctrl_c = SigintGuard::install()?;
    std::thread::sleep(transition.session_delay);
    phase2(&plan, transition, &bus, &gadget, None, lease.as_mut())
}

fn phase2(
    plan: &Plan,
    transition: &Transition,
    bus: &dyn Bus,
    stage2: &obsbot4linux_updater::usbfs::Gadget,
    previous: Option<&obsbot4linux_updater::usbfs::Gadget>,
    lease: Option<&mut Lease>,
) -> Result<()> {
    if report::verbose() {
        out!(
            "[6/7] phase 2: send {} ({} bytes), poll until done",
            plan.firmware_name,
            plan.firmware.len()
        );
    } else {
        out!("Phase 2 of 2: installing the firmware...");
    }
    let end = flash::send_phase(
        stage2,
        &PhaseJob {
            steps: &flash::phase2_steps(),
            filename: &plan.firmware_name,
            blob: &plan.firmware,
            rename_to: None,
            stage: Stage::Two,
            poll: transition.phase2_poll,
            previous,
            on_storage: Some(&print_capacity),
        },
        &mut progress(2, &plan.firmware_name),
        &mut flashing(2),
    )?;
    phase_end(end);

    if report::verbose() {
        out!("[7/7] waiting for the camera to return as a webcam");
    } else {
        out!("Waiting for the camera to come back as a webcam...");
    }
    if let Err(e) = transition.wait_webcam(bus) {
        // Say what the flash itself did; the missing webcam is a separate problem.
        err!(
            "flash result: {}; but the camera did not return as a webcam",
            flash::flash_result(end)
        );
        return Err(e);
    }
    // The status read talks to the camera: only under the lease, if there is one.
    if let Some(lease) = lease
        && let Err(why) = lease.check_before_status(lease::webcam_usb_path().as_deref())
    {
        out!(
            "{} Status read skipped: {why}; check the camera with `obsbot4linux status`",
            flash::result_line(end, &plan.version, report::verbose())
        );
        return Ok(());
    }
    let status = Xu::open().and_then(|x| x.status());
    out!(
        "{}",
        flash::completion_report(end, &status, &plan.version, report::verbose())
    );
    Ok(())
}

/// The camera's storage figures are protocol detail: only with `--verbose`.
fn print_capacity(info: &StorageInfo) {
    if report::verbose() {
        out!(
            "      gadget storage: MaxCapacity {} bytes, free {} bytes",
            info.max_capacity,
            info.free_space
        );
    }
}

fn progress(phase: u8, name: &str) -> impl FnMut(usize, usize) + use<> {
    let mut meter = SendMeter::new(
        phase,
        name,
        std::io::stderr().is_terminal(),
        report::verbose(),
    );
    let start = Instant::now();
    move |sent, total| {
        if let Some(text) = meter.update(sent, total, start.elapsed().as_secs()) {
            err_inline!("{text}");
        }
    }
}

fn flashing(phase: u8) -> impl FnMut(u64, &obsbot4linux_updater::mtp::PollEvent) + use<> {
    let mut meter = PollMeter::new(phase, std::io::stderr().is_terminal(), report::verbose());
    move |secs, event| {
        if let Some(text) = meter.update(secs, event) {
            err_inline!("{text}");
        }
    }
}

fn phase_end(end: PollEnd) {
    // Ends the in-place poll line; off a terminal the meter already ended its line.
    if std::io::stderr().is_terminal() || report::verbose() {
        err!();
    }
    match end {
        PollEnd::Done if report::verbose() => out!("      flash reported: done"),
        // The meter already printed "installed after N s".
        PollEnd::Done => {}
        PollEnd::DeviceGone => out!(
            "      !! the device vanished before it reported done; completion was NOT observed"
        ),
    }
}
