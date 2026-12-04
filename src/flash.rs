// SPDX-License-Identifier: GPL-3.0-or-later

//! The two-phase flash: the plan, the operation tables replayed against the gadget, and
//! the transfer of one phase.
//!
//! The tables are the operation sequence OBSBOT Center performs, taken from the reference capture
//! (session 0 = phase 1, session 1 = phase 2): operation codes, literal parameters, literal
//! payloads (the four 0x9700 frames) and the pauses between operations are fixed. What the
//! host computes itself: the session's transaction ids (counted from 0 per session, as
//! Center does), the storage id and object handle learned from the camera's answers, the
//! ObjectInfo dataset, the blob and the rename target. The replay ends after the last step;
//! the flash-status polls (0x9701) are not in the tables but run by
//! [`crate::mtp::Session::poll_until_done`] (first poll immediately, then Center's cadence,
//! and in phase 2 Center's GetStorageInfo after the first poll).
//!
//! Pacing matters: run 5 hung at the rename, and the one thing that differed from Center was
//! timing (back-to-back operations where Center waits ~2 s, ~5.3 s and ~2.3 s). The pauses
//! are therefore [`Item::Wait`] entries in the tables, each with the capture frames it was
//! measured from.
//!
//! Which phase runs when, and how the next stage is recognised, is not decided here; see
//! [`crate::transition`].

use std::path::Path;
use std::time::Duration;

use crate::clock::{Clock, SystemClock};
use crate::error::{Error, Result};
use crate::mtp::{
    self, ObjectInfo, PollConfig, PollEnd, PollEvent, Session, StorageInfo, Transport, VENDOR_9700,
    mtp_string,
};
use crate::transition::{self, Transition};
use crate::ugsys::{self, Header};
use crate::usbfs::{self, Gadget, UsbfsDevice};

/// MaxCapacity of the stage-1 gadget's storage (the reference capture, txn 0x06 of device 14).
pub const STAGE1_CAPACITY: u64 = 50_331_648;
/// MaxCapacity of the stage-2 gadget's storage (the reference capture, txn 0x06 of device 15).
pub const STAGE2_CAPACITY: u64 = 335_544_320;

/// Which gadget a phase expects to talk to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    One,
    Two,
}

/// Parameter of a replayed operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arg {
    Lit(u32),
    /// Storage id, learned from GetStorageIDs.
    Storage,
    /// Object handle, learned from the SendObjectInfo response.
    Handle,
}

/// Out-data of a replayed operation. Operations whose data phase goes device to host have
/// theirs read and discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload {
    None,
    Raw(&'static [u8]),
    /// The ObjectInfo dataset we build.
    ObjectInfo,
    /// The file being sent (Ugsys package / firmware).
    Blob,
    /// The new filename, as an MTP string.
    Rename,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub op: u16,
    pub params: &'static [Arg],
    pub data: Payload,
}

/// A pause between two operations, as Center takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pause {
    pub dur: Duration,
    /// Where the number comes from.
    pub why: &'static str,
}

/// One entry of a phase table: an operation or a pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    Op(Step),
    Wait(Pause),
}

const fn step(op: u16, params: &'static [Arg], data: Payload) -> Step {
    Step { op, params, data }
}

const fn op(code: u16, params: &'static [Arg], data: Payload) -> Item {
    Item::Op(step(code, params, data))
}

const fn wait(ms: u64, why: &'static str) -> Item {
    Item::Wait(Pause {
        dur: Duration::from_millis(ms),
        why,
    })
}

use Arg::{Handle, Lit, Storage};
use Payload::{Blob, ObjectInfo as ObjInfo, Raw, Rename};

/// The four 0x9700 device-info queries Center issues per session, replayed verbatim from
/// the reference capture (each carries one aa-frame).
pub const VENDOR_QUERIES: [&[u8]; 4] = [
    &[
        0xaa, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x91, 0x5c, 0x0a, 0x0d, 0x08, 0x18,
    ],
    &[
        0xaa, 0x01, 0x01, 0x00, 0x0c, 0x00, 0xc1, 0x50, 0x0a, 0x0d, 0x08, 0x04,
    ],
    &[
        0xaa, 0x01, 0x02, 0x00, 0x0c, 0x00, 0xc0, 0x96, 0x0a, 0x0d, 0x48, 0x19,
    ],
    &[
        0xaa, 0x01, 0x03, 0x00, 0x0c, 0x00, 0x31, 0x53, 0x0a, 0x0d, 0xc8, 0x18,
    ],
];

/// Session opening, both phases.
const OPEN: [Item; 3] = [
    op(0x1002, &[Lit(1)], Payload::None),      // OpenSession
    op(0x1001, &[], Payload::None),            // GetDeviceInfo
    op(0x1014, &[Lit(0xd402)], Payload::None), // GetDevicePropDesc
];

/// Storage discovery and the vendor queries, both phases. The first GetStorageInfo is the
/// stage check (see [`check_storage`]).
const SETUP: [Item; 8] = [
    op(0x9801, &[Lit(0x3000)], Payload::None), // GetObjectPropsSupported
    op(0x9801, &[Lit(0x3001)], Payload::None),
    op(0x1004, &[], Payload::None),        // GetStorageIDs -> Storage
    op(0x1005, &[Storage], Payload::None), // GetStorageInfo -> stage check
    op(VENDOR_9700, &[], Raw(VENDOR_QUERIES[0])),
    op(VENDOR_9700, &[], Raw(VENDOR_QUERIES[1])),
    op(VENDOR_9700, &[], Raw(VENDOR_QUERIES[2])),
    op(VENDOR_9700, &[], Raw(VENDOR_QUERIES[3])),
];

/// The object transfer, both phases.
const SEND: [Item; 2] = [
    op(0x100c, &[Storage, Lit(0xffff_ffff)], ObjInfo), // SendObjectInfo -> Handle
    op(0x100d, &[], Blob),                             // SendObject
];

/// The property reads Center performs after the transfer, before it polls.
const POST_TRANSFER: [Item; 9] = [
    op(0x9802, &[Lit(0xdc44), Lit(0x3000)], Payload::None), // GetObjectPropDesc
    op(0x9802, &[Lit(0xdc02), Lit(0x3000)], Payload::None),
    op(0x9802, &[Lit(0xdc02), Lit(0x3001)], Payload::None),
    op(
        0x9805,
        &[Handle, Lit(0), Lit(0xdc02), Lit(0), Lit(0)],
        Payload::None,
    ), // GetObjectPropList
    op(0x9802, &[Lit(0xdc01), Lit(0x3000)], Payload::None),
    op(0x9802, &[Lit(0xdc07), Lit(0x3000)], Payload::None),
    op(0x9802, &[Lit(0xdc0b), Lit(0x3000)], Payload::None),
    op(0x9802, &[Lit(0xdc41), Lit(0x3000)], Payload::None),
    op(
        0x9805,
        &[Handle, Lit(0), Lit(0xffff_ffff), Lit(0), Lit(0)],
        Payload::None,
    ),
];

/// Phase 1 only: after the property reads, up to the rename.
const PHASE1_TAIL: [Item; 7] = [
    // GetStorageInfo (txn 0x16): unlike phase 2's, it has a 100-byte data phase here (capture
    // 17, frame 2360). Only the first GetStorageInfo of a phase is checked, not this one.
    op(0x1005, &[Storage], Payload::None),
    // Reference capture, device 14: reply to txn 0x16 at 234.099, GetObjectHandles (txn 0x17) at
    // 236.073: 1.974 s. Run 5 sent it back to back.
    wait(
        2000,
        "phase 1, before GetObjectHandles: 234.099 -> 236.073 = 1.974 s",
    ),
    op(0x1007, &[Storage, Lit(0), Lit(0xffff_ffff)], Payload::None), // GetObjectHandles
    op(
        0x9805,
        &[Handle, Lit(0), Lit(0xffff_ffff), Lit(0), Lit(0)],
        Payload::None,
    ),
    op(0x9804, &[Handle, Lit(0xdc07)], Rename), // SetObjectPropValue: rename
    op(
        0x9805,
        &[Handle, Lit(0), Lit(0xdc02), Lit(0), Lit(0)],
        Payload::None,
    ),
    op(
        0x9805,
        &[Handle, Lit(0), Lit(0xffff_ffff), Lit(0), Lit(0)],
        Payload::None,
    ),
];

/// Phase 1: the Ugsys package, renamed to the firmware name.
pub fn phase1_steps() -> Vec<Item> {
    [
        &OPEN[..],
        &SETUP,
        // Reference capture, device 14: last 0x9700 reply at 227.374, SendObjectInfo at 232.660.
        &[wait(
            5300,
            "phase 1, before SendObjectInfo: 227.374 -> 232.660 = 5.286 s",
        )],
        &SEND,
        &POST_TRANSFER,
        &PHASE1_TAIL,
    ]
    .concat()
}

/// Phase 2: the firmware under its final name; no rename.
pub fn phase2_steps() -> Vec<Item> {
    [
        &OPEN[..],
        // Reference capture, device 15: GetDevicePropDesc reply at 266.778, next command (the
        // first GetObjectPropsSupported) at 267.699. Center reads descriptors in between
        // (not replicated); phase 1 has only 0.056 s here.
        &[wait(
            900,
            "phase 2, before GetObjectPropsSupported: 266.778 -> 267.699 = 0.921 s",
        )],
        &SETUP,
        // Reference capture, device 15: last 0x9700 reply at 267.899, SendObjectInfo at 270.171.
        &[wait(
            2300,
            "phase 2, before SendObjectInfo: 267.899 -> 270.171 = 2.272 s",
        )],
        &SEND,
        &POST_TRANSFER,
    ]
    .concat()
}

/// The operations of a table, without the pauses.
pub fn ops(items: &[Item]) -> Vec<Step> {
    items
        .iter()
        .filter_map(|i| match i {
            Item::Op(s) => Some(*s),
            Item::Wait(_) => None,
        })
        .collect()
}

/// Everything derived from the inputs, before any device is touched.
#[derive(Debug)]
pub struct Plan {
    pub firmware_name: String,
    /// The version the file carries, "6.2.8.1". The camera's current version is not read
    /// before flashing, so this is the only version the plan can name.
    pub version: String,
    pub firmware: Vec<u8>,
    pub ugsys_name: String,
    pub package: Vec<u8>,
}

impl Plan {
    /// Reads and validates both files and builds the package; errors on a version
    /// mismatch or a foreign file.
    ///
    /// The object names come from the firmware's own header strings (model, region,
    /// hardware, version, release), never from the path on disk. The file on disk must carry
    /// that name, so a renamed or mislabelled file is refused instead of sent.
    pub fn load(fw_path: &Path, reference_path: &Path) -> Result<Self> {
        let firmware = std::fs::read(fw_path)?;
        let reference = std::fs::read(reference_path)?;
        let package = ugsys::build(&firmware, &reference)?;
        let header = Header::parse(&firmware)?;
        let firmware_name = header.firmware_name();
        let version = header.version_string();
        let on_disk = fw_path
            .file_name()
            .ok_or_else(|| Error::Invalid("firmware path has no file name".into()))?
            .to_string_lossy();
        if on_disk != firmware_name {
            return Err(Error::Invalid(format!(
                "the file is called {on_disk:?} but its header says it is {firmware_name:?}; \
                 refusing (rename it only if you are sure which firmware it is)"
            )));
        }
        u32::try_from(firmware.len())
            .map_err(|_| Error::Invalid("firmware larger than 4 GiB".into()))?;
        Ok(Self {
            ugsys_name: header.ugsys_name(),
            firmware_name,
            version,
            firmware,
            package,
        })
    }

    /// The human-readable plan, nothing in it is sent by describing it. By default the
    /// summary a user can act on; `verbose` adds the operation-level plan and timing.
    pub fn describe(&self, transition: &Transition, verbose: bool) -> Vec<String> {
        let mut lines = vec![
            format!("Firmware:         {}", self.firmware_name),
            "Model:            OBSBOT Tiny 2 Lite".to_owned(),
            format!("New version:      {}", self.version),
            "Expected duration: about 2-3 minutes; do not unplug the camera.".to_owned(),
        ];
        if !verbose {
            return lines;
        }
        lines.extend(self.describe_protocol(transition));
        lines
    }

    fn describe_protocol(&self, transition: &Transition) -> Vec<String> {
        let mut lines = vec![
            format!("Firmware size:    {} bytes", self.firmware.len()),
            format!(
                "Phase-1 package: {} ({} bytes)",
                self.ugsys_name,
                self.package.len()
            ),
            "Plan:".to_owned(),
            "  1. trigger -> MTP gadget mode (unit2/sel2: 0x0048=01, 0x0d/0x1848)".to_owned(),
            "  2. OpenSession; GetStorageIDs; GetStorageInfo (capacity must be exactly 50331648, free space >= package); replay of \
             the reference-capture phase-1 operations, with Center's pauses (5.3 s before \
             SendObjectInfo, 2.0 s before the rename sequence)"
                .to_owned(),
            format!(
                "  3. SendObjectInfo {:?} + SendObject ({} bytes)",
                self.ugsys_name,
                self.package.len()
            ),
            format!(
                "  4. SetObjectPropValue -> rename to {:?}",
                self.firmware_name
            ),
            "  5. poll 0x9701 in the open session, first poll right away, until 00 00 00 00 \
             (never CloseSession); release. If the device vanishes without 'done': STOP (use \
             resume2)"
                .to_owned(),
            "  6. wait for a freshly enumerated gadget (new bus/device address), then OpenSession"
                .to_owned(),
            format!(
                "  7. GetStorageInfo (must be the stage-2 storage, free space >= firmware); \
                 SendObjectInfo {:?} + SendObject ({} bytes) with Center's pauses (0.9 s, 2.3 s), \
                 poll 0x9701 until done",
                self.firmware_name,
                self.firmware.len()
            ),
            "  8. camera returns as a webcam; read status".to_owned(),
            "Timing:".to_owned(),
        ];
        lines.extend(transition.describe().into_iter().map(|l| format!("  {l}")));
        lines
    }
}

/// Refuses to send when the storage the camera reports does not fit the phase.
///
/// * every phase: the free space must hold the object;
/// * phase 1: the capacity must be exactly the stage-1 gadget's, 50,331,648 bytes (capture
///   17). Anything else is not the gadget the trigger is supposed to produce;
/// * phase 2 (also `resume2`): the capacity must not be the stage-1 gadget's. Stage 2 reports
///   335,544,320 bytes (the reference capture); the 92.5 MB firmware only fits that, and sending it to a
///   stage-1 gadget is exactly the mistake `resume2` could make.
pub fn check_storage(info: &StorageInfo, stage: Stage, blob_len: u64) -> Result<()> {
    if stage == Stage::One && info.max_capacity != STAGE1_CAPACITY {
        return Err(Error::Invalid(format!(
            "the gadget reports {} bytes of storage; phase 1 needs the stage-1 gadget, which \
             reports exactly {STAGE1_CAPACITY}. Refusing to send.",
            info.max_capacity
        )));
    }
    if stage == Stage::Two && info.max_capacity <= STAGE1_CAPACITY {
        return Err(Error::Invalid(format!(
            "the gadget reports {} bytes of storage, which is the stage-1 size \
             ({STAGE1_CAPACITY}); phase 2 needs the stage-2 gadget ({STAGE2_CAPACITY}). \
             Refusing to send.",
            info.max_capacity
        )));
    }
    if info.free_space < blob_len {
        return Err(Error::Invalid(format!(
            "the gadget reports {} bytes free, the object is {blob_len} bytes. Refusing to send.",
            info.free_space
        )));
    }
    Ok(())
}

/// What one phase transfers.
pub struct PhaseJob<'a> {
    pub steps: &'a [Item],
    /// Object name in SendObjectInfo.
    pub filename: &'a str,
    pub blob: &'a [u8],
    /// Target of the rename step, if the table has one.
    pub rename_to: Option<&'a str>,
    /// Which gadget this phase expects; checked against GetStorageInfo before anything is
    /// sent.
    pub stage: Stage,
    /// How to poll for completion afterwards.
    pub poll: PollConfig,
    /// The device the previous phase used; this phase refuses it.
    pub previous: Option<&'a Gadget>,
    /// Called with the first GetStorageInfo of the phase before it is checked, so the
    /// reported capacity is visible even when the check refuses.
    pub on_storage: Option<&'a dyn Fn(&StorageInfo)>,
}

/// Values the replay learned from the camera.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Learned {
    pub storage: u32,
    pub handle: Option<u32>,
}

/// Replays the job's table in one session against `session`, substituting the dynamic
/// values and taking the pauses on `clock`. Ends right after the last step; polling for
/// completion follows in [`send_phase`].
///
/// The first GetStorageInfo is parsed and checked ([`check_storage`]) before anything else
/// goes out; SendObjectInfo without that check is refused.
pub fn run_steps<T: Transport>(
    session: &mut Session<T>,
    job: &PhaseJob,
    clock: &dyn Clock,
    progress: &mut dyn FnMut(usize, usize),
) -> Result<Learned> {
    let blob = job.blob;
    let mut storage: Option<u32> = None;
    let mut handle: Option<u32> = None;
    let mut checked = false;
    let size =
        u32::try_from(blob.len()).map_err(|_| Error::Invalid("blob larger than 4 GiB".into()))?;

    for item in job.steps {
        let s = match item {
            Item::Wait(p) => {
                clock.sleep(p.dur);
                continue;
            }
            Item::Op(s) => s,
        };
        if s.op == mtp::SEND_OBJECT_INFO && !checked {
            return Err(Error::Protocol(
                "SendObjectInfo without a storage check before it".into(),
            ));
        }
        let params = s
            .params
            .iter()
            .map(|a| match a {
                Arg::Lit(v) => Ok(*v),
                Arg::Storage => storage.ok_or_else(|| unresolved(s.op, "storage id")),
                Arg::Handle => handle.ok_or_else(|| unresolved(s.op, "object handle")),
            })
            .collect::<Result<Vec<u32>>>()?;

        let object_info;
        let name;
        let mut with_progress = false;
        let data: Option<&[u8]> = match s.data {
            Payload::None => None,
            Payload::Raw(b) => Some(b),
            Payload::ObjectInfo => {
                object_info = ObjectInfo::new(job.filename, size).encode()?;
                Some(&object_info)
            }
            Payload::Blob => {
                with_progress = true;
                Some(blob)
            }
            Payload::Rename => {
                let to = job
                    .rename_to
                    .ok_or_else(|| Error::Invalid("a rename step needs a target name".into()))?;
                name = mtp_string(to)?;
                Some(&name)
            }
        };

        let reply = if with_progress {
            session.transact_with_progress(s.op, &params, data, &mut *progress)?
        } else {
            session.transact(s.op, &params, data)?
        };
        if reply.code != mtp::RESP_OK {
            return Err(Error::Mtp {
                op: s.op,
                response: reply.code,
            });
        }
        match s.op {
            // GetStorageIDs: count, then the ids; the first one is used
            mtp::GET_STORAGE_IDS => {
                if let Some(d) = &reply.data
                    && d.len() >= 8
                    && u32::from_le_bytes([d[0], d[1], d[2], d[3]]) > 0
                {
                    storage = Some(u32::from_le_bytes([d[4], d[5], d[6], d[7]]));
                }
            }
            // The first GetStorageInfo decides whether this is the gadget the phase is meant
            // for. Later ones (phase 1 has one without a data phase) are not looked at.
            mtp::GET_STORAGE_INFO if !checked => {
                let d = reply.data.as_deref().ok_or_else(|| {
                    Error::Protocol("GetStorageInfo answered without a dataset".into())
                })?;
                let info = StorageInfo::parse(d)?;
                if let Some(f) = job.on_storage {
                    f(&info);
                }
                check_storage(&info, job.stage, blob.len() as u64)?;
                checked = true;
            }
            // SendObjectInfo response params: storage, parent, handle. Without them there is
            // nothing to send the object to: stop here, before any data goes out.
            mtp::SEND_OBJECT_INFO => handle = Some(mtp::object_handle(&reply)?.handle),
            _ => {}
        }
    }
    let storage = storage.ok_or_else(|| unresolved(mtp::GET_STORAGE_IDS, "storage id"))?;
    Ok(Learned { storage, handle })
}

fn unresolved(op: u16, what: &str) -> Error {
    Error::Protocol(format!(
        "operation {op:#06x} needs the {what}, not learned yet"
    ))
}

/// Phase 1 may only be followed by phase 2 when the camera said it was done. Ending by the
/// device vanishing means completion was not observed: stop, and let a human check that a
/// stage-2 gadget is there (`resume2` verifies it by its storage).
pub fn require_done(end: PollEnd) -> Result<()> {
    match end {
        PollEnd::Done => Ok(()),
        PollEnd::DeviceGone => Err(Error::Stopped(
            "phase 1: the device vanished before it ever reported done, so completion was NOT \
             observed. Not continuing automatically. Wait until the camera has re-enumerated, \
             check that it shows up as the MTP gadget (lsusb), then run `obsbot4linux-updater resume2 \
             <firmware> <reference> --i-understand-the-risk`; it refuses a gadget whose storage \
             is not the stage-2 one."
                .into(),
        )),
    }
}

/// What phase 2 ended with, in words.
pub fn flash_result(end: PollEnd) -> &'static str {
    match end {
        PollEnd::Done => "phase 2 reported done: the flash completed",
        PollEnd::DeviceGone => {
            "phase 2: the device vanished before it reported done (completion was NOT observed)"
        }
    }
}

/// The first sentence of the closing report. Plain by default; `--verbose` keeps the
/// protocol-level wording. Without an observed `done` it never claims an install.
pub fn result_line(end: PollEnd, version: &str, verbose: bool) -> String {
    match (end, verbose) {
        (PollEnd::Done, false) => {
            format!("Done. Firmware {version} is installed and the camera is back.")
        }
        (_, false) => format!("Flash result: {}. Camera is back.", flash_result(end)),
        (_, true) => format!("done; flash result: {}. Camera is back.", flash_result(end)),
    }
}

/// The closing line after the camera is back as a webcam. A failing status read after the
/// flash is a warning about the read, not a failed flash. The raw status block is shown
/// with `--verbose` or when completion was not observed (then it is the evidence).
pub fn completion_report<S: AsRef<[u8]>>(
    end: PollEnd,
    status: &Result<S>,
    version: &str,
    verbose: bool,
) -> String {
    let result = result_line(end, version, verbose);
    match status {
        Ok(s) if verbose || end != PollEnd::Done => {
            let s = s.as_ref();
            let head: String = s.iter().take(16).map(|b| format!("{b:02x}")).collect();
            format!("{result} Status block: {head}")
        }
        Ok(_) => result,
        Err(e) => format!(
            "{result} WARNING: reading its status block failed ({e}); that is not a flash \
             failure"
        ),
    }
}

/// Opens the gadget over usbfs, runs one phase (the replay, then polls 0x9701 in the same
/// session with the interface still claimed until done or the device is gone) and releases
/// the device when it returns. CloseSession is never sent: Center does not either.
pub fn send_phase(
    gadget: &Gadget,
    job: &PhaseJob,
    progress: &mut dyn FnMut(usize, usize),
    on_poll: &mut dyn FnMut(u64, &PollEvent),
) -> Result<PollEnd> {
    if let Some(previous) = job.previous {
        transition::require_new_address(previous, gadget)?;
    }
    let endpoints = usbfs::mtp_endpoints(&gadget.sysfs)?;
    // Per-bulk timeout outside the polls: the camera must answer promptly; a hang means a
    // stuck gadget. Polls set their own, shorter timeout (IN and OUT).
    let device = UsbfsDevice::open(gadget, endpoints, 20_000)?;
    let mut session = Session::new(device);
    // Drain the interrupt (event) endpoint for the whole phase. Without this the camera's MTP
    // responder blocks on an event and the flash stalls. Started here,
    // before the replay's OpenSession, so a read is posted from the start; it stops when the
    // session (and its device) drops at the end of the phase.
    session.start_event_reader()?;
    let clock = SystemClock::new();
    let learned = run_steps(&mut session, job, &clock, progress)?;
    session.poll_until_done(
        &job.poll,
        Some(learned.storage),
        &clock,
        &mut || gadget.is_present(),
        on_poll,
    )
    // `session` drops here: the interface is released and the node closed.
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::fake::FakeClock;
    use crate::mtp::fake::{FakeCamera, HANDLE, Logged, Poll, STAGE1_MAX, STAGE2_MAX, STORAGE};
    use std::rc::Rc;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// A job over `steps`; stage 2 for phase 2 tables, stage 1 otherwise.
    fn job<'a>(
        steps: &'a [Item],
        blob: &'a [u8],
        rename: Option<&'a str>,
        stage: Stage,
    ) -> PhaseJob<'a> {
        PhaseJob {
            steps,
            filename: "Ugsys_fw.bin",
            blob,
            rename_to: rename,
            stage,
            poll: if stage == Stage::One {
                PollConfig::phase1()
            } else {
                PollConfig::phase2()
            },
            previous: None,
            on_storage: None,
        }
    }

    /// A camera that reports the storage of `stage`.
    fn camera(stage: Stage) -> FakeCamera {
        FakeCamera {
            storage_info: Some(match stage {
                Stage::One => (STAGE1_MAX, STAGE1_MAX),
                Stage::Two => (STAGE2_MAX, STAGE2_MAX),
            }),
            ..Default::default()
        }
    }

    fn run_with(
        cam: FakeCamera,
        steps: &[Item],
        blob: &[u8],
        rename: Option<&str>,
        stage: Stage,
    ) -> (Result<Learned>, Session<FakeCamera>) {
        let mut s = Session::new(cam);
        let r = run_steps(
            &mut s,
            &job(steps, blob, rename, stage),
            &FakeClock::default(),
            &mut |_, _| {},
        );
        (r, s)
    }

    fn run(steps: &[Item], blob: &[u8], rename: Option<&str>) -> Vec<Logged> {
        let stage = if rename.is_some() {
            Stage::One
        } else {
            Stage::Two
        };
        let (r, s) = run_with(camera(stage), steps, blob, rename, stage);
        r.unwrap();
        s.into_transport().log
    }

    #[test]
    fn tables_follow_reference_capture() {
        let p1 = ops(&phase1_steps());
        let p2 = ops(&phase2_steps());
        assert_eq!(p1.len(), 13 + 9 + 6);
        assert_eq!(p2.len(), 13 + 9);
        assert_eq!(
            p1[0],
            step(0x1002, &[Lit(1)], Payload::None),
            "starts with OpenSession"
        );
        assert_eq!(
            p1[..22],
            p2[..22],
            "the phases share every operation up to the poll/rename tail"
        );
        for steps in [&p1, &p2] {
            assert_eq!(
                steps.iter().filter(|s| s.data == Payload::Blob).count(),
                1,
                "exactly one object transfer"
            );
        }
        // only phase 1 renames; phase 2 sends under the final name and polls instead
        assert_eq!(p1.iter().filter(|s| s.data == Payload::Rename).count(), 1);
        assert_eq!(p2.iter().filter(|s| s.data == Payload::Rename).count(), 0);
        // the flash-status polls belong to the poller, not to the replay
        for steps in [&p1, &p2] {
            assert!(!steps.iter().any(|s| s.op == mtp::VENDOR_9701));
        }
    }

    #[test]
    fn the_tables_carry_centers_pauses_where_the_capture_has_them() {
        // Reference capture: phase 1 waits 5.3 s before SendObjectInfo and 2.0 s between its
        // GetStorageInfo (txn 0x16) and GetObjectHandles (0x17); phase 2 waits 2.3 s before
        // SendObjectInfo (and 0.9 s before its first property query). Run 5 sent everything
        // back to back and the camera stopped answering at the rename.
        fn pauses(items: &[Item]) -> Vec<(u16, Duration)> {
            // (op after the pause, length)
            items
                .windows(2)
                .filter_map(|w| match w {
                    [Item::Wait(p), Item::Op(next)] => Some((next.op, p.dur)),
                    _ => None,
                })
                .collect()
        }
        assert_eq!(
            pauses(&phase1_steps()),
            [(0x100c, ms(5300)), (0x1007, ms(2000))]
        );
        assert_eq!(
            pauses(&phase2_steps()),
            [(0x9801, ms(900)), (0x100c, ms(2300))]
        );
        for item in phase1_steps().iter().chain(&phase2_steps()) {
            if let Item::Wait(p) = item {
                assert!(p.why.contains("->"), "every pause names its capture frames");
            }
        }
        // no two pauses in a row
        for steps in [phase1_steps(), phase2_steps()] {
            assert!(
                !steps
                    .windows(2)
                    .any(|w| matches!(w, [Item::Wait(_), Item::Wait(_)]))
            );
        }
    }

    #[test]
    fn the_replay_takes_the_pauses_on_the_clock_between_the_right_operations() {
        for (steps, stage, rename, expected) in [
            (
                phase1_steps(),
                Stage::One,
                Some("fw.bin"),
                vec![(0x100c, 5300), (0x1007, 2000)],
            ),
            (
                phase2_steps(),
                Stage::Two,
                None,
                vec![(0x9801, 900), (0x100c, 2300)],
            ),
        ] {
            let clock = Rc::new(FakeClock::default());
            let mut s = Session::new(FakeCamera {
                clock: Some(clock.clone()),
                ..camera(stage)
            });
            run_steps(
                &mut s,
                &job(&steps, &[1; 10], rename, stage),
                &*clock,
                &mut |_, _| {},
            )
            .unwrap();
            let log = s.into_transport().log;
            // the gap before an operation is the pause (nothing else advances this clock)
            for (op, millis) in expected {
                let idx = log
                    .iter()
                    .rposition(|l| l.op == op)
                    .expect("operation present");
                // GetObjectPropsSupported occurs twice; the pause is before the first
                let idx = if op == 0x9801 {
                    log.iter().position(|l| l.op == op).unwrap()
                } else {
                    idx
                };
                assert_eq!(
                    log[idx].at - log[idx - 1].at,
                    ms(millis),
                    "pause before {op:#06x}"
                );
            }
            let total: Duration = clock.sleeps.borrow().iter().sum();
            let want: u64 = steps
                .iter()
                .filter_map(|i| match i {
                    Item::Wait(p) => Some(p.dur.as_millis() as u64),
                    _ => None,
                })
                .sum();
            assert_eq!(total, ms(want), "no other sleeping in the replay");
        }
    }

    #[test]
    fn vendor_queries_are_the_four_captured_frames() {
        let hexes: Vec<String> = VENDOR_QUERIES.iter().map(hex::encode).collect();
        assert_eq!(
            hexes,
            [
                "aa0100000c00915c0a0d0818",
                "aa0101000c00c1500a0d0804",
                "aa0102000c00c0960a0d4819",
                "aa0103000c0031530a0dc818",
            ]
        );
    }

    #[test]
    fn phase1_replay_substitutes_learned_values() {
        // The point of the dynamic values: handle and storage come from the camera's own
        // answers, the blob and names from the plan.
        let blob = vec![7u8; 600];
        let log = run(&phase1_steps(), &blob, Some("fw.bin"));
        assert_eq!(log.len(), ops(&phase1_steps()).len());

        let info = log.iter().find(|l| l.op == mtp::SEND_OBJECT_INFO).unwrap();
        assert_eq!(info.params, vec![STORAGE, 0xffff_ffff]);
        assert_eq!(
            info.data.as_deref(),
            Some(&ObjectInfo::new("Ugsys_fw.bin", 600).encode().unwrap()[..])
        );
        let send = log.iter().find(|l| l.op == mtp::SEND_OBJECT).unwrap();
        assert_eq!(send.data.as_deref(), Some(&blob[..]));
        let rename = log
            .iter()
            .find(|l| l.op == mtp::SET_OBJECT_PROP_VALUE)
            .unwrap();
        assert_eq!(rename.params, vec![HANDLE, 0xdc07]);
        assert_eq!(rename.data, Some(mtp_string("fw.bin").unwrap()));
        // every handle-bearing read uses the learned handle
        assert!(
            log.iter()
                .filter(|l| l.op == 0x9805)
                .all(|l| l.params[0] == HANDLE)
        );
        // vendor queries went out with their captured payloads
        let q: Vec<_> = log.iter().filter(|l| l.op == VENDOR_9700).collect();
        assert_eq!(q.len(), 4);
        assert_eq!(q[2].data.as_deref(), Some(VENDOR_QUERIES[2]));
    }

    #[test]
    fn phase2_replay_has_no_rename_and_ends_after_the_property_reads() {
        let log = run(&phase2_steps(), &[1; 10], None);
        assert!(!log.iter().any(|l| l.op == mtp::SET_OBJECT_PROP_VALUE));
        assert_eq!(log.last().unwrap().op, 0x9805);
    }

    #[test]
    fn transaction_ids_run_from_zero_without_gaps() {
        // Every session numbers its commands 0, 1, 2, ...; OpenSession is transaction 0.
        for (steps, rename) in [(phase1_steps(), Some("fw.bin")), (phase2_steps(), None)] {
            let log = run(&steps, &[1; 10], rename);
            let txns: Vec<u32> = log.iter().map(|l| l.txn).collect();
            assert_eq!(txns, (0..ops(&steps).len() as u32).collect::<Vec<_>>());
            assert_eq!(log[0].op, 0x1002);
        }
    }

    #[test]
    fn short_send_object_info_reply_stops_before_any_data_is_sent() {
        // Without a handle the object cannot be sent to; fail at SendObjectInfo, not later.
        let (r, s) = run_with(
            FakeCamera {
                short_object_info: true,
                ..camera(Stage::Two)
            },
            &phase2_steps(),
            &[7; 100],
            None,
            Stage::Two,
        );
        assert!(matches!(r, Err(Error::Protocol(_))), "{r:?}");
        let log = s.into_transport().log;
        assert_eq!(log.last().unwrap().op, mtp::SEND_OBJECT_INFO);
        assert!(!log.iter().any(|l| l.op == mtp::SEND_OBJECT));
    }

    #[test]
    fn a_blob_ending_on_a_packet_boundary_is_followed_by_a_zero_length_packet() {
        let blob = vec![3u8; 1024 - mtp::HDR];
        let (r, s) = run_with(camera(Stage::Two), &phase2_steps(), &blob, None, Stage::Two);
        r.unwrap();
        let writes = s.into_transport().writes;
        // the data container (1024 bytes) is the one before a 0-byte write
        let at = writes.iter().position(|n| *n == 0).expect("a ZLP");
        assert_eq!(writes[at - 1], 1024);
        assert_eq!(writes.iter().filter(|n| **n == 0).count(), 1);
    }

    #[test]
    fn phase_two_refuses_the_device_phase_one_used() {
        // The check runs before anything is opened, so this touches no USB device.
        let old = Gadget {
            busnum: 1,
            devnum: 5,
            sysfs: "/nonexistent/sysfs".into(),
        };
        let steps = phase2_steps();
        let mut j = job(&steps, &[], None, Stage::Two);
        j.previous = Some(&old);
        let err = send_phase(&old, &j, &mut |_, _| {}, &mut |_, _| {}).unwrap_err();
        assert!(
            matches!(&err, Error::Invalid(m) if m.contains("stage-1")),
            "{err:?}"
        );
    }

    #[test]
    fn missing_rename_target_is_refused() {
        let (r, _) = run_with(camera(Stage::One), &phase1_steps(), &[0], None, Stage::One);
        assert!(matches!(r, Err(Error::Invalid(_))), "{r:?}");
    }

    #[test]
    fn a_step_needing_an_unlearned_handle_fails_loudly() {
        // Never send a placeholder to the camera.
        let steps = [op(0x9805, &[Handle], Payload::None)];
        let (r, s) = run_with(camera(Stage::One), &steps, &[], None, Stage::One);
        assert!(matches!(r, Err(Error::Protocol(_))), "{r:?}");
        assert!(s.into_transport().log.is_empty());
    }

    #[test]
    fn a_failing_operation_stops_the_replay() {
        let (r, s) = run_with(
            FakeCamera {
                fail: Some((0x1004, 0x2002)),
                ..camera(Stage::One)
            },
            &phase1_steps(),
            &[0],
            Some("y"),
            Stage::One,
        );
        assert!(matches!(
            r,
            Err(Error::Mtp {
                op: 0x1004,
                response: 0x2002
            })
        ));
        let log = s.into_transport().log;
        assert_eq!(
            log.last().unwrap().op,
            0x1004,
            "nothing sent after the failure"
        );
        assert!(!log.iter().any(|l| l.op == mtp::SEND_OBJECT));
    }

    #[test]
    fn progress_reports_only_the_blob() {
        let mut s = Session::new(camera(Stage::Two)).with_chunk(100);
        let mut calls = vec![];
        let steps = phase2_steps();
        run_steps(
            &mut s,
            &job(&steps, &[0; 250], None, Stage::Two),
            &FakeClock::default(),
            &mut |a, b| calls.push((a, b)),
        )
        .unwrap();
        let total = 250 + mtp::HDR;
        assert_eq!(calls.last(), Some(&(total, total)));
        assert!(calls.iter().all(|(_, t)| *t == total));
    }

    // ---- stage check (GetStorageInfo) ----

    #[test]
    fn storage_info_parses_the_captured_datasets() {
        // Reference capture, GetStorageInfo replies: device 14 (stage 1) txn 0x06, device 15
        // (stage 2) txn 0x06; fixed part of the dataset (22 bytes), as captured.
        let stage1 = hex::decode("030002000000000000030000000000000003000000000000").unwrap();
        let stage2 = hex::decode("030002000000000000140000000000000014000000000000").unwrap();
        let s1 = StorageInfo::parse(&stage1).unwrap();
        let s2 = StorageInfo::parse(&stage2).unwrap();
        assert_eq!(
            (s1.max_capacity, s1.free_space),
            (STAGE1_CAPACITY, STAGE1_CAPACITY)
        );
        assert_eq!(
            (s2.max_capacity, s2.free_space),
            (STAGE2_CAPACITY, STAGE2_CAPACITY)
        );
        assert_eq!(STAGE1_CAPACITY, 0x0300_0000);
        assert_eq!(STAGE2_CAPACITY, 0x1400_0000);
        // refuses a short dataset instead of guessing
        assert!(matches!(
            StorageInfo::parse(&stage1[..21]),
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn free_space_smaller_than_the_object_stops_before_send_object_info() {
        let (r, s) = run_with(
            FakeCamera {
                storage_info: Some((STAGE1_MAX, 100)),
                ..Default::default()
            },
            &phase1_steps(),
            &[0; 101],
            Some("fw.bin"),
            Stage::One,
        );
        assert!(
            matches!(&r, Err(Error::Invalid(m)) if m.contains("free")),
            "{r:?}"
        );
        let log = s.into_transport().log;
        assert_eq!(log.last().unwrap().op, mtp::GET_STORAGE_INFO);
        assert!(!log.iter().any(|l| l.op == mtp::SEND_OBJECT_INFO));
        // exactly as large is fine
        let (r, _) = run_with(
            FakeCamera {
                storage_info: Some((STAGE1_MAX, 101)),
                ..Default::default()
            },
            &phase1_steps(),
            &[0; 101],
            Some("fw.bin"),
            Stage::One,
        );
        r.unwrap();
    }

    #[test]
    fn phase_two_on_a_stage_1_gadget_is_refused_loudly_before_anything_is_sent() {
        // resume2 on a fresh stage-1 gadget: the 92.5 MB firmware would not fit, and phase 2
        // must never run there. Free space alone would catch it for the real firmware, so
        // test with a blob that fits to show the stage check itself.
        let (r, s) = run_with(
            camera(Stage::One),
            &phase2_steps(),
            &[0; 1000],
            None,
            Stage::Two,
        );
        assert!(
            matches!(&r, Err(Error::Invalid(m)) if m.contains("stage-1") && m.contains("335544320")),
            "{r:?}"
        );
        let log = s.into_transport().log;
        assert_eq!(log.last().unwrap().op, mtp::GET_STORAGE_INFO);
        assert!(!log.iter().any(|l| l.op == mtp::SEND_OBJECT_INFO));
    }

    #[test]
    fn phase_two_on_a_stage_2_gadget_passes_the_check() {
        let (r, _) = run_with(
            camera(Stage::Two),
            &phase2_steps(),
            &[0; 92_536_428 / 1000],
            None,
            Stage::Two,
        );
        let learned = r.unwrap();
        assert_eq!((learned.storage, learned.handle), (STORAGE, Some(HANDLE)));
    }

    #[test]
    fn a_get_storage_info_without_a_dataset_is_refused() {
        let mut cam = camera(Stage::Two);
        cam.storage_info = None;
        // the fake always answers with data; model "no data" with a hand-written table
        let steps = [
            op(0x1004, &[], Payload::None),
            op(0x1005, &[Storage], Payload::None),
            op(0x100c, &[Storage, Lit(0xffff_ffff)], ObjInfo),
        ];
        let mut s = Session::new(cam);
        s.transport_mut().skip_dispatch = true;
        // reply queue by hand: GetStorageIDs, then a response only for GetStorageInfo
        let ids = [1u32, STORAGE].map(u32::to_le_bytes).concat();
        s.transport_mut()
            .out
            .push_back(mtp::container(mtp::DATA, 0x1004, 0, &[], &ids).unwrap());
        s.transport_mut()
            .out
            .push_back(mtp::container(mtp::RESP, mtp::RESP_OK, 0, &[], &[]).unwrap());
        s.transport_mut()
            .out
            .push_back(mtp::container(mtp::RESP, mtp::RESP_OK, 1, &[], &[]).unwrap());
        let r = run_steps(
            &mut s,
            &job(&steps, &[0; 10], None, Stage::Two),
            &FakeClock::default(),
            &mut |_, _| {},
        );
        assert!(
            matches!(&r, Err(Error::Protocol(m)) if m.contains("dataset")),
            "{r:?}"
        );
    }

    #[test]
    fn phase_one_refuses_a_gadget_that_is_not_stage_one_and_reports_its_capacity() {
        use std::cell::Cell;
        let seen = Cell::new(0);
        let note = |i: &StorageInfo| seen.set(i.max_capacity);
        let steps = phase1_steps();
        let mut j = job(&steps, &[0; 10], Some("fw.bin"), Stage::One);
        j.on_storage = Some(&note);
        let mut s = Session::new(camera(Stage::Two));
        let r = run_steps(&mut s, &j, &FakeClock::default(), &mut |_, _| {});
        assert!(
            matches!(&r, Err(Error::Invalid(m)) if m.contains("stage-1")),
            "{r:?}"
        );
        assert_eq!(
            seen.get(),
            STAGE2_MAX,
            "the capacity was reported before the refusal"
        );
        assert!(
            s.into_transport()
                .log
                .iter()
                .all(|l| l.op != mtp::SEND_OBJECT_INFO),
            "nothing was sent"
        );
    }

    #[test]
    fn send_object_info_without_any_storage_check_in_the_table_is_refused() {
        let steps = [
            op(0x1004, &[], Payload::None),
            op(0x100c, &[Storage, Lit(0xffff_ffff)], ObjInfo),
        ];
        let (r, s) = run_with(camera(Stage::Two), &steps, &[0; 10], None, Stage::Two);
        assert!(
            matches!(&r, Err(Error::Protocol(m)) if m.contains("storage check")),
            "{r:?}"
        );
        assert_eq!(
            s.into_transport().log.len(),
            1,
            "only GetStorageIDs went out"
        );
    }

    #[test]
    fn check_storage_unit() {
        let info = |max, free| StorageInfo {
            max_capacity: max,
            free_space: free,
        };
        assert!(check_storage(&info(STAGE1_CAPACITY, 10), Stage::One, 10).is_ok());
        assert!(check_storage(&info(STAGE1_CAPACITY, 9), Stage::One, 10).is_err());
        // phase 1 wants exactly the stage-1 capacity, smaller or larger is refused
        for max in [STAGE1_CAPACITY - 1, STAGE1_CAPACITY + 1, STAGE2_CAPACITY] {
            let err = check_storage(&info(max, max), Stage::One, 10).unwrap_err();
            assert!(err.to_string().contains(&max.to_string()), "{err}");
        }
        assert!(
            check_storage(
                &info(STAGE2_CAPACITY, STAGE2_CAPACITY),
                Stage::Two,
                92_536_428
            )
            .is_ok()
        );
        assert!(check_storage(&info(STAGE1_CAPACITY, STAGE1_CAPACITY), Stage::Two, 1).is_err());
    }

    // ---- phase-1 ending without done (M4) ----

    #[test]
    fn phase_one_ending_by_device_gone_stops_and_points_at_resume2() {
        assert!(require_done(PollEnd::Done).is_ok());
        let err = require_done(PollEnd::DeviceGone).unwrap_err();
        match err {
            Error::Stopped(m) => {
                assert!(m.contains("NOT observed"), "{m}");
                assert!(m.contains("resume2"), "{m}");
                assert!(m.contains("stage-2"), "{m}");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
    }

    // ---- polling pace after the replay (H1), with the real poll configs ----

    fn poll_times(cfg: PollConfig, polls: Vec<Poll>, storage: Option<u32>) -> Vec<(u16, Duration)> {
        let clock = Rc::new(FakeClock::default());
        let mut s = Session::new(FakeCamera {
            clock: Some(clock.clone()),
            polls: polls.into(),
            ..Default::default()
        });
        s.poll_until_done(&cfg, storage, &*clock, &mut || true, &mut |_, _| {})
            .unwrap();
        s.into_transport()
            .log
            .iter()
            .map(|l| (l.op, l.at))
            .collect()
    }

    #[test]
    fn phase_1_polls_immediately_then_every_two_seconds() {
        let t = poll_times(
            PollConfig::phase1(),
            vec![Poll::Busy, Poll::Busy, Poll::Busy, Poll::Done],
            Some(STORAGE),
        );
        let ops: Vec<u16> = t.iter().map(|x| x.0).collect();
        assert_eq!(ops, vec![0x9701; 4], "phase 1 has no GetStorageInfo");
        let at: Vec<Duration> = t.iter().map(|x| x.1).collect();
        assert_eq!(at, [ms(0), ms(2000), ms(4000), ms(6000)]);
    }

    #[test]
    fn phase_2_polls_immediately_sends_one_get_storage_info_then_every_three_seconds() {
        let t = poll_times(
            PollConfig::phase2(),
            vec![Poll::Busy, Poll::Busy, Poll::Busy, Poll::Done],
            Some(STORAGE),
        );
        assert_eq!(
            t,
            vec![
                (0x9701, ms(0)),
                (0x1005, ms(0)),
                (0x9701, ms(3000)),
                (0x9701, ms(6000)),
                (0x9701, ms(9000)),
            ]
        );
    }

    #[test]
    fn a_poll_that_times_out_still_keeps_the_interval_measured_from_its_start() {
        // Center's cadence is start to start: a poll that burns its 2 s timeout is followed
        // by 1 s of waiting in phase 2, not by another 3 s.
        let t = poll_times(
            PollConfig::phase2(),
            vec![Poll::Timeout, Poll::Done],
            Some(STORAGE),
        );
        let polls: Vec<Duration> = t.iter().filter(|x| x.0 == 0x9701).map(|x| x.1).collect();
        assert_eq!(polls, [ms(0), ms(3000)]);
    }

    #[test]
    fn plan_describe_names_both_phases_and_the_transition() {
        let plan = Plan {
            firmware_name: "fw.bin".into(),
            version: "6.2.8.1".into(),
            firmware: vec![0; 10],
            ugsys_name: "Ugsys_fw.bin".into(),
            package: vec![0; 20],
        };
        let text = plan.describe(&Transition::default(), true).join("\n");
        assert!(text.contains("Ugsys_fw.bin"));
        assert!(text.contains("rename to \"fw.bin\""));
        assert!(text.contains("poll 0x9701"));
        assert!(text.contains("never CloseSession"));
        assert!(text.contains("first poll right away"));
        assert!(text.contains("stage-2 storage") || text.contains("stage-2"));
    }

    fn plan10() -> Plan {
        Plan {
            firmware_name: "Obsbot_ty2lite_OA_E_PW103_6.2.8.1_release.bin".into(),
            version: "6.2.8.1".into(),
            firmware: vec![0; 10],
            ugsys_name: "Ugsys_fw.bin".into(),
            package: vec![0; 20],
        }
    }

    #[test]
    fn the_default_plan_tells_a_user_what_will_happen_and_hides_the_protocol() {
        // Why: a user decides on file, model, version and duration; selector bytes and MTP
        // operation names are not something they can act on.
        let text = plan10().describe(&Transition::default(), false).join("\n");
        for want in [
            "Obsbot_ty2lite_OA_E_PW103_6.2.8.1_release.bin",
            "Tiny 2 Lite",
            "6.2.8.1",
            "about 2-3 minutes",
            "do not unplug",
        ] {
            assert!(text.contains(want), "{want} missing in:\n{text}");
        }
        for raw in [
            "0x9701",
            "SendObjectInfo",
            "selector",
            "unit2/sel2",
            "CloseSession",
        ] {
            assert!(
                !text.contains(raw),
                "{raw} leaked into the default plan:\n{text}"
            );
        }
        assert!(text.lines().count() <= 6, "{text}");
    }

    #[test]
    fn the_verbose_plan_keeps_everything_the_default_has_and_the_protocol_detail() {
        let plan = plan10();
        let default = plan.describe(&Transition::default(), false);
        let verbose = plan.describe(&Transition::default(), true);
        assert!(default.iter().all(|l| verbose.contains(l)));
        let text = verbose.join("\n");
        assert!(text.contains("unit2/sel2") && text.contains("poll 0x9701"));
        assert!(text.contains("Timing:"));
    }

    #[test]
    fn the_default_result_is_plain_and_the_verbose_one_keeps_the_status_block() {
        // Why: a successful flash needs one sentence, not 16 zero bytes; the block is
        // evidence, so it stays for --verbose and for any run that is not a clean success.
        let ok: Result<[u8; 16]> = Ok([0; 16]);
        let line = completion_report(PollEnd::Done, &ok, "6.2.8.1", false);
        assert_eq!(
            line,
            "Done. Firmware 6.2.8.1 is installed and the camera is back."
        );
        let line = completion_report(PollEnd::Done, &ok, "6.2.8.1", true);
        assert!(line.contains("Status block: 00000000000000000000000000000000"));
        assert!(line.contains("phase 2 reported done"));
        let line = completion_report(PollEnd::DeviceGone, &ok, "6.2.8.1", false);
        assert!(line.contains("NOT observed") && line.contains("Status block"));
        assert!(!line.contains("is installed"), "{line}");
    }

    // ---- the closing report (L5) ----

    #[test]
    fn a_failing_status_read_after_a_good_flash_is_a_warning_with_the_flash_result() {
        let bad: Result<[u8; 4]> = Err(Error::NoCamera);
        let line = completion_report(PollEnd::Done, &bad, "6.2.8.1", true);
        assert!(line.contains("WARNING"), "{line}");
        assert!(line.contains("flash completed"), "{line}");
        assert!(line.contains("not a flash failure"), "{line}");
        let good: Result<[u8; 4]> = Ok([0xde, 0xad, 0xbe, 0xef]);
        let line = completion_report(PollEnd::Done, &good, "6.2.8.1", true);
        assert!(
            line.contains("deadbeef") && !line.contains("WARNING"),
            "{line}"
        );
        // the flash result is stated truthfully when completion was not observed
        let line = completion_report(PollEnd::DeviceGone, &good, "6.2.8.1", true);
        assert!(line.contains("NOT observed"), "{line}");
    }

    // ---- Plan::load: names come from the header ----

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("obsbot-flash-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn object_names_come_from_the_header_and_a_mislabelled_file_is_refused() {
        let (fw, reference) = crate::ugsys::tests::pair(1, &[9u8; 3000]);
        let name = Header::parse(&fw).unwrap().firmware_name();
        let dir = scratch("names");
        std::fs::write(dir.join(&name), &fw).unwrap();
        std::fs::write(dir.join("ref.ugsys"), &reference).unwrap();
        std::fs::write(
            dir.join("Obsbot_ty2lite_OA_E_PW103_9.9.9.9_release.bin"),
            &fw,
        )
        .unwrap();

        let plan = Plan::load(&dir.join(&name), &dir.join("ref.ugsys")).unwrap();
        assert_eq!(plan.firmware_name, name);
        assert_eq!(plan.ugsys_name, format!("Ugsys_{name}"));

        // a file claiming another version than its header says is refused, never sent
        let liar = dir.join("Obsbot_ty2lite_OA_E_PW103_9.9.9.9_release.bin");
        let err = Plan::load(&liar, &dir.join("ref.ugsys")).unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(&err, Error::Invalid(m) if m.contains(&name)),
            "{err:?}"
        );
    }

    #[test]
    #[ignore = "needs OBSBOT_FW and OBSBOT_UGSYS (local firmware copies)"]
    fn real_firmware_loads_under_its_header_name_and_a_renamed_copy_is_refused() {
        let fw = std::path::PathBuf::from(std::env::var_os("OBSBOT_FW").expect("OBSBOT_FW"));
        let reference =
            std::path::PathBuf::from(std::env::var_os("OBSBOT_UGSYS").expect("OBSBOT_UGSYS"));
        let plan = Plan::load(&fw, &reference).unwrap();
        assert_eq!(
            plan.firmware_name,
            "Obsbot_ty2lite_OA_E_PW103_6.2.8.1_release.bin"
        );
        assert_eq!(plan.ugsys_name, format!("Ugsys_{}", plan.firmware_name));
        assert_eq!(
            plan.package.len(),
            std::fs::metadata(&reference).unwrap().len() as usize
        );

        // same bytes under another name: refused, and nothing is derived from that name
        let dir = scratch("renamed");
        let renamed = dir.join("firmware-final-v2.bin");
        std::os::unix::fs::symlink(&fw, &renamed).unwrap();
        let err = Plan::load(&renamed, &reference).unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(&err, Error::Invalid(m) if m.contains(&plan.firmware_name)),
            "{err:?}"
        );
    }
}
