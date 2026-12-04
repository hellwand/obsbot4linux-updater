// SPDX-License-Identifier: GPL-3.0-or-later

//! The phase transitions of a flash, kept apart from the MTP transfer on purpose.
//!
//! What OBSBOT Center does (the reference capture and `libdev.dll`), and what this implements:
//!
//! * Phase 1 and phase 2: after the last step, poll 0x9701 with a short timeout, holding
//!   the session and the interface open the whole time, until the camera answers
//!   `00 00 00 00`. A timeout or empty read is not completion. CloseSession is never sent.
//!   The first poll goes out immediately (~3 ms after the last reply in the reference capture, both
//!   phases); then phase 1 polls every 2 s (done after ~10 s) and phase 2 every 3 s (done
//!   after ~60 s), phase 2 with one GetStorageInfo after the first poll. See
//!   [`crate::mtp::PollConfig`].
//! * Between the phases the host releases the device, sleeps a fixed few seconds, and then
//!   tries to open a *fresh* device (a new bus/device address) up to ~30 times. The old
//!   address is refused: it is the stage-1 device that is about to disconnect (~19 s after
//!   done). After the new device appears, Center waits ~1.5 s before OpenSession.
//! * Both stages have identical descriptors; no clear-halt, SET_INTERFACE or PTP class
//!   request is needed.
//!
//! The device lookups sit behind [`Bus`] so the waiting logic is testable offline.

use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::mtp::PollConfig;
use crate::trigger::webcam_node;
use crate::usbfs::{Gadget, SYSFS_USB, find_gadget};

#[derive(Debug, Clone)]
pub struct Transition {
    /// Wait for the first gadget after the trigger.
    pub gadget_appear: Duration,
    /// Poll cadence and limits of phase 1 and phase 2.
    pub phase1_poll: PollConfig,
    pub phase2_poll: PollConfig,
    /// Pause after releasing the device, before looking for the next one.
    pub settle: Duration,
    /// How often to look for the fresh device, and how long between looks.
    pub reopen_attempts: u32,
    pub reopen_interval: Duration,
    /// Pause between a gadget appearing and OpenSession.
    pub session_delay: Duration,
    /// Wait for the webcam after phase 2.
    pub webcam_return: Duration,
    /// Interval of the bus scans for the first gadget and the webcam.
    pub scan_interval: Duration,
}

impl Default for Transition {
    fn default() -> Self {
        Self {
            gadget_appear: Duration::from_secs(45),
            phase1_poll: PollConfig::phase1(),
            phase2_poll: PollConfig::phase2(),
            settle: Duration::from_secs(4),
            reopen_attempts: 30,
            reopen_interval: Duration::from_secs(3),
            session_delay: Duration::from_millis(1500),
            webcam_return: Duration::from_secs(240),
            scan_interval: Duration::from_millis(500),
        }
    }
}

/// Where the camera can currently be seen.
pub trait Bus {
    fn gadget(&self) -> Option<Gadget>;
    fn webcam_present(&self) -> bool;
}

/// The real bus: sysfs and `/dev/v4l/by-id`. Reads directories only.
pub struct SysBus;

impl Bus for SysBus {
    fn gadget(&self) -> Option<Gadget> {
        find_gadget(Path::new(SYSFS_USB))
    }

    fn webcam_present(&self) -> bool {
        webcam_node().is_some()
    }
}

/// Calls `probe` every `interval` until it returns Some or `timeout` has passed.
fn wait_for<T>(
    timeout: Duration,
    interval: Duration,
    mut probe: impl FnMut() -> Option<T>,
) -> Option<T> {
    let start = Instant::now();
    loop {
        if let Some(v) = probe() {
            return Some(v);
        }
        if start.elapsed() >= timeout {
            return None;
        }
        sleep(interval);
    }
}

/// Phase 2 must never run on the device phase 1 used.
pub fn require_new_address(old: &Gadget, new: &Gadget) -> Result<()> {
    if (old.busnum, old.devnum) == (new.busnum, new.devnum) {
        return Err(Error::Invalid(format!(
            "bus{} dev{} is the stage-1 device; phase 2 needs a freshly enumerated one",
            new.busnum, new.devnum
        )));
    }
    Ok(())
}

/// Appends the next step to a timeout that ends a flash (the phase-1 poll cap, the wait for
/// the stage-2 gadget): `resume2` when a gadget is on the bus, otherwise recovery via Center.
/// Other errors pass through unchanged.
pub fn with_next_step(err: Error, bus: &dyn Bus) -> Error {
    match err {
        Error::Timeout(m) if bus.gadget().is_some() => Error::Timeout(format!(
            "{m}. Next step: a gadget is on the bus; if it is the stage-2 one, run `obsbot4linux-updater \
             resume2 <firmware> <reference> --i-understand-the-risk` (it refuses a stage-1 \
             gadget). If it is still stage 1 or does not respond, recover via OBSBOT Center in \
             the Windows VM (README, Recovery)."
        )),
        Error::Timeout(m) => Error::Timeout(format!(
            "{m}. Next step: no gadget is on the bus. Replug the camera and recover via OBSBOT \
             Center in the Windows VM (README, Recovery); `resume2` needs a present stage-2 gadget."
        )),
        other => other,
    }
}

impl Transition {
    /// Waits for the first gadget after the trigger, then the pre-OpenSession pause.
    pub fn wait_gadget_appear(&self, bus: &dyn Bus) -> Result<Gadget> {
        let g = wait_for(self.gadget_appear, self.scan_interval, || bus.gadget())
            .ok_or_else(|| Error::Timeout("the MTP gadget did not appear".into()))?;
        sleep(self.session_delay);
        Ok(g)
    }

    /// After phase 1: the caller has released the old device. Sleeps `settle`, then looks
    /// for a gadget with a different (busnum, devnum) up to `reopen_attempts` times, and
    /// finally pauses `session_delay`. The old address never counts, however often it shows.
    pub fn wait_next_gadget(&self, bus: &dyn Bus, old: &Gadget) -> Result<Gadget> {
        sleep(self.settle);
        for attempt in 1..=self.reopen_attempts {
            if let Some(g) = bus.gadget()
                && require_new_address(old, &g).is_ok()
            {
                sleep(self.session_delay);
                return Ok(g);
            }
            if attempt < self.reopen_attempts {
                sleep(self.reopen_interval);
            }
        }
        Err(Error::Timeout(format!(
            "no fresh gadget (other than bus{} dev{}) after {} attempts",
            old.busnum, old.devnum, self.reopen_attempts
        )))
    }

    /// Waits for the webcam to return after phase 2.
    pub fn wait_webcam(&self, bus: &dyn Bus) -> Result<()> {
        wait_for(self.webcam_return, self.scan_interval, || {
            bus.webcam_present().then_some(())
        })
        .ok_or_else(|| Error::Timeout("the camera did not return as a webcam".into()))
    }

    /// One line per setting, for the printed plan.
    pub fn describe(&self) -> Vec<String> {
        let poll = |name: &str, p: &PollConfig| {
            let first = if p.first_delay.is_zero() {
                "first poll right away".to_owned()
            } else {
                format!("first after {}s", p.first_delay.as_secs())
            };
            format!(
                "{name}: poll 0x9701 every {}s ({first}, timeout {}s), \
                 session and interface stay open; give up after {}s",
                p.interval.as_secs(),
                p.in_timeout.as_secs(),
                p.cap.as_secs()
            )
        };
        vec![
            poll("phase 1", &self.phase1_poll),
            format!(
                "between phases: release, wait {}s, then up to {} looks every {}s for a \
                 fresh device address; {:.1}s pause before OpenSession",
                self.settle.as_secs(),
                self.reopen_attempts,
                self.reopen_interval.as_secs(),
                self.session_delay.as_secs_f32()
            ),
            poll("phase 2", &self.phase2_poll),
            format!(
                "webcam wait after phase 2: up to {}s",
                self.webcam_return.as_secs()
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::path::PathBuf;

    /// Scripted bus: each scan pops the next (busnum, devnum) state; the last one repeats.
    struct ScriptedBus {
        gadgets: RefCell<Vec<Option<(u32, u32)>>>,
        last: Cell<Option<(u32, u32)>>,
        scans: Cell<u32>,
        webcam_after: Cell<u32>,
    }

    impl ScriptedBus {
        fn new(gadgets: &[Option<(u32, u32)>]) -> Self {
            Self {
                gadgets: RefCell::new(gadgets.iter().rev().copied().collect()),
                last: Cell::new(None),
                scans: Cell::new(0),
                webcam_after: Cell::new(0),
            }
        }
    }

    impl Bus for ScriptedBus {
        fn gadget(&self) -> Option<Gadget> {
            self.scans.set(self.scans.get() + 1);
            let next = self.gadgets.borrow_mut().pop().unwrap_or(self.last.get());
            self.last.set(next);
            next.map(|(busnum, devnum)| gadget(busnum, devnum))
        }

        fn webcam_present(&self) -> bool {
            let left = self.webcam_after.get();
            self.webcam_after.set(left.saturating_sub(1));
            left == 0
        }
    }

    fn fast() -> Transition {
        let t = Duration::from_millis(300);
        let ms = Duration::from_millis(1);
        Transition {
            gadget_appear: t,
            settle: ms,
            reopen_attempts: 5,
            reopen_interval: ms,
            session_delay: ms,
            webcam_return: t,
            scan_interval: ms,
            ..Default::default()
        }
    }

    fn gadget(busnum: u32, devnum: u32) -> Gadget {
        Gadget {
            busnum,
            devnum,
            sysfs: PathBuf::new(),
        }
    }

    #[test]
    fn defaults_follow_center() {
        // Numbers from the reference capture and libdev.dll; changing one must be a conscious decision.
        let t = Transition::default();
        assert_eq!(t.phase1_poll.interval.as_secs(), 2);
        assert_eq!(t.phase1_poll.in_timeout.as_secs(), 2);
        assert_eq!(t.phase1_poll.cap.as_secs(), 180);
        assert_eq!(t.phase1_poll.first_delay, Duration::ZERO);
        assert_eq!(t.phase2_poll.first_delay, Duration::ZERO);
        assert!(t.phase2_poll.storage_info_after_first);
        assert!(!t.phase1_poll.storage_info_after_first);
        assert_eq!(t.phase2_poll.interval.as_secs(), 3);
        assert_eq!(t.phase2_poll.cap.as_secs(), 600);
        assert!((3..=5).contains(&t.settle.as_secs()));
        assert_eq!(t.reopen_attempts, 30);
        assert_eq!(t.session_delay, Duration::from_millis(1500));
        assert_eq!(t.gadget_appear.as_secs(), 45);
        assert_eq!(t.webcam_return.as_secs(), 240);
    }

    #[test]
    fn the_old_address_is_never_taken_for_the_next_stage() {
        // The old gadget lingering (same bus/dev) must not count; the new one does.
        let bus = ScriptedBus::new(&[Some((1, 5)), Some((1, 5)), Some((1, 6))]);
        let g = fast().wait_next_gadget(&bus, &gadget(1, 5)).unwrap();
        assert_eq!((g.busnum, g.devnum), (1, 6));
    }

    #[test]
    fn stale_address_is_refused_until_the_attempts_run_out() {
        let bus = ScriptedBus::new(&[Some((1, 5))]);
        let err = fast().wait_next_gadget(&bus, &gadget(1, 5)).unwrap_err();
        assert!(matches!(err, Error::Timeout(_)), "{err:?}");
        assert_eq!(bus.scans.get(), 5, "exactly reopen_attempts looks");
    }

    #[test]
    fn a_gap_without_any_gadget_is_waited_out() {
        let bus = ScriptedBus::new(&[Some((1, 5)), None, None, Some((1, 7))]);
        assert_eq!(
            fast().wait_next_gadget(&bus, &gadget(1, 5)).unwrap().devnum,
            7
        );
    }

    #[test]
    fn same_devnum_on_another_bus_is_a_different_device() {
        let bus = ScriptedBus::new(&[Some((2, 5))]);
        assert!(fast().wait_next_gadget(&bus, &gadget(1, 5)).is_ok());
    }

    #[test]
    fn require_new_address_refuses_only_the_identical_address() {
        assert!(require_new_address(&gadget(1, 5), &gadget(1, 5)).is_err());
        assert!(require_new_address(&gadget(1, 5), &gadget(1, 6)).is_ok());
        assert!(require_new_address(&gadget(1, 5), &gadget(3, 5)).is_ok());
    }

    #[test]
    fn the_pauses_are_taken() {
        // settle before the first look, session_delay after the gadget appeared.
        let t = Transition {
            settle: Duration::from_millis(40),
            session_delay: Duration::from_millis(40),
            ..fast()
        };
        let bus = ScriptedBus::new(&[Some((1, 6))]);
        let start = Instant::now();
        t.wait_next_gadget(&bus, &gadget(1, 5)).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(80));
    }

    #[test]
    fn an_expired_wait_names_the_next_step() {
        let msg = |e: Error| e.to_string();
        let present = ScriptedBus::new(&[Some((1, 9))]);
        let m = msg(with_next_step(Error::Timeout("cap".into()), &present));
        assert!(m.contains("cap") && m.contains("resume2"), "{m}");
        let absent = ScriptedBus::new(&[None]);
        let m = msg(with_next_step(Error::Timeout("cap".into()), &absent));
        assert!(
            m.contains("cap") && m.contains("Center") && m.contains("no gadget"),
            "{m}"
        );
        // anything but a timeout is untouched
        let m = msg(with_next_step(Error::NoGadget, &absent));
        assert_eq!(m, Error::NoGadget.to_string());
    }

    #[test]
    fn first_gadget_times_out_loudly() {
        let bus = ScriptedBus::new(&[None]);
        assert!(matches!(
            fast().wait_gadget_appear(&bus),
            Err(Error::Timeout(_))
        ));
        let bus = ScriptedBus::new(&[None, Some((1, 4))]);
        assert_eq!(fast().wait_gadget_appear(&bus).unwrap().devnum, 4);
    }

    #[test]
    fn webcam_wait_succeeds_when_it_returns_and_fails_otherwise() {
        let bus = ScriptedBus::new(&[]);
        bus.webcam_after.set(3);
        assert!(fast().wait_webcam(&bus).is_ok());
        bus.webcam_after.set(u32::MAX);
        assert!(fast().wait_webcam(&bus).is_err());
    }

    #[test]
    fn describe_names_the_cadence_and_the_reopen_rules() {
        let text = Transition::default().describe().join("\n");
        assert!(text.contains("phase 1: poll 0x9701 every 2s"));
        assert!(text.contains("phase 2: poll 0x9701 every 3s"));
        assert!(text.contains("up to 30 looks"));
    }
}
