// SPDX-License-Identifier: GPL-3.0-or-later

//! Protection for the part of a flash that must not be cut short.
//!
//! Decision: SIGINT is *refused* with a loud notice, and SIGTSTP (Ctrl-Z), SIGQUIT (Ctrl-\)
//! and SIGHUP (terminal closed) are ignored, from the trigger until the flash ends. Killing
//! or stopping the process in the middle of SendObject leaves a half-written object in the
//! gadget, and the camera cannot be asked to roll back. Every wait in the flow is bounded
//! (see [`crate::transition::Transition`]), so the process cannot hang forever. Output
//! errors (a closed terminal) never panic either; see `cli.rs`.
//!
//! The escape is SIGTERM (and SIGKILL). Since Linux 5.17 the usbfs bulk ioctl waits killably,
//! so a fatal signal should end a blocked transfer at once (likely; not verified here: the
//! running kernel is 7.2.11, but its `drivers/usb/core/devio.c` is not installed). On an
//! older kernel SIGTERM would only take effect when the current transfer returns, i.e. at
//! the latest after its timeout (20 s for ordinary transfers, 2 s inside the polls).
//! Either way, do not use it during send/poll unless you accept leaving the camera in
//! whatever state it is in.

use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicU32, Ordering};

use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};

static REFUSED: AtomicU32 = AtomicU32::new(0);

const NOTICE: &[u8] =
    b"\n!! Ctrl-C ignored: the camera is being flashed and aborting now can leave it\n\
!! in a broken state. Waiting for the current step (all waits are bounded).\n\
!! Only SIGTERM/SIGKILL stop this process (on kernels before 5.17 SIGTERM may take up to\n\
!! the current transfer timeout, 20 s at most).\n";

extern "C" fn on_sigint(_: i32) {
    REFUSED.fetch_add(1, Ordering::Relaxed);
    // write(2) is async-signal-safe; nothing else happens here.
    let _ = nix::unistd::write(unsafe { BorrowedFd::borrow_raw(2) }, NOTICE);
}

/// Signals that are plainly ignored while the guard lives.
const IGNORED: [Signal; 3] = [Signal::SIGTSTP, Signal::SIGQUIT, Signal::SIGHUP];

/// While alive, SIGINT is refused and SIGTSTP/SIGQUIT/SIGHUP are ignored. Dropping it
/// restores the previous dispositions.
pub struct SigintGuard {
    previous: Vec<(Signal, SigAction)>,
}

impl SigintGuard {
    pub fn install() -> nix::Result<Self> {
        let mut guard = Self {
            previous: Vec::new(),
        };
        let refuse = SigAction::new(
            SigHandler::Handler(on_sigint),
            SaFlags::SA_RESTART,
            SigSet::empty(),
        );
        let ignore = SigAction::new(SigHandler::SigIgn, SaFlags::empty(), SigSet::empty());
        // SAFETY: the handler only touches an atomic and calls write(2); SigIgn is trivially
        // sound. On an error half-way, dropping `guard` restores what was already changed.
        let previous = unsafe { sigaction(Signal::SIGINT, &refuse) }?;
        guard.previous.push((Signal::SIGINT, previous));
        for sig in IGNORED {
            let previous = unsafe { sigaction(sig, &ignore) }?;
            guard.previous.push((sig, previous));
        }
        Ok(guard)
    }

    /// How many Ctrl-Cs were refused so far (process-wide).
    pub fn refused(&self) -> u32 {
        REFUSED.load(Ordering::Relaxed)
    }
}

impl Drop for SigintGuard {
    fn drop(&mut self) {
        for (sig, action) in self.previous.drain(..).rev() {
            // SAFETY: restores the action that was in place before `install`.
            let _ = unsafe { sigaction(sig, &action) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::signal::raise;

    /// The current disposition of `sig` (set to default and put back).
    fn disposition(sig: Signal) -> String {
        let dfl = SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty());
        let old = unsafe { sigaction(sig, &dfl) }.unwrap();
        unsafe { sigaction(sig, &old) }.unwrap();
        format!("{:?}", old.handler())
    }

    #[test]
    fn the_guard_refuses_sigint_ignores_the_rest_and_restores_on_drop() {
        // One test on purpose: dispositions are process-wide. Without the guard each of
        // these raises would kill or stop the test process.
        let before: Vec<_> = [
            Signal::SIGINT,
            Signal::SIGTSTP,
            Signal::SIGQUIT,
            Signal::SIGHUP,
        ]
        .map(disposition)
        .into();

        let guard = SigintGuard::install().unwrap();
        let refused = guard.refused();
        raise(Signal::SIGINT).unwrap();
        assert_eq!(
            guard.refused(),
            refused + 1,
            "Ctrl-C is counted and refused"
        );
        for sig in IGNORED {
            raise(sig).unwrap();
            assert_eq!(disposition(sig), "SigIgn", "{sig:?}");
        }
        drop(guard);

        let after: Vec<_> = [
            Signal::SIGINT,
            Signal::SIGTSTP,
            Signal::SIGQUIT,
            Signal::SIGHUP,
        ]
        .map(disposition)
        .into();
        assert_eq!(before, after, "previous dispositions restored");
    }
}
