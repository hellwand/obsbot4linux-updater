// SPDX-License-Identifier: GPL-3.0-or-later

//! What the user reads while a flash runs.
//!
//! Default output is plain language: what happens, how far it is, whether it worked. The
//! protocol detail (raw selector bytes, MTP operation names, status words, endpoint 0x86
//! events) is only printed with `--verbose`. This module only decides *text*; nothing here
//! touches a device, so draining endpoint 0x86 and all USB timing are unaffected by it.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::mtp::PollEvent;

static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Set once at startup from `--verbose`; read by the endpoint 0x86 drain thread too.
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

pub fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

/// The progress of one object send (phase 1 package or the firmware itself).
///
/// On a terminal the line redraws in place; anywhere else (a pipe, a log file) a redraw is
/// a wall of `\r` noise, so it prints one line per 10 %.
pub struct SendMeter {
    phase: u8,
    name: String,
    tty: bool,
    verbose: bool,
    last_decile: Option<usize>,
}

impl SendMeter {
    pub fn new(phase: u8, name: &str, tty: bool, verbose: bool) -> Self {
        Self {
            phase,
            name: name.to_owned(),
            tty,
            verbose,
            last_decile: None,
        }
    }

    /// The text to write for this update (already with `\r` / `\n` as needed), if any.
    pub fn update(&mut self, sent: usize, total: usize, elapsed_secs: u64) -> Option<String> {
        let pct = (100 * sent).checked_div(total).unwrap_or(100);
        let done = sent >= total;
        let line = if self.verbose {
            format!(
                "      sending {}: {:6.1}/{:6.1} MB ({pct}%)",
                self.name,
                sent as f64 / 1048576.0,
                total as f64 / 1048576.0
            )
        } else {
            format!(
                "      Phase {} of 2: sending, {pct}% ({:.1} of {:.1} MB, {elapsed_secs} s)",
                self.phase,
                sent as f64 / 1048576.0,
                total as f64 / 1048576.0
            )
        };
        if self.tty {
            return Some(format!("\r{line}{}", if done { "\n" } else { "" }));
        }
        let decile = pct / 10;
        if self.last_decile.is_some_and(|d| d >= decile) {
            return None;
        }
        self.last_decile = Some(decile);
        Some(format!("{line}\n"))
    }
}

/// The wait while the camera installs a phase, polled by the driver.
pub struct PollMeter {
    phase: u8,
    tty: bool,
    verbose: bool,
    last_printed: Option<u64>,
}

impl PollMeter {
    pub fn new(phase: u8, tty: bool, verbose: bool) -> Self {
        Self {
            phase,
            tty,
            verbose,
            last_printed: None,
        }
    }

    pub fn update(&mut self, secs: u64, event: &PollEvent) -> Option<String> {
        if self.verbose {
            let what = match event {
                PollEvent::Done => "done".to_owned(),
                PollEvent::Busy(b) => format!("busy {}", hex(b)),
                PollEvent::MtpError(code) => {
                    format!("MTP error response {code:#06x} (still polling)")
                }
                PollEvent::NoAnswer(_) => "no answer (still polling)".to_owned(),
                PollEvent::Gone => "device gone".to_owned(),
            };
            return Some(format!("\r      flashing... {secs}s: {what}          "));
        }
        let line = match event {
            PollEvent::Done => format!("Phase {} of 2: installed after {secs} s", self.phase),
            PollEvent::Gone => format!("Phase {} of 2: camera disconnected", self.phase),
            _ => format!(
                "Phase {} of 2: the camera is installing, {secs} s elapsed",
                self.phase
            ),
        };
        let line = format!("      {line}");
        let last = matches!(event, PollEvent::Done | PollEvent::Gone);
        if self.tty {
            // `\x1b[K` clears the rest of the line: the end line is shorter than the busy line.
            return Some(format!("\r\x1b[K{line}"));
        }
        if !last && self.last_printed.is_some_and(|p| secs < p + 10) {
            return None;
        }
        self.last_printed = Some(secs);
        Some(format!("{line}\n"))
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_send(tty: bool, verbose: bool) -> String {
        let mut m = SendMeter::new(1, "Ugsys_fw.bin", tty, verbose);
        let total = 1000;
        (0..=total)
            .step_by(10)
            .filter_map(|sent| m.update(sent, total, 3))
            .collect()
    }

    #[test]
    fn off_a_terminal_sending_prints_one_line_per_ten_percent_and_no_redraws() {
        // Why: a log file or pipe must stay readable; \r redraws turn it into one long line.
        let out = run_send(false, false);
        assert_eq!(out.lines().count(), 11, "0%, 10% .. 100%:\n{out}");
        assert!(!out.contains('\r'));
        assert!(out.contains("Phase 1 of 2: sending, 50%"));
        assert!(out.contains("100%"));
    }

    #[test]
    fn on_a_terminal_sending_redraws_in_place_and_ends_with_a_newline() {
        let out = run_send(true, false);
        assert_eq!(out.matches('\r').count(), 101);
        assert_eq!(out.matches('\n').count(), 1);
        assert!(out.ends_with("100% (0.0 of 0.0 MB, 3 s)\n"), "{out:?}");
    }

    #[test]
    fn default_sending_shows_percent_and_seconds_verbose_keeps_the_file_name() {
        let mut d = SendMeter::new(2, "fw.bin", false, false);
        let line = d.update(512 * 1024, 1024 * 1024, 7).unwrap();
        assert!(line.contains("Phase 2 of 2") && line.contains("50%") && line.contains("7 s"));
        assert!(!line.contains("fw.bin"));
        let mut v = SendMeter::new(2, "fw.bin", false, true);
        let line = v.update(512 * 1024, 1024 * 1024, 7).unwrap();
        assert!(line.contains("sending fw.bin:") && line.contains("(50%)"));
    }

    #[test]
    fn default_polling_never_shows_the_raw_status_word_verbose_does() {
        // Why: `busy 01060601` means nothing to a user; it is still the evidence when a
        // flash goes wrong, so --verbose must keep it.
        let busy = PollEvent::Busy(vec![1, 6, 6, 1]);
        let mut d = PollMeter::new(1, true, false);
        let line = d.update(4, &busy).unwrap();
        assert!(
            line.contains("installing") && line.contains("4 s"),
            "{line}"
        );
        assert!(
            !line.contains("01060601") && !line.contains("busy"),
            "{line}"
        );
        let mut v = PollMeter::new(1, true, true);
        assert!(v.update(4, &busy).unwrap().contains("busy 01060601"));
    }

    #[test]
    fn off_a_terminal_polling_prints_every_ten_seconds_and_always_the_end() {
        let busy = PollEvent::Busy(vec![]);
        let mut m = PollMeter::new(1, false, false);
        let printed: Vec<u64> = (0..=24)
            .step_by(2)
            .filter(|s| m.update(*s, &busy).is_some())
            .collect();
        assert_eq!(printed, [0, 10, 20]);
        let end = m.update(24, &PollEvent::Done).unwrap();
        assert!(end.contains("installed after 24 s") && end.ends_with('\n'));
    }

    #[test]
    fn terminal_redraw_clears_the_longer_line_it_overwrites() {
        // Why: the end line is shorter than the "elapsed" line; without a clear, its tail stays on screen.
        let mut m = PollMeter::new(1, true, false);
        let busy = m.update(24, &PollEvent::Busy(vec![])).unwrap();
        assert!(busy.contains("elapsed"));
        let end = m.update(24, &PollEvent::Done).unwrap();
        let after_cr = end.rsplit('\r').next().unwrap();
        assert!(after_cr.starts_with("\x1b[K"));
        assert!(!after_cr.contains("elapsed"));
    }
}
