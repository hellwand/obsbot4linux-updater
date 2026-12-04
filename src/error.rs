// SPDX-License-Identifier: GPL-3.0-or-later

//! Error type shared by all modules.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ioctl failed: {0}")]
    Ioctl(#[from] nix::errno::Errno),
    #[error("invalid value: {0}")]
    Invalid(String),
    #[error("firmware is {firmware}, reference package is {reference}")]
    VersionMismatch { firmware: String, reference: String },
    #[error("MTP operation {op:#06x} failed: response {response:#06x}")]
    Mtp { op: u16, response: u16 },
    #[error("MTP protocol error: {0}")]
    Protocol(String),
    #[error("timed out: {0}")]
    Timeout(String),
    #[error("stopped: {0}")]
    Stopped(String),
    #[error("no OBSBOT camera found in webcam mode")]
    NoCamera,
    #[error("no camera in MTP gadget mode found")]
    NoGadget,
    #[error("device lease: {0}")]
    Lease(String),
}

impl Error {
    /// A bulk transfer or wait ran into its timeout. For a poll that is "no answer yet", never
    /// completion.
    pub fn is_timeout(&self) -> bool {
        match self {
            Self::Timeout(_) => true,
            Self::Io(e) => e.kind() == std::io::ErrorKind::TimedOut,
            Self::Ioctl(errno) => *errno == nix::errno::Errno::ETIMEDOUT,
            _ => false,
        }
    }

    /// The kernel says the device is gone (ENODEV). A cancelled URB (ENOENT) or a timeout is
    /// not that: the camera may well still be there.
    pub fn is_device_gone(&self) -> bool {
        match self {
            Self::Ioctl(errno) => *errno == nix::errno::Errno::ENODEV,
            Self::Io(e) => e.raw_os_error() == Some(nix::errno::Errno::ENODEV as i32),
            _ => false,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
