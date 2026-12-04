// SPDX-License-Identifier: GPL-3.0-or-later
// Frame building and the XU ioctl are copied (minimal) from obsbot4linux, which is derived
// from Tiny4Linux (EUPL-1.2), used under EUPL-1.2 Article 5.

//! Switch the camera from webcam mode into its MTP gadget (UVC extension unit 2,
//! selector 2, framed commands).
//!
//! Two frames, as OBSBOT Center sends them: command 0x0048 (receiver 2, data 01) sets the
//! upgrade type, then 0x1848 (receiver 0x0d) switches to MTP mode (mode 4).

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nix::ioctl_readwrite;

use crate::error::{Error, Result};

pub const FRAME_SIZE: usize = 60;
const HEADER_SIZE: usize = 12;
const DATA_OFFSET: usize = 16;
const XU_UNIT: u8 = 2;
const XU_SELECTOR_FRAME: u8 = 2;
const UVC_SET_CUR: u8 = 0x01;
const UVC_GET_CUR: u8 = 0x81;
const UVC_GET_LEN: u8 = 0x85;

/// 0x1848 payload. The IP/port bytes are unused in MTP mode; replayed as Center sends them.
pub const SWITCH_PAYLOAD: [u8; 7] = [0x14, 0x58, 0xa8, 0xc0, 0x66, 0x27, 0x04];
/// Pause between the two frames.
pub const FRAME_GAP: Duration = Duration::from_millis(200);

/// CRC-16/USB: reflected polynomial 0xA001, init 0xFFFF, final XOR 0xFFFF.
pub fn crc16_usb(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xffff;
    for byte in data {
        crc ^= *byte as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xffff
}

/// Builds a set frame (type 0x25): header, then data length, data CRC and data.
///
/// # Panics
/// If `data` does not fit after both headers.
pub fn frame(receiver: u8, command: u16, data: &[u8], sequence: u16) -> [u8; FRAME_SIZE] {
    assert!(
        data.len() <= FRAME_SIZE - DATA_OFFSET,
        "frame data too long"
    );
    let mut b = [0u8; FRAME_SIZE];
    b[0..2].copy_from_slice(&[0xaa, 0x25]);
    b[2..4].copy_from_slice(&sequence.to_le_bytes());
    b[4..6].copy_from_slice(&(HEADER_SIZE as u16).to_le_bytes());
    b[8] = 0x0a;
    b[9] = receiver;
    b[10..12].copy_from_slice(&command.to_le_bytes());
    let crc = crc16_usb(&b[0..HEADER_SIZE]);
    b[6..8].copy_from_slice(&crc.to_le_bytes());
    let end = DATA_OFFSET + data.len();
    b[12..14].copy_from_slice(&(data.len() as u16).to_le_bytes());
    b[DATA_OFFSET..end].copy_from_slice(data);
    let crc = crc16_usb(&b[HEADER_SIZE..end]);
    b[14..16].copy_from_slice(&crc.to_le_bytes());
    b
}

/// The two trigger frames with the given sequence numbers.
pub fn trigger_frames(seq1: u16, seq2: u16) -> [[u8; FRAME_SIZE]; 2] {
    [
        frame(0x02, 0x0048, &[0x01], seq1),
        frame(0x0d, 0x1848, &SWITCH_PAYLOAD, seq2),
    ]
}

/// Sequence numbers for frames. The camera drops a frame that repeats the previous number,
/// so every frame gets a fresh one; seeding from the clock keeps two short-lived processes
/// from starting at the same number.
pub struct Sequence(AtomicU16);

impl Sequence {
    pub fn new() -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u16)
            .unwrap_or(0);
        Self(AtomicU16::new(seed))
    }

    pub fn next(&self) -> u16 {
        self.0.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }
}

impl Default for Sequence {
    fn default() -> Self {
        Self::new()
    }
}

#[repr(C)]
struct UvcXuControlQuery {
    unit: u8,
    selector: u8,
    query: u8,
    size: u16,
    data: *mut u8,
}

ioctl_readwrite!(uvcioc_ctrl_query, b'u', 0x21, UvcXuControlQuery);

/// The control must be exactly one frame long: a longer one is a different control, and a
/// frame built for 60 bytes would be misread by it.
fn check_frame_len(selector: u8, len: u16) -> Result<()> {
    if len as usize != FRAME_SIZE {
        return Err(Error::Invalid(format!(
            "selector {selector:#x} is {len} bytes, expected {FRAME_SIZE}"
        )));
    }
    Ok(())
}

/// The webcam's V4L2 node (stable by-id link), if the camera is in webcam mode. Only reads
/// the directory; sends nothing to the camera.
pub fn webcam_node() -> Option<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir("/dev/v4l/by-id")
        .ok()?
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("usb-Remo_Tech") && n.contains("OBSBOT") && n.ends_with("-video-index0")
        })
        .map(|e| e.path())
        .collect();
    found.sort();
    found.into_iter().next()
}

/// A webcam-mode camera opened for XU queries.
pub struct Xu {
    file: File,
}

impl Xu {
    pub fn open() -> Result<Self> {
        let node = webcam_node().ok_or(Error::NoCamera)?;
        Ok(Self {
            file: File::open(node)?,
        })
    }

    fn query(&self, selector: u8, query: u8, data: &mut [u8]) -> Result<()> {
        let mut q = UvcXuControlQuery {
            unit: XU_UNIT,
            selector,
            query,
            size: data.len() as u16,
            data: data.as_mut_ptr(),
        };
        unsafe { uvcioc_ctrl_query(self.file.as_raw_fd(), &mut q) }?;
        Ok(())
    }

    fn check_len(&self, selector: u8) -> Result<()> {
        let mut len = [0u8; 2];
        self.query(selector, UVC_GET_LEN, &mut len)?;
        check_frame_len(selector, u16::from_le_bytes(len))
    }

    /// SET_CUR of one 60-byte frame on selector 2.
    pub fn send_frame(&self, frame: &[u8; FRAME_SIZE]) -> Result<()> {
        self.check_len(XU_SELECTOR_FRAME)?;
        let mut data = *frame;
        self.query(XU_SELECTOR_FRAME, UVC_SET_CUR, &mut data)
    }

    /// GET_CUR on selector 2: the camera's status block.
    pub fn status(&self) -> Result<[u8; FRAME_SIZE]> {
        self.check_len(XU_SELECTOR_FRAME)?;
        let mut data = [0u8; FRAME_SIZE];
        self.query(XU_SELECTOR_FRAME, UVC_GET_CUR, &mut data)?;
        Ok(data)
    }
}

/// Switches the camera from webcam into MTP gadget mode. Talks to the camera: the flash
/// path only.
pub fn trigger() -> Result<()> {
    let xu = Xu::open()?;
    let seq = Sequence::new();
    let [first, second] = trigger_frames(seq.next(), seq.next());
    xu.send_frame(&first)?;
    sleep(FRAME_GAP);
    xu.send_frame(&second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xu_control_length_must_be_exactly_one_frame() {
        assert!(check_frame_len(2, 60).is_ok());
        for wrong in [0, 59, 61, 64, 0xffff] {
            assert!(check_frame_len(2, wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn xu_ioctl_number_is_uvcioc_ctrl_query() {
        // include/uapi/linux/uvcvideo.h: UVCIOC_CTRL_QUERY = _IOWR('u', 0x21, struct
        // uvc_xu_control_query), 16 bytes on 64-bit. A wrong struct layout would send the
        // kernel garbage, so the size and the number are both pinned.
        use nix::request_code_readwrite;
        assert_eq!(std::mem::size_of::<UvcXuControlQuery>(), 16);
        assert_eq!(
            request_code_readwrite!(b'u', 0x21, std::mem::size_of::<UvcXuControlQuery>()),
            0xc010_7521
        );
    }

    #[test]
    fn crc16_usb_check_value() {
        assert_eq!(crc16_usb(b"123456789"), 0xb4c8);
    }

    #[test]
    fn trigger_frames_equal_the_python_frames() {
        // Produced by obsbot-xu.py frame() with the same sequence numbers; Python returns
        // the frame unpadded, the camera buffer is zero-padded to 60 bytes.
        let [a, b] = trigger_frames(0x1234, 0x00ff);
        let want_a = hex::decode("aa2534120c00bbef0a024800010027ff01").unwrap();
        let want_b = hex::decode("aa25ff000c002b9f0a0d481807001d821458a8c0662704").unwrap();
        assert_eq!(a[..want_a.len()], want_a[..]);
        assert!(a[want_a.len()..].iter().all(|x| *x == 0));
        assert_eq!(b[..want_b.len()], want_b[..]);
        assert!(b[want_b.len()..].iter().all(|x| *x == 0));
    }

    #[test]
    fn trigger_addresses_the_right_receivers() {
        // 0x0048 goes to receiver 2 with data 01; the mode switch to 0x0d.
        let [a, b] = trigger_frames(1, 2);
        assert_eq!(
            (a[9], a[10..12].to_vec(), a[16]),
            (0x02, vec![0x48, 0x00], 0x01)
        );
        assert_eq!((b[9], b[10..12].to_vec()), (0x0d, vec![0x48, 0x18]));
        assert_eq!(b[16..23], SWITCH_PAYLOAD);
    }

    #[test]
    fn checksums_cover_header_and_data() {
        let f = frame(0x04, 0x30c4, &[0x01], 7);
        let mut h = f[0..12].to_vec();
        h[6..8].fill(0);
        assert_eq!(f[6..8], crc16_usb(&h).to_le_bytes());
        let mut d = f[12..17].to_vec();
        d[2..4].fill(0);
        assert_eq!(f[14..16], crc16_usb(&d).to_le_bytes());
    }

    #[test]
    #[should_panic]
    fn too_much_data_panics() {
        frame(0x04, 1, &[0u8; FRAME_SIZE], 0);
    }

    #[test]
    fn sequence_never_repeats_consecutively() {
        let s = Sequence::new();
        let mut prev = s.next();
        for _ in 0..70_000 {
            let cur = s.next();
            assert_eq!(cur, prev.wrapping_add(1));
            prev = cur;
        }
    }
}
