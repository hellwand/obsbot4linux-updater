// SPDX-License-Identifier: GPL-3.0-or-later

//! USB access through usbfs (`/dev/bus/usb/BBB/DDD`) with plain ioctls, plus sysfs lookup
//! of the camera in its MTP gadget mode. No libusb.
//!
//! The camera's stage-2 gadget has to be driven with raw bulk transfers (an MTP stack
//! such as libmtp would add operations the capture does not show), so this opens the
//! device node, claims the still-image interface and moves bytes. Control transfers,
//! device reset and halt clearing are available but not used by the flow: both stages have
//! identical descriptors and Center needs no clear-halt, SET_INTERFACE or PTP class request.

use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nix::{ioctl_none, ioctl_read, ioctl_readwrite, libc};

use crate::error::{Error, Result};
use crate::mtp::{DEFAULT_MAX_PACKET, Transport, describe_event};

pub const VID: u16 = 0x3564;
pub const PID: u16 = 0xfef9;
pub const SYSFS_USB: &str = "/sys/bus/usb/devices";
/// USB class 0x06: still image / PTP (MTP).
const CLASS_STILL_IMAGE: u32 = 0x06;

#[repr(C)]
struct BulkTransfer {
    ep: u32,
    len: u32,
    timeout: u32,
    data: *mut c_void,
}

#[repr(C)]
struct CtrlTransfer {
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    length: u16,
    timeout: u32,
    data: *mut c_void,
}

ioctl_readwrite!(usbdevfs_control, b'U', 0, CtrlTransfer);
ioctl_readwrite!(usbdevfs_bulk, b'U', 2, BulkTransfer);
ioctl_read!(usbdevfs_claim_interface, b'U', 15, u32);
ioctl_read!(usbdevfs_release_interface, b'U', 16, u32);
ioctl_none!(usbdevfs_reset, b'U', 20);
ioctl_read!(usbdevfs_clear_halt, b'U', 21, u32);

// Asynchronous URB API, for the continuous read on the interrupt (event) endpoint. These are
// passed as raw ioctls because the kernel matches on the exact request numbers from
// <linux/usbdevice_fs.h> (the _IOR/_IOW directions there do not match the data flow, so the
// nix typed macros would be awkward). The numbers are pinned by a test below.
const USBDEVFS_SUBMITURB: libc::c_ulong = 0x8038_550a; // _IOR('U',10, struct usbdevfs_urb) (56 B)
const USBDEVFS_DISCARDURB: libc::c_ulong = 0x0000_550b; // _IO('U',11)
const USBDEVFS_REAPURBNDELAY: libc::c_ulong = 0x4008_550d; // _IOW('U',13, void*)
const USBDEVFS_URB_TYPE_INTERRUPT: u8 = 1;

/// `struct usbdevfs_urb` from <linux/usbdevice_fs.h> (x86-64, without the trailing iso
/// descriptor array, which is empty for an interrupt URB). Size must be 56, see the test.
#[repr(C)]
struct UsbdevfsUrb {
    typ: u8,
    endpoint: u8,
    status: i32,
    flags: u32,
    buffer: *mut c_void,
    buffer_length: i32,
    actual_length: i32,
    start_frame: i32,
    stream_id: u32, // union: number_of_packets / stream_id (unused here)
    error_count: i32,
    signr: u32,
    usercontext: *mut c_void,
}

/// Keeps one interrupt-IN URB posted on the event endpoint for the whole flash, reaping and
/// resubmitting it in a background thread, so the camera's FunctionFS MTP responder never
/// blocks writing an event (a full, unread event queue stalled the flash in earlier test runs).
/// Events are logged, not interpreted. Stops and joins on drop.
///
/// The thread shares the device fd with the main thread. usbfs allows this: the async URB
/// ioctls run concurrently with the synchronous bulk ioctls on their own endpoints, the way
/// libusb drives one fd from an event thread.
struct EventReader {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl EventReader {
    /// Spawns the reader on endpoint `ep` of `fd`. `fd` must stay open until [`Self::stop`]
    /// returns (guaranteed by the drop order in [`UsbfsDevice`]).
    fn start(fd: RawFd, ep: u8) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = match thread::Builder::new()
            .name("obsbot-events".into())
            .spawn(move || event_loop(fd, ep, &stop_thread))
        {
            Ok(h) => Some(h),
            // Draining is the whole point; if the thread can't start, say so loudly, or a
            // stall during the flash would look exactly like the un-drained runs 5/6.
            Err(e) => {
                let _ = writeln!(
                    io::stderr(),
                    "      WARNING: could not start the event-endpoint reader ({e}); \
                     the flash may stall as it did before this was fixed"
                );
                None
            }
        };
        Self { stop, handle }
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for EventReader {
    fn drop(&mut self) {
        self.stop();
    }
}

/// One submitted URB, reaped, resubmitted; `stop` ends it. A 128-byte buffer as Center uses
/// (the endpoint's max packet is 64). All failures end the loop quietly: the device going
/// away is the normal end, and this is best-effort draining, never the flash's success path.
fn event_loop(fd: RawFd, ep: u8, stop: &AtomicBool) {
    let mut buf = [0u8; 128];
    let mut urb = UsbdevfsUrb {
        typ: USBDEVFS_URB_TYPE_INTERRUPT,
        endpoint: ep,
        status: 0,
        flags: 0,
        buffer: buf.as_mut_ptr().cast(),
        buffer_length: buf.len() as i32,
        actual_length: 0,
        start_frame: 0,
        stream_id: 0,
        error_count: 0,
        signr: 0,
        usercontext: std::ptr::null_mut(),
    };
    while !stop.load(Ordering::SeqCst) {
        // SAFETY: `urb` and `buf` outlive the kernel's use of them (we reap below before they
        // move). `fd` is valid for the thread's lifetime (see `EventReader::start`).
        if unsafe { libc::ioctl(fd, USBDEVFS_SUBMITURB, &mut urb as *mut UsbdevfsUrb) } < 0 {
            break; // device gone or cannot queue: nothing more to drain
        }
        // Reap without blocking so `stop` is honoured within a couple of ms.
        loop {
            if stop.load(Ordering::SeqCst) {
                unsafe { libc::ioctl(fd, USBDEVFS_DISCARDURB, &mut urb as *mut UsbdevfsUrb) };
                let mut reaped: *mut c_void = std::ptr::null_mut();
                unsafe { libc::ioctl(fd, USBDEVFS_REAPURBNDELAY, &mut reaped) };
                return;
            }
            let mut reaped: *mut c_void = std::ptr::null_mut();
            let rc = unsafe { libc::ioctl(fd, USBDEVFS_REAPURBNDELAY, &mut reaped) };
            if rc == 0 {
                let n = urb.actual_length.max(0) as usize;
                // Drained either way; only shown with --verbose.
                if n > 0 && crate::report::verbose() {
                    let _ = writeln!(io::stderr(), "      0x86 {}", describe_event(&buf[..n]));
                }
                break; // resubmit
            }
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EAGAIN || err == libc::EINPROGRESS {
                thread::sleep(Duration::from_millis(2)); // nothing ready yet
                continue;
            }
            return; // ENODEV or other: device gone
        }
    }
}

/// The camera in MTP gadget mode, as found in sysfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gadget {
    pub busnum: u32,
    pub devnum: u32,
    pub sysfs: PathBuf,
}

impl Gadget {
    /// True while sysfs still shows this very device: the directory exists and carries the
    /// same bus and device number. A camera that re-enumerated at the same port path has a
    /// new device number, so it does not count as the old device.
    pub fn is_present(&self) -> bool {
        let num =
            |name: &str| read_trim(&self.sysfs.join(name)).and_then(|s| s.parse::<u32>().ok());
        num("busnum") == Some(self.busnum) && num("devnum") == Some(self.devnum)
    }

    /// The USB path (`"3-2.1"`): the name of its sysfs directory. The lease for `resume2` is
    /// taken on it.
    pub fn usb_path(&self) -> Option<&str> {
        self.sysfs.file_name()?.to_str()
    }

    pub fn node(&self) -> PathBuf {
        PathBuf::from(format!(
            "/dev/bus/usb/{:03}/{:03}",
            self.busnum, self.devnum
        ))
    }
}

/// The MTP interface and its bulk endpoint addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoints {
    pub interface: u32,
    pub ep_in: u8,
    pub ep_out: u8,
    /// Interrupt IN endpoint (events), if the interface has one. Drained during the flash so
    /// the camera's MTP responder never blocks on an event; see [`EventReader`].
    pub ep_int: Option<u8>,
    /// wMaxPacketSize of the bulk OUT endpoint (decides when a zero-length packet is due).
    pub max_packet_out: usize,
}

fn read_trim(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

fn read_hex(path: &Path) -> Option<u32> {
    u32::from_str_radix(&read_trim(path)?, 16).ok()
}

/// Finds the camera in gadget/MTP mode below `root` (normally [`SYSFS_USB`]), or None.
///
/// Webcam mode has the same IDs; only the gadget's product string tells them apart.
pub fn find_gadget(root: &Path) -> Option<Gadget> {
    for entry in fs::read_dir(root).ok()?.flatten() {
        let d = entry.path();
        if read_trim(&d.join("idVendor")).as_deref() != Some(&format!("{VID:04x}"))
            || read_trim(&d.join("idProduct")).as_deref() != Some(&format!("{PID:04x}"))
        {
            continue;
        }
        let product = read_trim(&d.join("product")).unwrap_or_default();
        if !product.contains("msb250x") && !product.contains("Function") {
            continue; // webcam mode, not the gadget
        }
        let (Some(busnum), Some(devnum)) = (
            read_trim(&d.join("busnum")).and_then(|s| s.parse().ok()),
            read_trim(&d.join("devnum")).and_then(|s| s.parse().ok()),
        ) else {
            continue;
        };
        return Some(Gadget {
            busnum,
            devnum,
            sysfs: d,
        });
    }
    None
}

/// Finds the MTP interface number and its bulk IN/OUT endpoint addresses.
pub fn mtp_endpoints(sysfs_dir: &Path) -> Result<Endpoints> {
    for iface in fs::read_dir(sysfs_dir)?.flatten() {
        let dir = iface.path();
        if !iface.file_name().to_string_lossy().contains(':')
            || read_hex(&dir.join("bInterfaceClass")) != Some(CLASS_STILL_IMAGE)
        {
            continue;
        }
        let Some(interface) = read_hex(&dir.join("bInterfaceNumber")) else {
            continue;
        };
        let (mut ep_in, mut ep_out, mut ep_int, mut max_out) =
            (None, None, None, DEFAULT_MAX_PACKET);
        for ep in fs::read_dir(&dir)?.flatten() {
            if !ep.file_name().to_string_lossy().starts_with("ep_") {
                continue;
            }
            let p = ep.path();
            let (Some(addr), Some(kind)) = (
                read_hex(&p.join("bEndpointAddress")),
                read_trim(&p.join("type")),
            ) else {
                continue;
            };
            match (kind.as_str(), addr & 0x80 != 0) {
                ("Interrupt", true) => ep_int = Some(addr as u8),
                ("Bulk", true) => ep_in = Some(addr as u8),
                ("Bulk", false) => {
                    ep_out = Some(addr as u8);
                    // sysfs prints it in hex; bits 11-12 are high-bandwidth multipliers
                    if let Some(size) =
                        read_hex(&p.join("wMaxPacketSize")).map(|v| (v & 0x7ff) as usize)
                        && size > 0
                    {
                        max_out = size;
                    }
                }
                _ => {}
            }
        }
        if let (Some(ep_in), Some(ep_out)) = (ep_in, ep_out) {
            return Ok(Endpoints {
                interface,
                ep_in,
                ep_out,
                ep_int,
                max_packet_out: max_out,
            });
        }
    }
    Err(Error::Invalid(
        "no MTP interface/endpoints on the gadget device".into(),
    ))
}

/// An opened usbfs device with one claimed interface; releases it on drop.
pub struct UsbfsDevice {
    // `events` is dropped (its thread joined) before `file` closes; the explicit Drop impl
    // also stops it before releasing the interface.
    events: Option<EventReader>,
    file: File,
    endpoints: Endpoints,
    timeout_ms: u32,
    /// Overrides `timeout_ms` for bulk IN and OUT while set (polls).
    short_timeout_ms: Option<u32>,
}

impl UsbfsDevice {
    /// Opens the device node and claims the MTP interface.
    pub fn open(gadget: &Gadget, endpoints: Endpoints, timeout_ms: u32) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(gadget.node())?;
        let mut iface = endpoints.interface;
        unsafe { usbdevfs_claim_interface(file.as_raw_fd(), &mut iface) }?;
        Ok(Self {
            events: None,
            file,
            endpoints,
            timeout_ms,
            short_timeout_ms: None,
        })
    }

    fn bulk(&self, ep: u8, timeout_ms: u32, buf: &mut [u8]) -> Result<usize> {
        let len = u32::try_from(buf.len())
            .map_err(|_| Error::Invalid("bulk transfer larger than 4 GiB".into()))?;
        let mut t = BulkTransfer {
            ep: ep as u32,
            len,
            timeout: timeout_ms,
            data: buf.as_mut_ptr().cast(),
        };
        let n = unsafe { usbdevfs_bulk(self.file.as_raw_fd(), &mut t) }?;
        Ok(n as usize)
    }

    /// A control transfer on endpoint 0; direction comes from bit 7 of `request_type`.
    /// Returns the number of bytes transferred.
    pub fn control(
        &self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &mut [u8],
    ) -> Result<usize> {
        let mut t = CtrlTransfer {
            request_type,
            request,
            value,
            index,
            length: data.len() as u16,
            timeout: self.timeout_ms,
            data: data.as_mut_ptr().cast(),
        };
        let n = unsafe { usbdevfs_control(self.file.as_raw_fd(), &mut t) }?;
        Ok(n as usize)
    }

    /// Clears a halt/stall condition on one endpoint.
    pub fn clear_halt(&self, endpoint: u8) -> Result<()> {
        let mut ep = endpoint as u32;
        unsafe { usbdevfs_clear_halt(self.file.as_raw_fd(), &mut ep) }?;
        Ok(())
    }

    /// Resets the USB port (the device re-enumerates).
    pub fn reset(&self) -> Result<()> {
        unsafe { usbdevfs_reset(self.file.as_raw_fd()) }?;
        Ok(())
    }
}

impl Transport for UsbfsDevice {
    fn bulk_out(&mut self, data: &[u8]) -> Result<()> {
        let mut buf = data.to_vec();
        let timeout = self.short_timeout_ms.unwrap_or(self.timeout_ms);
        let n = self.bulk(self.endpoints.ep_out, timeout, &mut buf)?;
        if n != data.len() {
            return Err(Error::Protocol(format!(
                "short bulk write: {n} of {} bytes",
                data.len()
            )));
        }
        Ok(())
    }

    fn bulk_in(&mut self, max: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; max];
        let timeout = self.short_timeout_ms.unwrap_or(self.timeout_ms);
        let n = self.bulk(self.endpoints.ep_in, timeout, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.short_timeout_ms = timeout.map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX));
    }

    fn max_packet_out(&self) -> usize {
        self.endpoints.max_packet_out
    }

    fn start_event_reader(&mut self) -> Result<()> {
        if self.events.is_some() {
            return Ok(());
        }
        match self.endpoints.ep_int {
            Some(ep) => self.events = Some(EventReader::start(self.file.as_raw_fd(), ep)),
            // No interrupt endpoint found: log it, but let the flash go on. The device may
            // simply not expose one; the drain is a safeguard, not a transfer step.
            None => {
                if crate::report::verbose() {
                    let _ = writeln!(
                        io::stderr(),
                        "      note: no interrupt endpoint on the gadget; not draining events"
                    );
                }
            }
        }
        Ok(())
    }
}

impl Drop for UsbfsDevice {
    fn drop(&mut self) {
        // Stop the event thread first: it uses this fd, and the interface must not be released
        // (or the fd closed) while a URB is still queued on it.
        if let Some(mut reader) = self.events.take() {
            reader.stop();
        }
        // The camera may already have rebooted away; nothing to release then.
        let mut iface = self.endpoints.interface;
        let _ = unsafe { usbdevfs_release_interface(self.file.as_raw_fd(), &mut iface) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::{request_code_none, request_code_read, request_code_readwrite, request_code_write};
    use std::mem::size_of;

    #[test]
    fn ioctl_numbers_match_the_python_original() {
        // obsbot_mtp.py hard-codes these for x86-64; a wrong struct layout here would send
        // garbage to the kernel, so pin the numbers.
        assert_eq!(request_code_read!(b'U', 15, size_of::<u32>()), 0x8004_550f);
        assert_eq!(request_code_read!(b'U', 16, size_of::<u32>()), 0x8004_5510);
        assert_eq!(
            request_code_readwrite!(b'U', 2, size_of::<BulkTransfer>()),
            (3 << 30) | (24 << 16) | (0x55 << 8) | 2
        );
    }

    #[test]
    fn ioctl_numbers_match_linux_usbdevice_fs() {
        // include/uapi/linux/usbdevice_fs.h: USBDEVFS_RESET _IO('U',20), CLEAR_HALT
        // _IOR('U',21,unsigned int), CONTROL _IOWR('U',0,struct usbdevfs_ctrltransfer).
        assert_eq!(request_code_none!(b'U', 20), 0x5514);
        assert_eq!(request_code_read!(b'U', 21, size_of::<u32>()), 0x8004_5515);
        assert_eq!(size_of::<CtrlTransfer>(), 24);
        assert_eq!(size_of::<BulkTransfer>(), 24);
        assert_eq!(
            request_code_readwrite!(b'U', 0, size_of::<CtrlTransfer>()),
            0xc018_5500
        );
    }

    #[test]
    fn async_urb_ioctl_numbers_and_struct_size() {
        // struct usbdevfs_urb is 56 bytes on x86-64; the kernel matches SUBMITURB on exactly
        // _IOR('U',10,56). A wrong size here would make the ioctl number wrong.
        assert_eq!(size_of::<UsbdevfsUrb>(), 56);
        assert_eq!(
            request_code_read!(b'U', 10, size_of::<UsbdevfsUrb>()) as libc::c_ulong,
            USBDEVFS_SUBMITURB
        );
        assert_eq!(
            request_code_none!(b'U', 11) as libc::c_ulong,
            USBDEVFS_DISCARDURB
        );
        // REAPURBNDELAY _IOW('U',13, void*)
        assert_eq!(
            request_code_write!(b'U', 13, size_of::<*mut c_void>()) as libc::c_ulong,
            USBDEVFS_REAPURBNDELAY
        );
    }

    #[test]
    fn interrupt_endpoint_is_discovered() {
        let t = Tree::new("int-ep");
        t.put("1-2:1.0/bInterfaceClass", "06");
        t.put("1-2:1.0/bInterfaceNumber", "00");
        t.put("1-2:1.0/ep_81/bEndpointAddress", "81");
        t.put("1-2:1.0/ep_81/type", "Bulk");
        t.put("1-2:1.0/ep_04/bEndpointAddress", "04");
        t.put("1-2:1.0/ep_04/type", "Bulk");
        t.put("1-2:1.0/ep_86/bEndpointAddress", "86");
        t.put("1-2:1.0/ep_86/type", "Interrupt");
        let e = mtp_endpoints(&t.0).unwrap();
        assert_eq!(e.ep_int, Some(0x86));
        assert_eq!((e.ep_in, e.ep_out), (0x81, 0x04));
    }

    #[test]
    fn missing_interrupt_endpoint_is_none_not_an_error() {
        let t = Tree::new("no-int-ep");
        t.put("1-2:1.0/bInterfaceClass", "06");
        t.put("1-2:1.0/bInterfaceNumber", "00");
        t.put("1-2:1.0/ep_81/bEndpointAddress", "81");
        t.put("1-2:1.0/ep_81/type", "Bulk");
        t.put("1-2:1.0/ep_04/bEndpointAddress", "04");
        t.put("1-2:1.0/ep_04/type", "Bulk");
        assert_eq!(mtp_endpoints(&t.0).unwrap().ep_int, None);
    }

    // ---- sysfs lookup on a fake tree ----

    struct Tree(PathBuf);

    impl Tree {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "obsbot4linux-updater-{name}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Tree(p)
        }

        fn put(&self, rel: &str, content: &str) {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, format!("{content}\n")).unwrap();
        }

        fn device(&self, dir: &str, product: &str, devnum: u32) {
            self.put(&format!("{dir}/idVendor"), "3564");
            self.put(&format!("{dir}/idProduct"), "fef9");
            self.put(&format!("{dir}/product"), product);
            self.put(&format!("{dir}/busnum"), "1");
            self.put(&format!("{dir}/devnum"), &devnum.to_string());
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn gadget_is_told_apart_from_webcam_mode() {
        let t = Tree::new("gadget");
        t.device("1-2.4", "OBSBOT Tiny 2 Lite", 7); // webcam mode: same IDs
        assert_eq!(
            find_gadget(&t.0),
            None,
            "webcam mode must never be taken for the gadget"
        );
        t.device("1-2.5", "msb250x Function", 9);
        let g = find_gadget(&t.0).unwrap();
        assert_eq!((g.busnum, g.devnum), (1, 9));
        assert_eq!(g.node(), PathBuf::from("/dev/bus/usb/001/009"));
    }

    #[test]
    fn other_vendors_are_ignored() {
        let t = Tree::new("vendor");
        t.device("1-3", "Function", 4);
        t.put("1-3/idVendor", "046d");
        assert_eq!(find_gadget(&t.0), None);
    }

    #[test]
    fn mtp_interface_and_bulk_endpoints_are_found() {
        let t = Tree::new("eps");
        // a non-MTP interface first, then the still-image one; its interrupt ep is captured too
        t.put("1-2:1.0/bInterfaceClass", "08");
        t.put("1-2:1.1/bInterfaceClass", "06");
        t.put("1-2:1.1/bInterfaceNumber", "01");
        t.put("1-2:1.1/ep_81/bEndpointAddress", "81");
        t.put("1-2:1.1/ep_81/type", "Bulk");
        t.put("1-2:1.1/ep_02/bEndpointAddress", "02");
        t.put("1-2:1.1/ep_02/type", "Bulk");
        t.put("1-2:1.1/ep_02/wMaxPacketSize", "0200");
        t.put("1-2:1.1/ep_83/bEndpointAddress", "83");
        t.put("1-2:1.1/ep_83/type", "Interrupt");
        assert_eq!(
            mtp_endpoints(&t.0).unwrap(),
            Endpoints {
                interface: 1,
                ep_in: 0x81,
                ep_out: 0x02,
                ep_int: Some(0x83),
                max_packet_out: 512
            }
        );
    }

    #[test]
    fn max_packet_comes_from_the_descriptor_with_a_default() {
        let t = Tree::new("maxpkt");
        t.put("1-2:1.0/bInterfaceClass", "06");
        t.put("1-2:1.0/bInterfaceNumber", "00");
        t.put("1-2:1.0/ep_85/bEndpointAddress", "85");
        t.put("1-2:1.0/ep_85/type", "Bulk");
        t.put("1-2:1.0/ep_04/bEndpointAddress", "04");
        t.put("1-2:1.0/ep_04/type", "Bulk");
        assert_eq!(mtp_endpoints(&t.0).unwrap().max_packet_out, 512, "default");
        t.put("1-2:1.0/ep_04/wMaxPacketSize", "0400");
        assert_eq!(mtp_endpoints(&t.0).unwrap().max_packet_out, 1024);
    }

    #[test]
    fn presence_needs_the_same_device_number() {
        // The camera re-enumerates at the same port path with a new device number: the node
        // exists, but it is not the device we had.
        let t = Tree::new("present");
        t.device("1-2.5", "msb250x Function", 9);
        let g = find_gadget(&t.0).unwrap();
        assert!(g.is_present());
        t.put("1-2.5/devnum", "10");
        assert!(!g.is_present(), "same path, new device");
        fs::remove_dir_all(&g.sysfs).unwrap();
        assert!(!g.is_present(), "gone");
    }

    #[test]
    fn missing_mtp_interface_is_an_error() {
        let t = Tree::new("noeps");
        t.put("1-2:1.0/bInterfaceClass", "0e");
        assert!(mtp_endpoints(&t.0).is_err());
    }
}
