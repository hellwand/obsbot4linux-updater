// SPDX-License-Identifier: GPL-3.0-or-later

//! Minimal MTP/PTP client for the OBSBOT Tiny 2 Lite in its USB gadget mode.
//!
//! Implements just the operations OBSBOT Center uses during a firmware update (observed in
//! the captures): OpenSession, GetStorageIDs, SendObjectInfo, SendObject,
//! SetObjectPropValue and the vendor polls 0x9700/0x9701. Everything runs over the
//! [`Transport`] trait (two bulk pipes), so the protocol is testable without hardware.
//!
//! MTP bulk container (little endian): u32 length (incl. the 12-byte header), u16 type,
//! u16 code, u32 transaction id, then params (u32 each) or data bytes.

use std::time::Duration;

use crate::clock::Clock;
use crate::error::{Error, Result};

// Container types (PTP/MTP: command 1, data 2, response 3, event 4; the reference capture shows the
// camera's responses as type 3)
pub const CMD: u16 = 1;
pub const DATA: u16 = 2;
pub const RESP: u16 = 3;
pub const EVENT: u16 = 4;

// Operations
pub const OPEN_SESSION: u16 = 0x1002;
pub const CLOSE_SESSION: u16 = 0x1003;
pub const GET_STORAGE_IDS: u16 = 0x1004;
pub const GET_STORAGE_INFO: u16 = 0x1005;
pub const SEND_OBJECT_INFO: u16 = 0x100c;
pub const SEND_OBJECT: u16 = 0x100d;
pub const SET_OBJECT_PROP_VALUE: u16 = 0x9804;
pub const VENDOR_9700: u16 = 0x9700;
pub const VENDOR_9701: u16 = 0x9701;

pub const RESP_OK: u16 = 0x2001;
/// "Device busy": a real answer, so polling goes on.
pub const RESP_DEVICE_BUSY: u16 = 0x2019;

/// Object format "undefined" (0x3000), what Center sends for the firmware object.
pub const FORMAT_UNDEFINED: u16 = 0x3000;
/// Object property "object file name".
pub const PROP_OBJECT_FILE_NAME: u32 = 0xdc07;
/// Parent handle meaning "root".
pub const PARENT_ROOT: u32 = 0xffff_ffff;

pub const HDR: usize = 12;

/// usbfs copies each bulk ioctl into one kernel buffer, so large transfers are chunked. A
/// multiple of the 512-byte max packet, so only the final chunk may be a short packet
/// (which ends the stream). 240 KiB keeps SendObject fast and well within usbfs limits.
pub const CHUNK: usize = 240 * 1024;

/// Largest container the host accepts from the camera. Replies are small; a bigger
/// declared length is garbage, and must not make us allocate or read without end.
pub const MAX_REPLY: usize = 16 * 1024 * 1024;

/// Bulk max packet size assumed when the descriptor does not say (high speed).
pub const DEFAULT_MAX_PACKET: usize = 512;

/// How many replies of an earlier, timed-out transaction a poll skips before giving up.
const MAX_STALE_REPLIES: usize = 8;

/// Encodes one MTP bulk container; errors if it does not fit the u32 length field.
pub fn container(
    kind: u16,
    code: u16,
    txn: u32,
    params: &[u32],
    payload: &[u8],
) -> Result<Vec<u8>> {
    let len = HDR + 4 * params.len() + payload.len();
    let declared = declared_u32(len)?;
    let mut b = Vec::with_capacity(len);
    b.extend_from_slice(&declared.to_le_bytes());
    b.extend_from_slice(&kind.to_le_bytes());
    b.extend_from_slice(&code.to_le_bytes());
    b.extend_from_slice(&txn.to_le_bytes());
    for p in params {
        b.extend_from_slice(&p.to_le_bytes());
    }
    b.extend_from_slice(payload);
    Ok(b)
}

/// A container length for the u32 length field; larger ones are an error, not a wrap-around.
fn declared_u32(len: usize) -> Result<u32> {
    u32::try_from(len)
        .map_err(|_| Error::Invalid(format!("MTP container of {len} bytes exceeds 4 GiB")))
}

/// A decoded container; `body` is everything after the 12-byte header.
#[derive(Debug, PartialEq, Eq)]
pub struct Parsed<'a> {
    pub kind: u16,
    pub code: u16,
    pub txn: u32,
    pub body: &'a [u8],
}

/// Decodes one container. Bytes beyond the declared length are ignored.
pub fn parse(buf: &[u8]) -> Result<Parsed<'_>> {
    if buf.len() < HDR {
        return Err(Error::Protocol(
            "container shorter than its 12-byte header".into(),
        ));
    }
    let length = declared_len(buf);
    if length < HDR || length > buf.len() {
        return Err(Error::Protocol(format!(
            "container length {length} does not fit {} bytes",
            buf.len()
        )));
    }
    Ok(Parsed {
        kind: u16::from_le_bytes([buf[4], buf[5]]),
        code: u16::from_le_bytes([buf[6], buf[7]]),
        txn: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
        body: &buf[HDR..length],
    })
}

fn declared_len(buf: &[u8]) -> usize {
    u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize
}

/// Standard MTP event: an object was removed. The camera sends it (handle 1, the uploaded
/// object) about 1.4 s after the first busy poll. If the host never reads the interrupt
/// endpoint, writing this event blocks the camera's MTP responder and the flash stalls
/// (observed in test runs).
pub const EVENT_OBJECT_REMOVED: u16 = 0x4003;
/// Vendor event codes that carry the reply to a 0x9700 tunnel query, split across packets:
/// start, continuation, end.
pub const EVENT_TUNNEL_START: u16 = 0xc000;
pub const EVENT_TUNNEL_CONT: u16 = 0xc001;
pub const EVENT_TUNNEL_END: u16 = 0xc002;

/// A one-line description of a container read from the interrupt (event) endpoint, for the
/// flash log. Never fails: anything too short to parse is shown as raw bytes.
pub fn describe_event(buf: &[u8]) -> String {
    let hex: String = buf.iter().take(16).map(|b| format!("{b:02x}")).collect();
    let Ok(p) = parse(buf) else {
        return format!("event: {} bytes, raw {hex}", buf.len());
    };
    let name = match p.code {
        EVENT_OBJECT_REMOVED => "ObjectRemoved",
        EVENT_TUNNEL_START => "tunnel-reply start",
        EVENT_TUNNEL_CONT => "tunnel-reply continuation",
        EVENT_TUNNEL_END => "tunnel-reply end",
        _ => "event",
    };
    format!(
        "{name} (code {:#06x}, type {}, txn {}, {} body bytes)",
        p.code,
        p.kind,
        p.txn,
        p.body.len()
    )
}

/// MTP string: 1-byte char count (incl. NUL), then UTF-16LE + NUL, or a lone 0 byte for the
/// empty string.
pub fn mtp_string(s: &str) -> Result<Vec<u8>> {
    if s.is_empty() {
        return Ok(vec![0]);
    }
    let units: Vec<u16> = s.encode_utf16().collect();
    let count = u8::try_from(units.len() + 1)
        .map_err(|_| Error::Invalid(format!("string too long for MTP: {s:?}")))?;
    let mut b = vec![count];
    for u in units {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b.extend_from_slice(&[0, 0]);
    Ok(b)
}

/// The ObjectInfo dataset OBSBOT Center sends with SendObjectInfo: object format 0x3000,
/// the compressed size, the filename, empty dates and keywords.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectInfo {
    pub format: u16,
    pub compressed_size: u32,
    pub filename: String,
}

impl ObjectInfo {
    pub fn new(filename: &str, size: u32) -> Self {
        Self {
            format: FORMAT_UNDEFINED,
            compressed_size: size,
            filename: filename.to_owned(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = vec![0u8; 0x34];
        b[4..6].copy_from_slice(&self.format.to_le_bytes()); // ObjectFormat
        b[8..12].copy_from_slice(&self.compressed_size.to_le_bytes()); // ObjectCompressedSize
        b[12..14].copy_from_slice(&FORMAT_UNDEFINED.to_le_bytes()); // ThumbFormat (as Center)
        b.extend_from_slice(&mtp_string(&self.filename)?);
        b.extend_from_slice(&[0, 0, 0]); // empty capture date, modification date, keywords
        Ok(b)
    }
}

/// Two bulk pipes. Implemented over usbfs for the camera and by fakes in the tests.
pub trait Transport {
    /// Writes `data` as one bulk transfer (an empty slice is a zero-length packet).
    fn bulk_out(&mut self, data: &[u8]) -> Result<()>;
    /// Reads one bulk transfer of at most `max` bytes (a short read is a short packet).
    fn bulk_in(&mut self, max: usize) -> Result<Vec<u8>>;
    /// Sets the timeout of bulk transfers, IN and OUT, until the next call; `None` restores
    /// the default. Polls use a short one: no answer within it is "not yet", not a failure.
    fn set_timeout(&mut self, _timeout: Option<Duration>) {}
    /// Max packet size of the bulk OUT endpoint.
    fn max_packet_out(&self) -> usize {
        DEFAULT_MAX_PACKET
    }
    /// Starts draining the interrupt (event) endpoint in the background, so the camera's MTP
    /// responder never blocks writing an event (see [`describe_event`]). A no-op for fakes
    /// and when the device has no interrupt endpoint. Stops on its own when the transport is
    /// dropped. Call once per phase, as early as the interface is claimed (we start it just
    /// before the replay's OpenSession, a touch earlier than Center, so a read is posted from
    /// the start).
    fn start_event_reader(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Progress callback: bytes sent so far, total bytes.
pub type Progress<'a> = &'a mut dyn FnMut(usize, usize);

/// Result of one transaction: response code and params, plus the device's data phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub params: Vec<u32>,
    pub data: Option<Vec<u8>>,
}

/// IDs the device assigned in SendObjectInfo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectHandle {
    pub storage: u32,
    pub parent: u32,
    pub handle: u32,
}

/// The ids out of a SendObjectInfo response (storage, parent, handle). A response with fewer
/// than three parameters is an error, so no data is sent for an object that has no handle.
pub fn object_handle(reply: &Reply) -> Result<ObjectHandle> {
    match reply.params[..] {
        [storage, parent, handle, ..] => Ok(ObjectHandle {
            storage,
            parent,
            handle,
        }),
        _ => Err(Error::Protocol(format!(
            "SendObjectInfo response has {} parameters, expected storage/parent/handle",
            reply.params.len()
        ))),
    }
}

/// The fields of a GetStorageInfo dataset the updater looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageInfo {
    pub max_capacity: u64,
    pub free_space: u64,
}

impl StorageInfo {
    /// Dataset layout: StorageType u16, FilesystemType u16, AccessCapability u16,
    /// MaxCapacity u64, FreeSpaceInBytes u64, FreeSpaceInObjects u32, two strings.
    pub fn parse(d: &[u8]) -> Result<Self> {
        let short = || {
            Error::Protocol(format!(
                "GetStorageInfo dataset has {} bytes, expected at least 22",
                d.len()
            ))
        };
        let u64_at = |at: usize| -> Result<u64> {
            let b = d.get(at..at + 8).ok_or_else(short)?;
            Ok(u64::from_le_bytes(b.try_into().unwrap()))
        };
        Ok(Self {
            max_capacity: u64_at(6)?,
            free_space: u64_at(14)?,
        })
    }
}

/// How [`Session::poll_until_done`] polls the flash status (0x9701).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollConfig {
    /// Wait before the first poll. Center polls immediately: ~3 ms after the last reply in
    /// both phases of the reference capture (txn 0x1c at 236.111 after 236.108; txn 0x16 at 280.139
    /// after 280.135). Run 5 did the same.
    pub first_delay: Duration,
    /// Time from the start of one poll to the start of the next.
    pub interval: Duration,
    /// Timeout of a poll's bulk transfers, IN and OUT. No answer in this time means "still busy".
    pub in_timeout: Duration,
    /// Overall limit; reaching it is an error, never a success.
    pub cap: Duration,
    /// Send one GetStorageInfo right after the first poll, as Center does in phase 2
    /// (the reference capture: txn 0x17 at 280.151, 5 ms after the first poll's reply).
    pub storage_info_after_first: bool,
}

impl PollConfig {
    /// Phase 1 as Center does it (the reference capture, device 14): first poll immediately, then every
    /// 2.00 s (236.111, 238.116, 240.129, ...), done after ~10 s.
    pub fn phase1() -> Self {
        Self {
            first_delay: Duration::ZERO,
            interval: Duration::from_secs(2),
            in_timeout: Duration::from_secs(2),
            cap: Duration::from_secs(180),
            storage_info_after_first: false,
        }
    }

    /// Phase 2 as Center does it (the reference capture, device 15): first poll immediately (280.139),
    /// one GetStorageInfo right after it, then a poll every 3.01 s (283.152, 286.157, ...),
    /// done after ~60 s.
    pub fn phase2() -> Self {
        Self {
            first_delay: Duration::ZERO,
            interval: Duration::from_secs(3),
            in_timeout: Duration::from_secs(2),
            cap: Duration::from_secs(600),
            storage_info_after_first: true,
        }
    }
}

/// What one poll found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollEvent {
    /// `00 00 00 00`: the phase is flashed.
    Done,
    /// The camera answered with anything else (run 5: `01 06 06 01`): still working.
    Busy(Vec<u8>),
    /// The camera answered with an MTP error response. Logged, never fatal: polling goes on
    /// until done, gone or the cap.
    MtpError(u16),
    /// Timeout, empty read, malformed reply or a transient bus error: no answer. Not
    /// completion, and not proof the camera is gone.
    NoAnswer(String),
    /// ENODEV, or the device vanished from sysfs.
    Gone,
}

/// How polling ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollEnd {
    /// The camera said done (zeros) with the session still open.
    Done,
    /// The device disappeared before it said done. Expected to be the reboot itself, but it
    /// is reported separately because completion was not observed.
    DeviceGone,
}

/// One MTP session over a [`Transport`].
pub struct Session<T> {
    transport: T,
    txn: u32,
    chunk: usize,
    /// Skip replies of earlier transactions (late answers to polls that timed out).
    drop_stale: bool,
}

impl<T: Transport> Session<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            txn: 0,
            chunk: CHUNK,
            drop_stale: false,
        }
    }

    pub fn with_chunk(mut self, chunk: usize) -> Self {
        assert!(chunk > 0, "chunk size must be positive");
        self.chunk = chunk;
        self
    }

    pub fn into_transport(self) -> T {
        self.transport
    }

    #[cfg(test)]
    pub(crate) fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    fn write(&mut self, buf: &[u8], progress: Progress) -> Result<()> {
        let total = buf.len();
        let mut sent = 0;
        for part in buf.chunks(self.chunk) {
            self.transport.bulk_out(part)?;
            sent += part.len();
            progress(sent, total);
        }
        Ok(())
    }

    /// Reads one container. When the first read is shorter than the declared length (a
    /// data phase larger than `first`), keeps reading until it is complete. Returns the
    /// bytes and whether the last read exactly filled its buffer.
    ///
    /// With `tolerate_empty`, one empty read before the container is skipped: after a data
    /// phase that filled the buffer exactly, the device's zero-length packet is still
    /// pending and shows up as an empty read.
    fn read_container(&mut self, first: usize, tolerate_empty: bool) -> Result<(Vec<u8>, bool)> {
        let mut buf = self.transport.bulk_in(first)?;
        if buf.is_empty() && tolerate_empty {
            buf = self.transport.bulk_in(first)?;
        }
        let mut filled = buf.len() == first;
        if buf.len() >= 4 {
            let want = declared_len(&buf);
            if want > MAX_REPLY {
                return Err(Error::Protocol(format!(
                    "reply declares {want} bytes, more than the {MAX_REPLY} byte limit"
                )));
            }
            while buf.len() < want {
                let ask = (want - buf.len()).min(CHUNK);
                let more = self.transport.bulk_in(ask)?;
                if more.is_empty() {
                    return Err(Error::Protocol(format!(
                        "container cut short at {} of {want} bytes",
                        buf.len()
                    )));
                }
                filled = more.len() == ask;
                buf.extend_from_slice(&more);
            }
        }
        Ok((buf, filled))
    }

    /// Like [`Self::read_container`], but in poll mode drops containers that belong to an
    /// earlier transaction.
    fn read_current(
        &mut self,
        txn: u32,
        first: usize,
        tolerate_empty: bool,
    ) -> Result<(Vec<u8>, bool)> {
        for _ in 0..=MAX_STALE_REPLIES {
            let (buf, filled) = self.read_container(first, tolerate_empty)?;
            let stale = self.drop_stale && {
                let p = parse(&buf)?;
                let behind = txn.wrapping_sub(p.txn);
                (1..0x8000_0000).contains(&behind)
            };
            if !stale {
                return Ok((buf, filled));
            }
        }
        Err(Error::Protocol(
            "too many replies from earlier transactions".into(),
        ))
    }

    /// Runs a command (+ optional OUT data phase), then reads the device's reply: an
    /// optional IN data phase followed by the response. Does not judge the response code.
    ///
    /// Transaction ids start at 0 in every session (as Center does) and count up.
    pub fn transact_with_progress(
        &mut self,
        code: u16,
        params: &[u32],
        data: Option<&[u8]>,
        progress: Progress,
    ) -> Result<Reply> {
        let txn = self.txn;
        self.txn = self.txn.wrapping_add(1);
        self.write(&container(CMD, code, txn, params, &[])?, &mut |_, _| {})?;
        if let Some(data) = data {
            let framed = container(DATA, code, txn, &[], data)?;
            self.write(&framed, progress)?;
            // A transfer that ends on a packet boundary needs a zero-length packet to end.
            if framed.len() % self.transport.max_packet_out() == 0 {
                self.transport.bulk_out(&[])?;
            }
        }
        let (first, first_filled) = self.read_current(txn, 4096, false)?;
        let p = parse(&first)?;
        let (received, response) = match p.kind {
            // the device sent a data phase; the response follows
            DATA => {
                let data = p.body.to_vec();
                let (response, _) = self.read_current(txn, 64, first_filled)?;
                (Some(data), response)
            }
            RESP => (None, first),
            other => {
                return Err(Error::Protocol(format!(
                    "expected a data or response container, got type {other}"
                )));
            }
        };
        let r = parse(&response)?;
        if r.kind != RESP {
            return Err(Error::Protocol(format!(
                "expected a response container, got type {}",
                r.kind
            )));
        }
        Ok(Reply {
            code: r.code,
            params: u32s(r.body),
            data: received,
        })
    }

    pub fn transact(&mut self, code: u16, params: &[u32], data: Option<&[u8]>) -> Result<Reply> {
        self.transact_with_progress(code, params, data, &mut |_, _| {})
    }

    fn ok(
        &mut self,
        code: u16,
        params: &[u32],
        data: Option<&[u8]>,
        progress: Progress,
    ) -> Result<Reply> {
        let reply = self.transact_with_progress(code, params, data, progress)?;
        if reply.code != RESP_OK {
            return Err(Error::Mtp {
                op: code,
                response: reply.code,
            });
        }
        Ok(reply)
    }

    // ---- the operations OBSBOT Center uses during an update ----

    pub fn open_session(&mut self, session: u32) -> Result<()> {
        self.ok(OPEN_SESSION, &[session], None, &mut |_, _| {})
            .map(drop)
    }

    /// Starts the transport's background drain of the interrupt (event) endpoint. Call once
    /// per phase, as early as the interface is claimed, so the responder never blocks on an event.
    pub fn start_event_reader(&mut self) -> Result<()> {
        self.transport.start_event_reader()
    }

    pub fn close_session(&mut self) -> Result<()> {
        self.ok(CLOSE_SESSION, &[], None, &mut |_, _| {}).map(drop)
    }

    pub fn get_storage_ids(&mut self) -> Result<Vec<u32>> {
        let reply = self.ok(GET_STORAGE_IDS, &[], None, &mut |_, _| {})?;
        parse_u32_array(&reply.data.unwrap_or_default())
    }

    pub fn send_object_info(
        &mut self,
        storage: u32,
        parent: u32,
        info: &ObjectInfo,
    ) -> Result<ObjectHandle> {
        let dataset = info.encode()?;
        let reply = self.ok(
            SEND_OBJECT_INFO,
            &[storage, parent],
            Some(&dataset),
            &mut |_, _| {},
        )?;
        object_handle(&reply)
    }

    pub fn send_object(&mut self, data: &[u8], progress: Progress) -> Result<()> {
        self.ok(SEND_OBJECT, &[], Some(data), progress).map(drop)
    }

    pub fn set_object_prop_value(&mut self, handle: u32, prop: u32, value: &[u8]) -> Result<()> {
        self.ok(
            SET_OBJECT_PROP_VALUE,
            &[handle, prop],
            Some(value),
            &mut |_, _| {},
        )
        .map(drop)
    }

    /// Renames an object (property 0xDC07), as Center does to turn the Ugsys object into
    /// the firmware name.
    pub fn rename_object(&mut self, handle: u32, new_name: &str) -> Result<()> {
        self.set_object_prop_value(handle, PROP_OBJECT_FILE_NAME, &mtp_string(new_name)?)
    }

    /// 0x9700 device-info query carrying one aa-frame (replayed verbatim).
    pub fn vendor_query(&mut self, payload: &[u8]) -> Result<()> {
        self.ok(VENDOR_9700, &[], Some(payload), &mut |_, _| {})
            .map(drop)
    }

    /// One command in poll mode: the short `in_timeout` for both bulk pipes, replies of
    /// earlier (timed-out) transactions skipped. The default timeout is restored after.
    fn polled(&mut self, in_timeout: Duration, code: u16, params: &[u32]) -> Result<Reply> {
        self.transport.set_timeout(Some(in_timeout));
        self.drop_stale = true;
        let result = self.transact(code, params, None);
        self.drop_stale = false;
        self.transport.set_timeout(None);
        result
    }

    /// One 0x9701(0x1000) flash-status poll with its own short timeout (IN and OUT).
    ///
    /// Returns the event. An MTP error response is an event ([`PollEvent::MtpError`]), not
    /// an error; `Err` is left for failures that are not part of normal polling (invalid
    /// input).
    pub fn poll_once(&mut self, in_timeout: Duration) -> Result<PollEvent> {
        match self.polled(in_timeout, VENDOR_9701, &[0x1000]) {
            Ok(reply) => Ok(match (reply.code, reply.data.as_deref()) {
                (RESP_OK, Some([0, 0, 0, 0])) => PollEvent::Done,
                (RESP_OK, other) => PollEvent::Busy(other.unwrap_or_default().to_vec()),
                (RESP_DEVICE_BUSY, _) => PollEvent::Busy(vec![]),
                (code, _) => PollEvent::MtpError(code),
            }),
            Err(e) if e.is_device_gone() => Ok(PollEvent::Gone),
            Err(e @ (Error::Io(_) | Error::Ioctl(_) | Error::Timeout(_) | Error::Protocol(_))) => {
                Ok(PollEvent::NoAnswer(e.to_string()))
            }
            Err(e) => Err(e),
        }
    }

    /// Polls the flash status in the *same* session that sent the object, and keeps the
    /// session (and the caller's interface) open the whole time. Never sends CloseSession.
    ///
    /// Cadence as Center's: the first poll after `cfg.first_delay` (zero), then one poll
    /// every `cfg.interval` measured from the start of the previous one. With
    /// `cfg.storage_info_after_first` and a `storage` id, one GetStorageInfo follows the
    /// first poll (its answer is discarded; it counts into the interval).
    ///
    /// Ends only when
    /// * the camera answers `00 00 00 00` ([`PollEnd::Done`]), or
    /// * the device is really gone: ENODEV, or `alive()` says it left the bus after a poll
    ///   got no answer ([`PollEnd::DeviceGone`]), or
    /// * `cfg.cap` has passed: an error, never treated as success.
    ///
    /// A timeout, an empty read, an MTP error response or a transient bus error is not
    /// completion: the poll is simply repeated at the configured cadence.
    pub fn poll_until_done(
        &mut self,
        cfg: &PollConfig,
        storage: Option<u32>,
        clock: &dyn Clock,
        alive: &mut dyn FnMut() -> bool,
        on_poll: &mut dyn FnMut(u64, &PollEvent),
    ) -> Result<PollEnd> {
        let start = clock.now();
        clock.sleep(cfg.first_delay);
        let mut last = String::from("no poll answered yet");
        let mut first = true;
        loop {
            let elapsed = clock.now().saturating_sub(start);
            if elapsed >= cfg.cap {
                return Err(Error::Timeout(format!(
                    "no completion after {}s of polling 0x9701 (last: {last})",
                    cfg.cap.as_secs()
                )));
            }
            let began = clock.now();
            let event = self.poll_once(cfg.in_timeout)?;
            on_poll(elapsed.as_secs(), &event);
            match &event {
                PollEvent::Done => return Ok(PollEnd::Done),
                PollEvent::Gone => return Ok(PollEnd::DeviceGone),
                PollEvent::Busy(b) => last = format!("busy {}", hex_bytes(b)),
                PollEvent::MtpError(code) => last = format!("MTP error response {code:#06x}"),
                PollEvent::NoAnswer(why) => {
                    if !alive() {
                        return Ok(PollEnd::DeviceGone);
                    }
                    last = format!("no answer: {why}");
                }
            }
            if first
                && cfg.storage_info_after_first
                && let Some(id) = storage
                // best effort, like Center: the answer is not used
                && let Err(e) = self.polled(cfg.in_timeout, GET_STORAGE_INFO, &[id])
                && e.is_device_gone()
            {
                return Ok(PollEnd::DeviceGone);
            }
            first = false;
            clock.sleep(
                cfg.interval
                    .saturating_sub(clock.now().saturating_sub(began)),
            );
        }
    }
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Little-endian u32s of `b`; a trailing partial word is ignored.
pub fn u32s(b: &[u8]) -> Vec<u32> {
    b.as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect()
}

/// MTP array of u32: count, then the elements.
fn parse_u32_array(body: &[u8]) -> Result<Vec<u32>> {
    let short = || Error::Protocol("array dataset shorter than its count".into());
    let n = u32::from_le_bytes(body.get(0..4).ok_or_else(short)?.try_into().unwrap()) as usize;
    let items = body.get(4..4 + 4 * n).ok_or_else(short)?;
    Ok(u32s(items))
}

/// A scripted camera for the tests of this module and of `flash`.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use crate::clock::fake::FakeClock;
    use nix::errno::Errno;
    use std::collections::VecDeque;
    use std::rc::Rc;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Logged {
        /// When the command arrived, on the fake clock (zero without one).
        pub at: Duration,
        pub txn: u32,
        pub op: u16,
        pub params: Vec<u32>,
        pub data: Option<Vec<u8>>,
    }

    pub const STORAGE: u32 = 0x1001_0001;
    pub const STAGE1_MAX: u64 = 50_331_648;
    pub const STAGE2_MAX: u64 = 335_544_320;

    /// A GetStorageInfo dataset: type 3, filesystem 2, access 0, capacities, 0x40000000
    /// free objects (as in the reference capture), then the two strings.
    pub fn storage_info_dataset(max: u64, free: u64) -> Vec<u8> {
        let mut d = vec![3, 0, 2, 0, 0, 0];
        d.extend_from_slice(&max.to_le_bytes());
        d.extend_from_slice(&free.to_le_bytes());
        d.extend_from_slice(&0x4000_0000u32.to_le_bytes());
        d.extend_from_slice(&[0, 0]);
        d
    }
    pub const HANDLE: u32 = 0x42;

    /// What the camera does with one 0x9701 poll.
    #[derive(Clone, Debug)]
    pub enum Poll {
        Done,
        /// Run 5's busy answer, `01 06 06 01`.
        Busy,
        /// Answers with the given data phase.
        Data(Vec<u8>),
        /// Answers with this response code and no data.
        Response(u16),
        /// Says nothing: the host's read times out.
        Timeout,
        /// Answers with an empty read.
        Empty,
        /// Answers too late for the host's timeout; the answer shows up before the next one.
        Late,
        /// The device is gone (ENODEV from now on).
        Gone,
    }

    #[derive(Default)]
    pub struct FakeCamera {
        pub log: Vec<Logged>,
        /// Every raw bulk_out call, for chunking checks.
        pub writes: Vec<usize>,
        pub polls: VecDeque<Poll>,
        pub fail: Option<(u16, u16)>,
        /// Largest bulk_in answer; longer containers are split like a real endpoint would.
        pub in_limit: Option<usize>,
        pub inbuf: Vec<u8>,
        pub pending: Option<Logged>,
        pub out: VecDeque<Vec<u8>>,
        pub dead: bool,
        /// Containers that arrive late, before the answer to the next command.
        pub late: Vec<Vec<u8>>,
        /// Every set_timeout call.
        pub timeouts: Vec<Option<Duration>>,
        /// The timeout in force at each bulk_out call.
        pub out_timeouts: Vec<Option<Duration>>,
        pub cur_timeout: Option<Duration>,
        /// Shared with the test: commands are stamped with it, and a read that times out
        /// advances it by the timeout in force (20 s without a poll timeout).
        pub clock: Option<Rc<FakeClock>>,
        /// (MaxCapacity, FreeSpace) GetStorageInfo reports; default: stage 1, all free.
        pub storage_info: Option<(u64, u64)>,
        /// Answer SendObjectInfo with only two parameters.
        pub short_object_info: bool,
        /// Max packet size of the OUT endpoint; 0 means the default.
        pub max_packet: usize,
        /// Data phase for GetStorageIDs (default: one storage).
        pub storage_ids: Option<Vec<u8>>,
        /// Log nothing and answer nothing by itself; the test queues the replies in `out`.
        pub skip_dispatch: bool,
    }

    fn needs_data(op: u16) -> bool {
        matches!(
            op,
            SEND_OBJECT_INFO | SEND_OBJECT | VENDOR_9700 | SET_OBJECT_PROP_VALUE
        )
    }

    impl FakeCamera {
        fn finish(&mut self, txn: u32, entry: Logged) {
            let op = entry.op;
            let first_param = entry.params.first().copied().unwrap_or(0);
            self.log.push(entry);
            for c in self.late.drain(..) {
                self.out.push_back(c);
            }
            if let Some((fail_op, code)) = self.fail
                && fail_op == op
            {
                self.out
                    .push_back(container(RESP, code, txn, &[], &[]).unwrap());
                return;
            }
            let mut data = None;
            let mut code = RESP_OK;
            let mut params: Vec<u32> = vec![];
            match op {
                GET_STORAGE_IDS => {
                    data = Some(
                        self.storage_ids
                            .clone()
                            .unwrap_or_else(|| [1u32, STORAGE].map(u32::to_le_bytes).concat()),
                    )
                }
                GET_STORAGE_INFO => {
                    let (max, free) = self.storage_info.unwrap_or((STAGE1_MAX, STAGE1_MAX));
                    data = Some(storage_info_dataset(max, free));
                }
                SEND_OBJECT_INFO if self.short_object_info => params = vec![first_param, 0],
                SEND_OBJECT_INFO => params = vec![first_param, 0, HANDLE],
                VENDOR_9701 => match self.polls.pop_front().unwrap_or(Poll::Done) {
                    Poll::Done => data = Some(vec![0; 4]),
                    Poll::Busy => data = Some(vec![1, 6, 6, 1]),
                    Poll::Data(d) => data = Some(d),
                    Poll::Response(c) => code = c,
                    Poll::Timeout => return,
                    Poll::Empty => {
                        self.out.push_back(vec![]);
                        return;
                    }
                    Poll::Late => {
                        self.late
                            .push(container(DATA, op, txn, &[], &[1, 6, 6, 1]).unwrap());
                        self.late
                            .push(container(RESP, RESP_OK, txn, &[], &[]).unwrap());
                        return;
                    }
                    Poll::Gone => {
                        self.dead = true;
                        return;
                    }
                },
                _ => {}
            }
            if let Some(d) = data {
                self.out
                    .push_back(container(DATA, op, txn, &[], &d).unwrap());
            }
            self.out
                .push_back(container(RESP, code, txn, &params, &[]).unwrap());
        }
    }

    impl Transport for FakeCamera {
        fn bulk_out(&mut self, data: &[u8]) -> Result<()> {
            if self.dead {
                return Err(Error::Ioctl(Errno::ENODEV));
            }
            self.writes.push(data.len());
            if self.skip_dispatch {
                return Ok(());
            }
            self.inbuf.extend_from_slice(data);
            while self.inbuf.len() >= 4 && self.inbuf.len() >= declared_len(&self.inbuf) {
                let raw: Vec<u8> = self.inbuf.drain(..declared_len(&self.inbuf)).collect();
                let p = parse(&raw).unwrap();
                match p.kind {
                    CMD => {
                        self.out_timeouts.push(self.cur_timeout);
                        let entry = Logged {
                            at: self.clock.as_ref().map_or(Duration::ZERO, |c| c.now()),
                            txn: p.txn,
                            op: p.code,
                            params: u32s(p.body),
                            data: None,
                        };
                        if needs_data(p.code) {
                            self.pending = Some(entry);
                        } else {
                            self.finish(p.txn, entry);
                        }
                    }
                    DATA => {
                        let mut entry = self.pending.take().expect("data without command");
                        entry.data = Some(p.body.to_vec());
                        self.finish(p.txn, entry);
                    }
                    k => panic!("host sent container kind {k}"),
                }
            }
            Ok(())
        }

        fn bulk_in(&mut self, max: usize) -> Result<Vec<u8>> {
            if self.dead {
                return Err(Error::Ioctl(Errno::ENODEV));
            }
            let Some(mut next) = self.out.pop_front() else {
                if let Some(c) = &self.clock {
                    c.advance(self.cur_timeout.unwrap_or(Duration::from_secs(20)));
                }
                return Err(Error::Ioctl(Errno::ETIMEDOUT));
            };
            let limit = max.min(self.in_limit.unwrap_or(usize::MAX));
            if next.len() > limit {
                let rest = next.split_off(limit);
                self.out.push_front(rest);
            }
            Ok(next)
        }

        fn set_timeout(&mut self, timeout: Option<Duration>) {
            self.cur_timeout = timeout;
            self.timeouts.push(timeout);
        }

        fn max_packet_out(&self) -> usize {
            if self.max_packet == 0 {
                DEFAULT_MAX_PACKET
            } else {
                self.max_packet
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;
    use crate::clock::fake::FakeClock;
    use nix::errno::Errno;

    fn c(kind: u16, code: u16, txn: u32, params: &[u32], payload: &[u8]) -> Vec<u8> {
        container(kind, code, txn, params, payload).unwrap()
    }

    #[test]
    fn describe_event_names_known_codes_and_never_panics() {
        let removed = c(EVENT, EVENT_OBJECT_REMOVED, 7, &[1], &[]);
        assert!(describe_event(&removed).contains("ObjectRemoved"));
        let end = c(EVENT, EVENT_TUNNEL_END, 3, &[], &[0xaa]);
        assert!(describe_event(&end).contains("tunnel-reply end"));
        // too short to parse: shown as raw, not an error
        assert!(describe_event(&[1, 2, 3]).contains("raw"));
    }

    // ---- ported from the Python tests ----

    #[test]
    fn build_command_matches_a_real_opensession_from_capture() {
        // OpenSession(session=1), txn 0: the exact bytes OBSBOT Center sent (the reference capture).
        let got = c(CMD, 0x1002, 0, &[1], &[]);
        assert_eq!(hex::encode(got), "10000000010002100000000001000000");
    }

    #[test]
    fn build_data_container_header() {
        // Length counts the 12-byte header plus payload; type is DATA (2).
        let got = c(DATA, 0x100d, 7, &[], &[0xaa, 0xbb]);
        assert_eq!(hex::encode(got), "0e00000002000d1007000000aabb");
    }

    #[test]
    fn parse_roundtrip() {
        let buf = c(RESP, 0x2001, 42, &[0x1000], &[]);
        let p = parse(&buf).unwrap();
        assert_eq!((p.kind, p.code, p.txn), (RESP, 0x2001, 42));
        assert_eq!(u32::from_le_bytes(p.body.try_into().unwrap()), 0x1000);
    }

    #[test]
    fn parse_rejects_truncated_container() {
        // header says 16, only 6 bytes
        assert!(parse(&[0x10, 0, 0, 0, 1, 0]).is_err());
        // header complete but the declared length overruns the buffer
        assert!(parse(&c(CMD, 1, 1, &[1, 2], &[])[..14]).is_err());
        // a declared length below the header size is nonsense too
        assert!(parse(&[4, 0, 0, 0, 1, 0, 2, 0x10, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn container_length_must_fit_u32() {
        // A real 4 GiB buffer is too big for a test; the check itself is what matters.
        assert_eq!(declared_u32(u32::MAX as usize).unwrap(), u32::MAX);
        assert!(declared_u32(u32::MAX as usize + 1).is_err());
    }

    #[test]
    fn dataset_matches_obsbot_center_capture() {
        // Must equal the exact bytes OBSBOT Center sent for the 6.2.8.1 Ugsys object
        // (the reference capture), so SendObjectInfo is faithful.
        let oracle = hex::decode("00000000003000000012cc000030000000000000000000000000000000000000000000000000000000000000000000000000000034550067007300790073005f004f006200730062006f0074005f007400790032006c006900740065005f004f0041005f0045005f00500057003100300033005f0036002e0032002e0038002e0031005f00720065006c0065006100730065002e00620069006e000000000000").unwrap();
        let name = "Ugsys_Obsbot_ty2lite_OA_E_PW103_6.2.8.1_release.bin";
        assert_eq!(ObjectInfo::new(name, 0x00cc_1200).encode().unwrap(), oracle);
    }

    // ---- codec round trips against bytes produced by the Python implementation ----

    #[test]
    fn container_bytes_equal_python() {
        assert_eq!(
            hex::encode(c(CMD, VENDOR_9701, 5, &[0x1000], &[])),
            "10000000010001970500000000100000"
        );
        assert_eq!(
            hex::encode(c(
                DATA,
                VENDOR_9700,
                3,
                &[],
                &hex::decode("aa0100000c00915c0a0d0818").unwrap()
            )),
            "180000000200009703000000aa0100000c00915c0a0d0818"
        );
        assert_eq!(
            hex::encode(c(RESP, RESP_OK, 9, &[1, 2, 0xffff_ffff], &[])),
            "1800000003000120090000000100000002000000ffffffff"
        );
        assert_eq!(
            hex::encode(c(
                CMD,
                SEND_OBJECT_INFO,
                2,
                &[0x1001_0001, PARENT_ROOT],
                &[]
            )),
            "1400000001000c100200000001000110ffffffff"
        );
    }

    #[test]
    fn container_roundtrips() {
        for (kind, params, payload) in [
            (CMD, vec![], vec![]),
            (CMD, vec![1, 2, 3], vec![]),
            (DATA, vec![], vec![9; 1000]),
            (RESP, vec![u32::MAX], vec![]),
        ] {
            let buf = c(kind, 0x9700, 77, &params, &payload);
            let p = parse(&buf).unwrap();
            let mut want = params
                .iter()
                .flat_map(|x| x.to_le_bytes())
                .collect::<Vec<_>>();
            want.extend_from_slice(&payload);
            assert_eq!(
                (p.kind, p.code, p.txn, p.body),
                (kind, 0x9700, 77, &want[..])
            );
        }
    }

    #[test]
    fn mtp_string_bytes_equal_python() {
        let enc = |s| hex::encode(mtp_string(s).unwrap());
        assert_eq!(enc(""), "00");
        assert_eq!(enc("a"), "0261000000");
        assert_eq!(
            enc("Ugsys_\u{e9}.bin"),
            "0c550067007300790073005f00e9002e00620069006e000000"
        );
        assert_eq!(enc("\u{65e5}\u{672c}"), "03e5652c670000");
    }

    #[test]
    fn mtp_string_counts_utf16_units_and_refuses_overlong() {
        // an astral char is two UTF-16 units (Python counted code points here, which would
        // have produced a wrong length byte)
        assert_eq!(mtp_string("\u{1f600}").unwrap()[0], 3);
        assert!(mtp_string(&"x".repeat(255)).is_err());
        assert!(mtp_string(&"x".repeat(254)).is_ok());
    }

    #[test]
    fn datasets_equal_python() {
        let enc = |n, s| hex::encode(ObjectInfo::new(n, s).encode().unwrap());
        assert_eq!(
            enc("x.bin", 0),
            "000000000030000000000000003000000000000000000000000000000000000000000000000000000000000000000000000000000678002e00620069006e000000000000"
        );
        assert_eq!(
            enc("\u{c4}.bin", u32::MAX),
            "0000000000300000ffffffff0030000000000000000000000000000000000000000000000000000000000000000000000000000006c4002e00620069006e000000000000"
        );
    }

    // ---- session behaviour over the fake camera ----

    fn session() -> Session<FakeCamera> {
        Session::new(FakeCamera::default())
    }

    #[test]
    fn handshake_reads_storage_ids() {
        let mut s = session();
        s.open_session(1).unwrap();
        assert_eq!(s.get_storage_ids().unwrap(), vec![STORAGE]);
        let log = s.into_transport().log;
        assert_eq!(log[0].op, OPEN_SESSION);
        assert_eq!(log[0].params, vec![1]);
        assert_eq!(log[1].op, GET_STORAGE_IDS);
    }

    #[test]
    fn transaction_ids_start_at_zero_and_count_up() {
        // MTP requires OpenSession in transaction 0, and Center numbers from there; a
        // session that starts at 1 is a deviation the camera could object to.
        let mut s = session();
        s.open_session(1).unwrap();
        s.get_storage_ids().unwrap();
        s.close_session().unwrap();
        let txns: Vec<u32> = s.into_transport().log.iter().map(|l| l.txn).collect();
        assert_eq!(txns, vec![0, 1, 2]);
    }

    #[test]
    fn failed_response_is_an_error_carrying_op_and_code() {
        let mut s = Session::new(FakeCamera {
            fail: Some((OPEN_SESSION, 0x2005)),
            ..Default::default()
        });
        match s.open_session(1) {
            Err(Error::Mtp { op, response }) => assert_eq!((op, response), (OPEN_SESSION, 0x2005)),
            other => panic!("expected Mtp error, got {other:?}"),
        }
    }

    #[test]
    fn send_object_info_returns_the_assigned_handle() {
        let mut s = session();
        let info = ObjectInfo::new("Ugsys_x.bin", 123);
        let h = s.send_object_info(STORAGE, PARENT_ROOT, &info).unwrap();
        assert_eq!((h.storage, h.parent, h.handle), (STORAGE, 0, HANDLE));
        let log = s.into_transport().log;
        assert_eq!(log[0].params, vec![STORAGE, PARENT_ROOT]);
        assert_eq!(log[0].data.as_deref(), Some(&info.encode().unwrap()[..]));
    }

    #[test]
    fn send_object_info_with_too_few_params_is_an_error() {
        let mut s = Session::new(FakeCamera {
            short_object_info: true,
            ..Default::default()
        });
        let err = s.send_object_info(STORAGE, PARENT_ROOT, &ObjectInfo::new("x", 1));
        assert!(matches!(err, Err(Error::Protocol(_))));
    }

    #[test]
    fn rename_sends_the_name_as_object_file_name_property() {
        let mut s = session();
        s.rename_object(HANDLE, "fw.bin").unwrap();
        let log = s.into_transport().log;
        assert_eq!(log[0].op, SET_OBJECT_PROP_VALUE);
        assert_eq!(log[0].params, vec![HANDLE, 0xdc07]);
        assert_eq!(log[0].data, Some(mtp_string("fw.bin").unwrap()));
    }

    #[test]
    fn send_object_is_chunked_with_progress() {
        // usbfs cannot take a whole firmware in one ioctl; the chunks must add up to the
        // container exactly and progress must end at the total.
        let blob = vec![0xab; 1000];
        let mut s = session().with_chunk(256);
        let mut seen = vec![];
        s.send_object(&blob, &mut |sent, total| seen.push((sent, total)))
            .unwrap();
        let total = HDR + blob.len();
        assert_eq!(seen.last(), Some(&(total, total)));
        assert!(seen.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 == w[1].1));
        let cam = s.into_transport();
        assert_eq!(cam.log[0].data.as_deref(), Some(&blob[..]));
        // command container (one write) + data container split into 256-byte chunks
        let data_writes = &cam.writes[1..];
        assert_eq!(data_writes.iter().sum::<usize>(), total);
        assert!(
            data_writes[..data_writes.len() - 1]
                .iter()
                .all(|n| *n == 256)
        );
    }

    #[test]
    fn data_ending_on_a_packet_boundary_gets_a_zero_length_packet() {
        // A bulk transfer whose length is a multiple of the max packet size does not end
        // by itself; the device only sees the end of the data after a zero-length packet.
        let blob = vec![1u8; 512 - HDR];
        let mut s = session();
        s.send_object(&blob, &mut |_, _| {}).unwrap();
        let cam = s.into_transport();
        assert_eq!(cam.writes, vec![HDR, 512, 0], "command, data, ZLP");
        assert_eq!(cam.log[0].data.as_deref(), Some(&blob[..]));
    }

    #[test]
    fn zero_length_packet_follows_the_endpoints_own_packet_size() {
        // 1024-byte packets (SuperSpeed): 512 bytes is not a boundary, 1024 is.
        let run = |len: usize| {
            let mut s = Session::new(FakeCamera {
                max_packet: 1024,
                ..Default::default()
            });
            s.send_object(&vec![0u8; len - HDR], &mut |_, _| {})
                .unwrap();
            s.into_transport().writes
        };
        assert_eq!(run(512), vec![HDR, 512]);
        assert_eq!(run(1024), vec![HDR, 1024, 0]);
    }

    #[test]
    fn no_zero_length_packet_when_not_on_a_boundary() {
        let mut s = session();
        s.send_object(&[1u8; 100], &mut |_, _| {}).unwrap();
        assert!(!s.into_transport().writes.contains(&0));
    }

    #[test]
    fn data_phase_larger_than_first_read_is_reassembled() {
        let mut s = Session::new(FakeCamera {
            in_limit: Some(10),
            ..Default::default()
        });
        assert_eq!(s.get_storage_ids().unwrap(), vec![STORAGE]);
    }

    #[test]
    fn one_empty_read_after_a_data_reply_that_filled_the_buffer_is_tolerated() {
        // The first read has a 4096-byte buffer; a data container of exactly 4096 bytes
        // fills it, and the zero-length packet that terminates it arrives as an empty read
        // before the response.
        let mut ids = vec![0u8; 4096 - HDR];
        ids[..4].copy_from_slice(&1u32.to_le_bytes());
        ids[4..8].copy_from_slice(&STORAGE.to_le_bytes());
        let mut s = session();
        let cam = s.transport_mut();
        cam.skip_dispatch = true;
        cam.out.push_back(c(DATA, GET_STORAGE_IDS, 0, &[], &ids));
        cam.out.push_back(vec![]);
        cam.out.push_back(c(RESP, RESP_OK, 0, &[], &[]));
        assert_eq!(c(DATA, 0, 0, &[], &ids).len(), 4096);
        let reply = s.transact(GET_STORAGE_IDS, &[], None).unwrap();
        assert_eq!(
            (reply.code, reply.data.unwrap().len()),
            (RESP_OK, 4096 - HDR)
        );
    }

    #[test]
    fn an_empty_read_after_a_short_data_reply_is_an_error() {
        // The tolerance is for the exact-fill case only.
        let mut s = session();
        let cam = s.transport_mut();
        cam.skip_dispatch = true;
        cam.out.push_back(c(DATA, GET_STORAGE_IDS, 0, &[], &[0; 8]));
        cam.out.push_back(vec![]);
        cam.out.push_back(c(RESP, RESP_OK, 0, &[], &[]));
        assert!(matches!(
            s.transact(GET_STORAGE_IDS, &[], None),
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn an_empty_read_elsewhere_is_still_an_error() {
        // Only the one case above is tolerated: an empty read where a first reply is
        // expected is a protocol error, not something to loop on.
        let mut s = session();
        s.transport_mut().skip_dispatch = true;
        s.transport_mut().out.push_back(vec![]);
        assert!(matches!(
            s.transact(GET_STORAGE_IDS, &[], None),
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn absurd_declared_reply_length_is_refused() {
        let mut s = session();
        s.transport_mut().skip_dispatch = true;
        let mut huge = c(DATA, GET_STORAGE_IDS, 0, &[], &[0; 4]);
        huge[..4].copy_from_slice(&(MAX_REPLY as u32 + 1).to_le_bytes());
        s.transport_mut().out.push_back(huge);
        let err = s.transact(GET_STORAGE_IDS, &[], None).unwrap_err();
        assert!(
            matches!(&err, Error::Protocol(m) if m.contains("limit")),
            "{err:?}"
        );
    }

    // ---- polling ----

    fn cfg(cap_ms: u64) -> PollConfig {
        PollConfig {
            first_delay: Duration::from_millis(1),
            interval: Duration::from_millis(2),
            in_timeout: Duration::from_millis(500),
            cap: Duration::from_millis(cap_ms),
            storage_info_after_first: false,
        }
    }

    fn poller(polls: impl Into<std::collections::VecDeque<Poll>>) -> Session<FakeCamera> {
        Session::new(FakeCamera {
            polls: polls.into(),
            ..Default::default()
        })
    }

    #[test]
    fn busy_timeout_busy_done_keeps_polling_in_one_open_session() {
        // Run 5: busy, then a poll without an answer. That must not end the phase; the
        // session stays open and the next polls go on until the camera says done.
        let mut s = poller([Poll::Busy, Poll::Timeout, Poll::Busy, Poll::Done]);
        let mut events = vec![];
        let end = s
            .poll_until_done(
                &cfg(5000),
                None,
                &FakeClock::default(),
                &mut || true,
                &mut |_, e| events.push(e.clone()),
            )
            .unwrap();
        assert_eq!(end, PollEnd::Done);
        assert_eq!(events.len(), 4);
        assert!(matches!(events[0], PollEvent::Busy(ref b) if b == &[1, 6, 6, 1]));
        assert!(matches!(events[1], PollEvent::NoAnswer(_)));
        assert!(matches!(events[3], PollEvent::Done));
        let cam = s.into_transport();
        assert!(
            cam.log.iter().all(|l| l.op == VENDOR_9701),
            "only polls: no CloseSession, nothing else"
        );
        let txns: Vec<u32> = cam.log.iter().map(|l| l.txn).collect();
        assert_eq!(txns, vec![0, 1, 2, 3], "one session, counting on");
    }

    #[test]
    fn polls_use_their_own_short_in_timeout_and_restore_the_default() {
        let mut s = poller([Poll::Busy, Poll::Done]);
        s.poll_until_done(
            &cfg(5000),
            None,
            &FakeClock::default(),
            &mut || true,
            &mut |_, _| {},
        )
        .unwrap();
        let t = s.into_transport().timeouts;
        let short = Some(Duration::from_millis(500));
        assert_eq!(t, vec![short, None, short, None]);
    }

    #[test]
    fn an_empty_read_is_not_completion() {
        let mut s = poller([Poll::Empty, Poll::Empty, Poll::Done]);
        let mut empty = 0;
        let end = s
            .poll_until_done(
                &cfg(5000),
                None,
                &FakeClock::default(),
                &mut || true,
                &mut |_, e| empty += matches!(e, PollEvent::NoAnswer(_)) as u32,
            )
            .unwrap();
        assert_eq!((end, empty), (PollEnd::Done, 2));
    }

    #[test]
    fn only_all_zero_data_is_done() {
        // `00 00 00 01`, a short or an empty data phase are all "still working".
        let mut s = poller([
            Poll::Data(vec![0, 0, 0, 1]),
            Poll::Data(vec![0, 0, 0]),
            Poll::Data(vec![]),
            Poll::Done,
        ]);
        let mut busy = 0;
        let end = s
            .poll_until_done(
                &cfg(5000),
                None,
                &FakeClock::default(),
                &mut || true,
                &mut |_, e| busy += matches!(e, PollEvent::Busy(_)) as u32,
            )
            .unwrap();
        assert_eq!((end, busy), (PollEnd::Done, 3));
    }

    #[test]
    fn a_late_answer_to_a_timed_out_poll_does_not_desync_the_next_one() {
        // The timed-out poll's answer arrives before the next poll's. It belongs to an
        // earlier transaction and must be skipped, or every later poll would read the
        // answer to the one before.
        let mut s = poller([Poll::Late, Poll::Done]);
        let end = s
            .poll_until_done(
                &cfg(5000),
                None,
                &FakeClock::default(),
                &mut || true,
                &mut |_, _| {},
            )
            .unwrap();
        assert_eq!(end, PollEnd::Done);
    }

    #[test]
    fn enodev_mid_poll_ends_polling_as_device_gone() {
        let mut s = poller([Poll::Busy, Poll::Busy, Poll::Gone]);
        let end = s
            .poll_until_done(
                &cfg(5000),
                None,
                &FakeClock::default(),
                &mut || true,
                &mut |_, _| {},
            )
            .unwrap();
        assert_eq!(end, PollEnd::DeviceGone);
        assert_eq!(s.into_transport().log.len(), 3);
    }

    #[test]
    fn silence_alone_does_not_mean_gone_but_a_vanished_sysfs_node_does() {
        // Timeouts while the node is still in sysfs: keep going (and fail at the cap).
        let mut s = poller(std::iter::repeat_n(Poll::Timeout, 10_000).collect::<Vec<_>>());
        let err = s
            .poll_until_done(
                &cfg(30),
                None,
                &FakeClock::default(),
                &mut || true,
                &mut |_, _| {},
            )
            .unwrap_err();
        assert!(matches!(err, Error::Timeout(_)), "{err:?}");

        // The same silence once the node left the bus: the device is gone.
        let mut s = poller([Poll::Busy, Poll::Timeout]);
        let end = s
            .poll_until_done(
                &cfg(5000),
                None,
                &FakeClock::default(),
                &mut || false,
                &mut |_, _| {},
            )
            .unwrap();
        assert_eq!(end, PollEnd::DeviceGone);
    }

    #[test]
    fn endless_busy_hits_the_cap_and_fails_loudly() {
        let mut s = poller(std::iter::repeat_n(Poll::Busy, 10_000).collect::<Vec<_>>());
        let err = s
            .poll_until_done(
                &cfg(30),
                None,
                &FakeClock::default(),
                &mut || true,
                &mut |_, _| {},
            )
            .unwrap_err();
        match err {
            Error::Timeout(m) => assert!(m.contains("busy 01060601"), "last answer named: {m}"),
            other => panic!("expected Timeout, got {other:?}"),
        }
    }

    #[test]
    fn an_mtp_error_response_during_polling_is_logged_and_polling_goes_on() {
        // Spec: an error response does not abort. It is reported as an event, and polling
        // continues until done (here), gone, or the cap.
        let mut s = poller([Poll::Response(0x2002), Poll::Busy, Poll::Done]);
        let mut events = vec![];
        let end = s
            .poll_until_done(
                &cfg(5000),
                None,
                &FakeClock::default(),
                &mut || true,
                &mut |_, e| events.push(e.clone()),
            )
            .unwrap();
        assert_eq!(end, PollEnd::Done);
        assert_eq!(
            events[0],
            PollEvent::MtpError(0x2002),
            "reported, not swallowed"
        );
        assert_eq!(events.len(), 3);
    }

    #[test]
    fn an_mtp_error_response_that_never_goes_away_ends_at_the_cap_naming_it() {
        let mut s = poller(std::iter::repeat_n(Poll::Response(0x2002), 10_000).collect::<Vec<_>>());
        let err = s
            .poll_until_done(
                &cfg(30),
                None,
                &FakeClock::default(),
                &mut || true,
                &mut |_, _| {},
            )
            .unwrap_err();
        match err {
            Error::Timeout(m) => assert!(m.contains("0x2002"), "{m}"),
            other => panic!("expected Timeout, got {other:?}"),
        }
    }

    #[test]
    fn an_mtp_error_response_does_not_end_the_phase_even_with_a_vanished_node_check() {
        // only silence consults alive(); an answer proves the device is there
        let mut s = poller([Poll::Response(0x2002), Poll::Done]);
        let end = s
            .poll_until_done(
                &cfg(5000),
                None,
                &FakeClock::default(),
                &mut || false,
                &mut |_, _| {},
            )
            .unwrap();
        assert_eq!(end, PollEnd::Done);
    }

    #[test]
    fn container_types_are_the_ptp_values_and_match_reference_capture() {
        assert_eq!((CMD, DATA, RESP, EVENT), (1, 2, 3, 4));
        // The camera's response to GetStorageInfo txn 0x16 in the reference capture, verbatim.
        let wire = hex::decode("0c000000030001201600000000").unwrap();
        let p = parse(&wire[..12]).unwrap();
        assert_eq!((p.kind, p.code, p.txn), (RESP, RESP_OK, 0x16));
        // and the camera's command containers use type 1 (OpenSession, txn 0)
        let open = hex::decode("10000000010002100000000001000000").unwrap();
        assert_eq!(parse(&open).unwrap().kind, CMD);
    }

    #[test]
    fn a_reply_that_is_not_a_response_container_is_a_protocol_error() {
        // A command or event container where the response should be, or a second data
        // container: never taken for the response (the old swapped constants did exactly
        // that for type 3/4).
        for kind in [CMD, DATA, EVENT] {
            let mut s = session();
            s.transport_mut().skip_dispatch = true;
            s.transport_mut()
                .out
                .push_back(c(kind, 0x2001, 0, &[], &[]));
            let r = s.transact(GET_STORAGE_IDS, &[], None);
            if kind == DATA {
                // a data container is legal first; the missing response then times out
                assert!(r.is_err(), "{r:?}");
            } else {
                assert!(
                    matches!(&r, Err(Error::Protocol(m)) if m.contains("expected")),
                    "type {kind}: {r:?}"
                );
            }
        }
        // data followed by a second data container instead of the response
        let mut s = session();
        s.transport_mut().skip_dispatch = true;
        s.transport_mut()
            .out
            .push_back(c(DATA, GET_STORAGE_IDS, 0, &[], &[0, 0, 0, 0]));
        s.transport_mut()
            .out
            .push_back(c(DATA, GET_STORAGE_IDS, 0, &[], &[0, 0, 0, 0]));
        let r = s.transact(GET_STORAGE_IDS, &[], None);
        assert!(
            matches!(&r, Err(Error::Protocol(m)) if m.contains("response")),
            "{r:?}"
        );
    }

    #[test]
    fn polls_use_the_short_timeout_for_the_command_out_as_well() {
        let mut s = poller([Poll::Busy, Poll::Done]);
        s.transact(OPEN_SESSION, &[1], None).unwrap();
        s.poll_until_done(
            &cfg(5000),
            None,
            &FakeClock::default(),
            &mut || true,
            &mut |_, _| {},
        )
        .unwrap();
        let short = Some(Duration::from_millis(500));
        // OUT timeouts in force at each command: the open session had the default, both
        // polls the short one
        assert_eq!(s.into_transport().out_timeouts, vec![None, short, short]);
    }

    #[test]
    fn a_device_busy_response_is_just_busy() {
        let mut s = poller([Poll::Response(RESP_DEVICE_BUSY), Poll::Done]);
        assert_eq!(
            s.poll_until_done(
                &cfg(5000),
                None,
                &FakeClock::default(),
                &mut || true,
                &mut |_, _| {}
            )
            .unwrap(),
            PollEnd::Done
        );
    }

    #[test]
    fn error_classes_for_polling() {
        assert!(Error::Ioctl(Errno::ETIMEDOUT).is_timeout());
        assert!(Error::Io(std::io::ErrorKind::TimedOut.into()).is_timeout());
        assert!(!Error::Ioctl(Errno::ENODEV).is_timeout());
        assert!(Error::Ioctl(Errno::ENODEV).is_device_gone());
        assert!(
            Error::Io(std::io::Error::from_raw_os_error(Errno::ENODEV as i32)).is_device_gone()
        );
        // our own cancel (run 5: -ENOENT) is not the device leaving
        assert!(!Error::Ioctl(Errno::ENOENT).is_device_gone());
        assert!(!Error::Ioctl(Errno::ETIMEDOUT).is_device_gone());
    }

    #[test]
    fn storage_array_must_be_complete() {
        assert_eq!(parse_u32_array(&[0, 0, 0, 0]).unwrap(), Vec::<u32>::new());
        assert!(parse_u32_array(&[2, 0, 0, 0, 1, 0, 0, 0]).is_err());
        assert!(parse_u32_array(&[]).is_err());
    }
}
