// SPDX-License-Identifier: GPL-3.0-or-later

//! Build the "Ugsys" upgrade-system package for the OBSBOT Tiny 2 Lite from an official
//! firmware file, byte for byte like OBSBOT Center's `generateUgsysFwPackage`.
//!
//! Format (confirmed against the real 6.2.8.1 package and the updater binary
//! `/app/upgrade/upgrade`): a sequence of 0x100-byte blocks, each carrying
//! `crc32(block[0..0xFC])` at +0xFC, then the module payload.
//!
//! ```text
//! 0x0000  block 0  package header: magic 98 ec 20 ab, type (u16 @4), total size (u32 @8),
//!                  module count (u32 @0xC), version strings, MD5 of the body
//!                  (bytes[0x200..]) @0x38
//! 0x0100  block 1  module descriptor (copy of the firmware's Camera descriptor); module
//!                  CRC-32 @0x144 and MD5 @0x148 are patched
//! 0x0200  ...      module header: AMAC block, config / UPDATERFS.ubi descriptors, the
//!                  config/boot script and a small config UBI (version metadata)
//! 0x2000  ...      module payload: UPDATERFS.ubi (the firmware's tail)
//! ```
//!
//! The updater validates integrity only (MD5 + CRC-32); there is no signature. The
//! 0x0000..0x2000 header is taken from a known-good reference package of the same version;
//! only the body-dependent fields are recomputed. Full header reconstruction from the
//! firmware alone is not implemented (same as the Python original).

use crate::error::{Error, Result};
use md5::{Digest, Md5};

pub const FW_MAGIC: [u8; 4] = [0x98, 0xec, 0x20, 0xab];
pub const BLOCK: usize = 0x100;
pub const BODY_OFFSET: usize = 0x2000;
/// The structured, CRC-sealed blocks (0x000..0x500). From 0x500 on the module header holds
/// raw config script / UBI data.
pub const SEALED: usize = 0x500;

const MODEL: &str = "Obsbot_ty2lite";

/// Field positions in the firmware header (and in the reference package, which shares it).
const MODEL_AT: std::ops::Range<usize> = 0x10..0x20;
const REGION_AT: std::ops::Range<usize> = 0x20..0x30;
const VERSION_AT: usize = 0x30;
const HARDWARE_AT: std::ops::Range<usize> = 0x48..0x58;
const RELEASE_AT: std::ops::Range<usize> = 0x58..0x68;
const HEADER_LEN: usize = 0x68;

/// UPDATERFS.ubi descriptor inside the reference package's module header (block 4): size
/// (u32) and MD5 of the image.
const REF_UPDATERFS_SIZE_AT: usize = 0x404;
const REF_UPDATERFS_MD5_AT: std::ops::Range<usize> = 0x444..0x454;

/// The identity strings in the header of a firmware file or an Ugsys package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub model: String,
    pub region: String,
    /// The four version bytes at 0x30, least significant first (6.2.8.1 is `01 08 02 06`).
    pub version: [u8; 4],
    pub hardware: String,
    pub release: String,
}

/// A NUL-terminated name field; only characters that are safe in a file name.
fn text_field(buf: &[u8], at: std::ops::Range<usize>, what: &str) -> Result<String> {
    let field = &buf[at];
    let field = &field[..field.iter().position(|b| *b == 0).unwrap_or(field.len())];
    if field.is_empty()
        || !field
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(Error::Invalid(format!(
            "header {what} field is empty or has unexpected characters"
        )));
    }
    Ok(String::from_utf8_lossy(field).into_owned())
}

impl Header {
    /// Reads and checks the header: magic, model, and the name fields.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < HEADER_LEN {
            return Err(Error::Invalid("file too short for an OBSBOT header".into()));
        }
        if buf[0..4] != FW_MAGIC {
            return Err(Error::Invalid(
                "bad magic (not an OBSBOT firmware/ugsys file)".into(),
            ));
        }
        let model = text_field(buf, MODEL_AT, "model")?;
        if model != MODEL {
            return Err(Error::Invalid(format!(
                "file is for {model:?}, not the Tiny 2 Lite"
            )));
        }
        Ok(Self {
            model,
            region: text_field(buf, REGION_AT, "region")?,
            version: [
                buf[VERSION_AT],
                buf[VERSION_AT + 1],
                buf[VERSION_AT + 2],
                buf[VERSION_AT + 3],
            ],
            hardware: text_field(buf, HARDWARE_AT, "hardware")?,
            release: text_field(buf, RELEASE_AT, "release")?,
        })
    }

    /// "6.2.8.1": the version bytes, most significant first.
    pub fn version_string(&self) -> String {
        let v = self.version;
        format!("{}.{}.{}.{}", v[3], v[2], v[1], v[0])
    }

    /// The name OBSBOT gives this firmware, and the object name Center sends in phase 2:
    /// `<model>_<region>_<hardware>_<version>_<release>.bin`.
    pub fn firmware_name(&self) -> String {
        format!(
            "{}_{}_{}_{}_{}.bin",
            self.model,
            self.region,
            self.hardware,
            self.version_string(),
            self.release
        )
    }

    /// The phase-1 object name.
    pub fn ugsys_name(&self) -> String {
        format!("Ugsys_{}", self.firmware_name())
    }
}

/// Recompute the +0xFC CRC-32 of every 0x100 block in `buf[..upto]`.
fn seal_blocks(buf: &mut [u8], upto: usize) {
    for blk in (0..upto).step_by(BLOCK) {
        let crc = crc32fast::hash(&buf[blk..blk + 0xfc]);
        buf[blk + 0xfc..blk + 0x100].copy_from_slice(&crc.to_le_bytes());
    }
}

/// Returns the Ugsys package for firmware `fw`.
///
/// `reference` is a known-good Ugsys package of the *same* firmware version (OBSBOT
/// Center's output), used for the 0x2000-byte header; the payload is taken from `fw` and
/// every integrity field is recomputed.
pub fn build(fw: &[u8], reference: &[u8]) -> Result<Vec<u8>> {
    let fw_header = Header::parse(fw)?;
    let ref_header = Header::parse(reference)?;
    if fw_header.version != ref_header.version {
        return Err(Error::VersionMismatch {
            firmware: hex_of(&fw_header.version),
            reference: hex_of(&ref_header.version),
        });
    }
    if fw_header != ref_header {
        return Err(Error::Invalid(format!(
            "firmware is {:?}, reference package is {:?} (region, hardware and release must match)",
            fw_header.firmware_name(),
            ref_header.firmware_name()
        )));
    }

    let body_len = match reference.len().checked_sub(BODY_OFFSET) {
        Some(n) if n > 0 => n,
        _ => {
            return Err(Error::Invalid(format!(
                "reference package is {} bytes, shorter than its {BODY_OFFSET:#x}-byte header plus body",
                reference.len()
            )));
        }
    };
    if fw.len() < body_len {
        return Err(Error::Invalid(format!(
            "firmware ({} bytes) is smaller than the {body_len}-byte package body",
            fw.len()
        )));
    }

    check_updaterfs(fw, reference, body_len)?;

    let mut pkg = Vec::with_capacity(reference.len());
    pkg.extend_from_slice(&reference[..BODY_OFFSET]);
    pkg.extend_from_slice(&fw[fw.len() - body_len..]); // UPDATERFS.ubi, the firmware's tail

    let module = &pkg[2 * BLOCK..]; // everything after the package header (blocks 0, 1)
    let module_md5 = Md5::digest(module);
    let module_crc = crc32fast::hash(module);
    let total =
        u32::try_from(pkg.len()).map_err(|_| Error::Invalid("package larger than 4 GiB".into()))?;

    pkg[8..12].copy_from_slice(&total.to_le_bytes()); // total size (block 0)
    pkg[0x38..0x48].copy_from_slice(&module_md5); // MD5 of everything after the header
    pkg[0x144..0x148].copy_from_slice(&module_crc.to_le_bytes()); // module CRC-32 (block 1)
    pkg[0x148..0x158].copy_from_slice(&module_md5); // module MD5 (block 1)
    seal_blocks(&mut pkg, SEALED);
    Ok(pkg)
}

/// The reference's UPDATERFS descriptor must describe *this* firmware: its MD5 is the MD5 of
/// the firmware's tail of the stated size, and the same MD5 is listed in the firmware's own
/// partition table. Otherwise the header and the payload come from different builds.
fn check_updaterfs(fw: &[u8], reference: &[u8], body_len: usize) -> Result<()> {
    let bad = |why: &str| Error::Invalid(format!("reference UPDATERFS descriptor: {why}"));
    let size = reference
        .get(REF_UPDATERFS_SIZE_AT..REF_UPDATERFS_SIZE_AT + 4)
        .ok_or_else(|| bad("reference too short"))?;
    let size = u32::from_le_bytes(size.try_into().unwrap()) as usize;
    if size < body_len {
        return Err(bad("image is smaller than the package body"));
    }
    if size > fw.len() {
        return Err(bad("image is larger than the firmware file"));
    }
    let want = &reference[REF_UPDATERFS_MD5_AT];
    let (table, tail) = fw.split_at(fw.len() - size);
    if Md5::digest(tail)[..] != *want {
        return Err(bad("MD5 does not match the firmware's tail of that size"));
    }
    if !table.windows(want.len()).any(|w| w == want) {
        return Err(bad("MD5 is not in the firmware's partition table"));
    }
    Ok(())
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;

    const ORACLE_NEEDS: &str = "needs OBSBOT_FW and OBSBOT_UGSYS (local firmware copies)";

    /// Local copies of the firmware and OBSBOT's own package (never in the repo). Only the
    /// `#[ignore]`d oracle tests call this, so a missing variable fails loudly.
    fn oracle_files() -> (Vec<u8>, Vec<u8>) {
        let var = |name| {
            PathBuf::from(
                std::env::var_os(name)
                    .unwrap_or_else(|| panic!("{name} is not set: {ORACLE_NEEDS}")),
            )
        };
        let read =
            |p: PathBuf| std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        (read(var("OBSBOT_FW")), read(var("OBSBOT_UGSYS")))
    }

    #[test]
    #[ignore = "needs OBSBOT_FW and OBSBOT_UGSYS (local firmware copies)"]
    fn build_is_byte_identical_to_obsbot_reference() {
        // Rebuilt from the firmware + the reference header, the package must equal OBSBOT
        // Center's, so the camera cannot tell the difference.
        let (fw, reference) = oracle_files();
        assert!(build(&fw, &reference).unwrap() == reference);
    }

    #[test]
    #[ignore = "needs OBSBOT_FW and OBSBOT_UGSYS (local firmware copies)"]
    fn payload_comes_from_the_firmware_file() {
        // The 13 MB payload must be the firmware's own UPDATERFS tail, not a copy of the
        // reference package's body.
        let (fw, reference) = oracle_files();
        let pkg = build(&fw, &reference).unwrap();
        let body_len = reference.len() - BODY_OFFSET;
        assert!(pkg[BODY_OFFSET..] == fw[fw.len() - body_len..]);
    }

    #[test]
    #[ignore = "needs OBSBOT_FW and OBSBOT_UGSYS (local firmware copies)"]
    fn version_mismatch_with_real_files_is_refused() {
        let (mut fw, reference) = oracle_files();
        fw[0x30] ^= 0xff;
        assert!(matches!(
            build(&fw, &reference),
            Err(Error::VersionMismatch { .. })
        ));
    }

    #[test]
    #[ignore = "needs OBSBOT_FW and OBSBOT_UGSYS (local firmware copies)"]
    fn real_header_yields_the_names_obsbot_uses() {
        // Both files carry the same identity, and it spells the names of the captures.
        let (fw, reference) = oracle_files();
        let h = Header::parse(&fw).unwrap();
        assert_eq!(h, Header::parse(&reference).unwrap());
        assert_eq!(
            h.firmware_name(),
            "Obsbot_ty2lite_OA_E_PW103_6.2.8.1_release.bin"
        );
        assert_eq!(
            h.ugsys_name(),
            "Ugsys_Obsbot_ty2lite_OA_E_PW103_6.2.8.1_release.bin"
        );
    }

    #[test]
    #[ignore = "needs OBSBOT_FW and OBSBOT_UGSYS (local firmware copies)"]
    fn real_files_pass_the_updaterfs_cross_check_and_a_tampered_one_does_not() {
        let (fw, reference) = oracle_files();
        let body_len = reference.len() - BODY_OFFSET;
        check_updaterfs(&fw, &reference, body_len).unwrap();
        // a flipped byte in the tail is a different image than the descriptor describes
        let mut tampered = fw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(check_updaterfs(&tampered, &reference, body_len).is_err());
    }

    // ---- synthetic inputs: always run, no firmware needed ----

    /// Header with the identity strings; `tweak` edits it before sealing.
    fn header(version: u8, tweak: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut h = vec![0u8; BODY_OFFSET];
        h[0..4].copy_from_slice(&FW_MAGIC);
        h[MODEL_AT.start..][..MODEL.len()].copy_from_slice(MODEL.as_bytes());
        h[REGION_AT.start..][..4].copy_from_slice(b"OA_E");
        h[VERSION_AT] = version;
        h[HARDWARE_AT.start..][..5].copy_from_slice(b"PW103");
        h[RELEASE_AT.start..][..7].copy_from_slice(b"release");
        h[0x500..0x600].fill(0x5a); // raw script area, must survive untouched
        tweak(&mut h);
        seal_blocks(&mut h, SEALED); // like a real reference: module blocks already sealed
        h
    }

    /// Where the synthetic firmware lists the image MD5 (its "partition table").
    const TABLE_AT: usize = 0x700;

    /// A firmware and its matching reference: the body is the UPDATERFS image, its MD5 sits
    /// in the firmware's table and in the reference's descriptor.
    pub(crate) fn pair(version: u8, body: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let md5 = Md5::digest(body);
        let mut fw = header(version, |h| {
            h[TABLE_AT..TABLE_AT + 16].copy_from_slice(&md5)
        });
        fw.extend_from_slice(body);
        let mut reference = header(version, |h| {
            h[REF_UPDATERFS_SIZE_AT..][..4].copy_from_slice(&(body.len() as u32).to_le_bytes());
            h[REF_UPDATERFS_MD5_AT].copy_from_slice(&md5);
        });
        reference.extend(std::iter::repeat_n(0u8, body.len()));
        (fw, reference)
    }

    fn body() -> Vec<u8> {
        (0..5000u32).map(|i| (i * 7) as u8).collect()
    }

    #[test]
    fn synthetic_integrity_fields_validate() {
        // The fields the updater checks (body MD5 @0x38, module CRC/MD5, every sealed
        // block's CRC-32) must be self-consistent, or the camera rejects the package.
        let body = body();
        let (fw, reference) = pair(1, &body);
        let pkg = build(&fw, &reference).unwrap();

        assert_eq!(pkg.len(), reference.len());
        assert_eq!(pkg[BODY_OFFSET..], body[..], "payload from the firmware");
        assert_eq!(
            u32::from_le_bytes(pkg[8..12].try_into().unwrap()) as usize,
            pkg.len()
        );
        assert_eq!(pkg[0x38..0x48], Md5::digest(&pkg[0x200..])[..]);
        assert_eq!(pkg[0x148..0x158], pkg[0x38..0x48]);
        assert_eq!(
            u32::from_le_bytes(pkg[0x144..0x148].try_into().unwrap()),
            crc32fast::hash(&pkg[0x200..])
        );
        for blk in (0..SEALED).step_by(BLOCK) {
            assert_eq!(
                u32::from_le_bytes(pkg[blk + 0xfc..blk + 0x100].try_into().unwrap()),
                crc32fast::hash(&pkg[blk..blk + 0xfc]),
                "block {blk:#x} CRC"
            );
        }
        assert!(
            pkg[0x500..0x600].iter().all(|b| *b == 0x5a),
            "raw area untouched"
        );
    }

    #[test]
    fn header_names_follow_the_header_strings() {
        let (fw, _) = pair(1, &body());
        let h = Header::parse(&fw).unwrap();
        assert_eq!(
            h.firmware_name(),
            "Obsbot_ty2lite_OA_E_PW103_0.0.0.1_release.bin"
        );
        assert_eq!(h.ugsys_name(), format!("Ugsys_{}", h.firmware_name()));
        // 01 08 02 06 reads as 6.2.8.1
        let mut h = h;
        h.version = [1, 8, 2, 6];
        assert_eq!(h.version_string(), "6.2.8.1");
    }

    #[test]
    fn synthetic_version_mismatch_is_refused() {
        // Never silently produce a package from mismatched header and payload.
        let (_, reference) = pair(1, &body());
        let (fw, _) = pair(2, &body());
        match build(&fw, &reference) {
            Err(Error::VersionMismatch {
                firmware,
                reference,
            }) => {
                assert_eq!(
                    (firmware.as_str(), reference.as_str()),
                    ("02000000", "01000000")
                );
            }
            other => panic!("expected VersionMismatch, got {other:?}"),
        }
    }

    #[test]
    fn region_hardware_and_release_must_match_too() {
        // Same version, different build flavour: header from one, payload from another.
        let (fw, reference) = pair(1, &body());
        for (at, bytes) in [
            (REGION_AT.start, &b"OA_X"[..]),
            (HARDWARE_AT.start, b"PW104"),
            (RELEASE_AT.start, b"debug00"),
        ] {
            let mut other = reference.clone();
            other[at..at + bytes.len()].copy_from_slice(bytes);
            let err = build(&fw, &other).unwrap_err();
            assert!(
                matches!(&err, Error::Invalid(m) if m.contains("region, hardware and release")),
                "{at:#x}: {err:?}"
            );
        }
    }

    #[test]
    fn updaterfs_descriptor_must_describe_this_firmware() {
        let body = body();
        let (fw, reference) = pair(1, &body);
        // payload from another build: the tail no longer hashes to the descriptor's MD5
        let mut other_tail = fw.clone();
        let last = other_tail.len() - 1;
        other_tail[last] ^= 1;
        let err = build(&other_tail, &reference).unwrap_err();
        assert!(
            matches!(&err, Error::Invalid(m) if m.contains("does not match")),
            "{err:?}"
        );

        // descriptor MD5 right, but the firmware's partition table does not list it
        let mut no_table = fw.clone();
        no_table[TABLE_AT..TABLE_AT + 16].fill(0);
        let err = build(&no_table, &reference).unwrap_err();
        assert!(
            matches!(&err, Error::Invalid(m) if m.contains("partition table")),
            "{err:?}"
        );

        // descriptor MD5 wrong
        let mut bad_md5 = reference.clone();
        bad_md5[REF_UPDATERFS_MD5_AT.start] ^= 1;
        assert!(build(&fw, &bad_md5).is_err());

        // size smaller than the package body, or larger than the whole firmware
        for size in [10u32, fw.len() as u32 + 1] {
            let mut r = reference.clone();
            r[REF_UPDATERFS_SIZE_AT..][..4].copy_from_slice(&size.to_le_bytes());
            assert!(build(&fw, &r).is_err(), "size {size}");
        }
    }

    #[test]
    fn rejects_foreign_files() {
        let (good, reference) = pair(1, &[0u8; 64]);
        let mut bad_magic = good.clone();
        bad_magic[0] ^= 1;
        assert!(build(&bad_magic, &reference).is_err());
        let mut other_model = reference.clone();
        other_model[MODEL_AT].fill(b'x');
        assert!(build(&good, &other_model).is_err());
        assert!(build(&good[..10], &reference).is_err());
        // a name field with a path separator must never reach an object name
        let mut evil = good.clone();
        evil[REGION_AT.start..][..4].copy_from_slice(b"../x");
        assert!(Header::parse(&evil).is_err());
        let mut empty = good.clone();
        empty[HARDWARE_AT].fill(0);
        assert!(Header::parse(&empty).is_err());
    }

    #[test]
    fn rejects_degenerate_sizes() {
        // Python would silently slice garbage here; a wrong package must be an error.
        let header_only = header(1, |_| {});
        let (fw, _) = pair(1, &[0u8; 100]);
        assert!(build(&fw, &header_only).is_err(), "no body");
        let small_fw = header(1, |_| {})[..0x70].to_vec();
        let (_, reference) = pair(1, &[0u8; 100]);
        assert!(
            build(&small_fw, &reference).is_err(),
            "firmware smaller than body"
        );
    }
}
