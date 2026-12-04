// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reading types from a type server PDB (`/Zi` objects reference one).

use crate::pdb::rd32;

use super::records::FIRST_INDEX;
use super::source::{TypeSource, split_records};

/// The streams of an MSF file (the container format of a PDB; see the
/// layout in [`crate::pdb`]), copied into contiguous buffers. Only the
/// streams numbered in `wanted` are read; the others are empty.
/// `None` if the file is not an MSF 7.0 file or is truncated.
fn read_msf(data: &[u8], wanted: &[usize]) -> Option<Vec<Vec<u8>>> {
    const MAGIC: &[u8] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
    if !data.starts_with(MAGIC) {
        return None;
    }
    // Superblock after the magic: block size, free block map block, block
    // count, directory size in bytes, unknown, block holding the list of
    // directory blocks.
    let bs = rd32(data, 32)? as usize;
    let dir_bytes = rd32(data, 44)? as usize;
    let map_addr = rd32(data, 52)? as usize;
    if bs == 0 {
        return None;
    }
    // Concatenates the given blocks and truncates to `size` bytes.
    let gather = |blocks: &mut dyn Iterator<Item = Option<u32>>, size: usize| -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(size);
        for b in blocks {
            let start = (b? as usize).checked_mul(bs)?;
            out.extend_from_slice(data.get(start..start.checked_add(bs)?)?);
        }
        out.truncate(size);
        (out.len() == size).then_some(out)
    };
    let blocks_for = |size: usize| size.div_ceil(bs);
    // The directory: stream count, stream sizes, then each stream's blocks.
    let map = map_addr.checked_mul(bs)?;
    let dir = gather(
        &mut (0..blocks_for(dir_bytes)).map(|i| rd32(data, map.checked_add(i.checked_mul(4)?)?)),
        dir_bytes,
    )?;
    let count = rd32(&dir, 0)? as usize;
    let mut off = 4usize.checked_add(count.checked_mul(4)?)?;
    let mut streams = Vec::with_capacity(count.min(dir.len() / 4));
    for s in 0..count {
        let size = rd32(&dir, 4 + s * 4)?; // s < count, and the sizes fit in `dir`
        // 0xFFFFFFFF marks a deleted stream (no blocks).
        let size = if size == u32::MAX { 0 } else { size as usize };
        let n = blocks_for(size);
        let first = off;
        off = off.checked_add(n.checked_mul(4)?)?;
        if wanted.contains(&s) {
            let mut it = (0..n).map(|i| rd32(&dir, first + i * 4)); // within `off`
            streams.push(gather(&mut it, size)?);
        } else {
            streams.push(Vec::new());
        }
    }
    Some(streams)
}

/// PDB stream numbers read from a type server: info, TPI, IPI.
const MSF_INFO: usize = 1;
const MSF_TPI: usize = 2;
const MSF_IPI: usize = 4;

/// Loads the TPI and IPI of a type server PDB as one [`TypeSource`].
/// `Err` says why it cannot be used.
pub(super) fn load_type_server(
    path: &std::path::Path,
    guid: &[u8; 16],
) -> Result<TypeSource<'static>, &'static str> {
    let data = std::fs::read(path).map_err(|_| "not found")?;
    let streams = read_msf(&data, &[MSF_INFO, MSF_TPI, MSF_IPI]).ok_or("not a PDB")?;
    // Info stream: version, signature, age, GUID (at 12).
    let info = streams.get(MSF_INFO).ok_or("not a PDB")?;
    if info.get(12..28) != Some(&guid[..]) {
        return Err("signature mismatch");
    }
    // TPI/IPI stream: header (its size at 4, first index at 8), then records.
    let records = |s: usize| -> Option<Vec<&'static [u8]>> {
        let bytes = streams.get(s)?;
        if bytes.is_empty() {
            return Some(Vec::new()); // old PDB without IPI
        }
        if rd32(bytes, 8)? != FIRST_INDEX {
            return None;
        }
        // Leaked: the records are borrowed until the PDB is written, like
        // the input files.
        let bytes: &'static [u8] = Box::leak(bytes.clone().into_boxed_slice());
        split_records(bytes, rd32(bytes, 4)? as usize)
    };
    let tpi = records(MSF_TPI).ok_or("bad TPI stream")?;
    let ipi = records(MSF_IPI).ok_or("bad IPI stream")?;
    let split = tpi.len();
    let mut recs = tpi;
    recs.extend(ipi);
    Ok(TypeSource {
        recs,
        split: Some(split),
    })
}
