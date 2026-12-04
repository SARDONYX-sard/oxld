// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The MSF container: streams stored in 4 KiB blocks.

use crate::error::Lnk;
use crate::error::Result;
use crate::{bail, err};

use super::bytes::Put;
use super::bytes::len32;

/// MSF block size. 4096 is what link.exe/lld use (PDBs up to 4 GiB).
pub(super) const BLOCK: usize = 4096;
/// `"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"`: the super block magic.
pub(super) const MSF_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

/// Whether block `b` is reserved for a free block map. Every 4096-block
/// interval starts with: one data block, then FPM1 and FPM2.
pub(super) fn is_fpm_block(b: u32) -> bool {
    matches!(b % BLOCK as u32, 1 | 2)
}

/// Lays out `streams` in an MSF file and returns the file bytes.
pub(super) fn write_msf(streams: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut next = 3u32; // 0 = super block, 1/2 = FPM
    let mut alloc = |n: usize| -> Result<Vec<u32>> {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            while is_fpm_block(next) {
                next = next.wrapping_add(1); // bounded by the overflow check below
            }
            v.push(next);
            next = next
                .checked_add(1)
                .ok_or_else(|| err!("LINK", Lnk::PdbWrite, "PDB too large"))?;
        }
        Ok(v)
    };
    let blocks_for = |len: usize| len.div_ceil(BLOCK);

    let stream_blocks: Vec<Vec<u32>> = streams
        .iter()
        .map(|s| alloc(blocks_for(s.len())))
        .collect::<Result<_>>()?;

    // Stream directory: count, sizes, then every stream's block list.
    let mut dir: Vec<u8> = Vec::new();
    dir.u32(len32(streams.len())?);
    for s in streams {
        dir.u32(len32(s.len())?);
    }
    for b in stream_blocks.iter().flatten() {
        dir.u32(*b);
    }
    let dir_blocks = alloc(blocks_for(dir.len()))?;
    // The super block points at one "block map" block listing the directory's
    // blocks: up to 1024 of them = a 4 MiB directory = ~1M blocks of data.
    if dir_blocks.len() > BLOCK / 4 {
        bail!(
            "LINK",
            Lnk::PdbWrite,
            "PDB too large (stream directory over 4 MiB)"
        );
    }
    let map_block = alloc(1)?[0];
    let num_blocks = next;

    let total = (num_blocks as usize)
        .checked_mul(BLOCK)
        .ok_or_else(|| err!("LINK", Lnk::PdbWrite, "PDB too large"))?;
    let mut file = vec![0u8; total];
    let mut put = |blocks: &[u32], data: &[u8]| {
        for (&b, piece) in blocks.iter().zip(data.chunks(BLOCK)) {
            // `b < num_blocks`, so the block lies inside `file`.
            let off = b as usize * BLOCK;
            file[off..off + piece.len()].copy_from_slice(piece);
        }
    };
    for (blocks, s) in stream_blocks.iter().zip(streams) {
        put(blocks, s);
    }
    put(&dir_blocks, &dir);
    let map: Vec<u8> = dir_blocks.iter().flat_map(|b| b.to_le_bytes()).collect();
    put(&[map_block], &map);

    // Free block map: bit i = block i is free. Every block below `num_blocks`
    // is in use (0); bits past the end are marked free (1). FPM1 is stored in
    // block 1 of each interval, as many as needed to hold `num_blocks` bits.
    let bits_per_block = BLOCK * 8;
    let fpm_blocks = (num_blocks as usize).div_ceil(bits_per_block);
    for k in 0..fpm_blocks {
        let off = (k * BLOCK + 1) * BLOCK;
        let first_bit = k * bits_per_block;
        let page = &mut file[off..off + BLOCK];
        for (i, byte) in page.iter_mut().enumerate() {
            for bit in 0..8 {
                if first_bit + i * 8 + bit >= num_blocks as usize {
                    *byte |= 1 << bit;
                }
            }
        }
    }

    // Super block.
    let mut sb: Vec<u8> = MSF_MAGIC.to_vec();
    sb.u32(BLOCK as u32); // BlockSize
    sb.u32(1); // FreeBlockMapBlock: FPM1 is active
    sb.u32(num_blocks);
    sb.u32(len32(dir.len())?); // NumDirectoryBytes
    sb.u32(0); // Unknown
    sb.u32(map_block); // BlockMapAddr
    file[..sb.len()].copy_from_slice(&sb);
    Ok(file)
}
