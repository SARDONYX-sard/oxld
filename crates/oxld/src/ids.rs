// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Strongly typed indexes.
//!
//! The linker juggles many kinds of `u32` indexes: into the file list, the
//! symbol table, the chunk list, ... Mixing them up compiles fine with plain
//! `u32` but produces garbage output. Each kind gets its own newtype here, and
//! [`IndexVec`] only accepts its own index type, so e.g. `files[sym_id]` is a
//! compile error.
//!
//! `#[repr(transparent)]` guarantees the same layout as `u32`, so this costs
//! nothing at run time.

use core::marker::PhantomData;
use core::ops::{Index, IndexMut};

/// Common interface of all index newtypes.
pub trait Idx: Copy + Eq {
    fn from_usize(i: usize) -> Self;
    fn index(self) -> usize;
}

macro_rules! define_id {
    ($($(#[$meta:meta])* $name:ident;)*) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        pub struct $name(pub u32);

        // Not every ID type uses every helper.
        #[allow(dead_code)]
        impl $name {
            /// Sentinel for "no such item" (keeps the type 4 bytes; `Option<u32>` would be 8).
            pub const NONE: Self = Self(u32::MAX);

            #[inline]
            pub fn is_none(self) -> bool {
                self == Self::NONE
            }

            /// `None` for the sentinel, `Some(self)` otherwise.
            #[inline]
            pub fn get(self) -> Option<Self> {
                (!self.is_none()).then_some(self)
            }
        }

        impl Idx for $name {
            /// Panics if there are more than `u32::MAX - 1` items: a link that
            /// large is impossible (the image is limited to 2 GiB), so this is
            /// an internal invariant rather than a user-facing error.
            #[inline]
            fn from_usize(i: usize) -> Self {
                match u32::try_from(i) {
                    Ok(v) if v != u32::MAX => Self(v),
                    _ => panic!(concat!("too many ", stringify!($name), "s")),
                }
            }

            #[inline]
            fn index(self) -> usize {
                self.0 as usize // u32 -> usize is lossless on 32/64-bit hosts
            }
        }
    )*};
}

define_id! {
    /// Index into `Linker::files` (loaded object files).
    FileId;
    /// Index into the global symbol table.
    SymId;
    /// Index into `Linker::imports` (functions/variables imported from DLLs).
    ImportId;
    /// Index into the list of loaded archives (`.lib`).
    ArchiveId;
    /// Index into `Layout::chunks`.
    ChunkId;
    /// Index into `Linker::bitcode` (LLVM bitcode inputs waiting for LTO).
    BitcodeId;
}

/// A COFF *section number*: **1-based** index into an object's section table,
/// as stored in symbol records (`SectionNumber`).
///
/// Kept distinct from 0-based indexes because off-by-one mixups between the two
/// are an easy mistake. e.g. symbol `main` with `SectionNumber = 3` lives in the
/// third section header, i.e. `sections[2]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct SectionNumber(pub u32);

impl SectionNumber {
    /// 0-based index, or `None` for the invalid value 0.
    #[inline]
    pub fn to_index(self) -> Option<usize> {
        // checked: 0 means "undefined", never a valid section.
        self.0.checked_sub(1).map(|i| i as usize)
    }

    /// From a 0-based index.
    #[inline]
    pub fn from_index(i: usize) -> Self {
        // Section counts fit in u32 (the COFF field is u32), so `i + 1` fits too
        // unless `i == u32::MAX`, which cannot be a valid index.
        Self(
            u32::try_from(i)
                .ok()
                .and_then(|v| v.checked_add(1))
                .expect("section index overflow"),
        )
    }
}

/// A `Vec<T>` that can only be indexed by `I`.
///
/// e.g. `IndexVec<SymId, Symbol>`: `syms[sym_id]` compiles, `syms[file_id]` does not.
#[derive(Debug, Clone)]
pub struct IndexVec<I, T> {
    raw: Vec<T>,
    _marker: PhantomData<fn(&I)>,
}

impl<I: Idx, T> Default for IndexVec<I, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I: Idx, T> IndexVec<I, T> {
    pub const fn new() -> Self {
        Self {
            raw: Vec::new(),
            _marker: PhantomData,
        }
    }

    pub fn from_vec(raw: Vec<T>) -> Self {
        Self {
            raw,
            _marker: PhantomData,
        }
    }

    /// Appends `v` and returns its index.
    #[inline]
    pub fn push(&mut self, v: T) -> I {
        let id = I::from_usize(self.raw.len());
        self.raw.push(v);
        id
    }

    /// The index the next `push` will return.
    #[inline]
    pub fn next_id(&self) -> I {
        I::from_usize(self.raw.len())
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.raw.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    pub fn into_vec(self) -> Vec<T> {
        self.raw
    }

    #[inline]
    pub fn get(&self, i: I) -> Option<&T> {
        self.raw.get(i.index())
    }

    #[allow(dead_code)]
    pub fn iter(&self) -> core::slice::Iter<'_, T> {
        self.raw.iter()
    }

    /// Iterates over `(index, &item)`.
    pub fn iter_enumerated(&self) -> impl Iterator<Item = (I, &T)> + '_ {
        self.raw
            .iter()
            .enumerate()
            .map(|(i, v)| (I::from_usize(i), v))
    }

    /// Iterates over `(index, &mut item)`.
    pub fn iter_enumerated_mut(&mut self) -> impl Iterator<Item = (I, &mut T)> + '_ {
        self.raw
            .iter_mut()
            .enumerate()
            .map(|(i, v)| (I::from_usize(i), v))
    }

    /// All valid indexes.
    pub fn indices(&self) -> impl Iterator<Item = I> + use<I, T> {
        (0..self.raw.len()).map(I::from_usize)
    }

    pub fn as_slice(&self) -> &[T] {
        &self.raw
    }
}

impl<I: Idx, T> Index<I> for IndexVec<I, T> {
    type Output = T;
    #[inline]
    fn index(&self, i: I) -> &T {
        &self.raw[i.index()]
    }
}

impl<I: Idx, T> IndexMut<I> for IndexVec<I, T> {
    #[inline]
    fn index_mut(&mut self, i: I) -> &mut T {
        &mut self.raw[i.index()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newtypes_are_zero_cost() {
        assert_eq!(size_of::<SymId>(), size_of::<u32>());
        assert_eq!(size_of::<SectionNumber>(), size_of::<u32>());
    }

    #[test]
    fn section_number_is_one_based() {
        assert_eq!(SectionNumber(3).to_index(), Some(2));
        assert_eq!(SectionNumber(0).to_index(), None);
        assert_eq!(SectionNumber::from_index(2), SectionNumber(3));
    }

    #[test]
    fn index_vec() {
        let mut v: IndexVec<SymId, &str> = IndexVec::new();
        let a = v.push("a");
        let b = v.push("b");
        assert_eq!((a, b), (SymId(0), SymId(1)));
        assert_eq!(v[b], "b");
        assert_eq!(v.next_id(), SymId(2));
        assert!(SymId::NONE.is_none());
        assert_eq!(SymId::NONE.get(), None);
        let pairs: Vec<_> = v.iter_enumerated().map(|(i, s)| (i.0, *s)).collect();
        assert_eq!(pairs, [(0, "a"), (1, "b")]);
    }
}
