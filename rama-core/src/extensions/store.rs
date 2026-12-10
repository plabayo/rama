use core::any::TypeId;
use core::hash::{Hash, Hasher};
use core::sync::atomic::{AtomicUsize, Ordering};

use rama_utils::collections::AppendOnlyVec;

use super::{Egress, Extension, Extensions, Ingress, TypeErasedExtension};

/// One level of an [`Extensions`] chain, shared by all clones of its handle,
/// so cloning a handle is a reference count and forking one allocation.
// `repr(C)`: a lookup that skips the level reads the links, the boundary flag
// and the filter only, which share the first cache line with the first entries.
#[repr(C)]
pub(super) struct Node {
    /// The level whose entries a [`Extensions::with_base`] view shows instead
    /// of its own (always empty) ones. That level is never a view itself.
    pub(super) view_of: Option<Extensions>,
    pub(super) parent: Option<Extensions>,
    /// Whether this level starts a child connection of its parent, see
    /// [`Extensions::fork_connection`].
    pub(super) connection_boundary: bool,
    pub(super) entries: Store,
}

impl Node {
    /// The entries of this level: those of the level it is a view of, if any.
    #[inline(always)]
    pub(super) fn store(&self) -> &Store {
        match &self.view_of {
            None => &self.entries,
            Some(owner) => &owner.node().entries,
        }
    }
}

/// Entries an [`Extensions`] level holds without allocating storage of its
/// own: most levels hold no more, and are then a single allocation.
const INLINE_ENTRIES: usize = 6;

/// The first storage a level allocates, once its inline entries are used up,
/// holds `2^SPILL_BIN_OFFSET` entries, every later one double the one before.
const SPILL_BIN_OFFSET: u32 = 4;

/// The entries of one [`Extensions`] level.
///
/// Every entry is pushed with its [`Store::seen_bit`] as tag, which makes the
/// tags of the entries (see [`AppendOnlyVec::push_tagged`]) a tiny bloom
/// filter over the [`TypeId`]s pushed so far. Type lookups are dominated by
/// misses (optional extensions that were never inserted) and each miss walks
/// every level of the chain and every entry in it. A level whose filter has
/// none of the requested bits cannot hold a match, so it is skipped in O(1)
/// instead of scanned.
#[derive(Default)]
pub(super) struct Store {
    pub(super) entries: AppendOnlyVec<TypeErasedExtension, INLINE_ENTRIES, SPILL_BIN_OFFSET>,
    /// Where the [`Egress`] and [`Ingress`] wrappers are among the entries:
    /// bit `i` for entry `i`, and [`WRAPPERS_UNINDEXED`] once one sits past
    /// the other bits. A bit is set only after its entry is published.
    pub(super) wrappers: AtomicUsize,
}

/// Bit of [`Store::wrappers`] that marks a wrapper at a position it has no
/// bit for, which leaves scanning the entries as the only way to find it.
const WRAPPERS_UNINDEXED: usize = 1 << (usize::BITS - 1);

/// Bit of the [`Store`] filter reserved for [`Egress`] and [`Ingress`] wrappers.
///
/// Lookups recurse into these wrappers, so a level holding one is never
/// skipped whole: a lookup that misses its other entries still visits the
/// wrappers, through [`Store::wrappers`] where it can.
const WRAPPER_BIT: usize = 1 << (usize::BITS - 1);

/// Number of slots a [`TypeId`] can hash to: every bit of the [`Store`]
/// filter except [`WRAPPER_BIT`].
const TYPE_SLOTS: usize = usize::BITS as usize - 1;

/// The slot of a [`TypeId`], below [`TYPE_SLOTS`].
///
/// `TypeId` hashes as 64 bits of an already well distributed 128-bit value,
/// so the hash is used as is, without another round of mixing.
#[inline(always)]
pub(super) fn type_slot(id: TypeId) -> usize {
    struct Fold(u64);

    impl Hasher for Fold {
        #[inline(always)]
        fn finish(&self) -> u64 {
            self.0
        }

        #[inline(always)]
        fn write(&mut self, bytes: &[u8]) {
            for byte in bytes {
                self.0 = self.0.rotate_left(8) ^ u64::from(*byte);
            }
        }

        #[inline(always)]
        fn write_u64(&mut self, v: u64) {
            self.0 ^= v;
        }
    }

    let mut hasher = Fold(0);
    id.hash(&mut hasher);
    // a mask is cheaper than a modulo, the one slot left over folds into the last
    ((hasher.finish() as usize) & (usize::BITS as usize - 1)).min(TYPE_SLOTS - 1)
}

/// The bit a [`TypeId`] sets in the [`Store`] filter, never [`WRAPPER_BIT`].
#[inline(always)]
fn type_bit(id: TypeId) -> usize {
    1 << type_slot(id)
}

impl Store {
    /// The bit of the filter that an entry of type `T` sets.
    ///
    /// A constant for every `T`, so pushing a typed value needs no hashing.
    #[inline(always)]
    pub(super) fn seen_bit_of<T: Extension>() -> usize {
        Self::seen_bit(TypeId::of::<T>())
    }

    /// The bit of the filter that an entry with this [`TypeId`] sets, also
    /// the bit a lookup for it checks.
    #[inline(always)]
    pub(super) fn seen_bit(id: TypeId) -> usize {
        if id == TypeId::of::<Egress<Extensions>>() || id == TypeId::of::<Ingress<Extensions>>() {
            WRAPPER_BIT
        } else {
            type_bit(id)
        }
    }

    pub(super) fn push(&self, extension: TypeErasedExtension) -> usize {
        let bit = Self::seen_bit(extension.erased_type_id());
        self.push_with_bit(extension, bit)
    }

    /// Push an entry whose [`Self::seen_bit`] is already known.
    #[inline(always)]
    pub(super) fn push_with_bit(&self, extension: TypeErasedExtension, bit: usize) -> usize {
        let idx = self.entries.push_tagged(extension, bit);
        if bit == WRAPPER_BIT {
            self.index_wrapper(idx);
        }
        idx
    }

    #[cold]
    pub(super) fn index_wrapper(&self, idx: usize) {
        let bit = if idx < usize::BITS as usize - 1 {
            1 << idx
        } else {
            WRAPPERS_UNINDEXED
        };
        // `Release`: a reader that sees the bit also sees the entry published.
        self.wrappers.fetch_or(bit, Ordering::Release);
    }

    /// The wrapper entries of this level, newest first, or `None` if finding
    /// them takes a scan of the entries. A wrapper still being pushed may be
    /// left out, as if pushed after this call.
    #[inline(always)]
    pub(super) fn indexed_wrappers(&self) -> Option<IndexedWrappers<'_>> {
        let mask = self.wrappers.load(Ordering::Acquire);
        (mask & WRAPPERS_UNINDEXED == 0).then_some(IndexedWrappers { store: self, mask })
    }

    /// Whether this level holds an [`Egress`] or [`Ingress`] wrapper. Read it
    /// after the entries to scan, then no wrapper among them is missed (see
    /// [`AppendOnlyVec::push_tagged`]).
    #[inline(always)]
    pub(super) fn has_wrappers(&self) -> bool {
        self.entries.tags() & WRAPPER_BIT != 0
    }

    /// What a lookup for `targets` (the OR of their [`Self::seen_bit`]s) has to look
    /// at in this level.
    #[inline(always)]
    pub(super) fn reach(&self, targets: usize) -> Reach<'_> {
        let tags = self.entries.tags();
        if tags & targets != 0 {
            Reach::Scan
        } else if tags & WRAPPER_BIT == 0 {
            Reach::Skip
        } else {
            match self.indexed_wrappers() {
                Some(wrappers) => Reach::Wrappers(wrappers),
                None => Reach::Scan,
            }
        }
    }
}

/// See [`Store::reach`].
pub(super) enum Reach<'a> {
    /// The level holds none of the targets and no wrapper.
    Skip,
    /// The level holds none of the targets, only (maybe) these wrappers.
    Wrappers(IndexedWrappers<'a>),
    /// Any entry of the level may be a target or a wrapper.
    Scan,
}

/// The entries [`Store::wrappers`] points at, newest first.
pub(super) struct IndexedWrappers<'a> {
    store: &'a Store,
    mask: usize,
}

impl<'a> Iterator for IndexedWrappers<'a> {
    type Item = &'a TypeErasedExtension;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while self.mask != 0 {
            let idx = (usize::BITS - 1 - self.mask.leading_zeros()) as usize;
            self.mask &= !(1 << idx);
            // Published before its bit was set (`Store::index_wrapper`), so
            // `get` only misses it if that ordering were broken.
            if let Some(entry) = self.store.entries.get(idx) {
                return Some(entry);
            }
        }
        None
    }
}
