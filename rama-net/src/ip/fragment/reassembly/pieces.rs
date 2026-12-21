use super::Incoming;
use crate::std::{boxed::Box, collections::BTreeMap, vec::Vec};
use core::ops::Range;

// Bound both descriptor shifts and the one-time conversion to a tree.
// Allow a full payload plus room for repeated IP headers.
const MAX_PIECES: usize = 128;
const MAX_BYTES: usize = 72 * 1024;

#[derive(Debug)]
pub(super) struct Piece<B> {
    pub(super) bytes: B,
    pub(super) header: usize,
}

impl Piece<&[u8]> {
    pub(super) fn payload(&self) -> &[u8] {
        &self.bytes[self.header..]
    }
}

impl Piece<Box<[u8]>> {
    fn view(&self) -> Piece<&[u8]> {
        Piece {
            bytes: &self.bytes,
            header: self.header,
        }
    }
}

// Bytes are appended in arrival order. Only these descriptors move when
// fragments arrive out of order. An offset near 65535 never reserves a hole.
#[derive(Debug)]
struct Span {
    start: u32,
    wire: Range<u32>,
    header: u32,
}

impl Span {
    fn view<'a>(&self, bytes: &'a [u8]) -> Piece<&'a [u8]> {
        Piece {
            bytes: &bytes[self.wire.start as usize..self.wire.end as usize],
            header: self.header as usize,
        }
    }
}

#[derive(Default, Debug)]
pub(super) struct Packed {
    spans: Vec<Span>,
    bytes: Vec<u8>,
}

impl Packed {
    pub(super) fn clear(&mut self) {
        self.spans.clear();
        self.bytes.clear();
    }

    fn position(&self, at: usize) -> usize {
        // IP offsets and packed byte positions fit in u32.
        let at = at as u32;

        // Ordered and reverse-ordered traffic always hits an edge.
        if self.spans.first().is_none_or(|s| s.start >= at) {
            return 0;
        }

        if self.spans.last().is_some_and(|s| s.start < at) {
            return self.spans.len();
        }

        self.spans.partition_point(|s| s.start < at)
    }

    fn insert(&mut self, incoming: &Incoming<'_>, limit: usize) {
        let from = self.bytes.len();
        let end = from + incoming.wire.len();

        // Ordinary Vec growth may double past the configured byte budget.
        if end > self.bytes.capacity() {
            let capacity = end.max(2 * self.bytes.capacity()).min(limit).min(MAX_BYTES);
            self.bytes.reserve_exact(capacity - from);
        }

        self.bytes.extend_from_slice(incoming.wire);

        let at = self.position(incoming.start);
        self.spans.insert(
            at,
            Span {
                start: incoming.start as u32,
                wire: from as u32..end as u32,
                header: incoming.header as u32,
            },
        );
    }
}

#[derive(Debug)]
pub(super) enum Pieces {
    Packed(Packed),
    Sparse(BTreeMap<usize, Piece<Box<[u8]>>>),
}

impl Default for Pieces {
    fn default() -> Self {
        Self::Sparse(BTreeMap::new())
    }
}

impl Pieces {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Packed(p) => p.spans.len(),
            Self::Sparse(m) => m.len(),
        }
    }

    #[inline]
    pub(super) fn first(&self) -> Option<Piece<&[u8]>> {
        match self {
            Self::Packed(p) => p
                .spans
                .first()
                .filter(|s| s.start == 0)
                .map(|s| s.view(&p.bytes)),
            Self::Sparse(m) => m.get(&0).map(Piece::view),
        }
    }

    #[inline]
    pub(super) fn before(&self, end: usize) -> Option<(usize, Piece<&[u8]>)> {
        match self {
            Self::Packed(p) => p.spans[..p.position(end)]
                .last()
                .map(|s| (s.start as usize, s.view(&p.bytes))),
            Self::Sparse(m) => m.range(..end).next_back().map(|(&at, p)| (at, p.view())),
        }
    }

    pub(super) fn for_each_payload(&self, mut visit: impl FnMut(&[u8])) {
        match self {
            Self::Packed(p) => {
                for span in &p.spans {
                    visit(span.view(&p.bytes).payload());
                }
            }
            Self::Sparse(m) => {
                for piece in m.values() {
                    visit(piece.view().payload());
                }
            }
        }
    }

    pub(super) fn insert(&mut self, incoming: &Incoming<'_>, limit: usize) {
        if let Self::Packed(p) = self
            && p.spans.len() < MAX_PIECES
            && p.bytes.len() + incoming.wire.len() <= MAX_BYTES
        {
            p.insert(incoming, limit);
            return;
        }

        let piece = Piece {
            bytes: incoming.wire.into(),
            header: incoming.header,
        };

        match self {
            Self::Sparse(m) => {
                m.insert(incoming.start, piece);
            }
            Self::Packed(_) => {
                let mut m = core::mem::take(self).into_sparse();
                m.insert(incoming.start, piece);
                *self = Self::Sparse(m);
            }
        }
    }

    pub(super) fn into_sparse(self) -> BTreeMap<usize, Piece<Box<[u8]>>> {
        match self {
            Self::Sparse(m) => m,
            Self::Packed(p) => {
                let mut m = BTreeMap::new();
                for span in &p.spans {
                    m.insert(
                        span.start as usize,
                        Piece {
                            bytes: span.view(&p.bytes).bytes.into(),
                            header: span.header as usize,
                        },
                    );
                }

                m
            }
        }
    }

    pub(super) fn into_first(self) -> Option<Box<[u8]>> {
        match self {
            Self::Sparse(mut m) => m.remove(&0).map(|p| p.bytes),
            Self::Packed(_) => self.first().map(|p| p.bytes.into()),
        }
    }
}
