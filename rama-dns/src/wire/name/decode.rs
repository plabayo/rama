use super::{MAX_COMPRESSION_POINTERS, Name, NameParseError, NameParseErrorKind as Kind};
use crate::wire::MessageHeader;
use rama_core::bytes::Bytes;

const CACHE_SLOTS: usize = 4;

// Sharing the packet and enforcing complete-message pointer boundaries are
// independent choices. The resolver accepts the same names in either API.
#[derive(Clone, Copy)]
pub(in crate::wire) enum Input<'a> {
    Borrowed(&'a [u8]),
    Shared(&'a Bytes),
    Complete(&'a Bytes),
}

impl<'a> Input<'a> {
    pub(in crate::wire) fn bytes(self) -> &'a [u8] {
        match self {
            Self::Borrowed(input) => input,
            Self::Shared(input) | Self::Complete(input) => input,
        }
    }

    pub(in crate::wire) fn retain(self, range: core::ops::Range<usize>) -> Bytes {
        match self {
            Self::Borrowed(input) => Bytes::copy_from_slice(&input[range]),
            Self::Shared(input) | Self::Complete(input) => input.slice(range),
        }
    }
}

pub(in crate::wire) struct Decoder<'a> {
    input: Input<'a>,
    expanded: [Option<Expansion>; CACHE_SLOTS],
}

// A CNAME target often becomes the owner of the next several records.
// Keep a small, fixed cache of split names and their original hop costs.
struct Expansion {
    start: usize,
    end: usize,
    hops: usize,
    name: Name,
}

impl Expansion {
    fn slot(offset: usize) -> usize {
        // Nearby names often start on even offsets. A collision only
        // replaces an entry, and a hit still requires an exact offset.
        (offset >> 1) % CACHE_SLOTS
    }

    fn assemble(buffer: &[u8; Name::MAX_WIRE_LEN], len: usize) -> Name {
        // Store short expansions and their shared ownership metadata in
        // one allocation. Long names keep an exact-sized byte buffer.
        if len <= 32 {
            let mut short = [0; 32];
            short.copy_from_slice(&buffer[..32]);
            let mut bytes = Bytes::from_owner(short);
            bytes.truncate(len);
            Name(bytes)
        } else {
            Name(Bytes::copy_from_slice(&buffer[..len]))
        }
    }
}

impl<'a> Decoder<'a> {
    pub(in crate::wire) fn new(input: Input<'a>) -> Self {
        Self {
            input,
            expanded: [const { None }; CACHE_SLOTS],
        }
    }

    pub(in crate::wire) fn rdata(
        &mut self,
        start: usize,
        end: usize,
    ) -> Result<(Name, usize), NameParseError> {
        self.read(start, end).map_err(NameParseError::in_rdata)
    }

    /// The encoded name ends within the field. A pointer may only revisit
    /// earlier bytes and never changes the length consumed in this field.
    pub(in crate::wire) fn read(
        &mut self,
        start: usize,
        end: usize,
    ) -> Result<(Name, usize), NameParseError> {
        // The enclosing reader checks the field length before passing its end.
        debug_assert!(end <= self.input.bytes().len());
        let strict = matches!(self.input, Input::Complete(_));
        let mut input = &self.input.bytes()[..end];
        let mut cursor = start;
        let mut segment = start;
        let mut hops = 0;
        let mut encoded_end = None;

        // Only a prefix followed by a pointer needs assembly. A plain name
        // or a pointer to one can be returned as a single packet slice.
        let mut prefix = [0; Name::MAX_WIRE_LEN];
        let mut used = 0;

        loop {
            let short = |kind| {
                NameParseError(if strict && hops != 0 {
                    Kind::OverlappingPointer
                } else {
                    kind
                })
            };
            let Some(&size) = input.get(cursor) else {
                return Err(short(Kind::TruncatedLabel));
            };

            if size == 0 {
                let tail = &input[segment..=cursor];
                let end = encoded_end.unwrap_or(cursor + 1);
                let name = if used != 0 {
                    let len = used + tail.len();
                    prefix[used..len].copy_from_slice(tail);
                    let name = Expansion::assemble(&prefix, len);
                    if !matches!(self.input, Input::Borrowed(_)) {
                        self.expanded[Expansion::slot(start)] = Some(Expansion {
                            start,
                            end,
                            hops,
                            name: name.clone(),
                        });
                    }
                    name
                } else {
                    Name(self.input.retain(segment..cursor + 1))
                };
                return Ok((name, end - start));
            }

            if size & 0xc0 == 0xc0 {
                let Some(&low) = input.get(cursor + 1) else {
                    return Err(short(Kind::TruncatedCompressionPointer));
                };
                hops += 1;
                if hops > MAX_COMPRESSION_POINTERS {
                    return Err(NameParseError(Kind::TooManyCompressionPointers));
                }
                let target = usize::from(u16::from_be_bytes([size & 0x3f, low]));
                if target >= segment || (strict && target < MessageHeader::WIRE_LEN) {
                    return Err(NameParseError(Kind::NonPriorCompressionPointer));
                }

                let end = *encoded_end.get_or_insert(cursor + 2);
                if cursor != segment {
                    let len = cursor - segment;
                    prefix[used..used + len].copy_from_slice(&input[segment..cursor]);
                    used += len;
                } else if used == 0
                    && let Some(hit) = &self.expanded[Expansion::slot(target)]
                    && hit.start == target
                    && hit.end <= segment
                {
                    if hops + hit.hops > MAX_COMPRESSION_POINTERS {
                        return Err(NameParseError(Kind::TooManyCompressionPointers));
                    }
                    return Ok((hit.name.clone(), end - start));
                }

                // Even a backward pointer can select a label that runs
                // forward into the referring name. Exclude that region.
                if strict {
                    input = &input[..segment];
                }
                segment = target;
                cursor = target;
                continue;
            }

            if size & 0xc0 != 0 {
                return Err(NameParseError(Kind::InvalidLabelKind));
            }
            cursor += 1 + usize::from(size);
            if cursor > input.len() {
                return Err(short(Kind::TruncatedLabel));
            }

            // Reserve one octet for the final root before copying any prefix.
            if used + (cursor - segment) >= Name::MAX_WIRE_LEN {
                return Err(NameParseError(Kind::NameTooLong));
            }
        }
    }
}
