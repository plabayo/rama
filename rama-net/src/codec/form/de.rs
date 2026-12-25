mod part;
mod val_or_vec;

use self::{part::Part, val_or_vec::ValOrVec};
use super::{decode, pairs, raw_fields, split_field};
use indexmap::IndexMap;
use rama_utils::collections::smallvec::SmallVec;
pub use serde::de::value::Error as DecodeError;
use serde::{
    Deserialize, Deserializer, de, de::value::MapDeserializer, forward_to_deserialize_any,
};
use std::sync::LazyLock;

// A single process-local key avoids touching the shared seed counter per request.
static FIELD_HASHER: LazyLock<ahash::RandomState> = LazyLock::new(ahash::RandomState::new);

/// Decode a form from bytes. Invalid UTF-8 is replaced with U+FFFD.
/// ```
/// use rama_net::codec::form;
/// use serde::Deserialize;
///
/// #[derive(Deserialize)]
/// struct Search<'a> {
///     query: &'a str,
///     tag: Vec<String>,
/// }
///
/// let search: Search<'_> = form::from_bytes(b"query=rama&tag=hello+world&tag=rust")?;
/// assert_eq!(search.query, "rama");
/// assert_eq!(search.tag, ["hello world", "rust"]);
/// # Ok::<(), form::DecodeError>(())
/// ```
pub fn from_bytes<'de, T: Deserialize<'de>>(input: &'de [u8]) -> Result<T, DecodeError> {
    T::deserialize(Form(input))
}

/// Decode a form from text. Unescaped values can borrow from `input`.
pub fn from_str<'de, T: Deserialize<'de>>(input: &'de str) -> Result<T, DecodeError> {
    from_bytes(input.as_bytes())
}

// The map visitor can ignore a field or reject a duplicate without decoding its value.
struct RawValue<'de>(&'de [u8]);

impl<'de> de::IntoDeserializer<'de> for RawValue<'de> {
    type Deserializer = Part<'de>;

    fn into_deserializer(self) -> Self::Deserializer {
        Part(decode(self.0))
    }
}

fn map_entry(field: &[u8]) -> (Part<'_>, RawValue<'_>) {
    let (key, value) = split_field(field);
    (Part(decode(key)), RawValue(value))
}

/// Distinct leading ASCII letters or digits prove that decoded field names differ.
/// Ambiguous names, including escaped initial bytes, use decoded-key comparison.
fn distinct_fields<'a>(input: &'a [u8], fields: &mut [&'a [u8]; 8]) -> Option<usize> {
    let mut seen = 0u64;
    let mut count = 0;
    for field in raw_fields(input) {
        let first = field[0];
        let bit = 1u64 << (first & 63);
        if !first.is_ascii_alphanumeric() || seen & bit != 0 {
            return None;
        }
        *fields.get_mut(count)? = field;
        seen |= bit;
        count += 1;
    }
    Some(count)
}

type Entry<'de> = (Part<'de>, ValOrVec<RawValue<'de>>);

fn visit_grouped<'de, V: de::Visitor<'de>>(
    input: &[u8],
    mut fields: impl Iterator<Item = (Part<'de>, RawValue<'de>)>,
    visitor: V,
) -> Result<V::Value, DecodeError> {
    // At most sixteen fields get a bounded linear search. On larger input,
    // start an index only after observing five distinct keys. Repeated keys
    // alone never need to allocate an index.
    const INLINE: usize = 4;
    let mut rows = SmallVec::<Entry<'de>, INLINE>::new();
    let limit = if input.len() <= 1024 {
        let n = memchr::memchr_iter(b'&', input).take(16).count() + 1;
        if n <= 16 { n } else { INLINE }
    } else {
        INLINE
    };
    while let Some((key, value)) = fields.next() {
        if let Some((_, values)) = rows.iter_mut().find(|(k, _)| *k == key) {
            values.push(value);
        } else if rows.len() == limit {
            // Bound the initial reservation for inputs with many repeated names.
            let prefix = &input[..input.len().min(1024)];
            let capacity = memchr::memchr_iter(b'&', prefix).take(31).count() + 1;
            let mut indexed = IndexMap::with_capacity_and_hasher(capacity, FIELD_HASHER.clone());
            indexed.extend(rows);
            indexed.insert(key, ValOrVec::Val(value));
            for (key, value) in fields {
                match indexed.entry(key) {
                    indexmap::map::Entry::Vacant(slot) => {
                        slot.insert(ValOrVec::Val(value));
                    }
                    indexmap::map::Entry::Occupied(mut slot) => slot.get_mut().push(value),
                }
            }
            return visitor.visit_map(MapDeserializer::new(indexed.into_iter()));
        } else {
            if rows.len() == INLINE {
                rows.reserve_exact(limit - rows.len());
            }
            rows.push((key, ValOrVec::Val(value)));
        }
    }
    visitor.visit_map(MapDeserializer::new(rows.into_iter()))
}

struct Form<'de>(&'de [u8]);

impl<'de> Deserializer<'de> for Form<'de> {
    type Error = DecodeError;

    fn deserialize_any<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, DecodeError> {
        self.deserialize_map(visitor)
    }

    fn deserialize_map<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, DecodeError> {
        let mut fields = raw_fields(self.0).map(map_entry);
        if self.0.is_empty() {
            return visitor.visit_map(MapDeserializer::new(std::iter::empty::<Entry<'de>>()));
        }
        // At most two short fields can be grouped directly in local variables.
        if self.0.len() <= 32 && self.0.iter().filter(|&&b| b == b'&').nth(1).is_none() {
            let mut first = fields.next().map(|(k, v)| (k, ValOrVec::Val(v)));
            let second = fields.next().and_then(|(key, value)| {
                if let Some((_, values)) = first.as_mut().filter(|(k, _)| *k == key) {
                    values.push(value);
                    None
                } else {
                    Some((key, ValOrVec::Val(value)))
                }
            });
            return visitor.visit_map(MapDeserializer::new(first.into_iter().chain(second)));
        }
        let mut raw = [&[][..]; 8];
        if let Some(count) = distinct_fields(self.0, &mut raw) {
            // A slice iterator gives Serde the exact number of distinct fields.
            let entries = raw[..count].iter().map(|field| {
                let (key, value) = map_entry(field);
                (key, ValOrVec::Val(value))
            });
            return visitor.visit_map(MapDeserializer::new(entries));
        }
        visit_grouped(self.0, fields, visitor)
    }

    fn deserialize_seq<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, DecodeError> {
        visitor.visit_seq(MapDeserializer::new(
            pairs(self.0).map(|(k, v)| (Part(k), Part(v))),
        ))
    }

    fn deserialize_unit<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, DecodeError> {
        MapDeserializer::new(pairs(self.0).map(|(k, v)| (Part(k), Part(v)))).end()?;
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, DecodeError> {
        visitor.visit_newtype_struct(self)
    }

    forward_to_deserialize_any! {
        bool u8 u16 u32 u64 i8 i16 i32 i64 f32 f64 char str string option
        bytes byte_buf unit_struct tuple tuple_struct struct identifier enum ignored_any
    }
}
