//! Read the request side of a HAR without materializing the archive.
use super::spec;
use rama_core::error::{BoxError, ErrorContext as _};
use serde::de::{
    DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor,
};
use std::{
    fmt,
    io::{BufRead as _, BufReader, Read},
};

/// Visit requests in archive order, with a one-based entry number.
///
/// Reads JSON incrementally, skipping responses and unknown metadata. Memory
/// usage depends on the largest request, JSON keys and nesting, not the
/// number of entries. Use a buffered worker for blocking I/O. A callback
/// error stops reading immediately. Earlier calls cannot be undone if a
/// later entry or the enclosing JSON is malformed.
pub fn read_requests(
    input: impl Read,
    mut visit: impl FnMut(usize, spec::Request) -> Result<(), BoxError>,
) -> Result<usize, BoxError> {
    let mut input = BufReader::new(input);
    // Match looks_like_har even if the UTF-8 BOM spans multiple reads.
    if input.fill_buf()?.first() == Some(&0xef) {
        let mut bom = [0; 3];
        input.read_exact(&mut bom)?;
        if bom != *b"\xef\xbb\xbf" {
            return Err(std::io::Error::other("invalid HAR byte order mark").into());
        }
    }
    let mut json = serde_json::Deserializer::from_reader(input);
    let mut error = None;
    let mut count = 0;
    let result = Field {
        key: Key::Log,
        visit: &mut |request| {
            count += 1;
            if let Err(cause) = visit(count, request) {
                error = Some(cause);
                return false;
            }
            true
        },
    }
    .deserialize(&mut json);
    if let Some(error) = error {
        return Err(error);
    }
    result.context("read HAR requests")?;
    json.end().context("unexpected data after HAR archive")?;
    Ok(count)
}

// Each level expects exactly one relevant field. IgnoredAny lets serde_json
// skip even large response strings without collecting their contents.
#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(field_identifier, rename_all = "lowercase")]
enum Key {
    Log,
    Entries,
    Request,
    #[serde(other)]
    Other,
}

impl Key {
    fn name(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Entries => "entries",
            Self::Request => "request",
            Self::Other => "unknown",
        }
    }
}

struct Field<'a> {
    key: Key,
    visit: &'a mut dyn FnMut(spec::Request) -> bool,
}

impl<'de> DeserializeSeed<'de> for Field<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Field<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a HAR object with a {} field", self.key.name())
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut found = false;
        while let Some(key) = map.next_key::<Key>()? {
            if key != self.key {
                map.next_value::<IgnoredAny>()?;
                continue;
            }
            if found {
                return Err(M::Error::duplicate_field(self.key.name()));
            }
            found = true;
            match self.key {
                Key::Log => map.next_value_seed(Field {
                    key: Key::Entries,
                    visit: self.visit,
                })?,
                Key::Entries => map.next_value_seed(Entries(self.visit))?,
                Key::Other => return Err(M::Error::custom("unexpected HAR field")),
                Key::Request => {
                    if !(self.visit)(map.next_value()?) {
                        return Err(M::Error::custom("HAR request callback failed"));
                    }
                }
            }
        }
        if !found {
            return Err(M::Error::missing_field(self.key.name()));
        }
        Ok(())
    }
}

struct Entries<'a>(&'a mut dyn FnMut(spec::Request) -> bool);

impl<'de> DeserializeSeed<'de> for Entries<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Entries<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a HAR entries array")
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut entries: S) -> Result<(), S::Error> {
        while entries
            .next_element_seed(Field {
                key: Key::Request,
                visit: self.0,
            })?
            .is_some()
        {}
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, io};

    const REQUEST: &str = r#"{"method":"GET","url":"https://example.test/","httpVersion":"HTTP/1.1","cookies":[],"headers":[],"queryString":[],"headersSize":-1,"bodySize":0}"#;

    #[test]
    fn visits_before_reading_the_response_and_stops_on_callback_error() {
        let prefix = format!(r#"{{"log":{{"entries":[{{"request":{REQUEST},"response":""#);
        let suffix = format!(r#""}},{{"response":null,"request":{REQUEST}}}]}}}}"#);
        let seen = Cell::new(false);
        let mut input = prefix
            .as_bytes()
            .chain(io::repeat(b'a').take(1024 * 1024))
            .chain(suffix.as_bytes());

        let mut read = 0;
        let truncated = input.by_ref().take(prefix.len() as u64);
        let error = read_requests(truncated, |index, _| {
            assert_eq!(index, 1);
            seen.set(true);
            Err(io::Error::other("stop here").into())
        })
        .unwrap_err();
        assert!(seen.get());
        assert_eq!(error.to_string(), "stop here");

        let input = prefix.as_bytes().chain(input);
        assert_eq!(
            read_requests(input, |index, request| {
                read += 1;
                assert_eq!(index, read);
                assert_eq!(request.url.as_str(), "https://example.test/");
                Ok(())
            })
            .unwrap(),
            2
        );
    }

    #[test]
    fn accepts_a_split_utf8_bom() {
        let doc = br#"{"log":{"entries":[]}}"#.as_slice();
        let input = b"\xef".as_slice().chain(b"\xbb\xbf".as_slice()).chain(doc);
        assert_eq!(read_requests(input, |_, _| Ok(())).unwrap(), 0);
        let invalid = b"\xef\xbb\x00".as_slice().chain(doc);
        read_requests(invalid, |_, _| Ok(())).unwrap_err();
    }

    #[test]
    fn rejects_missing_duplicate_and_trailing_data() {
        for json in [
            r#"{}"#,
            r#"{"log":{}}"#,
            r#"{"log":{"entries":[{}]}}"#,
            r#"{"log":{"entries":[],"entries":[]}}"#,
            r#"{"log":{"entries":[]}} []"#,
            r#"{"log":{"entries":[{"request":null}]}}"#,
        ] {
            assert!(
                read_requests(json.as_bytes(), |_, _| Ok(())).is_err(),
                "{json}"
            );
        }
        assert_eq!(
            read_requests(br#"{"log":{"entries":[]}}"#.as_slice(), |_, _| Ok(())).unwrap(),
            0
        );
    }
}
