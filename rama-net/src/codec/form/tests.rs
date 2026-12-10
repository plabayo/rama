use serde::Deserialize;
use std::{collections::BTreeMap, fmt::Debug};

use super::*;

fn matches_upstream<'de, T>(input: &'de [u8])
where
    T: Deserialize<'de> + Debug + PartialEq,
{
    let expected = serde_html_form::from_bytes::<T>(input).map_err(|e| e.to_string());
    let actual = from_bytes::<T>(input).map_err(|e| e.to_string());
    assert_eq!(actual, expected, "input: {input:?}");
}

#[derive(Debug, Deserialize, PartialEq)]
struct Fields<'a> {
    #[serde(default)]
    tag: Vec<String>,
    a: Option<i64>,
    b: Option<&'a str>,
}

#[test]
fn matches_upstream_for_short_and_indexed_forms() {
    let fields = [
        "",
        "tag",
        "tag=A",
        "%74ag=B",
        "b=A+B",
        "b=ab",
        "b=%2B",
        "a=1",
        "a=no",
        "=x",
        "%FF=%FF",
        "b=%",
        "tag=",
        "a=",
        "a=1234567890123456789",
    ];
    for x in fields {
        for y in fields {
            for z in fields {
                let input = [x, y, z].join("&");
                for bytes in [input.as_bytes(), input.trim_end_matches('&').as_bytes()] {
                    matches_upstream::<Fields<'_>>(bytes);
                    matches_upstream::<Vec<(String, String)>>(bytes);
                    matches_upstream::<BTreeMap<String, Vec<String>>>(bytes);
                    matches_upstream::<BTreeMap<String, String>>(bytes);
                }
            }
        }
    }
}

#[test]
fn pairs_preserve_order_and_borrow_literal_percent() {
    let input = b"&&tag&%74ag=&x=%zz&x=+%2B%ff&x=a=b&&";
    let items: Vec<_> = pairs(input).collect();
    assert_eq!(items.len(), 5);
    assert_eq!(items[0], items[1]);
    assert!(matches!(items[2].1, Cow::Borrowed("%zz")));
    assert_eq!(items[3].1, " +\u{fffd}");
    assert_eq!(items[4].1, "a=b");
    matches_upstream::<Vec<(String, String)>>(&[b'x', b'=', 0xff]);
}

#[test]
fn form_round_trip_preserves_repeated_values() {
    let values = [("tag", "one two"), ("tag", "+"), ("", "=")];
    let encoded = to_string(values).unwrap();
    assert_eq!(
        from_str::<Vec<(String, String)>>(&encoded).unwrap(),
        values.map(|(k, v)| (k.to_owned(), v.to_owned()))
    );
}

#[test]
fn grouping_boundaries_and_matching_initials_preserve_values() {
    for count in [1, 2, 3, 7, 8, 9, 10, 64] {
        let distinct = (0..count)
            .map(|i| format!("{}{}={i}", char::from(b'a' + (i % 26) as u8), i))
            .collect::<Vec<_>>()
            .join("&");
        for suffix in [
            "&alpha=A&aardvark=B",
            "&a0=X&%610=Y",
            "&+=+&%20=2",
            "&=x&=y",
        ] {
            let input = format!("{distinct}{suffix}");
            matches_upstream::<BTreeMap<String, Vec<String>>>(input.as_bytes());
        }
    }
    for len in [31, 32, 33, 255, 256, 257, 2048] {
        let input = format!("tag={}&a=1&%74ag=x", "x".repeat(len));
        matches_upstream::<Fields<'_>>(input.as_bytes());
    }
}

#[test]
fn leading_bytes_with_equal_decoded_names_group_together() {
    matches_upstream::<BTreeMap<String, Vec<String>>>(b"x=1&\xff=2&\xfe=3");
    matches_upstream::<BTreeMap<String, Vec<String>>>(b"a=1&b=2&%61=3");
}

#[test]
fn scalar_and_optional_target_semantics() {
    #[derive(Debug, Deserialize, PartialEq)]
    enum Choice {
        First,
        Second,
    }
    #[derive(Debug, Deserialize, PartialEq)]
    struct Scalars {
        check: Option<bool>,
        name: Option<String>,
        limit: Option<std::num::NonZeroU32>,
        selection: Choice,
    }
    for raw in [
        "check=on&name=&limit=&selection=First",
        "check=&name=x&limit=2&selection=Second",
        "check=false&limit=0&selection=Second",
        "check=yes&selection=First",
        "selection=Unknown",
    ] {
        matches_upstream::<Scalars>(raw.as_bytes());
    }
}

#[test]
fn literal_runs_and_adjacent_escapes_match_upstream() {
    for chunk in [
        "xy",
        "%20",
        "+a",
        "a+",
        "%2B",
        "%G0",
        "%",
        "%F0%9F%98%80",
        "%ff",
    ] {
        for len in [2, 31, 32, 33, 128, 4096] {
            let input = format!(
                "mixed={}{}%2B+%%%2f&literal=%junk",
                "a".repeat(len),
                chunk.repeat(20)
            );
            matches_upstream::<Vec<(String, String)>>(input.as_bytes());
        }
    }
}

#[test]
fn repeated_field_reports_its_exact_length_to_serde() {
    fn with_hint<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<u32>, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Vec<u32>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a sequence of integers")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut values: A,
            ) -> Result<Vec<u32>, A::Error> {
                let initial = values.size_hint();
                let mut out = Vec::new();
                while let Some(value) = values.next_element()? {
                    out.push(value);
                }
                assert_eq!(initial, Some(out.len()));
                Ok(out)
            }
        }
        de.deserialize_seq(Visitor)
    }

    #[derive(Deserialize)]
    struct Numbers {
        #[serde(deserialize_with = "with_hint")]
        n: Vec<u32>,
    }
    assert_eq!(from_str::<Numbers>("n=3").unwrap().n, [3]);
    assert_eq!(from_str::<Numbers>("n=1&n=2&n=3").unwrap().n, [1, 2, 3]);
}
