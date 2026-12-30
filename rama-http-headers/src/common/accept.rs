use crate::specifier::{Quality, QualityValue, sort_quality_values_non_empty_smallvec};
use rama_http_types::mime::{self, Mime};
use std::cmp::Reverse;

derive_non_empty_flat_csv_header! {
    #[header(name = ACCEPT, sep = Comma)]
    /// `Accept` header, defined in [RFC7231](https://datatracker.ietf.org/doc/html/rfc7231#section-5.3.2)
    ///
    /// The `Accept` header field can be used by user agents to specify
    /// response media types that are acceptable.  Accept header fields can
    /// be used to indicate that the request is specifically limited to a
    /// small set of desired types, as in the case of a request for an
    /// in-line image
    ///
    /// # ABNF
    ///
    /// ```text
    /// Accept = #( media-range [ accept-params ] )
    ///
    /// media-range    = ( "*/*"
    ///                  / ( type "/" "*" )
    ///                  / ( type "/" subtype )
    ///                  ) *( OWS ";" OWS parameter )
    /// accept-params  = weight *( accept-ext )
    /// accept-ext = OWS ";" OWS token [ "=" ( token / quoted-string ) ]
    /// ```
    ///
    /// # Example values
    /// * `audio/*; q=0.2, audio/basic`
    /// * `text/plain; q=0.5, text/html, text/x-dvi; q=0.8, text/x-c`
    ///
    /// # Examples
    ///
    /// ```
    /// use std::iter::FromIterator;
    /// use rama_http_headers::{Accept, specifier::QualityValue, HeaderMapExt};
    /// use rama_http_types::mime;
    ///
    /// let mut headers = rama_http_types::HeaderMap::new();
    ///
    /// headers.typed_insert(
    ///     Accept::new(
    ///         QualityValue::new(mime::TEXT_HTML, Default::default()),
    ///     )
    /// );
    /// ```
    ///
    /// ```
    /// use std::iter::FromIterator;
    /// use rama_http_headers::{Accept, specifier::QualityValue, HeaderMapExt};
    /// use rama_http_types::mime;
    ///
    /// let mut headers = rama_http_types::HeaderMap::new();
    /// headers.typed_insert(
    ///     Accept::new(
    ///         QualityValue::new(mime::APPLICATION_JSON, Default::default()),
    ///     )
    /// );
    /// ```
    ///
    /// ```
    /// use std::iter::FromIterator;
    /// use rama_utils::collections::non_empty_smallvec;
    /// use rama_http_headers::{Accept, specifier::QualityValue, HeaderMapExt};
    /// use rama_http_types::mime;
    ///
    /// let mut headers = rama_http_types::HeaderMap::new();
    ///
    /// headers.typed_insert(
    ///     Accept(non_empty_smallvec![
    ///         QualityValue::from(mime::TEXT_HTML),
    ///         QualityValue::from("application/xhtml+xml".parse::<mime::Mime>().unwrap()),
    ///         QualityValue::new(
    ///             mime::TEXT_XML,
    ///             900.into()
    ///         ),
    ///         QualityValue::from("image/webp".parse::<mime::Mime>().unwrap()),
    ///         QualityValue::new(
    ///             mime::STAR_STAR,
    ///             800.into()
    ///         ),
    ///     ])
    /// );
    /// ```
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Accept(pub NonEmptySmallVec<7, QualityValue<Mime>>);
}

// Parameters constrain a range, then break ties within the same level.
// A structured suffix is part of the subtype, not another wildcard.
fn specificity(range: &Mime, offer: &Mime) -> Option<(u8, usize)> {
    let rank = if range.essence_str() == offer.essence_str() {
        2
    } else if range.subtype() != mime::STAR || range.suffix().is_some() {
        return None;
    } else if range.type_() == offer.type_() {
        1
    } else if range.type_() == mime::STAR {
        0
    } else {
        return None;
    };
    let mut count = 0usize;
    for (name, value) in range.params() {
        if offer.get_param(name) != Some(value) {
            return None;
        }
        count = count.saturating_add(1);
    }
    Some((rank, count))
}

impl Accept {
    #[inline(always)]
    #[must_use]
    pub fn new_from_mime(mime: Mime) -> Self {
        Self::new(QualityValue::new_value(mime))
    }

    /// A constructor to easily create `Accept: */*`.
    #[must_use]
    #[inline(always)]
    pub fn star() -> Self {
        Self::new_from_mime(mime::STAR_STAR)
    }

    /// A constructor to easily create `Accept: application/json`.
    #[must_use]
    #[inline(always)]
    pub fn json() -> Self {
        Self::new_from_mime(mime::APPLICATION_JSON)
    }

    /// A constructor to easily create `Accept: text/*`.
    #[must_use]
    #[inline(always)]
    pub fn text() -> Self {
        Self::new_from_mime(mime::TEXT_STAR)
    }

    /// A constructor to easily create `Accept: image/*`.
    #[must_use]
    #[inline(always)]
    pub fn image() -> Self {
        Self::new_from_mime(mime::IMAGE_STAR)
    }

    /// Select a concrete representation using RFC 9110 §12.5.1.
    ///
    /// The most specific applicable range determines each offer's quality,
    /// even when that range excludes the offer. Ties use the first range
    /// in this header and then the first offer. Preserve the original order
    /// until selection. An empty or entirely excluded offer set returns None.
    #[must_use]
    pub fn preferred_index(&self, offers: &[Mime]) -> Option<usize> {
        offers
            .iter()
            .enumerate()
            .filter_map(|(index, offer)| {
                let (_, order, quality) = self
                    .0
                    .iter()
                    .enumerate()
                    .filter_map(|(pos, item)| {
                        Some((specificity(&item.value, offer)?, Reverse(pos), item.quality))
                    })
                    .max_by_key(|&(specificity, order, _)| (specificity, order))?;
                (quality != Quality::new_clamped(0)).then_some((quality, order, Reverse(index)))
            })
            .max()
            .map(|(_, _, Reverse(index))| index)
    }

    /// Sort (stable) the inner quality values by quality.
    #[inline(always)]
    pub fn sort_quality_values(&mut self) {
        sort_quality_values_non_empty_smallvec(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;
    use crate::{
        HeaderDecode, HeaderEncode, common::test_decode, specifier::Quality,
        util::for_each_small_input,
    };
    use rama_http_types::{
        HeaderValue,
        mime::{TEXT_HTML, TEXT_PLAIN, TEXT_PLAIN_UTF_8},
    };
    use rama_utils::collections::non_empty_smallvec;

    #[test]
    fn most_specific_range_controls_quality() {
        let select = |input, offers: &[Mime]| {
            let header = HeaderValue::from_static(input);
            Accept::decode(&mut std::iter::once(&header))
                .unwrap()
                .preferred_index(offers)
        };
        let offers = [TEXT_HTML, TEXT_PLAIN];
        assert_eq!(select("*/*,text/html;q=0", &offers), Some(1));
        assert_eq!(select("text/*;q=0,*/*", &offers), None);
        assert_eq!(select("text/plain,text/html", &offers), Some(1));
        assert_eq!(select("text/*", &offers), Some(0));
        assert_eq!(select("*/*", &[]), None);
        assert_eq!(
            select("text/plain;charset=utf-8", &[TEXT_PLAIN, TEXT_PLAIN_UTF_8]),
            Some(1)
        );
        assert_eq!(
            select(
                "application/json",
                &["application/problem+json".parse().unwrap()]
            ),
            None
        );
    }

    #[test]
    fn specificity_precedes_quality_across_field_lines() {
        let header: Accept = test_decode(&[
            "text/*;q=0.3, text/plain;q=0.7, text/plain;charset=utf-8;q=0",
            "image/*;q=0.5, */*;q=0.1",
        ])
        .unwrap();
        let offers = [
            TEXT_PLAIN_UTF_8,
            mime::APPLICATION_JSON,
            TEXT_HTML,
            mime::IMAGE_PNG,
            TEXT_PLAIN,
        ];
        for (len, expected) in [
            (5, Some(4)),
            (4, Some(3)),
            (3, Some(2)),
            (2, Some(1)),
            (1, None),
        ] {
            assert_eq!(header.preferred_index(&offers[..len]), expected);
        }
        let tied: Accept = test_decode(&["text/html;q=0, text/html, text/plain"]).unwrap();
        assert_eq!(tied.preferred_index(&[TEXT_HTML, TEXT_PLAIN]), Some(1));
    }

    macro_rules! test_header {
        ($name: ident, $input: expr, $expected: expr) => {
            #[test]
            fn $name() {
                assert_eq!(
                    Accept::decode(
                        &mut $input
                            .into_iter()
                            .map(|s| HeaderValue::from_bytes(s).unwrap())
                            .collect::<Vec<_>>()
                            .iter()
                    )
                    .ok(),
                    $expected,
                );
            }
        };
    }

    // Tests from the RFC
    test_header!(
        test1,
        vec![b"audio/*; q=0.2, audio/basic"],
        Some(Accept(non_empty_smallvec![
            QualityValue::new("audio/*".parse().unwrap(), Quality::from(200)),
            QualityValue::new("audio/basic".parse().unwrap(), Default::default()),
        ]))
    );
    test_header!(
        test2,
        vec![b"text/plain; q=0.5, text/html, text/x-dvi; q=0.8, text/x-c"],
        Some(Accept(non_empty_smallvec![
            QualityValue::new(TEXT_PLAIN, Quality::from(500)),
            QualityValue::new(TEXT_HTML, Default::default()),
            QualityValue::new("text/x-dvi".parse().unwrap(), Quality::from(800)),
            QualityValue::new("text/x-c".parse().unwrap(), Default::default()),
        ]))
    );
    // Custom tests
    test_header!(
        test3,
        vec![b"text/plain; charset=utf-8"],
        Some(Accept(non_empty_smallvec![QualityValue::new(
            TEXT_PLAIN_UTF_8,
            Default::default()
        )]))
    );
    test_header!(
        test4,
        vec![b"text/plain; charset=utf-8; q=0.5"],
        Some(Accept(non_empty_smallvec![QualityValue::new(
            TEXT_PLAIN_UTF_8,
            Quality::from(500)
        ),]))
    );

    #[test]
    fn small_inputs_never_panic() {
        for_each_small_input(b"a/*;=\", q0.", 5, |input| {
            let Ok(value) = HeaderValue::from_bytes(input) else {
                return;
            };
            if let Ok(mut accept) = Accept::decode(&mut [&value].into_iter()) {
                accept.sort_quality_values();
                _ = accept.encode_to_value();
            }
        });
    }

    #[test]
    fn test_accept_weight_before_parameters() {
        let Accept(items) = test_decode(&["text/html;q=0.5;level=1, */*;q=0.1"]).unwrap();
        let items: Vec<_> = items
            .iter()
            .map(|qv| (qv.value.to_string(), qv.quality))
            .collect();
        assert_eq!(
            items,
            [
                ("text/html;level=1".to_owned(), Quality::new_clamped(500)),
                ("*/*".to_owned(), Quality::new_clamped(100)),
            ]
        );
    }

    #[test]
    fn test_accept_sort() {
        for (header_value, expected_first_mime) in [
            (
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                mime::TEXT_HTML,
            ),
            ("text/html", mime::TEXT_HTML),
            (
                "application/xml,text/html,application/xhtml+xml,*/*;q=0.8",
                mime::Mime::from_str("application/xml").unwrap(),
            ),
            (
                "application/xml",
                mime::Mime::from_str("application/xml").unwrap(),
            ),
            (
                "application/xml",
                mime::Mime::from_str("application/xml").unwrap(),
            ),
            (
                "text/html;q=0.8,application/xml",
                mime::Mime::from_str("application/xml").unwrap(),
            ),
            (
                "text/html;q=0.8,application/json;q=0.9,application/xml,text/plain",
                mime::Mime::from_str("application/xml").unwrap(),
            ),
            (
                "text/html;q=0.8,application/json;q=0.9,text/plain,application/xml",
                mime::TEXT_PLAIN,
            ),
            (
                "text/html;q=0.8,application/json;q=0.9,text/plain;q=0.2,application/xml",
                mime::Mime::from_str("application/xml").unwrap(),
            ),
            ("text/plain", mime::TEXT_PLAIN),
            (
                "text/plain; charset=utf8",
                mime::Mime::from_str("text/plain; charset=utf8").unwrap(),
            ),
            (
                "text/plain; charset=utf8; q=0.5",
                mime::Mime::from_str("text/plain; charset=utf8").unwrap(),
            ),
            ("text/plain; charset=utf-8", mime::TEXT_PLAIN_UTF_8),
        ] {
            let mut accept =
                Accept::decode(&mut [&HeaderValue::from_static(header_value)].into_iter()).unwrap();
            accept.sort_quality_values();
            assert_eq!(
                accept.0.head.value, expected_first_mime,
                "header value: {header_value}; parsed qvs: {:?}",
                accept.0
            );
        }
    }
}
