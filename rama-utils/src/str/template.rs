//! Single-pass compilation of text with `{variable}` expressions.
//! Variable binding is independent of the destination's escaping rules.

use crate::collections::smallvec::SmallVec;
use crate::std::{String, Vec, boxed::Box};
use core::{fmt, ops::Range};
use smol_str::SmolStr;

/// A borrowed piece of a template, with its byte offset in the source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Segment<'a> {
    /// Text between expressions.
    Literal { offset: usize, text: &'a str },
    /// The contents without braces. `offset` points to the opening brace.
    Expression { offset: usize, text: &'a str },
}

/// Scan braces without interpreting the expression language. An error is the
/// byte offset of an unmatched brace. Literal and expression slices are UTF-8.
pub fn segments(source: &str) -> impl Iterator<Item = Result<Segment<'_>, usize>> {
    let mut at = 0;
    core::iter::from_fn(move || {
        let start = at;
        let rest = &source[start..];
        let first = *rest.as_bytes().first()?;
        at = source.len();
        match first {
            b'{' => {
                let Some(end) = rest.find('}') else {
                    return Some(Err(start));
                };
                at = start + end + 1;
                Some(Ok(Segment::Expression {
                    offset: start,
                    text: &rest[1..end],
                }))
            }
            b'}' => Some(Err(start)),
            _ => {
                at = start + rest.find(['{', '}']).unwrap_or(rest.len());
                Some(Ok(Segment::Literal {
                    offset: start,
                    text: &source[start..at],
                }))
            }
        }
    })
}

/// The byte offset of an unmatched brace, malformed name or rejected binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateError(pub usize);
impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid text template at byte {}", self.0)
    }
}
impl core::error::Error for TemplateError {}

#[derive(Debug, Clone)]
struct Slot<K> {
    literal: Range<usize>,
    key: K,
}

/// A reusable template with pre-bound keys. Names contain ASCII letters,
/// digits and underscores. Values are inserted verbatim, without recursion.
///
/// ```
/// use rama_utils::str::TextTemplate;
/// let t = TextTemplate::try_bind("Hello {who}!", |name| (name == "who").then_some(0)).unwrap();
/// let values = ["world"];
/// assert_eq!(t.render(|key| values[*key]), "Hello world!");
/// ```
#[derive(Debug, Clone)]
pub struct TextTemplate<K = SmolStr> {
    source: Box<str>,
    slots: Box<[Slot<K>]>,
    tail: usize,
    literal_len: usize,
}

impl TextTemplate {
    /// Keep the names as keys. Use [`Self::try_bind`] to resolve names once.
    pub fn try_new(source: impl Into<Box<str>>) -> Result<Self, TemplateError> {
        Self::try_bind(source, |name| Some(SmolStr::new(name)))
    }
}
impl<K> TextTemplate<K> {
    /// Bind each expression once at compile time. Returning `None` rejects the name.
    pub fn try_bind(
        source: impl Into<Box<str>>,
        mut bind: impl FnMut(&str) -> Option<K>,
    ) -> Result<Self, TemplateError> {
        let source = source.into();
        let mut slots = Vec::new();
        let mut tail = 0;
        let mut literal_len = source.len();
        for segment in segments(&source) {
            if let Segment::Expression { offset, text } = segment.map_err(TemplateError)? {
                if text.is_empty() || !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(TemplateError(offset));
                }
                let key = bind(text).ok_or(TemplateError(offset))?;
                slots.push(Slot {
                    literal: tail..offset,
                    key,
                });
                tail = offset + text.len() + 2;
                literal_len -= text.len() + 2;
            }
        }
        Ok(Self {
            source,
            slots: slots.into_boxed_slice(),
            tail,
            literal_len,
        })
    }

    /// The original source.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// Bound keys in occurrence order, including repeated variables.
    pub fn keys(&self) -> impl ExactSizeIterator<Item = &K> {
        self.slots.iter().map(|slot| &slot.key)
    }

    /// Number of bytes contributed by literal spans.
    #[must_use]
    pub fn literal_len(&self) -> usize {
        self.literal_len
    }

    /// Append to a reusable buffer. No allocation when the buffer has sufficient capacity.
    pub fn render_into<'a>(&self, out: &mut String, mut value: impl FnMut(&K) -> &'a str) {
        out.reserve(self.literal_len);
        for slot in &self.slots {
            out.push_str(&self.source[slot.literal.clone()]);
            out.push_str(value(&slot.key));
        }
        out.push_str(&self.source[self.tail..]);
    }

    /// Render directly into one shared string. Each value is resolved once.
    pub fn render_arc<'a>(
        &self,
        mut value: impl FnMut(&K) -> &'a str,
    ) -> Result<super::arcstr::ArcStr, core::str::Utf8Error> {
        let fields: SmallVec<[&str; 8]> = self.keys().map(&mut value).collect();
        let size = self.literal_len + fields.iter().map(|s| s.len()).sum::<usize>();
        super::arcstr::ArcStr::init_with(size, |buf| {
            let mut at = 0;
            let mut emit = |s: &str| {
                buf[at..at + s.len()].copy_from_slice(s.as_bytes());
                at += s.len();
            };
            for (slot, field) in self.slots.iter().zip(fields.iter()) {
                emit(&self.source[slot.literal.clone()]);
                emit(field);
            }
            emit(&self.source[self.tail..]);
        })
    }

    /// Render to a new string.
    #[must_use]
    pub fn render<'a>(&self, value: impl FnMut(&K) -> &'a str) -> String {
        let mut out = String::with_capacity(self.source.len());
        self.render_into(&mut out, value);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verbatim_unicode_repetitions_and_reuse() {
        #[cfg(loom)]
        loom::model(check_rendering);
        #[cfg(not(loom))]
        check_rendering();
    }

    fn check_rendering() {
        let template = TextTemplate::try_new("é {x}{x} / {y} 🍐").unwrap();
        let mut out = String::with_capacity(64);
        let ptr = out.as_ptr();
        for _ in 0..2 {
            out.clear();
            template.render_into(&mut out, |key| if key == "x" { "{y}" } else { "100% +" });
            assert_eq!(out, "é {y}{y} / 100% + 🍐");
            assert_eq!(out.as_ptr(), ptr);
            let shared = template
                .render_arc(|key| if key == "x" { "{y}" } else { "100% +" })
                .unwrap();
            assert_eq!(shared.as_str(), out);
        }
        for source in ["", "λ", "foo/1.0"] {
            assert_eq!(
                TextTemplate::try_new(source).unwrap().render(|_| ""),
                source
            );
        }
    }
    #[test]
    fn many_slots_resolve_once_in_order() {
        let run = || {
            for n in [0, 1, 8, 9, 32, 257] {
                let t = TextTemplate::try_new("λ{x}".repeat(n)).unwrap();
                let mut calls = 0;
                let shared = t
                    .render_arc(|key| {
                        assert_eq!(key, "x");
                        calls += 1;
                        if calls % 2 == 1 { "a" } else { "" }
                    })
                    .unwrap();
                assert_eq!(calls, n);
                assert_eq!(t.literal_len(), n * "λ".len());
                let expected = "λaλ".repeat(n / 2) + if n % 2 == 1 { "λa" } else { "" };
                assert_eq!(shared.as_str(), expected);
            }
        };
        #[cfg(loom)]
        loom::model(run);
        #[cfg(not(loom))]
        run();
    }
    #[test]
    fn errors_report_byte_offsets() {
        for bad in ["}", "{", "{x", "{x!}", "{x,y}", "{{x}}", "{}"] {
            assert_eq!(
                TextTemplate::try_new(format!("λ{bad}")).unwrap_err(),
                TemplateError(2)
            );
        }
        assert_eq!(
            TextTemplate::try_bind("x{abc}", |_| None::<u8>).unwrap_err(),
            TemplateError(1)
        );
    }
}
