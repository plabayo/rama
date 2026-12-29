//! Best-effort indexing for incomplete buffers. The scanner recognizes common
//! declarations, line comments and strings. It is not a full Roto parser.
//! Never compile or execute editor input.

use crate::Reference;
use std::collections::BTreeMap;

pub(crate) struct Tokens<'a> {
    rest: &'a str,
    code: bool,
}

impl<'a> Tokens<'a> {
    pub(crate) fn new(source: &'a str) -> Self {
        Self {
            rest: source,
            code: true,
        }
    }
}

impl<'a> Iterator for Tokens<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        let mut rest = std::mem::take(&mut self.rest);
        while !rest.is_empty() {
            let start = rest;
            if rest.starts_with("//") {
                let Some((_, tail)) = rest.split_once('\n') else {
                    self.code = false;
                    return None;
                };
                rest = tail;
                continue;
            }
            let Some(ch) = rest.chars().next() else { break };
            rest = &rest[ch.len_utf8()..];
            if ch.is_whitespace() {
                continue;
            }
            if ch == '"' {
                let mut chars = rest.chars();
                loop {
                    match chars.next() {
                        Some('\\') => {
                            chars.next();
                        }
                        Some('"') => break,
                        Some(_) => {}
                        None => {
                            self.code = false;
                            return None;
                        }
                    }
                }
                rest = chars.as_str();
                self.rest = rest;
                return Some("");
            } else {
                if ch.is_alphanumeric() || ch == '_' {
                    rest = rest.trim_start_matches(|c: char| c.is_alphanumeric() || c == '_');
                }
                self.rest = rest;
                return Some(&start[..start.len() - rest.len()]);
            }
        }
        None
    }
}

/// Keep unique binding locations from the compiled input without retaining
/// source lines or call arguments in a long-lived service.
#[derive(Default)]
pub(crate) struct Locations(BTreeMap<String, Option<(usize, usize)>>);

impl Locations {
    pub(crate) fn new(source: &str) -> Self {
        let mut tokens = Tokens::new(source).peekable();
        let mut previous = "";
        let mut result = Self::default();
        let (mut offset, mut line, mut column) = (0, 1, 1);
        while let Some(name) = tokens.next() {
            let declaration = matches!(previous, "fn" | "filter" | "filtermap");
            previous = name;
            if declaration || tokens.peek() != Some(&"(") {
                continue;
            };
            // Include host functions in the root namespace, skipping
            // declarations and punctuation such as the opening parenthesis.
            if !name.starts_with(|c: char| c.is_alphabetic() || c == '_') {
                continue;
            }
            // Nonempty tokens are subslices of source, in source order.
            let Some(range) = source.substr_range(name) else {
                continue;
            };
            let start = range.start;
            for ch in source[offset..start].chars() {
                if ch == '\n' {
                    line += 1;
                    column = 1;
                } else {
                    column += 1;
                }
            }
            offset = start;
            if let Some(location) = result.0.get_mut(name) {
                *location = None;
            } else {
                result.0.insert(name.to_owned(), Some((line, column)));
            }
        }
        result
    }

    pub(crate) fn get(&self, name: &str) -> Option<(usize, usize)> {
        self.0.get(name).copied().flatten()
    }
}

impl Reference {
    /// Resolve a module or method receiver at the cursor. Supports typed parameters,
    /// local bindings and chained calls. No evaluation, filesystem access or JIT.
    /// The empty namespace indicates top-level completion.
    pub fn completion_namespace(&self, before_cursor: &str) -> Option<String> {
        let mut scanner = Tokens::new(before_cursor);
        let mut words: Vec<_> = scanner.by_ref().collect();
        if !scanner.code {
            return None;
        }
        if before_cursor.ends_with(|c: char| c.is_alphanumeric() || c == '_') {
            words.pop();
        }
        if words.pop() != Some(".") {
            return Some(String::new());
        }
        let mut locals = BTreeMap::new();
        let mut stack = Vec::new();
        let mut owner = None;
        let mut assign = None;
        let mut index = 0;
        while index < words.len() {
            let token = words[index];
            match &words[index..] {
                ["let" | "const", name, "=", ..] => {
                    assign = Some(*name);
                    owner = None;
                    index += 3;
                    continue;
                }
                [name, ":", ty, ..] => {
                    locals.insert(*name, *ty);
                    index += 3;
                    continue;
                }
                [".", name, "(", ..] => {
                    let result = owner.and_then(|ns| {
                        self.bindings()
                            .filter(|binding| binding.namespace == ns)
                            .find_map(|binding| {
                                let (func, params) = binding.signature.split_once('(')?;
                                (func == *name)
                                    .then(|| params.split_once(" -> ").map(|p| p.1))
                                    .flatten()
                            })
                    });
                    stack.push(result);
                    owner = None;
                    index += 3;
                    continue;
                }
                _ => {}
            }
            match token {
                "(" | "[" => {
                    stack.push(None);
                    owner = None;
                }
                ")" | "]" => owner = stack.pop().flatten(),
                ";" => {
                    if let Some(key) = assign.take()
                        && let Some(value) = owner
                    {
                        locals.insert(key, value);
                    }
                    owner = None;
                }
                "fn" | "filtermap" | "filter" => {
                    locals.clear();
                    owner = None;
                }
                _ => {
                    owner = locals.get(token).copied().or_else(|| {
                        self.modules()
                            .any(|(name, _)| name == token)
                            .then_some(token)
                    })
                }
            }
            index += 1;
        }
        owner.map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_chains_in_incomplete_buffers() {
        let mut lib = crate::Library::default();
        lib.register_time().unwrap();
        let reference = lib.reference();
        assert_eq!(
            reference.completion_namespace("time.mi").as_deref(),
            Some("time")
        );
        assert_eq!(
            reference
                .completion_namespace("let t = time.seconds(1); t.")
                .as_deref(),
            Some("Duration")
        );
        assert_eq!(reference.completion_namespace("// time."), None);
        assert_eq!(reference.completion_namespace("\"time."), None);
    }

    #[test]
    fn report_only_unambiguous_calls() {
        let location = |source: &str, name: &str| Locations::new(source).get(name);
        assert_eq!(location("// a.b()\n   x.b(1)", "b"), Some((2, 6)));
        assert_eq!(location("x.b(1).b(2)", "b"), None);
        assert_eq!(location("fn f() { b(); }", "b"), Some((1, 10)));
        assert_eq!(location("fn f() { b(); }", "f"), None);
        assert_eq!(location("b(); x.b();", "b"), None);
        assert_eq!(location("x.c(\".b()\")", "b"), None);
    }
}
