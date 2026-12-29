use rama_http_types::{
    HeaderMap,
    header::{HeaderName, HeaderValue},
};
use std::{fmt, str::FromStr};

/// A single field operation. Callers must authorize the target field before
/// applying a rule, especially framing, authentication and proxy fields.
/// Debug output omits values.
#[derive(Clone, PartialEq, Eq)]
pub enum HeaderEdit {
    Set(HeaderName, HeaderValue),
    Append(HeaderName, HeaderValue),
    Remove(HeaderName),
}

impl fmt::Debug for HeaderEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let operation = match self {
            Self::Set(..) => "Set",
            Self::Append(..) => "Append",
            Self::Remove(_) => "Remove",
        };
        f.debug_tuple(operation).field(self.name()).finish()
    }
}

impl HeaderEdit {
    #[must_use]
    pub fn name(&self) -> &HeaderName {
        match self {
            Self::Set(name, _) | Self::Append(name, _) | Self::Remove(name) => name,
        }
    }

    /// Apply in declaration order. Remove deletes every occurrence.
    pub fn apply(
        self,
        headers: &mut HeaderMap,
    ) -> Result<(), rama_http_types::header::MaxSizeReached> {
        match self {
            Self::Set(name, value) => {
                headers.try_insert(name, value)?;
            }
            Self::Append(name, value) => {
                headers.try_append(name, value)?;
            }
            Self::Remove(name) => {
                headers.remove(name);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HeaderEditError {
    Syntax,
    Name,
    Value,
}

impl fmt::Display for HeaderEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "expected Name: value, +Name: value or -Name",
            Self::Name => "invalid header name",
            Self::Value => "invalid header value",
        })
    }
}

impl std::error::Error for HeaderEditError {}

impl FromStr for HeaderEdit {
    type Err = HeaderEditError;

    /// Parse one line. Leading + appends, leading - removes. Whitespace
    /// around names and values is limited to ASCII space and tab.
    fn from_str(line: &str) -> Result<Self, Self::Err> {
        if line.contains(['\n', '\r']) {
            return Err(HeaderEditError::Syntax);
        }
        let name = |s: &str| {
            s.trim_matches([' ', '\t'])
                .parse()
                .map_err(|_invalid| HeaderEditError::Name)
        };
        let line = line.trim_start_matches([' ', '\t']);
        if let Some(key) = line.strip_prefix('-') {
            return Ok(Self::Remove(name(key)?));
        }
        let (key, value) = line.split_once(':').ok_or(HeaderEditError::Syntax)?;
        let value = value
            .trim_matches([' ', '\t'])
            .parse()
            .map_err(|_invalid| HeaderEditError::Value)?;
        match key.strip_prefix('+') {
            Some(key) => Ok(Self::Append(name(key)?, value)),
            None => Ok(Self::Set(name(key)?, value)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_preserve_order_and_omit_values_from_debug() {
        let mut headers = HeaderMap::new();
        for line in ["X-Test: first", "x-test: secret:1", "+X-Test: second"] {
            let rule = line.parse::<HeaderEdit>().unwrap();
            assert!(!format!("{rule:?}").contains("secret"));
            rule.apply(&mut headers).unwrap();
        }
        assert_eq!(
            headers.get_all("x-test").iter().collect::<Vec<_>>(),
            ["secret:1", "second"]
        );
        "-X-Test"
            .parse::<HeaderEdit>()
            .unwrap()
            .apply(&mut headers)
            .unwrap();
        assert!(headers.is_empty());
        for line in ["-", "no colon", "a b: c", "x: a\nb", "x: a\r", "x: a\0"] {
            line.parse::<HeaderEdit>().unwrap_err();
        }
    }
}
