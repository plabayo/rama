//! Request selection and rollback shared by HTTP file workflows.
use rama::error::{BoxError, BoxErrorExt as _, ErrorContext as _, ErrorExt as _};
use std::{
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

/// Best-effort rollback on error, including when a streaming write is cancelled.
/// Only files successfully created by this export are registered.
#[derive(Debug, Default)]
pub(super) struct Pending(Vec<PathBuf>);

impl Pending {
    pub(super) fn create(&mut self, path: &Path) -> io::Result<File> {
        let mut opts = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let file = opts.create_new(true).write(true).open(path)?;
        self.0.push(path.to_owned());
        Ok(file)
    }

    pub(super) fn sidecar(&mut self, document: &Path) -> Result<(String, File), BoxError> {
        let stem = document
            .file_stem()
            .and_then(|v| v.to_str())
            .filter(|s| {
                s.len() <= 128
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
            .unwrap_or("payload");
        let name = format!("{stem}.{}.bin", self.0.len());
        let path = document.with_file_name(&name);
        let file = self
            .create(&path)
            .context("create HTTP sidecar")
            .context_field("path", path.display().to_string())?;
        Ok((name, file))
    }

    pub(super) fn commit(&mut self) {
        self.0.clear();
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        for path in self.0.iter().rev() {
            if let Err(error) = std::fs::remove_file(path) {
                rama::telemetry::tracing::warn!(%error,"failed to remove incomplete HTTP export");
            }
        }
    }
}

/// Sorted, coalesced one-based ranges. Storage depends on the argument,
/// independent of the number of records or the largest requested index.
#[derive(Debug, Default)]
pub(super) struct Selection(Vec<(usize, usize)>);

impl Selection {
    pub(super) fn parse(spec: Option<&str>) -> Result<Self, BoxError> {
        let Some(spec) = spec else {
            return Ok(Self::default());
        };
        let mut ranges = Vec::new();
        for token in spec.split(',') {
            let (start, end) = token.split_once('-').unwrap_or((token, token));
            let start = start
                .trim()
                .parse::<usize>()
                .context("invalid --select request number")
                .context_str_field("range", token)?;
            let end = end
                .trim()
                .parse::<usize>()
                .context("invalid --select request number")
                .context_str_field("range", token)?;
            if start == 0 || end < start {
                return Err(BoxError::from_static_str("invalid request selection"));
            }
            ranges.push((start, end));
        }
        ranges.sort_unstable();
        ranges.dedup_by(|next, current| {
            if next.0 <= current.1.saturating_add(1) {
                current.1 = current.1.max(next.1);
                true
            } else {
                false
            }
        });
        Ok(Self(ranges))
    }

    pub(super) fn contains(&self, index: usize) -> bool {
        self.0.is_empty()
            || self
                .0
                .get(self.0.partition_point(|&(_, end)| end < index))
                .is_some_and(|&(start, _)| start <= index)
    }

    pub(super) fn validate(&self, len: usize) -> Result<(), BoxError> {
        if let Some(&(_, end)) = self.0.last()
            && end > len
        {
            return Err(BoxError::from_static_str("invalid request selection")
                .context_field("requested", end)
                .context_field("available", len));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let selected = Selection::parse(Some("4,1,3-4,4")).unwrap();
        assert_eq!(selected.0, [(1, 1), (3, 4)]);
        assert_eq!(
            [1, 2, 3, 4, 5].map(|i| selected.contains(i)),
            [true, false, true, true, false]
        );
        for bad in ["0", "2-1", "1-6", "-", ""] {
            Selection::parse(Some(bad))
                .and_then(|s| s.validate(5))
                .unwrap_err();
        }
    }
}
