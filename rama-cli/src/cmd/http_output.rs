//! Output files owned by an in-progress HTTP collection export.
use rama::error::{BoxError, ErrorContext as _};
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
