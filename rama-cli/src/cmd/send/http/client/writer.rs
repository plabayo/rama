use crate::cmd::http_output::Pending;
use std::{path::Path, sync::Arc};

use rama::{
    combinators::Either,
    error::{BoxError, ErrorContext as _},
};
use tokio::{
    fs::{File, OpenOptions},
    io::{AsyncWriteExt as _, Stdout},
    sync::Mutex,
};

use super::SendCommand;

#[derive(Debug, Clone)]
pub(super) struct Writer {
    inner: Arc<Mutex<Either<File, Stdout>>>,
    pending: Option<Arc<parking_lot::Mutex<Pending>>>,
}

impl Writer {
    pub(super) fn sidecar(&self, path: &Path) -> Result<(String, std::fs::File), BoxError> {
        self.pending
            .as_ref()
            .ok_or_else(|| std::io::Error::other("sidecars require file output"))?
            .lock()
            .sidecar(path)
    }

    pub(super) fn commit(&self) {
        if let Some(pending) = &self.pending {
            pending.lock().commit();
        }
    }

    pub(super) async fn write_bytes(&self, b: &[u8]) -> std::io::Result<()> {
        let mut writer = self.inner.lock().await;
        writer.write_all(b).await?;
        writer.flush().await
    }

    /// Write a chunk without flushing; pair with [`Writer::flush`] to
    /// stream a response body without buffering it all in memory.
    pub(super) async fn write_chunk(&self, b: &[u8]) -> std::io::Result<()> {
        self.inner.lock().await.write_all(b).await
    }

    pub(super) async fn flush(&self) -> std::io::Result<()> {
        self.inner.lock().await.flush().await
    }
}

pub(super) async fn try_new(cfg: &SendCommand) -> Result<Writer, BoxError> {
    let mut pending = None;
    let writer = if let Some(path) = cfg.output.as_deref() {
        let file = if cfg.file.http_file {
            let mut files = Pending::default();
            let file = files.create(path).context("create HTTP file")?;
            pending = Some(Arc::new(parking_lot::Mutex::new(files)));
            File::from_std(file)
        } else {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .await
                .context("open file for writing")?
        };
        Either::A(file)
    } else {
        Either::B(tokio::io::stdout())
    };

    Ok(Writer {
        inner: Arc::new(Mutex::new(writer)),
        pending,
    })
}
