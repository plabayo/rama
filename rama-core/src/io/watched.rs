use super::FileIdentity;
use crate::{
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
    graceful::WeakScope,
    telemetry::tracing,
};
use arc_swap::ArcSwap;
use notify::{EventKind, RecursiveMode, Watcher};
use std::{fs::File, io::Read, path::Path, sync::Arc};
use tokio::{runtime::Handle, sync::mpsc};

/// The last successfully parsed version of a local file.
///
/// Watches the parent directory so replacement via atomic rename works.
/// Publish via rename to avoid observable intermediate writes. The parent
/// directory must remain in place and support native filesystem events.
/// The file must fit in memory. A symlink swap in this directory triggers
/// a refresh, changes inside another directory are not monitored.
/// Dropping the last handle or cancelling the scope stops the subscription.
pub struct WatchedFile<T> {
    current: Arc<ArcSwap<T>>,
    stop: mpsc::Sender<()>,
}

/// Each call pins its service generation until the future completes.
impl<I: Send + 'static, S: crate::Service<I>> crate::Service<I> for WatchedFile<Arc<S>> {
    type Output = S::Output;

    type Error = S::Error;

    async fn serve(&self, input: I) -> Result<Self::Output, Self::Error> {
        let service = self.with(Arc::clone);
        service.serve(input).await
    }
}

impl<T> Clone for WatchedFile<T> {
    fn clone(&self) -> Self {
        Self {
            current: self.current.clone(),
            stop: self.stop.clone(),
        }
    }
}

impl<T: Send + Sync + 'static> WatchedFile<T> {
    /// Register before reading the initial snapshot. Call on a blocking
    /// thread in a Tokio runtime. Later reads use the blocking pool.
    pub fn open(
        path: impl AsRef<Path>,
        scope: WeakScope,
        parse: impl Fn(&str) -> Result<T, BoxError> + Send + Sync + 'static,
    ) -> Result<Self, BoxError> {
        Self::open_observed(path, scope, move |s| parse(s).map(|v| (v, ())), |_| {})
    }

    /// Like [`Self::open`], this requires a Tokio runtime.
    /// Publish metadata only after the stable file identity check succeeds.
    /// The observer receives None on a rejected reload. Keep callbacks nonblocking.
    pub fn open_observed<M: Send + 'static>(
        path: impl AsRef<Path>,
        scope: WeakScope,
        parse: impl Fn(&str) -> Result<(T, M), BoxError> + Send + Sync + 'static,
        observe: impl Fn(Option<M>) + Send + Sync + 'static,
    ) -> Result<Self, BoxError> {
        // Check before registering the watcher or publishing an initial
        // snapshot. Spawning the reload task without a runtime would panic.
        Handle::try_current().context("file watching requires a Tokio runtime")?;

        let hold = scope.try_hold()?;
        let (source, watcher, mut events) = watch_parent(path.as_ref())?;
        let initial = read_snapshot(&source, &parse)
            .map_err(|error| format!("{}: {error}", source.display()))?;

        let mut identity = initial.identity;
        let current = Arc::new(ArcSwap::from_pointee(initial.value));
        observe(Some(initial.metadata));

        // Parent notifications also cover unrelated files. Avoid reloading
        // or rebuilding the service when our file has not changed.
        let path = source.clone();
        let reload = Arc::new(move |previous| {
            if FileIdentity::of_path(&path)? == previous {
                return Ok(None);
            }

            read_snapshot(&path, &parse).map(Some)
        });

        let next = current.clone();
        let (stop, mut dropped) = mpsc::channel(1);
        hold.into_spawn_cancellable_task(async move {
            let _watcher = watcher;

            loop {
                tokio::select! {
                    _ = dropped.recv() => break,
                    event = events.recv() => if event.is_none() { break },
                }

                let reload = reload.clone();
                let result = tokio::task::spawn_blocking(move || reload(identity)).await;
                if scope.is_cancelled() || dropped.is_closed() {
                    break;
                }

                match result {
                    Ok(Ok(None)) => {}
                    Ok(Ok(Some(snapshot))) => {
                        identity = snapshot.identity;
                        next.store(Arc::new(snapshot.value));
                        observe(Some(snapshot.metadata));
                    }
                    Ok(Err(error)) => {
                        observe(None);
                        tracing::warn!(
                            %error, path = %source.display(), "keeping previous file snapshot"
                        );
                    }
                    Err(error) => {
                        observe(None);
                        tracing::error!(%error, "file loader failed");
                    }
                }
            }
        });

        Ok(Self { current, stop })
    }

    /// Access one consistent version without locking or cloning its contents.
    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        f(&self.current.load())
    }
}

/// Keep the final component unresolved so a symlink switch is observable.
fn watch_parent(
    path: &Path,
) -> Result<
    (
        std::path::PathBuf,
        notify::RecommendedWatcher,
        mpsc::Receiver<()>,
    ),
    BoxError,
> {
    let path = std::path::absolute(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| BoxError::from_static_str("missing parent directory"))?
        .canonicalize()?;
    let path = parent.join(
        path.file_name()
            .ok_or_else(|| BoxError::from_static_str("missing file name"))?,
    );

    // A notification only means "read again". One pending event also
    // covers a burst of writes or another rename during parsing.
    let (tx, rx) = mpsc::channel(1);
    let mut watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
        match event {
            Ok(e) if !e.need_rescan() && matches!(e.kind, EventKind::Access(_)) => return,
            Err(error) => tracing::warn!(%error, "file notification failed"),
            _ => {}
        }

        let _coalesced = tx.try_send(());
    })?;
    watcher.watch(&parent, RecursiveMode::NonRecursive)?;

    Ok((path, watcher, rx))
}

struct Snapshot<T, M> {
    identity: FileIdentity,
    value: T,
    metadata: M,
}

fn read_snapshot<T, M>(
    path: &Path,
    parse: &impl Fn(&str) -> Result<(T, M), BoxError>,
) -> Result<Snapshot<T, M>, BoxError> {
    let mut file = File::open(path)?;
    let identity = FileIdentity::of_file(&file)?;

    let mut text = String::new();
    Read::read_to_string(&mut file, &mut text)?;
    let (value, metadata) = parse(&text)?;

    // The open handle catches in-place changes. The path catches replacement
    // while we were reading or parsing the old handle.
    if identity != FileIdentity::of_file(&file)? || identity != FileIdentity::of_path(path)? {
        return Err(BoxError::from_static_str("file changed while reading"));
    }

    Ok(Snapshot {
        identity,
        value,
        metadata,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graceful::{Cause, Scope};
    use std::{fs, time::Duration};
    use tokio::time::{sleep, timeout};

    #[test]
    fn missing_runtime_fails_before_opening_the_file() {
        let scope = Scope::new();
        let result = WatchedFile::open("unused", scope.clone_weak(), |_| Ok(()));
        let Err(error) = result else {
            panic!("watch started outside a runtime");
        };
        assert!(error.to_string().contains("Tokio runtime"), "{error}");
    }

    #[tokio::test]
    async fn watches_atomic_updates_and_stops_with_scope() {
        let dir = rama_utils::fs::tempdir().unwrap();
        let path = dir.path().join("policy");
        let next = dir.path().join("pending");
        let scope = Scope::new();
        let (seen, mut events) = tokio::sync::mpsc::unbounded_channel();
        let parse = move |text: &str| -> Result<u64, BoxError> {
            let _sent = seen.send(text.to_owned());
            Ok(text.parse()?)
        };
        fs::write(&path, "1").unwrap();
        let file = WatchedFile::open(&path, scope.clone_weak(), parse).unwrap();
        assert_eq!(events.recv().await.unwrap(), "1");
        fs::write(&next, "invalid").unwrap();
        fs::rename(&next, &path).unwrap();
        timeout(Duration::from_secs(8), async {
            while events.recv().await.unwrap() != "invalid" {}
        })
        .await
        .unwrap();
        assert_eq!(file.with(|v| *v), 1);
        fs::write(&next, "2").unwrap();
        fs::rename(&next, &path).unwrap();
        timeout(Duration::from_secs(8), async {
            while file.with(|v| *v) != 2 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        scope.cancel(Cause::Owner);
        timeout(Duration::from_secs(5), scope.join())
            .await
            .unwrap()
            .unwrap();
        fs::write(&path, "3").unwrap();
        assert_eq!(file.with(|v| *v), 2);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn watches_symlink_switch() {
        use std::os::unix::fs::symlink;
        let dir = rama_utils::fs::tempdir().unwrap();
        let root = dir.path();
        for n in ["v1", "v2"] {
            fs::create_dir(root.join(n)).unwrap();
            fs::write(root.join(n).join("policy"), n).unwrap();
        }
        symlink("v1", root.join("current")).unwrap();
        symlink("current/policy", root.join("list")).unwrap();
        let scope = Scope::new();
        let file =
            WatchedFile::open(root.join("list"), scope.clone_weak(), |s| Ok(s.to_owned())).unwrap();
        symlink("v2", root.join("next")).unwrap();
        fs::rename(root.join("next"), root.join("current")).unwrap();
        timeout(Duration::from_secs(8), async {
            while file.with(|v| v != "v2") {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop(file);
        timeout(Duration::from_secs(5), scope.join())
            .await
            .unwrap()
            .unwrap();
    }
}
