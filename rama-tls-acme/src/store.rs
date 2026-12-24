//! Atomic persistence for ACME account keys and certificate generations.
//! Use a private, trusted parent directory. Files contain plaintext unless
//! wrapped in [Encrypted]. Keep its independent key outside the store.

#[cfg(unix)]
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

use rama_core::error::{BoxError, BoxErrorExt as _};
use rama_crypto::record::RecordKey;
use zeroize::Zeroizing;

/// Hold the guard from try_lock across each read-modify-write transaction.
/// Backends must exclude competing leases across processes and replace a
/// complete value atomically. Dropping the guard releases the writer lease.
/// Keys are opaque and include the directory URL and identity.
pub trait Store: Clone + Send + Sync + 'static {
    /// The backend's native error, erased only at the issuer boundary.
    type Error: Into<BoxError> + Send;

    fn read(
        &self,
        key: &str,
    ) -> impl Future<Output = Result<Option<Zeroizing<Vec<u8>>>, Self::Error>> + Send;

    fn write(&self, key: &str, data: &[u8])
    -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn try_lock(
        &self,
        key: &str,
    ) -> impl Future<Output = Result<Option<impl Send + Sync + 'static>, Self::Error>> + Send;
}

/// Wait for an account writer or a late-bound custom provider within the
/// issuer's maintenance deadline. A busy built-in zone instead defers the
/// order before this point. Direct TXT challenges have no storage journal.
pub(crate) async fn lock<S: Store>(
    store: &S,
    key: &str,
) -> Result<impl Send + Sync + 'static, BoxError> {
    use std::time::Duration;

    let mut delay = Duration::from_millis(25);
    loop {
        if let Some(guard) = store.try_lock(key).await.map_err(Into::into)? {
            return Ok(guard);
        }

        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(1));
    }
}

pub trait IntoStore {
    type Storage: Store;

    fn into_store(self) -> Self::Storage;
}

impl<S: Store> IntoStore for S {
    type Storage = S;

    fn into_store(self) -> Self {
        self
    }
}

macro_rules! path_store {
    ($($ty:ty),+) => {$(
        impl IntoStore for $ty {
            type Storage=Directory;

            fn into_store(self) -> Directory { Directory::new(self) }
        }
    )+};
}

path_store!(String, &String, &str, PathBuf, &Path, &PathBuf);

#[derive(Clone, Debug)]
/// Local private directory. Use a custom store for filesystems without reliable OS locks.
pub struct Directory(Arc<Path>);

impl Directory {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(Arc::from(path.into()))
    }

    async fn with_path<T: Send + 'static>(
        &self,
        key: &str,
        op: impl FnOnce(PathBuf) -> Result<T, BoxError> + Send + 'static,
    ) -> Result<T, BoxError> {
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(BoxError::from_static_str("invalid ACME store key"));
        }
        let dir = self.0.clone();
        let path = dir.join(key);
        tokio::task::spawn_blocking(move || {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            builder.recursive(true).create(&dir)?;
            let meta = dir.symlink_metadata()?;
            if !meta.is_dir() {
                return Err(BoxError::from_static_str(
                    "expected a private ACME directory",
                ));
            }
            #[cfg(unix)]
            {
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(BoxError::from_static_str(
                        "ACME directory must have mode 0700",
                    ));
                }
            }
            op(path)
        })
        .await?
    }
}

fn check_file(path: &Path) -> Result<bool, BoxError> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => {
            #[cfg(unix)]
            {
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(BoxError::from_static_str("ACME file must be private"));
                }
            }
            Ok(true)
        }
        Ok(_) => Err(BoxError::from_static_str("expected a regular ACME file")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

const LIMIT: usize = rama_utils::octets::mib(4);

fn check_open_file(path: &Path, file: &File) -> Result<(), BoxError> {
    let opened = file.metadata()?;
    if !opened.is_file() || !check_file(path)? {
        return Err(BoxError::from_static_str(
            "ACME record was replaced during open",
        ));
    }
    #[cfg(unix)]
    {
        let current = path.symlink_metadata()?;
        if opened.nlink() != 1
            || opened.mode() & 0o077 != 0
            || (opened.dev(), opened.ino()) != (current.dev(), current.ino())
        {
            return Err(BoxError::from_static_str(
                "expected an unaliased private ACME record",
            ));
        }
    }
    Ok(())
}

impl Store for Directory {
    type Error = BoxError;

    async fn read(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, BoxError> {
        self.with_path(key, |path| {
            if !check_file(&path)? {
                return Ok(None);
            }
            let file = File::open(&path)?;
            check_open_file(&path, &file)?;
            let mut bytes = Zeroizing::new(Vec::new());
            file.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
            if bytes.len() > LIMIT {
                return Err(BoxError::from_static_str("oversized ACME record"));
            }
            Ok(Some(bytes))
        })
        .await
    }

    async fn write(&self, key: &str, data: &[u8]) -> Result<(), BoxError> {
        if data.len() > LIMIT {
            return Err(BoxError::from_static_str("oversized ACME record"));
        }
        let bytes = Zeroizing::new(data.to_vec());
        self.with_path(key, move |path| {
            check_file(&path)?;
            rama_utils::fs::atomic_write_sync(path, bytes.as_slice())?;
            Ok(())
        })
        .await
    }

    async fn try_lock(&self, key: &str) -> Result<Option<impl Send + Sync + 'static>, BoxError> {
        self.with_path(key, |path| {
            let path = path.with_extension("lock");
            check_file(&path)?;
            let mut options = OpenOptions::new();
            #[cfg(unix)]
            options.mode(0o600);

            let file = options
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&path)?;
            check_open_file(&path, &file)?;
            match file.try_lock() {
                Ok(()) => Ok(Some(file)),
                Err(std::fs::TryLockError::WouldBlock) => Ok(None),
                Err(std::fs::TryLockError::Error(err)) => Err(err.into()),
            }
        })
        .await
    }
}

/// Authenticated record encryption over any backend. Each write uses a fresh
/// nonce. A record copied to another account or identity fails authentication.
#[derive(Clone)]
pub struct Encrypted<S> {
    inner: S,
    key: Arc<RecordKey>,
}

impl<S: Store> Encrypted<S> {
    pub fn new(inner: S, key: &[u8]) -> Result<Self, BoxError> {
        Ok(Self {
            inner,
            key: Arc::new(RecordKey::new(key)?),
        })
    }
}

impl<S: Store> Store for Encrypted<S> {
    type Error = BoxError;

    async fn read(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, BoxError> {
        let Some(mut data) = self.inner.read(key).await.map_err(Into::into)? else {
            return Ok(None);
        };
        self.key.open(key.as_bytes(), &mut data)?;
        Ok(Some(data))
    }

    async fn write(&self, key: &str, data: &[u8]) -> Result<(), BoxError> {
        let record = self.key.seal(key.as_bytes(), data)?;
        self.inner.write(key, &record).await.map_err(Into::into)
    }

    async fn try_lock(&self, key: &str) -> Result<Option<impl Send + Sync + 'static>, BoxError> {
        self.inner.try_lock(key).await.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[tokio::test]
    async fn private_atomic_and_authenticated() -> Result<(), BoxError> {
        let root = rama_utils::fs::TempDir::new().await?;
        let dir = root.path().join("store").into_store();
        let store = Encrypted::new(dir.clone(), &[5; 32])?;
        assert!(store.read("account").await?.is_none());
        let guard = store.try_lock("account").await?.unwrap();
        assert!(dir.try_lock("account").await?.is_none());
        drop(guard);
        assert!(dir.try_lock("account").await?.is_some());
        store.write("account", b"secret").await?;
        let first = dir.read("account").await?.unwrap();
        store.write("account", b"secret").await?;
        assert_ne!(first, dir.read("account").await?.unwrap());
        assert_eq!(store.read("account").await?.unwrap().as_slice(), b"secret");
        dir.write("other", &first).await?;
        store.read("other").await.unwrap_err();
        Encrypted::new(dir.clone(), &[6; 32])?
            .read("account")
            .await
            .unwrap_err();
        let mut modified = first;
        modified[20] ^= 1;
        dir.write("account", &modified).await?;
        store.read("account").await.unwrap_err();
        dir.write("account", &modified[..8]).await?;
        store.read("account").await.unwrap_err();
        dir.write("account", b"plaintext").await?;
        store.read("account").await.unwrap_err();
        dir.write("../escape", b"").await.unwrap_err();
        #[cfg(unix)]
        {
            assert_eq!(dir.0.metadata()?.permissions().mode() & 0o777, 0o700);
            assert_eq!(
                dir.0.join("account").metadata()?.permissions().mode() & 0o777,
                0o600
            );
            symlink(dir.0.join("account"), dir.0.join("alias"))?;
            dir.read("alias").await.unwrap_err();
            fs::hard_link(dir.0.join("account"), dir.0.join("second"))?;
            dir.read("second").await.unwrap_err();
            fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755))?;
            dir.read("account").await.unwrap_err();
        }
        Ok(())
    }
}
