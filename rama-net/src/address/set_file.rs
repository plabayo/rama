//! Shared file loading for text policies. Keep parsing on the blocking pool
//! even when the caller uses the async API, as a policy can contain many rules.

use super::{DomainSet, ip::IpNetSet};
use rama_utils::fs::safe_open_in_sync;
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
    str::FromStr,
};

fn parse<T: FromStr<Err = io::Error>>(path: &Path, file: io::Result<File>) -> io::Result<T> {
    file.and_then(|mut file| {
        let mut text = String::new();
        Read::read_to_string(&mut file, &mut text)?;
        text.parse()
    })
    .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}

macro_rules! impl_set_file {
    ($set:ty) => {
        impl $set {
            /// Read and validate a local policy once.
            pub async fn from_file(path: impl AsRef<Path>) -> io::Result<Self> {
                let path = path.as_ref().to_owned();
                tokio::task::spawn_blocking(move || Self::from_file_sync(path))
                    .await
                    .map_err(io::Error::other)?
            }

            /// Blocking variant of [`Self::from_file`].
            pub fn from_file_sync(path: impl AsRef<Path>) -> io::Result<Self> {
                let path = path.as_ref();
                parse(path, File::open(path))
            }

            /// Load a relative path confined to a trusted root using [`safe_open_in_sync`].
            pub async fn from_file_in(
                root: impl AsRef<Path>,
                path: impl AsRef<Path>,
            ) -> io::Result<Self> {
                let root = root.as_ref().to_owned();
                let path = path.as_ref().to_owned();
                tokio::task::spawn_blocking(move || Self::from_file_in_sync(root, path))
                    .await
                    .map_err(io::Error::other)?
            }

            /// Blocking variant of [`Self::from_file_in`].
            pub fn from_file_in_sync(
                root: impl AsRef<Path>,
                path: impl AsRef<Path>,
            ) -> io::Result<Self> {
                let path = path.as_ref();
                parse(path, safe_open_in_sync(root, path))
            }
        }
    };
}

impl_set_file!(DomainSet);
impl_set_file!(IpNetSet);

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn policy_paths() -> Result<(), Box<dyn std::error::Error>> {
        let dir = rama_utils::fs::tempdir()?;
        let root = dir.path();
        std::fs::write(root.join("nets"), "192.0.2.0/24")?;
        std::fs::write(root.join("names"), "example.org")?;

        let addr = "192.0.2.3".parse()?;
        assert!(IpNetSet::from_file(root.join("nets")).await?.contains(addr));
        assert!(IpNetSet::from_file_in_sync(root, "nets")?.contains(addr));
        DomainSet::from_file_sync(root.join("names"))?;
        DomainSet::from_file_in(root, "names").await?;

        IpNetSet::from_file_in(root, root.join("nets"))
            .await
            .unwrap_err();
        assert!(DomainSet::from_file_in_sync(root, "../names").is_err());
        IpNetSet::from_file_in(root, "names").await.unwrap_err();
        Ok(())
    }
}
