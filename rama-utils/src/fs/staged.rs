//! Synchronous staging for streaming writers. Run on a blocking worker.
use super::TempDir;
use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
};

/// A private, named file for verification before publication.
///
/// The file lives in a fresh private subdirectory of the selected directory.
/// Use a trusted parent (including its ancestors). As with [TempDir], the
/// caller must prevent third parties from replacing directory entries. On
/// Windows the directory inherits its parent's ACL. Drop cleans up best-effort,
/// including on an aborted write. A process crash can leave staging data.
/// Flush buffered writers and call [File::sync_all] before publishing if
/// required. The caller owns parent-directory synchronization for durability.
#[derive(Debug)]
pub struct StagedFile {
    // Drop the open handle before attempting directory removal.
    file: File,
    dir: TempDir,
}

impl StagedFile {
    /// Stage in the system temporary directory.
    pub fn new() -> io::Result<Self> {
        Self::new_in(std::env::temp_dir())
    }

    /// Keep publication on the destination filesystem.
    pub fn new_in(parent: impl AsRef<Path>) -> io::Result<Self> {
        let dir = TempDir::with_prefix_in_sync(".stage-", parent)?;
        let mut options = File::options();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(dir.path().join("payload"))?;
        Ok(Self { file, dir })
    }

    /// Borrow the original handle for synchronization or metadata changes.
    pub fn as_file(&self) -> &File {
        &self.file
    }

    /// Open an independent reader at byte zero without moving the writer.
    pub fn reopen(&self) -> io::Result<File> {
        let reader = File::open(self.dir.path().join("payload"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let original = self.file.metadata()?;
            let current = reader.metadata()?;
            if (original.dev(), original.ino()) != (current.dev(), current.ino()) {
                return Err(io::Error::other("staged file was replaced"));
            }
        }
        Ok(reader)
    }

    /// Atomically replace the destination using filesystem rename semantics.
    pub fn persist(self, destination: impl AsRef<Path>) -> io::Result<()> {
        fs::rename(self.dir.path().join("payload"), destination)
    }

    /// Publish once using a hard link. Fails if the destination already
    /// exists or links are unsupported. Never falls back to copying.
    pub fn persist_noclobber(self, destination: impl AsRef<Path>) -> io::Result<()> {
        fs::hard_link(self.dir.path().join("payload"), destination)
    }
}

impl Write for StagedFile {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.file.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    #[test]
    fn verify_and_cancel() -> io::Result<()> {
        let parent = TempDir::new_sync()?;
        let mut staged = StagedFile::new_in(parent.path())?;
        staged.write_all(b"first")?;
        let mut a = staged.reopen()?;
        let mut b = staged.reopen()?;
        let mut buf = [0; 5];
        for reader in [&mut a, &mut b] {
            reader.read_exact(&mut buf)?;
            assert_eq!(&buf, b"first");
        }
        drop((a, b, staged));
        assert_eq!(fs::read_dir(parent.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn concurrent_publish_and_replace() -> io::Result<()> {
        let parent = TempDir::new_sync()?;
        let path = parent.path().join("out");
        let jobs = [1u8, 2].map(|value| {
            let path = path.clone();
            std::thread::spawn(move || {
                let mut file = StagedFile::new_in(path.parent().unwrap())?;
                file.write_all(&[value])?;
                file.persist_noclobber(path)
            })
        });
        let outcomes = jobs.map(|job| job.join().unwrap());
        assert_eq!(outcomes.iter().filter(|o| o.is_ok()).count(), 1);
        assert!(outcomes.iter().any(|o| {
            o.as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
        }));
        assert!(matches!(fs::read(&path)?.as_slice(), [1 | 2]));
        let mut file = StagedFile::new_in(parent.path())?;
        file.write_all(b"new")?;
        file.persist(&path)?;
        assert_eq!(fs::read(path)?, b"new");
        Ok(())
    }
}
