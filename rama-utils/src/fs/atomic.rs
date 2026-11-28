use super::run_blocking;
use std::{
    fs,
    io::{self, Write},
    path::Path,
};

/// Atomically create or replace a file in an existing directory.
///
/// Use a trusted path and a directory that untrusted users cannot modify. A
/// symbolic link at the destination is replaced as a directory entry. Parent
/// symlinks are followed normally. On Unix targets with directory-relative
/// filesystem operations, including Linux, macOS, iOS and Android, the helper
/// opens the parent once and uses that directory for staging, replacement and
/// cleanup, even if the parent is subsequently moved. Unix targets without
/// the required operations return [`io::ErrorKind::Unsupported`]. On non-Unix
/// targets the parent path is resolved by each filesystem operation.
///
/// # Atomic visibility
///
/// This writes and syncs a new, exclusively created sibling file and publishes
/// it with one rename. On filesystems that support atomic
/// replacement, readers opening the destination see either the complete old
/// file or the complete new file. The helper does not fall back to copying or
/// removing the destination. Network and other filesystems may offer weaker
/// guarantees or reject the operation. A failure before publication triggers
/// cleanup of the staging file. A process crash or a cleanup error can leave
/// the staging file behind.
///
/// The replacement uses the staging file's permissions. On Unix it is created
/// with mode `0o600` before the umask is applied. Filesystems with inheritable
/// ACLs may also require restricting the parent ACL.
///
/// On Windows the new file receives its ACL from the directory and
/// system defaults. Use a directory with a private ACL for sensitive contents.
/// Open handles that deny delete sharing can block replacement on Windows.
/// Replacement with open handles also depends on Windows and filesystem support.
///
/// # Crash durability
///
/// The staging file is synced with [`fs::File::sync_all`] before replacement.
/// On Unix the parent directory is also synced after replacement to request
/// persistence of the directory entry. If that sync fails, this returns an
/// error after the new file has already been published. On Windows there is
/// no parent-directory sync, so the result does not confirm that the rename
/// will survive a crash. Persistence on any platform depends on the filesystem
/// and storage honoring the sync operations.
///
/// The operation runs on the blocking pool. Dropping the future after work has
/// started does not stop it from publishing the file.
///
/// # Examples
///
/// In the `rama` crate, import this helper from `rama::utils::fs`.
///
/// ```no_run
/// # async fn update_config(contents: &[u8]) -> std::io::Result<()> {
/// use rama_utils::fs::atomic_write;
///
/// // The existing configuration directory is private to this application.
/// atomic_write("private-config/settings.json", contents).await?;
/// # Ok(())
/// # }
/// ```
pub async fn atomic_write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    let path = path.as_ref().to_owned();
    let contents = contents.as_ref().to_owned();
    run_blocking(move || atomic_write_sync(path, contents)).await
}

/// Blocking counterpart to [`atomic_write`].
pub fn atomic_write_sync(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    let contents = contents.as_ref();
    atomic_write_with(path.as_ref(), |file| file.write_all(contents))
}

core::cfg_select! {
    // rustix lacks one or more required directory-relative operations on
    // these Unix targets.
    all(unix, any(
        target_os = "espidf",
        target_os = "horizon",
        target_os = "redox",
        target_os = "vita"
    )) => {
        fn atomic_write_with(
            _path: &Path,
            _write: impl FnOnce(&mut fs::File) -> io::Result<()>,
        ) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    _ => {
        fn atomic_write_with(
            path: &Path,
            write: impl FnOnce(&mut fs::File) -> io::Result<()>,
        ) -> io::Result<()> {
            use super::create_temp_entry;
            use crate::rng::HasherRng;

            // Inspect the final component before absolute() normalizes paths
            // such as "file/." into "file".
            let last = path
                .as_os_str()
                .as_encoded_bytes()
                .rsplit(|&byte| byte == b'/' || (cfg!(windows) && byte == b'\\'))
                .next();
            let path = std::path::absolute(path)?;
            let Some((parent, name)) = path
                .parent()
                .zip(path.file_name())
                .filter(|_| !matches!(last, Some(b"" | b"." | b"..")))
            else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "destination must name a file",
                ));
            };
            #[cfg(windows)]
            validate_windows_destination(&path, name)?;

            // On first creation the destination must stay absent until rename.
            // A different first letter keeps both the staging name and its
            // Windows 8.3 alias from exposing the unfinished file at that path.
            let prefix = if name.as_encoded_bytes()[0].eq_ignore_ascii_case(&b'r') {
                "stage-"
            } else {
                "rama-atomic-"
            };

            core::cfg_select! {
                unix => {
                    use rustix::fs::{AtFlags, Mode, OFlags, open, openat, renameat, unlinkat};

                    let directory = fs::File::from(open(
                        parent,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                    )?);
                    let (file, staging_name) = create_temp_entry(
                        prefix.as_ref(),
                        &mut HasherRng::new(),
                        |staging_name| {
                            let fd = openat(
                                &directory,
                                &staging_name,
                                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                                Mode::RUSR | Mode::WUSR,
                            )?;
                            Ok((fs::File::from(fd), staging_name))
                        },
                    )?;
                    prepare_and_publish(
                        file,
                        write,
                        || renameat(&directory, &staging_name, &directory, name).map_err(Into::into),
                        || unlinkat(&directory, &staging_name, AtFlags::empty()).map_err(Into::into),
                        Path::new(&staging_name),
                    )?;

                    directory.sync_all().map_err(|err| {
                        io::Error::new(
                            err.kind(),
                            format!("replaced the file but failed to sync its parent directory: {err}"),
                        )
                    })
                }
                _ => {
                    let mut options = fs::OpenOptions::new();
                    options.write(true).create_new(true);
                    let (file, staging_path) = create_temp_entry(
                        prefix.as_ref(),
                        &mut HasherRng::new(),
                        |staging_name| {
                            let staging_path = parent.join(staging_name);
                            Ok((options.open(&staging_path)?, staging_path))
                        },
                    )?;

                    prepare_and_publish(
                        file,
                        write,
                        || fs::rename(&staging_path, &path),
                        || fs::remove_file(&staging_path),
                        &staging_path,
                    )
                }
            }
        }

        fn prepare_and_publish(
            mut file: fs::File,
            write: impl FnOnce(&mut fs::File) -> io::Result<()>,
            publish: impl FnOnce() -> io::Result<()>,
            remove: impl FnOnce() -> io::Result<()>,
            staging_path: &Path,
        ) -> io::Result<()> {
            let prepared = write(&mut file).and_then(|()| file.sync_all());
            drop(file);
            let result = prepared.and_then(|()| publish());
            if result.is_err()
                && let Err(cleanup) = remove()
                && cleanup.kind() != io::ErrorKind::NotFound
            {
                tracing::debug!(
                    ?staging_path,
                    "failed to remove atomic write staging file: {cleanup}"
                );
            }
            result
        }
    }
}

#[cfg(windows)]
fn validate_windows_destination(path: &Path, name: &std::ffi::OsStr) -> io::Result<()> {
    use std::path::{Component, Prefix};

    if matches!(path.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::DeviceNS(_)))
        || super::is_reserved_device_name(name)
        || name.as_encoded_bytes().contains(&b':')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination must name a file entry, not a device or alternate data stream",
        ));
    }
    Ok(())
}

#[cfg(all(
    test,
    not(loom),
    not(all(
        unix,
        any(
            target_os = "espidf",
            target_os = "horizon",
            target_os = "redox",
            target_os = "vita"
        )
    ))
))]
mod tests {
    use super::*;
    use crate::fs::{atomic_write, atomic_write_sync, tempdir};

    #[tokio::test]
    async fn creates_and_replaces_with_empty_contents() {
        let root = tempdir().unwrap();
        let path = root.path().join("config");
        atomic_write(&path, b"initial").await.unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"initial");
        atomic_write_sync(&path, b"updated").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"updated");
        atomic_write(&path, b"").await.unwrap();
        assert!(fs::read(&path).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn replacement_of_world_readable_file_is_private() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempdir().unwrap();
        let path = root.path().join("config");
        fs::write(&path, b"initial").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        atomic_write_sync(&path, b"updated").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o177, 0);
        assert_eq!(fs::read(&path).unwrap(), b"updated");
    }

    #[cfg(unix)]
    #[test]
    fn replaces_destination_symlink_without_writing_its_target() {
        let root = tempdir().unwrap();
        let target = root.path().join("target");
        let path = root.path().join("config");
        fs::write(&target, b"target").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        atomic_write_sync(&path, b"updated").unwrap();
        assert!(fs::symlink_metadata(&path).unwrap().is_file());
        assert_eq!(fs::read(&path).unwrap(), b"updated");
        assert_eq!(fs::read(&target).unwrap(), b"target");
    }

    #[test]
    fn readers_see_whole_files_during_concurrent_replacements() {
        use std::{io::Read as _, sync::Barrier, thread};

        let root = tempdir().unwrap();
        let path = root.path().join("config");
        let first = vec![0x5a; 64 * 1024];
        let second = vec![0xa5; 96 * 1024];
        atomic_write_sync(&path, &first).unwrap();
        // This reader stays open across every publication, even if the
        // repeated opens below run before or after the first rename.
        let mut original = fs::File::open(&path).unwrap();
        let start = Barrier::new(3);

        thread::scope(|scope| {
            for payload in [&first, &second] {
                let path = &path;
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    for _ in 0..32 {
                        atomic_write_sync(path, payload).unwrap();
                    }
                });
            }

            start.wait();
            for _ in 0..256 {
                let data = fs::read(&path).unwrap();
                assert!(data == first || data == second);
            }
        });

        assert_eq!(original.metadata().unwrap().len(), first.len() as u64);
        let mut data = vec![0; first.len()];
        original.read_exact(&mut data).unwrap();
        assert_eq!(data, first);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_staging_write_leaves_the_old_file_and_removes_the_staging_file() {
        let root = tempdir().unwrap();
        let path = root.path().join("config");
        fs::write(&path, b"initial").unwrap();
        let err = atomic_write_with(&path, |file| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;

                let mode = file.metadata()?.permissions().mode();
                assert_eq!(mode & 0o177, 0);
            }
            file.write_all(b"partial")?;
            Err(io::ErrorKind::WriteZero.into())
        })
        .unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert_eq!(fs::read(&path).unwrap(), b"initial");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    mod pinned_parent {
        use super::*;

        #[test]
        fn replacement_follows_the_open_parent_directory() {
            let root = tempdir().unwrap();
            let parent = root.path().join("parent");
            let moved = root.path().join("moved");
            fs::create_dir(&parent).unwrap();
            let path = parent.join("config");
            fs::write(&path, b"initial").unwrap();

            atomic_write_with(&path, |file| {
                fs::rename(&parent, &moved)?;
                fs::create_dir(&parent)?;
                fs::write(&path, b"sentinel")?;
                file.write_all(b"updated")
            })
            .unwrap();

            assert_eq!(fs::read(&path).unwrap(), b"sentinel");
            assert_eq!(fs::read(moved.join("config")).unwrap(), b"updated");
            assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
            assert_eq!(fs::read_dir(&moved).unwrap().count(), 1);
        }

        #[test]
        fn staging_cleanup_follows_the_open_parent_directory() {
            let root = tempdir().unwrap();
            let parent = root.path().join("parent");
            let moved = root.path().join("moved");
            fs::create_dir(&parent).unwrap();
            let path = parent.join("config");
            fs::write(&path, b"initial").unwrap();

            let err = atomic_write_with(&path, |file| {
                fs::rename(&parent, &moved)?;
                fs::create_dir(&parent)?;
                fs::write(&path, b"sentinel")?;
                file.write_all(b"partial")?;
                Err(io::ErrorKind::WriteZero.into())
            })
            .unwrap_err();

            assert_eq!(err.kind(), io::ErrorKind::WriteZero);
            assert_eq!(fs::read(&path).unwrap(), b"sentinel");
            assert_eq!(fs::read(moved.join("config")).unwrap(), b"initial");
            assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
            assert_eq!(fs::read_dir(&moved).unwrap().count(), 1);
        }
    }

    #[test]
    fn directory_syntax_does_not_replace_a_file() {
        let root = tempdir().unwrap();
        let path = root.path().join("config");
        fs::write(&path, b"initial").unwrap();

        for suffix in ["/", "/."] {
            let mut invalid = path.as_os_str().to_owned();
            invalid.push(suffix);
            let err = atomic_write_sync(&invalid, b"updated").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }

        assert_eq!(fs::read(&path).unwrap(), b"initial");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_rename_removes_the_staging_file() {
        let root = tempdir().unwrap();
        let path = root.path().join("directory");
        fs::create_dir(&path).unwrap();
        let existing = path.join("existing");
        fs::write(&existing, b"initial").unwrap();

        atomic_write_sync(&path, b"updated").unwrap_err();

        assert_eq!(fs::read(&existing).unwrap(), b"initial");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn rejects_alternate_data_stream_destinations() {
        let root = tempdir().unwrap();
        let path = root.path().join("config");
        fs::write(&path, b"initial").unwrap();

        let stream = root.path().join("config:stream");
        let err = atomic_write_sync(stream, b"updated").unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::read(&path).unwrap(), b"initial");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn short_name_destination_stays_absent_until_publication() {
        let root = tempdir().unwrap();
        let path = root.path().join("RAMA-A~1");

        atomic_write_with(&path, |file| {
            file.write_all(b"first")?;
            assert_eq!(
                fs::File::open(&path).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            file.write_all(b" second")
        })
        .unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"first second");
    }

    #[cfg(windows)]
    #[test]
    fn replacement_requires_delete_sharing() {
        use std::os::windows::fs::OpenOptionsExt as _;

        let root = tempdir().unwrap();
        let path = root.path().join("config");
        atomic_write_sync(&path, b"initial").unwrap();
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_WRITE: u32 = 2;
        let handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&path)
            .unwrap();

        atomic_write_sync(&path, b"updated").unwrap_err();
        assert_eq!(fs::read(&path).unwrap(), b"initial");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);

        drop(handle);
        atomic_write_sync(&path, b"updated").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"updated");
    }
}
