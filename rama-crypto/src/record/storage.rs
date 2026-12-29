//! Synchronous authenticated storage for independently retrievable records.
//! Run blocking backends on a worker. Index persistence, expiry, rotation
//! and replay protection belong to the owner.

use super::{PREFIX_LEN, RecordKey, TAG_LEN};
use rama_core::error::{BoxError, ErrorContext as _};
use std::io::{Read, Seek, SeekFrom, Write};

/// Random access to opaque bytes. A successful write must make the full
/// range readable. The next write may retry an offset after an error.
pub trait Storage {
    fn write_at(&mut self, offset: u64, bytes: &[u8]) -> Result<(), BoxError>;
    fn read_at(&mut self, offset: u64, bytes: &mut [u8]) -> Result<(), BoxError>;
}

/// Adapt a file or in-memory cursor. Use a fresh, exclusive stream opened
/// without append mode. The first record starts at offset zero.
pub struct SeekStorage<S>(pub S);

impl<S: Read + Write + Seek> Storage for SeekStorage<S> {
    fn write_at(&mut self, offset: u64, bytes: &[u8]) -> Result<(), BoxError> {
        self.0.seek(SeekFrom::Start(offset))?;
        self.0.write_all(bytes)?;
        Ok(())
    }

    fn read_at(&mut self, offset: u64, bytes: &mut [u8]) -> Result<(), BoxError> {
        self.0.seek(SeekFrom::Start(offset))?;
        self.0.read_exact(bytes)?;
        Ok(())
    }
}

/// Location of a sealed record. Keep the logical identity separately.
#[derive(Clone, Copy, Debug)]
pub struct Record {
    offset: u64,
    len: usize,
}

/// Encrypt before writing and authenticate before releasing plaintext.
/// Use a distinct key per store and a unique context per record, such as
/// capture ID, sequence and record kind. Never reuse a context for updates.
pub struct SealedStorage<S> {
    inner: S,
    key: RecordKey,
    end: u64,
    capacity: u64,
    max_record: usize,
}

impl<S: Storage> SealedStorage<S> {
    /// Limit total ciphertext bytes and individual plaintext bytes.
    pub const fn new(inner: S, key: RecordKey, capacity: u64, max_record: usize) -> Self {
        Self {
            inner,
            key,
            capacity,
            max_record,
            end: 0,
        }
    }

    pub const fn stored_bytes(&self) -> u64 {
        self.end
    }

    /// Access the backing store. External changes may invalidate records.
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Publish an index entry only after a complete write. A backend
    /// failure may leave unindexed ciphertext beyond the committed end.
    pub fn append(&mut self, context: &[u8], data: &[u8]) -> Result<Record, BoxError> {
        if data.len() > self.max_record {
            return Err("record exceeds the plaintext limit".into());
        }
        let len = data
            .len()
            .checked_add(PREFIX_LEN + TAG_LEN)
            .context("record length overflow")?;
        let end = self
            .end
            .checked_add(u64::try_from(len)?)
            .filter(|&n| n <= self.capacity)
            .context("record store capacity exceeded")?;
        let sealed = self.key.seal(context, data)?;
        let record = Record {
            offset: self.end,
            len,
        };
        self.inner.write_at(record.offset, &sealed)?;
        self.end = end;
        Ok(record)
    }

    /// Read exactly one bounded record. A wrong logical identity, key or
    /// incomplete backend read yields an error without partial plaintext.
    pub fn read(&mut self, context: &[u8], record: Record) -> Result<Vec<u8>, BoxError> {
        if record.len > self.max_record.saturating_add(PREFIX_LEN + TAG_LEN)
            || record
                .offset
                .checked_add(u64::try_from(record.len)?)
                .is_none_or(|n| n > self.end)
        {
            return Err("record outside storage bounds".into());
        }
        let mut bytes = vec![0; record.len];
        self.inner.read_at(record.offset, &mut bytes)?;
        self.key.open(context, &mut bytes)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn bounded_records_support_independent_retrieval() -> Result<(), BoxError> {
        let backend = SeekStorage(Cursor::new(Vec::new()));
        let mut storage = SealedStorage::new(backend, RecordKey::new(&[1; 32])?, 100, 8);
        let a = storage.append(b"1/meta", b"private")?;
        storage.append(b"2/meta", b"too large").unwrap_err();
        let b = storage.append(b"2/meta", b"").unwrap();
        let end = storage.stored_bytes();
        storage.append(b"3/meta", b"").unwrap_err();
        assert_eq!(storage.stored_bytes(), end);
        assert!(storage.read(b"2/meta", b)?.is_empty());
        storage.read(b"1/body", a).unwrap_err();
        assert_eq!(storage.read(b"1/meta", a)?, b"private");
        storage.inner_mut().0.get_mut().truncate(1);
        storage.read(b"1/meta", a).unwrap_err();
        Ok(())
    }
}
