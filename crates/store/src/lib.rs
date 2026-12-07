//! Records in one file that only grows: where a node keeps its blocks (spec: "Blocks").
//!
//! A record is its length as a `u32`, then its bytes, and is named by where it starts. A record is whole or absent:
//! one cut short by a crash is dropped when the file is next opened, and a record is synced to the disk before
//! `append` returns.

use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// An open file of records.
pub struct Store {
    file: File,
    end: u64,
}

impl Store {
    /// Opens the file at `path`, making it if it is not there, and lists where each record starts, in the order
    /// they were written.
    ///
    /// # Errors
    /// If the file cannot be opened, read or cut back to its last whole record.
    pub fn open(path: &Path) -> io::Result<(Store, Vec<u64>)> {
        let file = File::options().read(true).write(true).create(true).truncate(false).open(path)?;
        let mut store = Store { end: file.metadata()?.len(), file };
        let (mut at, mut records) = (0, vec![]);
        loop {
            match store.len(at) {
                Ok(len) => (records.push(at), at += 4 + len),
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e), // a disk that cannot be read is no reason to cut the file
            };
        }
        store.file.set_len(at)?;
        store.end = at;
        Ok((store, records))
    }

    /// Adds a record and returns where it starts.
    ///
    /// # Errors
    /// If the record is 4 GiB or more, or the disk refuses it; the file then holds what it held before.
    pub fn append(&mut self, record: &[u8]) -> io::Result<u64> {
        let len = u32::try_from(record.len()).map_err(|_| ErrorKind::InvalidInput)?;
        self.file.seek(SeekFrom::Start(self.end))?;
        self.file.write_all(&len.to_le_bytes())?;
        self.file.write_all(record)?;
        self.file.sync_data()?;
        let at = self.end;
        self.end += 4 + u64::from(len);
        Ok(at)
    }

    /// The record that starts at `at`.
    ///
    /// # Errors
    /// If no whole record starts there, or the disk fails.
    pub fn read(&mut self, at: u64) -> io::Result<Vec<u8>> {
        let len = usize::try_from(self.len(at)?).map_err(|_| ErrorKind::InvalidInput)?;
        let mut record = vec![0; len];
        self.file.read_exact(&mut record)?;
        Ok(record)
    }

    /// The length of the record at `at`, leaving the file at its first byte; an error if it runs past the end.
    fn len(&mut self, at: u64) -> io::Result<u64> {
        let mut len = [0; 4];
        self.file.seek(SeekFrom::Start(at))?;
        self.file.read_exact(&mut len)?;
        let len = u64::from(u32::from_le_bytes(len));
        if at + 4 + len <= self.end { Ok(len) } else { Err(ErrorKind::UnexpectedEof.into()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_come_back_and_a_torn_one_is_dropped() {
        let path = std::env::temp_dir().join(format!("coin-store-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (mut store, records) = Store::open(&path).unwrap();
        assert_eq!(records, [0u64; 0]);
        let (first, second) = (store.append(b"first").unwrap(), store.append(&[]).unwrap());
        assert_eq!((store.read(first).unwrap(), store.read(second).unwrap()), (b"first".to_vec(), vec![]));
        assert!(store.read(second + 4).is_err() && store.read(1).is_err());
        drop(store);

        let whole = std::fs::read(&path).unwrap();
        std::fs::write(&path, [&whole[..], &9u32.to_le_bytes(), b"torn"].concat()).unwrap();
        let (mut store, records) = Store::open(&path).unwrap();
        assert_eq!(records, [first, second]);
        assert_eq!(store.append(b"third").unwrap(), u64::try_from(whole.len()).unwrap(), "written over the torn one");
        assert_eq!(store.read(first).unwrap(), b"first");
        drop(store);
        assert_eq!(Store::open(&path).unwrap().1.len(), 3);
        std::fs::remove_file(&path).unwrap();
    }
}
