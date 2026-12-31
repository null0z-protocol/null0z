//! Records in numbered files that only grow: where a node keeps its blocks (spec: "Blocks").
//!
//! A record is its length as a `u32`, then its bytes, and is named by its file and where it starts there. Records
//! go to the newest file; older files are deleted whole once nothing in them is needed. A record is whole or
//! absent: one cut short by a crash is dropped when the files are next opened, and a record is synced to the disk
//! before `append` returns.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Where a record is: its file's number and its first byte there.
pub type At = (u32, u64);

/// A directory of record files.
pub struct Store {
    dir: PathBuf,
    /// The newest file, the one records are added to.
    number: u32,
    file: File,
    end: u64,
}

impl Store {
    /// Opens the files in `dir`, making the first if there is none, and lists the records in files numbered `from`
    /// or more, in the order they were written.
    ///
    /// # Errors
    /// If a file cannot be opened, read or cut back to its last whole record.
    pub fn open(dir: &Path, from: u32) -> io::Result<(Store, Vec<At>)> {
        let numbers = fs::read_dir(dir)?.map(|entry| Ok(number(&entry?.path()))).collect::<io::Result<Vec<_>>>()?;
        let mut numbers: Vec<u32> = numbers.into_iter().flatten().collect();
        numbers.sort_unstable();
        let newest = numbers.last().copied().unwrap_or(0).max(from);
        let (mut records, mut end) = (vec![], 0);
        for number in numbers.into_iter().filter(|n| *n >= from) {
            let mut file = File::open(path(dir, number))?;
            let size = file.metadata()?.len();
            end = 0;
            loop {
                match len(&mut file, end, size) {
                    Ok(len) => (records.push((number, end)), end += 4 + len),
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e), // a disk that cannot be read is no reason to cut the file
                };
            }
        }
        let file = File::options().write(true).create(true).truncate(false).open(path(dir, newest))?;
        file.set_len(end)?;
        named(dir)?;
        Ok((Store { dir: dir.to_path_buf(), number: newest, file, end }, records))
    }

    /// Adds a record and returns where it is.
    ///
    /// # Errors
    /// If the record is 4 GiB or more, or the disk refuses it; the files then hold what they held before.
    pub fn append(&mut self, record: &[u8]) -> io::Result<At> {
        let len = u32::try_from(record.len()).map_err(|_| ErrorKind::InvalidInput)?;
        self.file.seek(SeekFrom::Start(self.end))?;
        self.file.write_all(&len.to_le_bytes())?;
        self.file.write_all(record)?;
        self.file.sync_data()?;
        let at = (self.number, self.end);
        self.end += 4 + u64::from(len);
        Ok(at)
    }

    /// The record at `at`.
    ///
    /// # Errors
    /// If no whole record starts there, or the disk fails.
    pub fn read(&self, (number, at): At) -> io::Result<Vec<u8>> {
        let mut file = File::open(path(&self.dir, number))?;
        let size = file.metadata()?.len();
        let mut record = vec![0; usize::try_from(len(&mut file, at, size)?).map_err(|_| ErrorKind::InvalidInput)?];
        file.read_exact(&mut record)?;
        Ok(record)
    }

    /// The number of the newest file.
    #[must_use]
    pub const fn newest(&self) -> u32 {
        self.number
    }

    /// Starts a new file for the records that follow, and returns its number.
    ///
    /// # Errors
    /// If the file cannot be made.
    pub fn turn(&mut self) -> io::Result<u32> {
        let number = self.number.checked_add(1).ok_or(ErrorKind::InvalidInput)?;
        self.file = File::options().write(true).create(true).truncate(true).open(path(&self.dir, number))?;
        named(&self.dir)?;
        (self.number, self.end) = (number, 0);
        Ok(number)
    }

    /// The numbers of the files that take no more records.
    ///
    /// # Errors
    /// If the directory cannot be read.
    pub fn older(&self) -> io::Result<Vec<u32>> {
        let numbers =
            fs::read_dir(&self.dir)?.map(|entry| Ok(number(&entry?.path()))).collect::<io::Result<Vec<_>>>()?;
        Ok(numbers.into_iter().flatten().filter(|n| *n != self.number).collect())
    }

    /// Deletes every file but the newest and those numbered in `keep`.
    ///
    /// # Errors
    /// If the directory cannot be read or a file cannot be deleted.
    pub fn keep(&self, keep: &HashSet<u32>) -> io::Result<()> {
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if number(&path).is_some_and(|n| n != self.number && !keep.contains(&n)) {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }
}

/// Has the names of the files in `dir` on the disk: on Unix a new file's is there only once its folder is.
#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps, unused_variables))]
fn named(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn path(dir: &Path, number: u32) -> PathBuf {
    dir.join(format!("{number:010}.blocks"))
}

/// The number of a record file, or `None` for any other file.
fn number(path: &Path) -> Option<u32> {
    path.extension().filter(|ext| *ext == "blocks")?;
    path.file_stem()?.to_str()?.parse().ok()
}

/// The length of the record at `at` in a file of `size` bytes, leaving the file at the record's first byte; the end
/// of the file as an error if the record runs past it.
fn len(file: &mut File, at: u64, size: u64) -> io::Result<u64> {
    let mut len = [0; 4];
    file.seek(SeekFrom::Start(at))?;
    file.read_exact(&mut len)?;
    let len = u64::from(u32::from_le_bytes(len));
    if at + 4 + len <= size { Ok(len) } else { Err(ErrorKind::UnexpectedEof.into()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("coin-store-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        dir
    }

    /// Red if a new file's folder is not synced: one that is not there cannot be.
    #[cfg(unix)]
    #[test]
    fn a_folder_is_synced_and_one_that_cannot_be_is_an_error() {
        let dir = dir("named");
        assert!(named(&dir).is_ok() && named(&dir.join("none")).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn records_come_back_and_a_torn_one_is_dropped() {
        let dir = dir("torn");
        let (mut store, records) = Store::open(&dir, 0).unwrap();
        assert_eq!(records, []);
        let (first, second) = (store.append(b"first").unwrap(), store.append(&[]).unwrap());
        assert_eq!((store.read(first).unwrap(), store.read(second).unwrap()), (b"first".to_vec(), vec![]));
        assert!(store.read((0, second.1 + 4)).is_err() && store.read((0, 1)).is_err() && store.read((1, 0)).is_err());
        drop(store);

        let whole = fs::read(path(&dir, 0)).unwrap();
        fs::write(path(&dir, 0), [&whole[..], &9u32.to_le_bytes(), b"torn"].concat()).unwrap();
        let (mut store, records) = Store::open(&dir, 0).unwrap();
        assert_eq!(records, [first, second]);
        assert_eq!(store.append(b"third").unwrap(), (0, whole.len() as u64), "written over the torn one");
        assert_eq!(store.read(first).unwrap(), b"first");
        drop(store);
        assert_eq!(Store::open(&dir, 0).unwrap().1.len(), 3);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn old_files_are_deleted_whole() {
        let dir = dir("files");
        let (mut store, _) = Store::open(&dir, 0).unwrap();
        let old = store.append(b"old").unwrap();
        assert_eq!(store.turn().unwrap(), 1);
        let kept = store.append(b"kept").unwrap();
        assert_eq!(store.turn().unwrap(), 2);
        let new = store.append(b"new").unwrap();
        fs::write(dir.join("snapshot"), b"not a record file").unwrap();
        store.keep(&HashSet::from([1])).unwrap();
        assert!(store.read(old).is_err());
        assert_eq!((store.read(kept).unwrap(), store.read(new).unwrap()), (b"kept".to_vec(), b"new".to_vec()));
        drop(store);

        let (mut store, records) = Store::open(&dir, 2).unwrap();
        assert_eq!(records, [new]);
        assert_eq!(store.append(b"newer").unwrap().0, 2);
        assert!(dir.join("snapshot").exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
