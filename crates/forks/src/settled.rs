//! The headers of blocks that no work and no vote can change any more, written once to files that only grow and read
//! from there (spec: "Blocks"): neither a node's memory nor its snapshots hold one for every block there ever was.
//!
//! A [`Line`] is a chain of blocks by their number: the first of them in its two files, the rest in memory. `<name>`
//! has what is known of each block, in records of one length, and `<name>.ids` their IDs, which are read only as a node
//! opens. Eight bytes a block stay in memory, to find one by its ID.
//!
//! A snapshot says how many blocks are in the files, and they are on the disk before it is. What a crash left there
//! beyond that number is cut off as the node opens: the snapshot it opens on still has those headers itself.
//!
//! A header that cannot be read looks like one that is not there, so a line remembers that a read failed
//! ([`Line::failed`]): nothing found out with it is a verdict on a block or on who sent it.

use super::{Known, RECORD};
use hash::Digest;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// A chain's blocks in their order.
pub(super) struct Line {
    known: Mutex<File>,
    ids: File,
    /// The first four bytes of the ID of each block in the files, and its number, in that order.
    index: Vec<(u32, u32)>,
    /// The IDs of the blocks after those.
    last: Vec<Digest>,
    /// The bytes read from the files since the start.
    drawn: AtomicU64,
    /// Why the last read that failed did, since [`Line::anew`].
    failed: Mutex<Option<ErrorKind>>,
}

impl Line {
    /// Opens the files called `name` in `dir`, making them if they are not there, with the first `settled` blocks in
    /// them.
    ///
    /// # Errors
    /// `InvalidData` if they hold fewer, or if the disk fails.
    pub fn open(dir: &Path, name: &str, settled: u64) -> io::Result<Line> {
        let settled = u32::try_from(settled).map_err(|_| ErrorKind::InvalidData)?;
        let file = |name: &str, each: usize| {
            let file = File::options().read(true).write(true).create(true).truncate(false).open(dir.join(name))?;
            let len = u64::from(settled) * each as u64;
            if file.metadata()?.len() < len {
                return Err(io::Error::from(ErrorKind::InvalidData));
            }
            file.set_len(len)?;
            Ok(file)
        };
        let (known, ids) = (file(name, RECORD)?, file(&format!("{name}.ids"), 64)?);
        let mut read = BufReader::new(&ids);
        let one = |number| {
            let mut id = [0; 64];
            read.read_exact(&mut id)?;
            Ok::<_, io::Error>((key(&id), number))
        };
        let mut index = (0..settled).map(one).collect::<io::Result<Vec<_>>>()?;
        index.sort_unstable();
        let known = Mutex::new(known);
        Ok(Line { known, ids, index, last: vec![], drawn: AtomicU64::new(0), failed: Mutex::new(None) })
    }

    /// How many blocks it has.
    pub fn len(&self) -> usize {
        self.index.len() + self.last.len()
    }

    /// How many of them are in the files: none of these is ever left.
    pub fn settled(&self) -> usize {
        self.index.len()
    }

    /// The ID of its block `number`.
    pub fn get(&self, number: usize) -> Option<Digest> {
        match number.checked_sub(self.settled()) {
            Some(at) => self.last.get(at).copied(),
            None => Some(self.nth(number)?.0),
        }
    }

    /// The ID of its last block.
    pub fn last(&self) -> Option<Digest> {
        self.get(self.len().checked_sub(1)?)
    }

    pub fn push(&mut self, id: Digest) {
        self.last.push(id);
    }

    pub fn extend(&mut self, ids: impl IntoIterator<Item = Digest>) {
        self.last.extend(ids);
    }

    /// Takes off the blocks from `number` on, in their order, but for those in the files.
    pub fn split_off(&mut self, number: usize) -> Vec<Digest> {
        self.last.split_off(number.saturating_sub(self.settled()).min(self.last.len()))
    }

    /// The ID of the block `number` and what is known of it, if it is in the files and what was written there.
    pub fn nth(&self, number: usize) -> Option<(Digest, Known)> {
        let known = self.run(number, 1).pop()?;
        let id = known.header.id();
        let written = u32::try_from(number).is_ok_and(|number| self.index.binary_search(&(key(&id), number)).is_ok());
        if !written {
            self.fails(ErrorKind::InvalidData);
        }
        written.then_some((id, known))
    }

    /// What is known of the blocks from `number` on that are in the files, `most` at most: one read for them all.
    pub fn run(&self, number: usize, most: usize) -> Vec<Known> {
        let count = self.settled().saturating_sub(number).min(most);
        let records = self.read(number, count);
        let known: Option<Vec<_>> = records.chunks(RECORD).map(|mut record| Known::decode(&mut record)).collect();
        known.unwrap_or_else(|| {
            self.fails(ErrorKind::InvalidData);
            vec![]
        })
    }

    /// The `count` records from `number` on: nothing if they cannot be read.
    fn read(&self, number: usize, count: usize) -> Vec<u8> {
        if count == 0 {
            return vec![];
        }
        let (mut records, mut file) = (vec![0; count * RECORD], lock(&self.known));
        let there = file.seek(SeekFrom::Start((number * RECORD) as u64));
        if let Err(e) = there.and_then(|_| file.read_exact(&mut records)) {
            self.fails(e.kind());
            return vec![];
        }
        self.drawn.fetch_add(records.len() as u64, Relaxed);
        records
    }

    fn fails(&self, why: ErrorKind) {
        *lock(&self.failed) = Some(why);
    }

    /// Why a read of its files failed since [`Line::anew`], if one did.
    pub fn failed(&self) -> Option<ErrorKind> {
        *lock(&self.failed)
    }

    /// Forgets that a read failed.
    pub fn anew(&mut self) {
        *lock(&self.failed) = None;
    }

    /// What is known of the block `id`, if it is in the files.
    pub fn find(&self, id: &Digest) -> Option<Known> {
        let from = self.index.partition_point(|(of, _)| *of < key(id));
        let alike = self.index[from..].iter().take_while(|(of, _)| *of == key(id));
        let mut alike = alike.filter_map(|&(_, number)| self.nth(number as usize));
        alike.find(|(of, _)| of == id).map(|(_, known)| known)
    }

    /// Writes the first `count` blocks that are not in the files to them, each as `known` has it, and returns their
    /// IDs.
    ///
    /// # Errors
    /// If one is not known, or the disk fails: then nothing has changed.
    pub fn settle(&mut self, count: usize, known: impl Fn(&Digest) -> Option<Known>) -> io::Result<Vec<Digest>> {
        if count == 0 {
            return Ok(vec![]);
        }
        let from = u32::try_from(self.settled()).map_err(|_| ErrorKind::InvalidInput)?;
        let mut file = lock(&self.known);
        file.seek(SeekFrom::Start(u64::from(from) * RECORD as u64))?;
        self.ids.seek(SeekFrom::Start(u64::from(from) * 64))?;
        let (mut records, mut ids) = (BufWriter::new(&*file), BufWriter::new(&self.ids));
        for id in &self.last[..count] {
            let mut record = known(id).ok_or(ErrorKind::NotFound)?.encode();
            record.resize(RECORD, 0);
            records.write_all(&record)?;
            ids.write_all(id)?;
        }
        records.flush()?;
        ids.flush()?;
        drop((records, ids));
        file.sync_data()?;
        self.ids.sync_data()?;
        drop(file);
        let settled: Vec<Digest> = self.last.drain(..count).collect();
        self.index.extend(settled.iter().map(key).zip(from..));
        #[expect(clippy::stable_sort_primitive, reason = "two runs, of which the first is in order: they are merged")]
        self.index.sort();
        Ok(settled)
    }

    /// The bytes read from its files since the start.
    pub fn drawn(&self) -> u64 {
        self.drawn.load(Relaxed)
    }
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the block `id` is looked for by.
fn key(id: &Digest) -> u32 {
    u32::from_be_bytes([id[0], id[1], id[2], id[3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Forks, Run};
    use chain::Header;
    use std::collections::HashMap;
    use std::fs;
    use std::time::Instant;

    /// Blocks of a year: one of relays every 10 seconds and a mined one a minute.
    const YEAR: usize = 365 * (8_640 + 1_440);

    /// The made-up header `height` after the block `prev`.
    fn made(height: usize, prev: Digest) -> Known {
        let (zero, height) = ([0; 64], height as u64);
        let (version, time, difficulty) = (state::VERSION, height, 1);
        let header = Header {
            version,
            height,
            prev,
            time,
            difficulty,
            tree: zero,
            state: zero,
            last: zero,
            txs: zero,
            nonce: 0,
        };
        let run = money::relays_make(height).then(|| Box::new(Run { number: height, prev, mined: (height, zero) }));
        Known { header, total: u128::from(height), at: (0, height), run }
    }

    #[test]
    #[ignore = "takes 2.2 GB of the disk: what a year's headers cost a node, printed with --nocapture"]
    fn a_year_of_headers_takes_little_memory_and_no_room_in_a_snapshot() {
        let dir = std::env::temp_dir().join(format!("coin-forks-{}-year", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut forks = Forks::open(&dir, false, state::Machine::here().into(), |_| true).unwrap();
        let size = |forks: &mut Forks| forks.snapshot().unwrap().parts.iter().map(Vec::len).sum::<usize>();
        let (empty, headers, begun) = (size(&mut forks), dir.join("headers"), Instant::now());

        let (mut line, mut prev, mut some) = (Line::open(&headers, "year", 0).unwrap(), [0; 64], vec![]);
        for from in (0..YEAR).step_by(10_080) {
            let mut day = HashMap::new();
            for height in from..YEAR.min(from + 10_080) {
                let known = made(height, prev);
                prev = known.header.id();
                line.push(prev);
                day.insert(prev, known);
            }
            some.push((from, prev));
            line.settle(day.len(), |id| day.get(id).cloned()).unwrap();
        }
        eprintln!("written in {:?}", begun.elapsed());
        drop(line);
        let begun = Instant::now();
        let line = Line::open(&headers, "year", YEAR as u64).unwrap();
        let memory = line.index.capacity() * size_of::<(u32, u32)>();
        eprintln!("opened in {:?}, {memory} bytes of memory", begun.elapsed());
        assert!(memory < 64_000_000 && line.last.is_empty() && line.len() == YEAR);

        let begun = Instant::now();
        assert!(some.iter().all(|(from, id)| line.find(id).is_some_and(|known| known.header.height >= *from as u64)));
        eprintln!("{} found by their IDs in {:?}", some.len(), begun.elapsed());
        let begun = Instant::now();
        assert!(
            (YEAR / 2..).take(2_000).all(|at| line.nth(at).is_some_and(|(_, known)| known.header.height == at as u64))
        );
        eprintln!("2,000 read one by one in {:?}", begun.elapsed());
        let begun = Instant::now();
        assert_eq!(line.run(YEAR / 2, 2_000).len(), 2_000);
        eprintln!("2,000 read at once in {:?}", begun.elapsed());

        forks.tickets = line;
        let begun = Instant::now();
        assert_eq!(size(&mut forks), empty, "a snapshot has none of them");
        eprintln!("a snapshot made in {:?}", begun.elapsed());
        drop(forks);
        fs::remove_dir_all(&dir).unwrap();
    }
}
