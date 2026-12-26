//! RandomX, version 2 with settings no other chain uses (spec: "Consensus"; `docs/randomx.md`): its reference library
//! 2.0.1, built by the `randomx-rs` crate in `vendor`. In light mode, the 256 MB table a node checks work with, one for all
//! its threads; and in fast mode,
//! [`Fast`] over one [`Dataset`] for every thread, the 2 GB dataset a miner may hash with, several times faster for the
//! same answer.

use randomx_rs::{RandomXCache, RandomXDataset, RandomXFlag, RandomXVM};
use std::cell::RefCell;
use std::sync::mpsc::{self, Sender};
use std::sync::{Mutex, PoisonError};
use std::thread;

/// The flags the reference library picks for this machine, by name: `JIT` (programs compiled to machine code, about
/// ten times the interpreter's speed), `HARD_AES` and the Argon2 instructions where the processor has them. Said in
/// a node's log, so a slow miner shows why.
#[must_use]
pub fn flags() -> String {
    format!("{:?}", picked())
}

/// Those flags, with version 2's, which the library leaves to who asks.
fn picked() -> RandomXFlag {
    RandomXFlag::get_recommended_flags() | RandomXFlag::FLAG_V2
}

/// The work function under one key.
pub struct RandomX(RandomXVM);

impl RandomX {
    /// The work function under `key`, or `None` if the key is empty or the memory cannot be had. Takes about a
    /// second: a key lasts many blocks.
    #[must_use]
    pub fn new(key: &[u8]) -> Option<Self> {
        Self::over(RandomXCache::new(picked(), key).ok()?)
    }

    /// The same over a table there is: 2 MB of its own, and at once.
    fn over(table: RandomXCache) -> Option<Self> {
        RandomXVM::new(picked(), Some(table), None).ok().map(Self)
    }

    /// The work hash of `input`, which `chain::meets` compares with a difficulty. `None` for no input.
    #[must_use]
    pub fn hash(&self, input: &[u8]) -> Option<[u8; 32]> {
        self.0.calculate_hash(input).ok()?.try_into().ok()
    }
}

/// What threads share under the key last asked, a dataset or a table.
type Shared<T> = Mutex<Option<([u8; 32], T)>>;

/// What is shared under `key`, made by `make` if the one held is another key's, while the other threads wait; `None` if it
/// could not be. The old one is let go first, and freed when the last machine over it has gone.
fn shared<T: Clone>(held: &Shared<T>, key: &[u8; 32], make: impl FnOnce() -> Option<T>) -> Option<T> {
    let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
    if held.as_ref().is_none_or(|(of, _)| of != key) {
        drop(held.take());
        *held = Some((*key, make()?));
    }
    held.as_ref().map(|(_, one)| one.clone())
}

/// The 2 GB dataset of fast mode for the key last asked, one for every mining thread (`vendor/randomx-rs` lets a
/// dataset be shared, read-only once built). The first thread to ask for a new key builds it, about half a minute on
/// one core, while the others wait; the old one is let go then, and freed when the last machine over it has moved to
/// the new key.
#[derive(Default)]
pub struct Dataset(Shared<RandomXDataset>);

impl Dataset {
    /// The dataset of `key`, built if the one held is another key's; `None` if the memory cannot be had.
    fn of(&self, key: &[u8; 32]) -> Option<RandomXDataset> {
        let flags = picked();
        shared(&self.0, key, || RandomXDataset::new(flags, RandomXCache::new(flags, key).ok()?, 0).ok())
    }
}

/// RandomX in fast mode for one mining thread: a machine of its own, 2 MB, over the shared [`Dataset`]. The same
/// hashes as light mode, several times faster.
pub struct Fast<'a> {
    dataset: &'a Dataset,
    machine: RefCell<Option<([u8; 32], RandomXVM)>>,
}

impl<'a> Fast<'a> {
    /// A thread's machine over `dataset`, made at its first hash.
    #[must_use]
    pub fn new(dataset: &'a Dataset) -> Self {
        Fast { dataset, machine: RefCell::new(None) }
    }

    /// The work hash of `bytes` under `key`, or `None` if the memory cannot be had or there are no bytes.
    pub fn hash(&self, key: &[u8; 32], bytes: &[u8]) -> Option<[u8; 32]> {
        let mut machine = self.machine.borrow_mut();
        if machine.as_ref().is_none_or(|(of, _)| of != key) {
            drop(machine.take());
            let (flags, dataset) = (picked(), self.dataset.of(key)?);
            *machine = Some((*key, RandomXVM::new(flags | RandomXFlag::FLAG_FULL_MEM, None, Some(dataset)).ok()?));
        }
        machine.as_ref()?.1.calculate_hash(bytes).ok()?.try_into().ok()
    }
}

/// How long a machine of [`work_on`] is kept unasked; the first thread keeps its own for good.
const IDLE: std::time::Duration = std::time::Duration::from_secs(60);

/// RandomX as a function of key and header bytes. A machine cannot move between threads, so one thread owns it and is
/// asked: it keeps the machine of the key last used, 256 MB. A key lasts 2,048 blocks, so the half a second its
/// machine takes to make, where a hash takes 30 ms, is spent once for each.
///
/// # Panics
/// If the memory cannot be had.
pub fn work() -> impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync {
    work_on(1)
}

/// [`work`] on `threads` threads, at least one, which callers on as many threads are answered by at once, over one
/// table of 256 MB with 2 MB more a thread. The first is [`work`]'s; each other lets its machine go after `IDLE`
/// unasked, so a table of the key before is not kept by a thread with nothing to do.
///
/// # Panics
/// If the memory cannot be had.
pub fn work_on(threads: usize) -> impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync {
    let (ask, asked) = mpsc::channel::<([u8; 32], Vec<u8>, Sender<[u8; 32]>)>();
    let (asked, table) = (std::sync::Arc::new(Mutex::new(asked)), std::sync::Arc::new(Shared::default()));
    for first in (0..threads.max(1)).map(|at| at == 0) {
        let (asked, table) = (std::sync::Arc::clone(&asked), std::sync::Arc::clone(&table));
        thread::spawn(move || {
            let mut machine: Option<([u8; 32], RandomX)> = None;
            loop {
                let next = asked.lock().unwrap_or_else(PoisonError::into_inner).recv_timeout(IDLE);
                let (key, bytes, answer) = match next {
                    Ok(next) => next,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        machine = machine.filter(|_| first);
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                };
                if machine.as_ref().is_none_or(|(of, _)| *of != key) {
                    drop(machine.take()); // before the new one is made: a thread never holds two
                    let table = shared(&table, &key, || RandomXCache::new(picked(), &key).ok());
                    let made =
                        table.and_then(RandomX::over).expect("RandomX needs 256 MB of memory, and 2 MB a thread");
                    machine = Some((key, made));
                }
                let hash = machine.as_ref().and_then(|(_, machine)| machine.hash(&bytes));
                let _ = answer.send(hash.expect("header bytes are never empty"));
            }
        });
    }
    move |key, bytes| {
        let (answer, answered) = mpsc::channel();
        ask.send((*key, bytes.to_vec(), answer)).expect("the RandomX thread runs as long as the program");
        answered.recv().expect("the RandomX thread answers every question")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes as RandomX's own tests write them.
    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn the_hashes_the_reference_librarys_interpreter_gives() {
        // The keys and inputs of RandomX's `src/tests/tests.cpp`, hash tests a to e, under this chain's settings.
        let lorem = b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua";
        let blob = bytes(concat!(
            "0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000",
            "666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416"
        ));
        let (first, second) = (RandomX::new(b"test key 000").unwrap(), RandomX::new(b"test key 001").unwrap());
        #[rustfmt::skip]
        let vectors: [(&RandomX, &[u8], &str); 5] = [
            (&first,  b"This is a test",             "33ae166c14a00ee6b53e4ebcd3c1f03b893e76470cf04814a086fa0f4f0ba816"),
            (&first,  b"Lorem ipsum dolor sit amet", "3212da35bef1f11c963dfe8e9f7323a7d212d27d08128ce46a1a931ca62452ce"),
            (&first,  lorem,                         "5c98cd899a41f0e80bcef990d7032e159b949c7618d21cd0bf68ee0bfeb787ea"),
            (&second, lorem,                         "64d1d52d4e9cc1a85fb3adbf16376c9a748a3d65892a22d24a784797268161ea"),
            (&second, &blob,                         "1a284928a5bf6f40cf2f202f5ed1f98370128bceb2b9d4767ddcb81e44ce01d0"),
        ];
        for (work, input, hash) in vectors {
            assert_eq!(work.hash(input).unwrap()[..], bytes(hash));
        }
    }

    /// Every way of computing a hash gives the interpreter's in portable code: compiled and not, with the processor's
    /// AES and without, and in memory never both writable and executable.
    #[test]
    fn every_way_of_hashing_gives_the_interpreters_hashes() {
        let machine = |flags: RandomXFlag| {
            let cache = RandomXCache::new(flags, &[9; 32]).unwrap();
            RandomX(RandomXVM::new(flags, Some(cache), None).unwrap())
        };
        let hashes = |flags| {
            let machine = machine(flags);
            [0u8, 1, 2, 3, 4, 5, 6, 7].map(|n| machine.hash(&[n; 80]).unwrap())
        };
        let (portable, hard) = (RandomXFlag::FLAG_V2, picked() & RandomXFlag::FLAG_HARD_AES);
        let (compiled, secure) = (portable | RandomXFlag::FLAG_JIT, RandomXFlag::FLAG_SECURE);
        let want = hashes(portable);
        for flags in [portable | hard, compiled, compiled | hard, compiled | hard | secure, picked()] {
            assert_eq!(hashes(flags), want, "{flags:?}");
        }
    }

    /// Microsoft's assembler reads a copy of the settings. One that differed would mask addresses for a scratchpad of
    /// another size, outside the memory there is.
    #[test]
    fn the_assemblers_copy_of_the_settings_is_the_settings() {
        let settings = include_str!("../../../vendor/randomx-rs/RandomX/src/configuration.h");
        let copy = include_str!("../../../vendor/randomx-rs/RandomX/src/asm/configuration.asm");
        let mut settings: Vec<_> = settings
            .lines()
            .filter_map(|line| line.strip_prefix("#define RANDOMX_"))
            .map(|line| line.split_whitespace().take(2).map(str::to_owned).collect::<Vec<_>>())
            .collect();
        let mut copy: Vec<_> = copy
            .lines()
            .filter_map(|line| line.strip_prefix("RANDOMX_")?.split_once(' '))
            .map(|(name, value)| {
                let value = value.trim_start_matches("EQU ").trim_start_matches("TEXTEQU ");
                vec![name.to_owned(), value.trim_matches(['<', '>']).trim_end_matches('t').to_owned()]
            })
            .collect();
        settings.sort();
        copy.sort();
        assert!(settings.len() > 40);
        assert_eq!(settings, copy);
    }

    #[test]
    #[ignore = "2 GB of memory and half a minute: cargo test -p randomx -- --ignored"]
    fn fast_mode_gives_light_modes_hashes() {
        let (key, input) = ([7; 32], b"This is a test");
        let dataset = Dataset::default();
        let fast = Fast::new(&dataset);
        assert_eq!(fast.hash(&key, input), RandomX::new(&key).unwrap().hash(input));
        assert_eq!(fast.hash(&[8; 32], input), RandomX::new(&[8; 32]).unwrap().hash(input), "a new key");
        // Threads over the one dataset hash as one thread does.
        let light = RandomX::new(&[8; 32]).unwrap();
        let want: Vec<Vec<_>> = (0u8..4).map(|t| (0u8..8).map(|n| light.hash(&[t, n])).collect()).collect();
        thread::scope(|scope| {
            for (t, want) in (0u8..).zip(&want) {
                let dataset = &dataset;
                scope.spawn(move || {
                    let fast = Fast::new(dataset);
                    for (n, want) in (0u8..).zip(want) {
                        assert_eq!(fast.hash(&[8; 32], &[t, n]), *want, "thread {t}, input {n}");
                    }
                });
            }
        });
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn on_x86_64_programs_are_compiled_and_aes_is_the_processors() {
        let flags = flags();
        eprintln!("RANDOMX {flags}");
        assert!(flags.contains("JIT") && flags.contains("HARD_AES"), "{flags}");
    }

    #[test]
    #[ignore = "2 GB and 2 MB a thread: THREADS=4 cargo test --release -p randomx -- --ignored hashes_a_second"]
    #[expect(clippy::cast_precision_loss, reason = "hashes counted far below 2^52")]
    fn hashes_a_second_in_fast_mode() {
        let threads: usize = std::env::var("THREADS").map_or(1, |n| n.parse().unwrap());
        let dataset = Dataset::default();
        let total: usize = thread::scope(|scope| {
            let each: Vec<_> = (0..threads)
                .map(|t| {
                    let dataset = &dataset;
                    scope.spawn(move || {
                        let fast = Fast::new(dataset);
                        fast.hash(&[7; 32], b"warm").unwrap();
                        let start = std::time::Instant::now();
                        let mut n = 0usize;
                        while start.elapsed().as_secs() < 20 {
                            fast.hash(&[7; 32], &[t.to_le_bytes(), n.to_le_bytes()].concat()).unwrap();
                            n += 1;
                        }
                        n
                    })
                })
                .collect();
            each.into_iter().map(|h| h.join().unwrap()).sum()
        });
        eprintln!(
            "FAST {threads} threads: {:.0} H/s, {:.0} a thread",
            total as f64 / 20.0,
            total as f64 / 20.0 / threads as f64
        );
    }

    #[test]
    fn two_keys_in_turn_each_give_their_own_hash() {
        let (work, keys) = (work(), [[1u8; 32], [2; 32], [3; 32]]);
        let own = keys.map(|key| RandomX::new(&key).unwrap().hash(b"header").unwrap());
        for at in [0, 1, 0, 1, 2, 1, 0] {
            assert_eq!(work(&keys[at], b"header"), own[at]);
        }
    }

    /// Threads over one table hash as a machine with its own does, through changes of the key.
    #[test]
    fn threads_over_one_table_give_the_hashes_of_one() {
        let (work, keys) = (work_on(4), [[1u8; 32], [2; 32]]);
        let own = keys.map(|key| RandomX::new(&key).unwrap());
        thread::scope(|scope| {
            for t in 0u8..4 {
                let (work, keys) = (&work, &keys);
                let want: Vec<_> = (0u8..12).map(|n| own[usize::from(n / 4 % 2)].hash(&[t, n]).unwrap()).collect();
                scope.spawn(move || {
                    for (n, want) in (0u8..).zip(want) {
                        assert_eq!(work(&keys[usize::from(n / 4 % 2)], &[t, n]), want, "thread {t}, input {n}");
                    }
                });
            }
        });
    }

    /// A machine whose memory cannot be had is an error, not a crash at its first hash. Large pages, which a program
    /// needs a right for, stand in for memory that is out: where it has the right, the machine must hash.
    #[test]
    fn a_machine_without_its_memory_is_an_error() {
        let flags = picked();
        let table = RandomXCache::new(flags, &[1; 32]).unwrap();
        match RandomXVM::new(flags | RandomXFlag::FLAG_LARGE_PAGES, Some(table), None) {
            Ok(machine) => assert!(RandomX(machine).hash(b"header").is_some()),
            Err(why) => assert!(matches!(why, randomx_rs::RandomXError::CreationError(_)), "{why}"),
        }
    }

    #[test]
    #[ignore = "THREADS=4 cargo test --release -p randomx -- --ignored hashes_a_second_in_light_mode"]
    fn hashes_a_second_in_light_mode() {
        let threads: u32 = std::env::var("THREADS").map_or(1, |n| n.parse().unwrap());
        let (work, each) = (work_on(threads.try_into().unwrap()), 1_920 / threads);
        let run = |each: u32| {
            let start = std::time::Instant::now();
            thread::scope(|scope| {
                for t in 0..threads {
                    let work = &work;
                    scope.spawn(move || {
                        for n in 0..each {
                            work(&[7; 32], &[t.to_le_bytes(), n.to_le_bytes()].concat());
                        }
                    });
                }
            });
            start.elapsed()
        };
        run(2); // every thread's machine is made before the clock starts
        let took = run(each);
        eprintln!("LIGHT {threads} threads: 1,920 hashes in {took:.1?}, {:.1?} each", took / 1_920);
    }

    #[test]
    fn nothing_is_not_hashed() {
        assert!(RandomX::new(b"").is_none());
        assert!(RandomX::new(b"key").unwrap().hash(b"").is_none());
    }
}
