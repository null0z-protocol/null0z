//! RandomX, Monero's proof of work unchanged (spec: "Consensus"): its reference library, as the `randomx-rs` crate
//! carries and builds it. In light mode, the 256 MB a node checks work with; and in fast mode, [`Fast`] over one [`Dataset`] for every thread, the 2 GB
//! dataset a miner may hash with, several times faster for the same answer.

use randomx_rs::{RandomXCache, RandomXDataset, RandomXFlag, RandomXVM};
use std::cell::RefCell;
use std::sync::mpsc::{self, Sender};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::Instant;

/// The flags the reference library picks for this machine, by name: `JIT` (programs compiled to machine code, about
/// ten times the interpreter's speed), `HARD_AES` and the Argon2 instructions where the processor has them. Said in
/// a node's log, so a slow miner shows why.
#[must_use]
pub fn flags() -> String {
    format!("{:?}", RandomXFlag::get_recommended_flags())
}

/// The work function under one key.
pub struct RandomX(RandomXVM);

impl RandomX {
    /// The work function under `key`, or `None` if the key is empty or the memory cannot be had. Takes about a
    /// second: a key lasts many blocks.
    #[must_use]
    pub fn new(key: &[u8]) -> Option<Self> {
        let flags = RandomXFlag::get_recommended_flags();
        let cache = RandomXCache::new(flags, key).ok()?;
        RandomXVM::new(flags, Some(cache), None).ok().map(Self)
    }

    /// The work hash of `input`, which `chain::meets` compares with a difficulty. `None` for no input.
    #[must_use]
    pub fn hash(&self, input: &[u8]) -> Option<[u8; 32]> {
        self.0.calculate_hash(input).ok()?.try_into().ok()
    }
}

/// The 2 GB dataset of fast mode for the key last asked, one for every mining thread (owner's decision
/// 2026-12-13: `vendor/randomx-rs` lets a dataset be shared, read-only once built). The first thread to ask for a new
/// key builds it, about half a minute on one core, while the others wait; the old one is let go then, and freed when
/// the last machine over it has moved to the new key.
#[derive(Default)]
pub struct Dataset(Mutex<Option<([u8; 32], RandomXDataset)>>);

impl Dataset {
    /// The dataset of `key`, built if the one held is another key's; `None` if the memory cannot be had.
    fn of(&self, key: &[u8; 32]) -> Option<RandomXDataset> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if held.as_ref().is_none_or(|(of, _)| of != key) {
            drop(held.take());
            let flags = RandomXFlag::get_recommended_flags();
            *held = Some((*key, RandomXDataset::new(flags, RandomXCache::new(flags, key).ok()?, 0).ok()?));
        }
        held.as_ref().map(|(_, dataset)| dataset.clone())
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
            let (flags, dataset) = (RandomXFlag::get_recommended_flags(), self.dataset.of(key)?);
            *machine = Some((*key, RandomXVM::new(flags | RandomXFlag::FLAG_FULL_MEM, None, Some(dataset)).ok()?));
        }
        machine.as_ref()?.1.calculate_hash(bytes).ok()?.try_into().ok()
    }
}

/// How long a machine of [`work_on`] is kept unasked; the first thread keeps the one it used last for good.
const IDLE: std::time::Duration = std::time::Duration::from_secs(60);

/// Machines the first thread of [`work_on`] keeps at once.
const KEPT: usize = 2;

/// RandomX as a function of key and header bytes. A machine cannot move between threads, so one thread owns
/// them and is asked: it keeps the machines of the two keys last used, 256 MB each, and lets one go that was not
/// asked for `IDLE`, but the one used last. Two, because a chain that is merge mined in part is read under two keys
/// in turn, its own and Monero's: on the public test network the key changed at 917 of 2,000 blocks, and making a
/// machine takes half a second where a hash takes 30 ms. So a program holds 512 MB while it reads and 256 MB once
/// blocks come a minute apart.
///
/// # Panics
/// If the memory cannot be had.
pub fn work() -> impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync {
    work_on(1)
}

/// [`work`] on `threads` threads, at least one, which callers on as many threads are answered by at once. The
/// first is [`work`]'s; each other keeps one machine and lets it go after `IDLE` unasked, so the memory a batch of
/// headers took, 256 MB a thread and 256 MB more, is given back once it is checked.
///
/// # Panics
/// If the memory cannot be had.
pub fn work_on(threads: usize) -> impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync {
    let (ask, asked) = mpsc::channel::<([u8; 32], Vec<u8>, Sender<[u8; 32]>)>();
    let asked = std::sync::Arc::new(Mutex::new(asked));
    for first in (0..threads.max(1)).map(|at| at == 0) {
        let asked = std::sync::Arc::clone(&asked);
        thread::spawn(move || {
            // The machines kept, the one used last first, each with when it was last asked.
            let mut machines: Vec<([u8; 32], RandomX, Instant)> = Vec::new();
            loop {
                let next = asked.lock().unwrap_or_else(PoisonError::into_inner).recv_timeout(IDLE);
                let mut place = 0;
                machines.retain(|(.., last)| {
                    place += 1;
                    (first && place == 1) || last.elapsed() < IDLE
                });
                let (key, bytes, answer) = match next {
                    Ok(next) => next,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                };
                if let Some(at) = machines.iter().position(|(of, ..)| *of == key) {
                    machines.swap(0, at);
                } else {
                    // The oldest is let go first: a thread never holds one more than it keeps.
                    machines.truncate(if first { KEPT - 1 } else { 0 });
                    let machine = RandomX::new(&key).expect("RandomX needs 256 MB of memory");
                    machines.insert(0, (key, machine, Instant::now()));
                }
                machines[0].2 = Instant::now();
                let _ = answer.send(machines[0].1.hash(&bytes).expect("header bytes are never empty"));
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
    fn the_reference_librarys_own_vectors() {
        // RandomX `src/tests/tests.cpp`, hash tests a to e. The last input is a Monero block's hashing blob.
        let lorem = b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua";
        let blob = bytes(concat!(
            "0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000",
            "666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416"
        ));
        let (first, second) = (RandomX::new(b"test key 000").unwrap(), RandomX::new(b"test key 001").unwrap());
        #[rustfmt::skip]
        let vectors: [(&RandomX, &[u8], &str); 5] = [
            (&first,  b"This is a test",             "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f"),
            (&first,  b"Lorem ipsum dolor sit amet", "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969"),
            (&first,  lorem,                         "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8"),
            (&second, lorem,                         "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc"),
            (&second, &blob,                         "c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1"),
        ];
        for (work, input, hash) in vectors {
            assert_eq!(work.hash(input).unwrap()[..], bytes(hash));
        }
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

    #[test]
    #[ignore = "prints times: cargo test -p randomx -- --ignored --nocapture a_key_in_turn"]
    fn a_key_in_turn_costs_this() {
        let start = std::time::Instant::now();
        let machine = RandomX::new(&[4; 32]).unwrap();
        let made = start.elapsed();
        let start = std::time::Instant::now();
        (0..100u8).for_each(|n| assert!(machine.hash(&[n; 80]).is_some()));
        let hash = start.elapsed() / 100;
        let work = work();
        let mut last = [work(&[5; 32], b"warm"), work(&[6; 32], b"warm")];
        let start = std::time::Instant::now();
        (0..100u8).for_each(|n| last[usize::from(n % 2)] = work(&[5 + n % 2; 32], &[n; 80]));
        eprintln!("LIGHT a machine {made:?}, a hash {hash:?}, a hash with the key in turn {:?}", start.elapsed() / 100);
        assert_ne!(last[0], last[1]);
    }

    #[test]
    fn nothing_is_not_hashed() {
        assert!(RandomX::new(b"").is_none());
        assert!(RandomX::new(b"key").unwrap().hash(b"").is_none());
    }
}
