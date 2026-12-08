//! RandomX, Monero's proof of work unchanged (spec: "Consensus"): its reference library, as the `randomx-rs` crate
//! carries and builds it. In light mode, the 256 MB a node checks work with, not the 2 GB a miner hashes with.

use randomx_rs::{RandomXCache, RandomXFlag, RandomXVM};
use std::sync::mpsc::{self, Sender};
use std::thread;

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

/// RandomX as a function of key and header bytes. A machine cannot move between threads, so one thread owns
/// them and is asked: it keeps the machine of the key last used, so the program holds 256 MB and no more. Making
/// one takes about a second, which is paid when the key changes, every `chain::EPOCH` blocks, and each time blocks
/// under the old key and the new are checked in turn, which only chains that part at that change ask for.
///
/// # Panics
/// If the memory cannot be had.
pub fn work() -> impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync {
    let (ask, asked) = mpsc::channel::<([u8; 32], Vec<u8>, Sender<[u8; 32]>)>();
    thread::spawn(move || {
        let mut machine: Option<([u8; 32], RandomX)> = None;
        for (key, bytes, answer) in asked {
            if machine.as_ref().is_none_or(|(of, _)| *of != key) {
                // The old one is let go first: the two are never held at once.
                drop(machine.take());
                machine = Some((key, RandomX::new(&key).expect("RandomX needs 256 MB of memory")));
            }
            let hash = machine.as_ref().and_then(|(_, machine)| machine.hash(&bytes));
            let hash = hash.expect("header bytes are never empty");
            let _ = answer.send(hash);
        }
    });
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
    fn nothing_is_not_hashed() {
        assert!(RandomX::new(b"").is_none());
        assert!(RandomX::new(b"key").unwrap().hash(b"").is_none());
    }
}
