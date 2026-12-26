//! The 24 words and their seal (spec: "Keys and addresses"): the seed as BIP39 words, and the words sealed under a
//! passphrase by Argon2id and AES-256-GCM.

use crate::text::{coded_for, decoded, decoded_for, unhex};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use argon2::{Algorithm, Argon2, Params, Version};
use bip39::Mnemonic;
use keys::Seed;
use zeroize::Zeroizing;

/// The 24 words that back up `seed`, separated by spaces.
///
/// # Panics
/// Never: 32 bytes is a valid BIP39 entropy length.
#[must_use]
pub fn words(seed: &Seed) -> Zeroizing<String> {
    let mnemonic = Mnemonic::from_entropy(seed).expect("32 bytes is 24 words");
    Zeroizing::new(mnemonic.words().collect::<Vec<_>>().join(" "))
}

/// The seed from its 24 words, or `None` if a word is unknown, there are not 24, or the checksum fails (a word
/// written down wrong).
#[must_use]
pub fn seed(words: &str) -> Option<Zeroizing<Seed>> {
    let joined = Zeroizing::new(words.split_whitespace().collect::<Vec<_>>().join(" "));
    let mnemonic = Mnemonic::parse_normalized(&joined).ok()?;
    let (entropy, len) = mnemonic.to_entropy_array();
    let entropy = Zeroizing::new(entropy);
    (len == 32).then(|| Zeroizing::new(std::array::from_fn(|i| entropy[i])))
}

/// Argon2id's memory in KiB, passes and lanes for new seals: RFC 9106's second recommended choice, 64 MiB and three
/// passes. A seal carries its own, so a later change leaves files sealed before still open.
const STRETCH: (u32, u32, u8) = (64 * 1024, 3, 1);

/// The version of a seal of the words, first in it.
const SEALED: u8 = 1;

/// The bytes of a seal: the version, Argon2id's memory, passes and lanes, the salt, the nonce, the seed and AES-GCM's
/// tag. The first four are bound by the tag too.
const LOCKED: usize = 1 + 4 + 4 + 1 + 16 + 12 + 32 + 16;

/// The bytes of a seal from before its version: no parameters, and the network in its checksum.
const LOCKED_BEFORE: usize = 16 + 12 + 32 + 16;

/// Why a seal of the words did not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unlocked {
    /// The text is no seal of the words.
    NotSealed,
    /// A seal of the words from before their version, made for another network.
    OtherNetwork,
    /// A version or Argon2id parameters this wallet does not take.
    Unknown,
    /// The passphrase is not the one it was sealed under, or the seal was changed.
    Passphrase,
}

impl std::fmt::Display for Unlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Unlocked::NotSealed => "these are not sealed words",
            Unlocked::OtherNetwork => "these words were sealed for another network",
            Unlocked::Unknown => "these words were sealed by a newer wallet",
            Unlocked::Passphrase => "not this wallet's passphrase",
        })
    }
}

/// `seed` sealed under `passphrase`, as text for a file: what lies on a disk in place of the 24 words (spec:
/// "Wallets"). `randomness` must be fresh: it is the salt and the nonce. `None` for a passphrase not all ASCII, whose
/// letters could be typed as other bytes on another keyboard or system and lock the owner out. Spaces before and after
/// it are not part of it, here or in [`unlock`], so every program that seals or opens the words reads it alike.
///
/// # Panics
/// Never: the parameters are fixed and a seed is far below the GCM limit.
#[must_use]
pub fn lock(seed: &Seed, passphrase: &str, randomness: [u8; 28]) -> Option<String> {
    let passphrase = passphrase.trim();
    if !passphrase.is_ascii() {
        return None;
    }
    let (salt, nonce) = randomness.split_first_chunk::<16>().expect("28 bytes");
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce).expect("12 bytes");
    let (memory, passes, lanes) = STRETCH;
    let head = [&[SEALED][..], &memory.to_le_bytes(), &passes.to_le_bytes(), &[lanes]].concat();
    let cipher = stretched(passphrase, salt, STRETCH).expect("RFC 9106's parameters");
    let sealed = cipher.encrypt(&nonce, Payload { msg: &seed[..], aad: &head }).expect("far below the GCM limit");
    Some(coded_for('w', b"", &[&head[..], &randomness, &sealed].concat()))
}

/// The seed [`lock`] sealed in `text` under `passphrase`, or why not.
///
/// # Errors
/// [`Unlocked`]: which of the text, its network, its version and the passphrase failed.
pub fn unlock(text: &str, passphrase: &str) -> Result<Zeroizing<Seed>, Unlocked> {
    let passphrase = passphrase.trim();
    let Some(bytes) = decoded_for('w', b"", LOCKED, text) else { return unlock_before(text, passphrase) };
    let (head, rest) = bytes.split_first_chunk::<10>().ok_or(Unlocked::NotSealed)?;
    let number = |at: usize| u32::from_le_bytes(std::array::from_fn(|i| head[at + i]));
    let stretch = (number(1), number(5), head[9]);
    // A seal's own parameters, within what a wallet asks of a computer: up to 1 GiB, 16 passes and 8 lanes.
    if head[0] != SEALED || stretch.0 > 1 << 20 || !(1..=16).contains(&stretch.1) || stretch.2 > 8 {
        return Err(Unlocked::Unknown);
    }
    let (salt, rest) = rest.split_first_chunk::<16>().ok_or(Unlocked::NotSealed)?;
    opened(&stretched(passphrase, salt, stretch).ok_or(Unlocked::Unknown)?, rest, head)
}

/// A seal from before their version, in Argon2id's first parameters, its checksum of this network's.
fn unlock_before(text: &str, passphrase: &str) -> Result<Zeroizing<Seed>, Unlocked> {
    let Some(bytes) = decoded('w', LOCKED_BEFORE, text) else {
        let anywhere = text.strip_prefix('w').and_then(|hex| unhex(hex, LOCKED_BEFORE + 4));
        return Err(if anywhere.is_some() { Unlocked::OtherNetwork } else { Unlocked::NotSealed });
    };
    let (salt, rest) = bytes.split_first_chunk::<16>().ok_or(Unlocked::NotSealed)?;
    opened(&stretched(passphrase, salt, (64 * 1024, 3, 1)).ok_or(Unlocked::Unknown)?, rest, &[])
}

/// The seed `cipher` opens from the nonce and the seal in `rest`, bound to `head`.
fn opened(cipher: &Aes256Gcm, rest: &[u8], head: &[u8]) -> Result<Zeroizing<Seed>, Unlocked> {
    let (nonce, sealed) = rest.split_first_chunk::<12>().ok_or(Unlocked::NotSealed)?;
    let payload = Payload { msg: sealed, aad: head };
    let seed =
        Zeroizing::new(cipher.decrypt(&Nonce::<Aes256Gcm>::from(*nonce), payload).map_err(|_| Unlocked::Passphrase)?);
    Ok(Zeroizing::new(*seed.first_chunk().ok_or(Unlocked::Passphrase)?))
}

/// The cipher a passphrase gives with `salt` and Argon2id's memory, passes and lanes: AES-256-GCM under Argon2id's
/// key, so that each guess at the passphrase costs its memory and time. `None` for parameters Argon2id refuses.
pub(crate) fn stretched(
    passphrase: &str,
    salt: &[u8; 16],
    (memory, passes, lanes): (u32, u32, u8),
) -> Option<Aes256Gcm> {
    let params = Params::new(memory, passes, u32::from(lanes), Some(32)).ok()?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .ok()?;
    Aes256Gcm::new_from_slice(&key[..]).ok()
}
