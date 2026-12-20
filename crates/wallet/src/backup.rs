//! The 24 words and their seal (spec: "Keys and addresses"): the seed as BIP39 words, and the words sealed under a
//! passphrase by Argon2id and AES-256-GCM.

use crate::text::{coded, decoded};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce};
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

/// Argon2id's memory in KiB and its passes: RFC 9106's second recommended choice, 64 MiB and three passes.
const STRETCH: (u32, u32) = (64 * 1024, 3);

/// The bytes of a seed sealed under a passphrase: the salt, the nonce, the seed and AES-GCM's tag.
const LOCKED: usize = 16 + 12 + 32 + 16;

/// The cipher a passphrase gives with `salt`: AES-256-GCM under Argon2id's key, so that each guess at the
/// passphrase costs its memory and time.
fn stretched(passphrase: &str, salt: &[u8; 16]) -> Aes256Gcm {
    let params = Params::new(STRETCH.0, STRETCH.1, 1, Some(32)).expect("RFC 9106's parameters");
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .expect("a salt of 16 bytes and a key of 32");
    Aes256Gcm::new_from_slice(&key[..]).expect("32 bytes is an AES-256 key")
}

/// `seed` sealed under `passphrase`, as text for a file: what lies on a disk in place of the 24 words (spec:
/// "Wallets"). `randomness` must be fresh: it is the salt and the nonce.
///
/// # Panics
/// Never: the parameters are fixed and a seed is far below the GCM limit.
#[must_use]
pub fn lock(seed: &Seed, passphrase: &str, randomness: [u8; 28]) -> String {
    let (salt, nonce) = randomness.split_first_chunk::<16>().expect("28 bytes");
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce).expect("12 bytes");
    let sealed = stretched(passphrase, salt).encrypt(&nonce, &seed[..]).expect("a seed is far below the GCM limit");
    coded('w', &[&randomness[..], &sealed].concat())
}

/// The seed [`lock`] sealed in `text`, or `None` if the text is not one or the passphrase is not its own.
#[must_use]
pub fn unlock(text: &str, passphrase: &str) -> Option<Zeroizing<Seed>> {
    let bytes = decoded('w', LOCKED, text)?;
    let (salt, rest) = bytes.split_first_chunk::<16>()?;
    let (nonce, sealed) = rest.split_first_chunk::<12>()?;
    let seed = Zeroizing::new(stretched(passphrase, salt).decrypt(&Nonce::<Aes256Gcm>::from(*nonce), sealed).ok()?);
    Some(Zeroizing::new(*seed.first_chunk()?))
}
