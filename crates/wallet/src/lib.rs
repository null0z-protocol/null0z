//! The wallet: the 24-word backup and finding the wallet's notes (spec: "Keys and addresses", "Wallets").
//!
//! The 24 words use the standard BIP39 English list and checksum, so they are easy to write down and check, but they
//! encode the 256-bit seed itself; keys come from it as `crates/keys` derives them. They restore only in this coin's
//! wallets, never in a Bitcoin wallet.

use bip39::Mnemonic;
use hash::Digest;
use keys::Seed;
use libcrux_ml_kem::mlkem1024::MlKem1024KeyPair;
use note::{Note, Output};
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
    let mnemonic = Mnemonic::parse_normalized(&words.split_whitespace().collect::<Vec<_>>().join(" ")).ok()?;
    let (entropy, len) = mnemonic.to_entropy_array();
    let entropy = Zeroizing::new(entropy);
    (len == 32).then(|| Zeroizing::new(std::array::from_fn(|i| entropy[i])))
}

/// A note the wallet owns.
pub struct Owned {
    /// Its place in the commitment tree.
    pub position: u64,
    /// The address it was paid to.
    pub address: u32,
    /// The note itself.
    pub note: Note,
    /// Its randomness, the rest of the opening the spend proof needs.
    pub r: Zeroizing<Digest>,
    /// The nullifier that will mark it spent.
    pub nullifier: Digest,
}

/// What scanning needs, made once: each address's view key and owner tag, and `nk`.
pub struct Viewer {
    addresses: Vec<(MlKem1024KeyPair, Digest)>,
    nk: Zeroizing<Digest>,
}

impl Viewer {
    /// Watches addresses `0..count` of `seed`.
    #[must_use]
    pub fn new(seed: &Seed, count: u32) -> Viewer {
        let owners = keys::addresses(seed, 0..count).into_iter().map(|a| a.owner);
        Viewer { addresses: (0..count).map(|i| keys::view(seed, i)).zip(owners).collect(), nk: keys::nk(seed) }
    }

    /// The wallet's notes among `outputs`, given with their tree positions. Each output costs one ML-KEM
    /// decapsulation per watched address (spec: "Receiving").
    #[must_use]
    pub fn scan<'a>(&self, outputs: impl IntoIterator<Item = (u64, &'a Output)>) -> Vec<Owned> {
        let mut found = Vec::new();
        for (position, output) in outputs {
            for (address, (view, owner)) in (0u32..).zip(&self.addresses) {
                if let Some((note, r)) = note::receive(output, view, owner) {
                    let nullifier = note::nullifier(&note, &self.nk, &r);
                    found.push(Owned { position, address, note, r, nullifier });
                }
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use note::send;

    const SEED: Seed = [5; 32];

    #[test]
    fn words_round_trip() {
        let words = words(&SEED);
        assert_eq!(words.split(' ').count(), 24);
        assert_eq!(*seed(&words).unwrap(), SEED);
        assert_eq!(*seed(&format!("  {}\n", words.replace(' ', "   "))).unwrap(), SEED, "spacing does not matter");
    }

    /// The BIP39 English vector for 32 bytes of 0x7f (trezor/python-mnemonic vectors.json).
    #[test]
    fn standard_vector() {
        let expected = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage \
                        worth useful legal winner thank year wave sausage worth title";
        assert_eq!(*words(&[0x7f; 32]), expected);
    }

    #[test]
    fn a_wrong_word_is_caught() {
        let words = words(&SEED);
        let mut list: Vec<&str> = words.split(' ').collect();
        list.swap(0, 1);
        assert!(seed(&list.join(" ")).is_none() || list[0] == list[1], "two words swapped breaks the checksum");
        assert!(seed(&words.replacen(list[2], "zzzz", 1)).is_none(), "an unknown word");
        assert!(seed("legal winner").is_none(), "too few words");
    }

    #[test]
    fn scanning_finds_only_our_notes() {
        let ours = keys::addresses(&SEED, [0, 1]);
        let theirs = keys::address(&[6; 32], 0);
        let note = |value, rho: u8| Note { value, rho: [rho; 64], memo: [0; note::MEMO], lock: None };
        let outputs = [
            send(&note(5, 1), &ours[1], [1; 32]),
            send(&note(6, 2), &theirs, [1; 32]),
            send(&note(7, 3), &ours[0], [1; 32]),
        ];
        let found = Viewer::new(&SEED, 2).scan((10u64..).zip(&outputs));
        let summary: Vec<(u64, u32, u64)> = found.iter().map(|o| (o.position, o.address, o.note.value)).collect();
        assert_eq!(summary, [(10, 1, 5), (12, 0, 7)]);
        assert_eq!(found[0].nullifier, note::nullifier(&found[0].note, &keys::nk(&SEED), &found[0].r));
    }
}
