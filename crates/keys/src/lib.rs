//! Every key from one 256-bit seed (spec: "Keys and addresses").
//!
//! Each key is drawn from `hash(key, label, seed, index)`, so keys are independent and the same seed always gives the
//! same wallet. The spend keys belong on a hardware wallet; `nk` and the view keys live where proving and scanning run.

use hash::{Digest, Tag, hash};
use libcrux_ml_dsa::ml_dsa_87::{self, MLDSA87KeyPair};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024KeyPair, MlKem1024PublicKey};
use slh_dsa::{Shake256s, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// The wallet seed: 256 bits, written down as 24 words.
pub type Seed = [u8; 32];

/// The two spend key pairs. Only the hardware wallet holds these.
pub struct Spend {
    /// ML-DSA-87: authorizes spends today.
    pub ml_dsa: MLDSA87KeyPair,
    /// SLH-DSA-SHAKE-256s: authorizes spends if lattices ever fall, without moving coins.
    pub slh_dsa: SigningKey<Shake256s>,
}

/// What a payer needs: where to encrypt the note, and who owns it.
#[derive(Clone)]
pub struct Address {
    /// ML-KEM-1024 encapsulation key, one per address so addresses cannot be linked.
    pub kem: MlKem1024PublicKey,
    /// Binds both spend keys, `nk` and the address index (see [`owner_tag`]).
    pub owner: Digest,
}

/// The spend key pairs.
#[must_use]
pub fn spend(seed: &Seed) -> Spend {
    let ml_dsa = derive(seed, b"ml-dsa", 0);
    let slh_dsa = derive(seed, b"slh-dsa", 0);
    let pk_seed = derive(seed, b"slh-dsa pk", 0);
    Spend {
        ml_dsa: ml_dsa_87::generate_key_pair(std::array::from_fn(|i| ml_dsa[i])),
        slh_dsa: SigningKey::slh_keygen_internal(&slh_dsa[..32], &slh_dsa[32..], &pk_seed[..32]),
    }
}

/// The nullifier key. Spending needs it, and whoever holds it can tell when the wallet's notes are spent.
#[must_use]
pub fn nk(seed: &Seed) -> Zeroizing<Digest> {
    derive(seed, b"nk", 0)
}

/// The view key pair of address `index` (0 is the main address).
#[must_use]
pub fn view(seed: &Seed, index: u32) -> MlKem1024KeyPair {
    mlkem1024::generate_key_pair(*derive(seed, b"view", index))
}

/// Address `index`, ready to hand to a payer.
#[must_use]
pub fn address(seed: &Seed, index: u32) -> Address {
    let spend = spend(seed);
    let slh_dsa: &VerifyingKey<Shake256s> = spend.slh_dsa.as_ref();
    Address {
        kem: view(seed, index).public_key().clone(),
        owner: owner_tag(spend.ml_dsa.verification_key.as_ref(), &slh_dsa.to_bytes(), &nk(seed), index),
    }
}

/// `hash(owner, ML-DSA key, SLH-DSA key, nk, index)`. The index gives each address its own tag, so tags do not link
/// addresses; the spend circuit recomputes the tag from private inputs.
#[must_use]
pub fn owner_tag(ml_dsa: &[u8], slh_dsa: &[u8], nk: &Digest, index: u32) -> Digest {
    hash(Tag::Owner, &[ml_dsa, slh_dsa, nk, &index.to_le_bytes()])
}

fn derive(seed: &Seed, label: &[u8], index: u32) -> Zeroizing<Digest> {
    Zeroizing::new(hash(Tag::Key, &[label, seed, &index.to_le_bytes()]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: Seed = [7; 32];

    #[test]
    fn same_seed_same_wallet() {
        assert_eq!(address(&SEED, 0).owner, address(&SEED, 0).owner);
        assert_eq!(address(&SEED, 0).kem.as_slice(), address(&SEED, 0).kem.as_slice());
    }

    #[test]
    fn addresses_share_nothing_public() {
        let (a, b) = (address(&SEED, 0), address(&SEED, 1));
        assert_ne!(a.owner, b.owner);
        assert_ne!(a.kem.as_slice(), b.kem.as_slice());
    }

    #[test]
    fn view_key_opens_what_the_address_seals() {
        let to = address(&SEED, 3);
        let (ciphertext, sent) = mlkem1024::encapsulate(&to.kem, [9; 32]);
        assert_eq!(mlkem1024::decapsulate(view(&SEED, 3).private_key(), &ciphertext), sent);
    }

    #[test]
    fn spend_keys_sign() {
        let keys = spend(&SEED);
        let signature = ml_dsa_87::sign(&keys.ml_dsa.signing_key, b"tx", b"", [1; 32]).unwrap();
        assert!(ml_dsa_87::verify(&keys.ml_dsa.verification_key, b"tx", b"", &signature).is_ok());
    }
}
