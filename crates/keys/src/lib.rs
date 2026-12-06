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
    addresses(seed, [index]).remove(0)
}

/// Several addresses at once. Making the spend keys is slow (SLH-DSA), so they are made once for all of them.
#[must_use]
pub fn addresses(seed: &Seed, indices: impl IntoIterator<Item = u32>) -> Vec<Address> {
    let (spend, nk) = (spend(seed), nk(seed));
    let slh_dsa: &VerifyingKey<Shake256s> = spend.slh_dsa.as_ref();
    let (ml_dsa, slh_dsa) = (spend.ml_dsa.verification_key.as_ref(), slh_dsa.to_bytes());
    let address =
        |index| Address { kem: view(seed, index).public_key().clone(), owner: owner_tag(ml_dsa, &slh_dsa, &nk, index) };
    indices.into_iter().map(address).collect()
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

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Long keys are compared by `hash(key, key bytes)`, worked out with pycryptodome from NIST's values.
    fn fingerprint(bytes: &[u8]) -> Vec<u8> {
        hash(Tag::Key, &[bytes]).to_vec()
    }

    /// NIST ACVP key generation vectors (ACVP-Server, gen-val/json-files, first test of each set), fed in the way
    /// this crate feeds its derived seeds.
    #[test]
    fn nist_acvp_key_generation() {
        let ml_kem = mlkem1024::generate_key_pair(std::array::from_fn(|i| {
            unhex(concat!(
                "7c8871d318c2c067887104c7e51c86d10f91ce1ebbfdc1c05584468e878d1114",
                "ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0"
            ))[i]
        }));
        assert_eq!(
            fingerprint(ml_kem.pk()),
            unhex(concat!(
                "cc9ae67e248caa6b65b6d31cdff62f0fe1746988abc6d6651266139f3599199e",
                "afdc4773fc64cacf8ecc718eda34e5332f6623b29659dc66d6428b9465ef7dde"
            ))
        );
        assert_eq!(
            fingerprint(ml_kem.sk()),
            unhex(concat!(
                "b2bd90832bf01f9edf805796ea5090f61b601755a6ce5be94473311adeffb004",
                "5ce9e6e599ca70237d1b77c82813a7a4617c6542decc48f39c8c94fb74d6ad7f"
            ))
        );

        let ml_dsa = ml_dsa_87::generate_key_pair(std::array::from_fn(|i| {
            unhex("8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8")[i]
        }));
        assert_eq!(
            fingerprint(ml_dsa.verification_key.as_ref()),
            unhex(concat!(
                "afa2317aacf4600534dfa07b42b244f67a40bb65f0dd333caae8c9f5ec9f4f85",
                "1cfac90dfc0dc45f486aa0e99b0616d391701c8257d141c47c3d351c653264bd"
            ))
        );

        let slh_dsa = SigningKey::<Shake256s>::slh_keygen_internal(
            &unhex("ff5f8fb96649e664d83377719c089390af3372b8ce8fb1cdb5bc309ffa4c5b9c"),
            &unhex("3efb56e7b995742825b3e54f49c262beea0e448d0acd9c583895a7d43f73d755"),
            &unhex("0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52"),
        );
        let public: &VerifyingKey<Shake256s> = slh_dsa.as_ref();
        assert_eq!(
            public.to_bytes().as_slice(),
            unhex(concat!(
                "0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52",
                "343f3c942f389822cb5db8c5fc21e4e7fb7b5becd5b1f1655c8db8755af5b4d6"
            ))
        );
    }

    #[test]
    fn spend_keys_sign() {
        let keys = spend(&SEED);
        let signature = ml_dsa_87::sign(&keys.ml_dsa.signing_key, b"tx", b"", [1; 32]).unwrap();
        assert!(ml_dsa_87::verify(&keys.ml_dsa.verification_key, b"tx", b"", &signature).is_ok());
    }
}
