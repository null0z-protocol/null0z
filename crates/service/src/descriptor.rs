//! A service's descriptor (`docs/network.md` section 9, "The descriptor"): its introduction points, an onion key of
//! its own for each, its identity key, the port it takes payment requests at if any and the work it asks of an
//! introduction, signed by that key, and sealed under AES-256-GCM-SIV with a key from the address, the period and
//! the revision. The revision and the index go in the open as associated data, so a directory cannot pass a blob off
//! under another (review finding R12).
//!
//! A directory can hand over an old revision of the same period, so the signed part carries the height it was made
//! at, and a client takes none older than `FRESH` blocks whatever its revision, and asks a directory of each replica
//! before it uses one (the Cryptographer's review, 2026-12-14).
//!
//! Wire format of what is signed, little-endian: version 1 | period u64 | revision u64 | height u64 | key 2,592 |
//! points u8 |
//! (relay name 32 | onion key 1,568) each | pay port u16, 0 for none | effort u32. Then the signature, 4,627. A
//! sealed blob is index 32 | revision u64 | the ciphertext and its 16-byte tag.

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use circuit::KEY;
use hash::{Tag, hash};
use keys::{T_KEY, T_SIGNATURE};

use crate::{Address, VERSION, first};

/// Most introduction points a descriptor names.
pub const POINTS: usize = 3;
/// The oldest a descriptor a client takes may be, in blocks: three hours, the most an upload waits (60 to 120
/// minutes) with room for a block late.
pub const FRESH: u64 = 3 * 3_600 / chain::TARGET;
/// The most work a client does for an introduction, in leading zero bits of its stamp (a transaction's is 20): a
/// descriptor that asks more is refused with that reason, so a false or hostile one cannot make every visitor burn a
/// core (provisional; the Cryptographer's review, 2026-12-14).
pub const EFFORT: u32 = 22;
/// Blocks a descriptor may be ahead of the client's tip.
pub const AHEAD: u64 = 2;
/// Most bytes of a sealed descriptor a directory keeps: what one `Publish` carries after its stamp and block ID,
/// 15,432 (Tor's is 50 kB; a full one here is about 12 kB).
pub const MOST: usize = circuit::message::MOST - 8 - 64;

/// A service's word on how to reach it in one period.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Descriptor {
    /// The period it is for.
    pub period: u64,
    /// Rises with every upload, so a client takes the newest.
    pub revision: u64,
    /// The chain's height when it was made: a client takes it only while it is within `FRESH` of the tip.
    pub height: u64,
    /// The service's identity key, which its address is the hash of.
    pub key: Box<[u8; T_KEY]>,
    /// Where an introduction is taken.
    pub points: Vec<Point>,
    /// The port payment requests are answered at; `None` takes none.
    pub pay: Option<u16>,
    /// The work the service asks of an introduction now, against floods: leading zero bits of the stamp.
    pub effort: u32,
}

/// An introduction point: the relay, and the service's own onion key for introductions through it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Point {
    /// The relay's name.
    pub relay: [u8; 32],
    /// The key a client's half of the handshake with the service is made to.
    pub onion: Box<[u8; KEY]>,
}

/// The descriptor signed with `identity`, whose key it must carry, and sealed for `replica`. `randomness` must be
/// fresh. `None` if it names more than `POINTS` points or does not carry `identity`'s key.
#[must_use]
pub fn seal(descriptor: &Descriptor, identity: &keys::Identity, replica: u8, randomness: [u8; 32]) -> Option<Vec<u8>> {
    if descriptor.points.len() > POINTS || *descriptor.key != *identity.key() {
        return None;
    }
    let address = Address::of(&descriptor.key);
    let mut signed = descriptor.encode();
    signed.extend(identity.descriptor(&digest(&signed), randomness));
    let index = address.index(descriptor.period, replica);
    let cipher = Aes256GcmSiv::new(&key(&address, descriptor.period, descriptor.revision).into());
    let aad = [index.as_slice(), &descriptor.revision.to_le_bytes()].concat();
    let sealed = cipher.encrypt(&Nonce::default(), Payload { msg: &signed, aad: &aad }).ok()?;
    Some([aad, sealed].concat())
}

/// Why a client cannot use a blob.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// It is not `address`'s descriptor for the period and replica: wrong index, broken seal, bad signature.
    Forged,
    /// It is the service's, but made more than `FRESH` blocks before the client's tip, or ahead of it.
    Stale,
    /// It asks more work of an introduction than `EFFORT`.
    Dear,
}

/// The descriptor in `blob`, if a client at chain height `tip` may use it as `address`'s for `period` and `replica`:
/// its index right, its seal whole under the revision it carries, its key the address's, its signature good, made
/// within `FRESH` blocks of `tip`, and asking no more work than `EFFORT`.
///
/// # Errors
///
/// [`Refused`] says which of these failed.
pub fn open(address: &Address, period: u64, replica: u8, blob: &[u8], tip: u64) -> Result<Descriptor, Refused> {
    let descriptor = unsealed(address, period, replica, blob).ok_or(Refused::Forged)?;
    if !descriptor.fresh(tip) {
        return Err(Refused::Stale);
    }
    if descriptor.effort > EFFORT {
        return Err(Refused::Dear);
    }
    Ok(descriptor)
}

/// The descriptor in `blob`, if it is `address`'s for `period` and `replica`, signed and sealed as it must be.
fn unsealed(address: &Address, period: u64, replica: u8, blob: &[u8]) -> Option<Descriptor> {
    if blob.len() > MOST {
        return None;
    }
    let (index, rest) = blob.split_first_chunk::<32>()?;
    let (revision, sealed) = rest.split_first_chunk::<8>()?;
    if *index != address.index(period, replica) {
        return None;
    }
    let revision = u64::from_le_bytes(*revision);
    let cipher = Aes256GcmSiv::new(&key(address, period, revision).into());
    let signed = cipher.decrypt(&Nonce::default(), Payload { msg: sealed, aad: &blob[..40] }).ok()?;
    let (body, signature) = signed.split_last_chunk::<T_SIGNATURE>()?;
    let descriptor = Descriptor::decode(body)?;
    let good = descriptor.period == period
        && descriptor.revision == revision
        && Address::of(&descriptor.key) == *address
        && keys::descriptor_verify(&descriptor.key, &digest(body), signature);
    good.then_some(descriptor)
}

impl Descriptor {
    /// Whether a client at chain height `tip` may use it: made no more than `FRESH` blocks ago, and at most `AHEAD`
    /// ahead, since the service stamps its own tip and a client may be a block behind for a moment.
    fn fresh(&self, tip: u64) -> bool {
        self.height <= tip.saturating_add(AHEAD) && tip <= self.height.saturating_add(FRESH)
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = vec![VERSION];
        out.extend(self.period.to_le_bytes());
        out.extend(self.revision.to_le_bytes());
        out.extend(self.height.to_le_bytes());
        out.extend(self.key.as_slice());
        out.push(u8::try_from(self.points.len()).unwrap_or(u8::MAX));
        for point in &self.points {
            out.extend(point.relay);
            out.extend(point.onion.as_slice());
        }
        out.extend(self.pay.unwrap_or(0).to_le_bytes());
        out.extend(self.effort.to_le_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Descriptor> {
        let (&version, rest) = bytes.split_first()?;
        let (period, rest) = rest.split_first_chunk::<8>()?;
        let (revision, rest) = rest.split_first_chunk::<8>()?;
        let (height, rest) = rest.split_first_chunk::<8>()?;
        let (key, rest) = rest.split_first_chunk::<T_KEY>()?;
        let (&count, mut rest) = rest.split_first()?;
        if version != VERSION || usize::from(count) > POINTS {
            return None;
        }
        let mut points = Vec::new();
        for _ in 0..count {
            let (relay, after) = rest.split_first_chunk::<32>()?;
            let (onion, after) = after.split_first_chunk::<KEY>()?;
            points.push(Point { relay: *relay, onion: Box::new(*onion) });
            rest = after;
        }
        let (pay, rest) = rest.split_first_chunk::<2>()?;
        let effort: [u8; 4] = rest.try_into().ok()?;
        let pay = u16::from_le_bytes(*pay);
        Some(Descriptor {
            period: u64::from_le_bytes(*period),
            revision: u64::from_le_bytes(*revision),
            height: u64::from_le_bytes(*height),
            key: Box::new(*key),
            points,
            pay: (pay != 0).then_some(pay),
            effort: u32::from_le_bytes(effort),
        })
    }
}

/// What the service signs: its descriptor, on this network only.
fn digest(body: &[u8]) -> hash::Digest {
    hash(Tag::Service, &[tx::NETWORK, body])
}

/// The key the descriptor of `period` and `revision` is sealed under.
fn key(address: &Address, period: u64, revision: u64) -> [u8; 32] {
    first(&hash(Tag::Descriptor, &[&address.0, &period.to_le_bytes(), &revision.to_le_bytes()]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client's tip a block after the descriptors here were made.
    const TIP: u64 = 11_521;

    fn descriptor(identity: &keys::Identity) -> Descriptor {
        Descriptor {
            period: 40,
            revision: 7,
            height: 11_520,
            key: Box::new(*identity.key()),
            points: (0..3u8).map(|i| Point { relay: [i; 32], onion: Box::new([i + 10; KEY]) }).collect(),
            pay: Some(9_000),
            effort: 12,
        }
    }

    #[test]
    fn a_sealed_descriptor_opens_only_with_its_address_period_and_replica() {
        let identity = keys::Identity::new([5; 32]);
        let address = Address::of(identity.key());
        let blob = seal(&descriptor(&identity), &identity, 1, [8; 32]).unwrap();
        assert!(blob.len() < MOST);
        assert_eq!(open(&address, 40, 1, &blob, TIP), Ok(descriptor(&identity)));
        assert_eq!(open(&address, 40, 0, &blob, TIP), Err(Refused::Forged));
        assert_eq!(open(&address, 41, 1, &blob, TIP), Err(Refused::Forged));
        assert_eq!(open(&Address([0; 32]), 40, 1, &blob, TIP), Err(Refused::Forged));
    }

    #[test]
    fn an_old_revision_handed_back_is_refused_by_its_height() {
        let identity = keys::Identity::new([5; 32]);
        let address = Address::of(identity.key());
        let made = descriptor(&identity);
        let blob = seal(&made, &identity, 0, [8; 32]).unwrap();
        assert_eq!(open(&address, 40, 0, &blob, made.height + FRESH), Ok(made.clone()));
        assert_eq!(open(&address, 40, 0, &blob, made.height + FRESH + 1), Err(Refused::Stale));
        assert_eq!(open(&address, 40, 0, &blob, made.height - AHEAD - 1), Err(Refused::Stale));
        assert!(made.fresh(made.height));
        assert!(made.fresh(made.height + FRESH));
        assert!(!made.fresh(made.height + FRESH + 1));
        assert!(made.fresh(made.height - AHEAD));
        assert!(!made.fresh(made.height - AHEAD - 1));
        assert!(!made.fresh(u64::MAX));
    }

    #[test]
    fn a_descriptor_asking_more_work_than_a_client_pays_is_refused_as_dear() {
        let identity = keys::Identity::new([5; 32]);
        let address = Address::of(identity.key());
        let mut dear = descriptor(&identity);
        dear.effort = EFFORT;
        let blob = seal(&dear, &identity, 0, [8; 32]).unwrap();
        assert_eq!(open(&address, 40, 0, &blob, TIP), Ok(dear.clone()));
        dear.effort = EFFORT + 1;
        let blob = seal(&dear, &identity, 0, [8; 32]).unwrap();
        assert_eq!(open(&address, 40, 0, &blob, TIP), Err(Refused::Dear));
    }

    #[test]
    fn two_bodies_under_one_revision_both_open_and_differ() {
        let identity = keys::Identity::new([5; 32]);
        let address = Address::of(identity.key());
        let mut second = descriptor(&identity);
        second.effort = 20;
        let one = seal(&descriptor(&identity), &identity, 0, [8; 32]).unwrap();
        let two = seal(&second, &identity, 0, [8; 32]).unwrap();
        assert_ne!(one, two);
        assert_eq!(open(&address, 40, 0, &one, TIP), Ok(descriptor(&identity)));
        assert_eq!(open(&address, 40, 0, &two, TIP), Ok(second));
    }

    #[test]
    fn a_changed_byte_anywhere_or_another_revision_opens_nothing() {
        let identity = keys::Identity::new([5; 32]);
        let address = Address::of(identity.key());
        let blob = seal(&descriptor(&identity), &identity, 0, [8; 32]).unwrap();
        for at in [0, 32, 39, 40, 2_000, blob.len() - 1] {
            let mut changed = blob.clone();
            changed[at] ^= 1;
            assert_eq!(open(&address, 40, 0, &changed, TIP), Err(Refused::Forged), "byte {at}");
        }
        assert_eq!(open(&address, 40, 0, &blob[..blob.len() - 1], TIP), Err(Refused::Forged));
        assert_eq!(open(&address, 40, 0, &[], TIP), Err(Refused::Forged));
    }

    #[test]
    fn only_the_addresss_own_key_can_sign() {
        let identity = keys::Identity::new([5; 32]);
        let other = keys::Identity::new([6; 32]);
        assert_eq!(seal(&descriptor(&identity), &other, 0, [8; 32]), None);
        let mut many = descriptor(&identity);
        many.points.push(many.points[0].clone());
        assert_eq!(seal(&many, &identity, 0, [8; 32]), None);
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 8452, appendix C.2 (`AEAD_AES_256_GCM_SIV`), checked against pycryptodome 4.7.0's `MODE_GCM_SIV`.
    #[test]
    fn aes_256_gcm_siv_meets_rfc_8452() {
        let mut key = [0; 32];
        key[0] = 1;
        let mut nonce = [0; 12];
        nonce[0] = 3;
        let cipher = Aes256GcmSiv::new(&key.into());
        for (msg, aad, want) in [
            (&[][..], &[][..], "07f5f4169bbf55a8400cd47ea6fd400f"),
            (&[1, 0, 0, 0, 0, 0, 0, 0], &[], "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28"),
            (&[2, 0, 0, 0, 0, 0, 0, 0], &[1], "1de22967237a813291213f267e3b452f02d01ae33e4ec854"),
        ] {
            let sealed = cipher.encrypt(&nonce.into(), Payload { msg, aad }).unwrap();
            assert_eq!(sealed, unhex(want));
        }
    }
}
