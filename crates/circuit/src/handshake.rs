//! The hop handshake (`docs/network.md`, "The handshake"): two ML-KEM-1024 encapsulations, one to the relay's onion
//! key, which only that relay can open, and one to a key the client makes for this hop alone and forgets.
//!
//! The first makes the hop the relay's: the onion key is in the relay's notice, signed by its lasting key, whose name
//! the chain registered with a bond. The second makes the hop's keys forward-secret: once both sides drop the fresh
//! key and the secrets, a relay's onion key stolen later opens no recorded circuit. Both secrets, the suite and
//! every byte sent are hashed into the hop's keys, and the relay's confirmation shows the client it holds them.
//! A KEM-only authenticated exchange as in KEMTLS: no signature is made or checked per circuit.

use crate::{Hop, Layer, Name, SUITE};
use hash::{Digest, Tag, hash};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024KeyPair, MlKem1024PublicKey};
use zeroize::Zeroizing;

/// Bytes of an ML-KEM-1024 key, and of a secret sealed to one.
pub const KEY: usize = 1568;
/// Bytes of the relay's confirmation.
const CONFIRM: usize = 32;
/// Bytes of the client's half: a secret sealed to the relay's onion key, then the client's fresh key.
pub const ONION: usize = 2 * KEY;
/// Bytes of the relay's half: a secret sealed to the client's fresh key, then the confirmation.
pub const REPLY: usize = KEY + CONFIRM;

/// A relay's onion key, which its notice names. Wiped only as far as ML-KEM's own types allow (`docs/network.md`).
pub struct Keys(MlKem1024KeyPair);

/// What the client holds of a hop between its half and the relay's.
pub struct Pending {
    name: Name,
    fresh: MlKem1024KeyPair,
    first: Zeroizing<[u8; 32]>,
    onion: Box<[u8; KEY]>,
    sent: Box<[u8; ONION]>,
}

/// The client's half of a handshake with the relay named `name` whose onion key, by its notice, is `key`, and what
/// to keep for its answer. `random` gives fresh secret bytes, three times. `None` if `key` is not an ML-KEM-1024 key.
///
/// The name goes into the hop's secret: a relay that names in its notice another's onion key and passes the
/// handshakes on to it gets a confirmation made under the other's name, which the client refuses. So a client's
/// choice of relays (no two of one /16, owner or family) holds for the relays it reaches.
pub fn create(
    name: &Name,
    key: &[u8; KEY],
    mut random: impl FnMut() -> [u8; 32],
) -> Option<(Pending, Box<[u8; ONION]>)> {
    let public = MlKem1024PublicKey::from(*key);
    if !mlkem1024::validate_public_key(&public) {
        return None;
    }
    let (sealed, first) = mlkem1024::encapsulate(&public, random());
    let mut seed = Zeroizing::new([0; 64]);
    seed[..32].copy_from_slice(&random());
    seed[32..].copy_from_slice(&random());
    let fresh = mlkem1024::generate_key_pair(*seed);
    let mut sent = Box::new([0; ONION]);
    sent[..KEY].copy_from_slice(sealed.as_slice());
    sent[KEY..].copy_from_slice(fresh.public_key().as_slice());
    let pending =
        Pending { name: *name, fresh, first: Zeroizing::new(first), onion: Box::new(*key), sent: sent.clone() };
    Some((pending, sent))
}

/// The relay's half of a handshake whose client half is `onion`, made by the relay named `name`, and the relay's
/// side of the hop. `random` must be fresh and secret. `None` if the client's fresh key is not an ML-KEM-1024 key; the bytes come from strangers.
#[must_use]
pub fn answer(keys: &Keys, name: &Name, onion: &[u8; ONION], random: [u8; 32]) -> Option<(Hop, Box<[u8; REPLY]>)> {
    let (sealed, fresh) = onion.split_at(KEY);
    let fresh = MlKem1024PublicKey::from(<[u8; KEY]>::try_from(fresh).ok()?);
    if !mlkem1024::validate_public_key(&fresh) {
        return None;
    }
    let sealed = MlKem1024Ciphertext::from(<[u8; KEY]>::try_from(sealed).ok()?);
    // A secret sealed to another key opens to a different one here, and the client's check of the confirmation fails.
    let first = Zeroizing::new(mlkem1024::decapsulate(keys.0.private_key(), &sealed));
    let (back, second) = mlkem1024::encapsulate(&fresh, random);
    let second = Zeroizing::new(second);
    let secret = joined(name, &keys.public(), onion, back.as_slice(), &first, &second);
    let mut reply = Box::new([0; REPLY]);
    reply[..KEY].copy_from_slice(back.as_slice());
    reply[KEY..].copy_from_slice(&confirmation(&secret));
    Some((hop(&secret), reply))
}

impl Keys {
    /// A relay's onion key from `randomness`, which must be fresh and secret.
    #[must_use]
    pub fn new(randomness: [u8; 64]) -> Self {
        Self(mlkem1024::generate_key_pair(randomness))
    }

    /// The key a notice names, which clients seal to.
    #[must_use]
    pub fn public(&self) -> [u8; KEY] {
        *self.0.public_key().as_slice()
    }
}

impl Pending {
    /// The client's side of the hop from the relay's half: `None` if the confirmation is not the relay's, so the
    /// relay does not hold the onion key the client sealed to, or a byte was changed.
    #[must_use]
    pub fn finish(self, reply: &[u8; REPLY]) -> Option<Hop> {
        let (back, confirm) = reply.split_at(KEY);
        let back = MlKem1024Ciphertext::from(<[u8; KEY]>::try_from(back).ok()?);
        let second = Zeroizing::new(mlkem1024::decapsulate(self.fresh.private_key(), &back));
        let secret = joined(&self.name, &self.onion[..], &self.sent[..], back.as_slice(), &self.first, &second);
        let same = confirmation(&secret).iter().zip(confirm).fold(0, |differ, (a, b)| differ | (a ^ b)) == 0;
        same.then(|| hop(&secret))
    }
}

/// The hop's secret: the relay's name, both encapsulated secrets and everything either side sent, under the suite.
fn joined(
    name: &Name,
    onion: &[u8],
    sent: &[u8],
    back: &[u8],
    first: &[u8; 32],
    second: &[u8; 32],
) -> Zeroizing<Digest> {
    Zeroizing::new(hash(Tag::Circuit, &[&[SUITE], name, onion, sent, back, first, second]))
}

/// The relay's confirmation that it holds the hop's secret.
fn confirmation(secret: &Digest) -> [u8; CONFIRM] {
    std::array::from_fn(|i| hash(Tag::Circuit, &[secret, b"confirm"])[i])
}

/// The hop's two layers from its secret: the first half of the keys goes away from the client, the second back.
fn hop(secret: &Digest) -> Hop {
    let keys = Zeroizing::new(hash(Tag::Circuit, &[secret, b"layers"]));
    Hop { forward: Layer::new(&keys[..32]), backward: Layer::new(&keys[32..]) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_relay_with_the_onion_key_completes_a_hop() {
        let (relay, other, name) = (Keys::new([1; 64]), Keys::new([2; 64]), [7; 32]);
        let (pending, onion) = create(&name, &relay.public(), || [3; 32]).unwrap();
        // Another relay's answer, or a changed byte, gives a confirmation the client refuses.
        let (_, wrong) = answer(&other, &name, &onion, [4; 32]).unwrap();
        let (_, right) = answer(&relay, &name, &onion, [4; 32]).unwrap();
        let mut changed = right.clone();
        changed[7] ^= 1;
        let again = || create(&name, &relay.public(), || [3; 32]).unwrap().0;
        assert!(again().finish(&wrong).is_none() && again().finish(&changed).is_none());
        assert!(pending.finish(&right).is_some());
        // A client's half changed on the way: the relay answers, and the client refuses what it says.
        let mut bent = onion.clone();
        bent[KEY + 9] ^= 1;
        if let Some((_, reply)) = answer(&relay, &name, &bent, [4; 32]) {
            assert!(again().finish(&reply).is_none());
        }
        // A key that is not one is refused either way.
        assert!(create(&name, &[0xff; KEY], || [3; 32]).is_none());
        let mut junk = onion;
        junk[KEY..].fill(0xff);
        assert!(answer(&relay, &name, &junk, [4; 32]).is_none());
    }

    #[test]
    fn a_relay_that_names_another_relays_onion_key_reaches_no_client() {
        // Relay 8 holds the key; relay 9's notice names the same key, and 9 passes the handshakes it gets to 8.
        let (holder, holder_name, pretender) = (Keys::new([1; 64]), [8; 32], [9; 32]);
        let (pending, onion) = create(&pretender, &holder.public(), || [3; 32]).unwrap();
        let (_, reply) = answer(&holder, &holder_name, &onion, [4; 32]).unwrap();
        assert!(pending.finish(&reply).is_none(), "the confirmation is under the holder's name, not the one chosen");
    }
}
