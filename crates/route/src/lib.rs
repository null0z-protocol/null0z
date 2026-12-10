//! A message wrapped for a path of nodes, each of which can open one layer (spec: "Network", "A general
//! post-quantum network"): the coin's own onion routing, keyed with ML-KEM-1024 and nothing an elliptic curve
//! protects.
//!
//! The sender wraps from the last node back. A layer is a secret sealed to that node's key, then under the
//! secret the name of the next node and the layer inside. A node opens its layer, learns only the next node,
//! and hands on what was inside, filled with fresh random bytes to the size it came at. So on every link of the
//! path the packet has the same size and no byte in common with what it was a link before.
//!
//! What a node still learns: the node before it, the node after it, and how many layers it took off before the
//! size ran out, so about where on the path it is. The one-way packet is the base: a payment's first leg and a
//! message are each one of these. Circuits that answer are not here yet.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce};
use hash::{Digest, Tag, hash};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024KeyPair, MlKem1024PublicKey};
use zeroize::Zeroizing;

/// Bytes of a node's key, and of a secret sealed to one.
pub const KEY: usize = 1568;
/// Bytes sealing adds.
const SEAL: usize = 16;
/// Bytes of a layer's sealed head: the next node's name and the length of what is inside.
const HEAD: usize = 64 + 4 + SEAL;
/// The sizes a packet may have, so its size says little of what it carries: a message, a payment of any shape.
/// Provisional.
pub const SIZES: [usize; 3] = [1 << 13, 1 << 16, 1 << 20];

/// A node's key to open the layers wrapped for it. Made fresh when the node starts.
pub struct Keys(MlKem1024KeyPair);

/// What a node finds in its layer.
#[derive(Debug, PartialEq, Eq)]
pub enum Peeled {
    /// A packet for the node of this name, of the size the packet came at.
    Next(Digest, Vec<u8>),
    /// The message: this node is the path's last.
    Last(Vec<u8>),
}

/// The name a path knows the node with this key by.
#[must_use]
pub fn name(key: &[u8; KEY]) -> Digest {
    hash(Tag::Route, &[key])
}

/// The two ciphers of a layer, the head's and the body's, from its secret: each key seals once, so the nonce is 0.
fn ciphers(secret: &[u8; 32], sealed: &[u8]) -> [Aes256Gcm; 2] {
    let keys = Zeroizing::new(hash(Tag::Route, &[secret, sealed]));
    [&keys[..32], &keys[32..]].map(|key| Aes256Gcm::new_from_slice(key).expect("32 bytes is an AES-256 key"))
}

/// `bytes` and then random bytes drawn from `seed`, to `size` in all.
fn filled(mut bytes: Vec<u8>, size: usize, seed: &[u8; 32]) -> Vec<u8> {
    let more = size.saturating_sub(bytes.len());
    bytes.extend(hash::shake(136, seed).take(more));
    bytes
}

/// Wraps `message` for the nodes with the keys `path`, the first to open first, as a packet of the smallest of
/// `SIZES` that holds it. `random` gives fresh secret bytes, asked once a node and once more. `None` if the
/// path is empty, a key is not an ML-KEM key, or the message is too long for the largest size.
pub fn wrap(path: &[[u8; KEY]], message: &[u8], mut random: impl FnMut() -> [u8; 32]) -> Option<Vec<u8>> {
    let (mut inside, mut next) = (message.to_vec(), [0; 64]);
    for key in path.iter().rev() {
        let public = MlKem1024PublicKey::from(*key);
        if !mlkem1024::validate_public_key(&public) {
            return None;
        }
        let (sealed, secret) = mlkem1024::encapsulate(&public, random());
        let (secret, len) = (Zeroizing::new(secret), u32::try_from(inside.len()).ok()?);
        let [head, body] = ciphers(&secret, sealed.as_slice());
        let head = head.encrypt(&Nonce::<Aes256Gcm>::default(), &[&next[..], &len.to_le_bytes()].concat()[..]).ok()?;
        let body = body.encrypt(&Nonce::<Aes256Gcm>::default(), &inside[..]).ok()?;
        (inside, next) = ([&sealed.as_slice()[..], &head, &body].concat(), name(key));
    }
    let size = SIZES.into_iter().find(|size| *size >= inside.len()).filter(|_| !path.is_empty())?;
    Some(filled(inside, size, &random()))
}

impl Keys {
    /// A node's keys from `randomness`, which must be fresh and secret.
    #[must_use]
    pub fn new(randomness: [u8; 64]) -> Self {
        Self(mlkem1024::generate_key_pair(randomness))
    }

    /// The key others wrap for this node with.
    #[must_use]
    pub fn public(&self) -> [u8; KEY] {
        *self.0.public_key().as_slice()
    }

    /// Opens this node's layer of `packet`. `randomness` must be fresh: it fills the packet handed on. `None` if
    /// the packet is not of a size packets have or its layer was not wrapped for this node; the bytes come from
    /// strangers.
    #[must_use]
    pub fn peel(&self, packet: &[u8], randomness: &[u8; 32]) -> Option<Peeled> {
        let (sealed, rest) = packet.split_first_chunk::<KEY>().filter(|_| SIZES.contains(&packet.len()))?;
        let (head, rest) = rest.split_first_chunk::<HEAD>()?;
        let secret = Zeroizing::new(mlkem1024::decapsulate(self.0.private_key(), &MlKem1024Ciphertext::from(*sealed)));
        let [opens, body] = ciphers(&secret, sealed);
        let head = opens.decrypt(&Nonce::<Aes256Gcm>::default(), &head[..]).ok()?;
        let (next, len) = head.split_first_chunk::<64>()?;
        let len = usize::try_from(u32::from_le_bytes(len.try_into().ok()?)).ok()?;
        let inside = body.decrypt(&Nonce::<Aes256Gcm>::default(), rest.get(..len.checked_add(SEAL)?)?).ok()?;
        Some(if *next == [0; 64] {
            Peeled::Last(inside)
        } else {
            Peeled::Next(*next, filled(inside, packet.len(), randomness))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_node_of_a_path_opens_one_layer_and_the_last_reads_the_message() {
        let nodes = [1, 2, 3].map(|seed| Keys::new([seed; 64]));
        let (path, mut count) = (nodes.each_ref().map(Keys::public), 0);
        let random = || {
            count += 1;
            [count; 32]
        };
        let (message, mut packet) = (vec![7; 5_000], vec![]);
        packet.clone_from(&wrap(&path, &message, random).unwrap());
        assert_eq!(packet.len(), SIZES[1], "three layers and 5 kB do not fit the smallest size");
        // Invariant: the packet has one size on every link and shares no run of bytes with what it was before.
        for (at, node) in nodes.iter().enumerate() {
            // A layer is the node's alone, and a changed byte of it opens nothing.
            assert!(nodes[(at + 1) % 3].peel(&packet, &[9; 32]).is_none());
            let mut changed = packet.clone();
            changed[KEY + HEAD + 3] ^= 1;
            assert!(node.peel(&changed, &[9; 32]).is_none() && node.peel(&packet[1..], &[9; 32]).is_none());
            // Each node fills with bytes of its own: the same randomness twice would show as the same filling.
            match node.peel(&packet, &[10 + u8::try_from(at).unwrap(); 32]).unwrap() {
                Peeled::Next(next, inside) => {
                    assert_eq!((next, inside.len()), (name(&path[at + 1]), packet.len()));
                    assert!(!packet.windows(32).any(|run| inside.windows(32).any(|other| run == other)));
                    packet = inside;
                }
                Peeled::Last(read) => assert_eq!((at, read), (2, message.clone())),
            }
        }
        // The filling at the end is no part of a layer: a node that changes it changes nothing.
        let mut packet = wrap(&path[2..], &[5; 10], || [4; 32]).unwrap();
        assert_eq!(packet.len(), SIZES[0]);
        *packet.last_mut().unwrap() ^= 1;
        assert_eq!(nodes[2].peel(&packet, &[9; 32]), Some(Peeled::Last(vec![5; 10])));
        // No path, a key that is not one, or more than the largest size holds: nothing is wrapped.
        assert!(wrap(&[], &message, || [4; 32]).is_none() && wrap(&[[0xff; KEY]], &message, || [4; 32]).is_none());
        assert!(wrap(&path, &vec![0; SIZES[2]], || [4; 32]).is_none());
    }
}
