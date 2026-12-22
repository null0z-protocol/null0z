//! A message wrapped for a path of nodes, each of which can open one layer (spec: "Network", "A general
//! post-quantum network"): the coin's own onion routing, keyed with ML-KEM-1024 and nothing an elliptic curve
//! protects.
//!
//! The sender wraps from the last node back. A layer is a secret sealed to that node's key, then under the
//! secret the name of the next node and the layer inside. A node opens its layer, learns only the next node,
//! and hands on what was inside, filled with fresh random bytes to the size it came at. So on every link of the
//! path the packet has the same size and no byte in common with what it was a link before.
//!
//! A node is named by its identity (`keys::node_name`), which its links prove, and its layer's ciphers hash that
//! name (protocol 15): a node that names another's key as its own opens nothing sealed for it, and the
//! other opens nothing sealed for the copier, so neither is paid for the other's checks, and packets go on by the
//! name a link proved, not by a key anyone may claim.
//!
//! Each layer's head is sealed under the packet's kind and size, so a node that pads a packet to another size, or
//! hands a one-way packet on as one that asks for an answer, makes the next layer open to nothing: no node on the
//! way can mark a packet for a later one to know it by.
//!
//! A layer may ask its node to hold the packet a while before it hands it on ([`waits`]): the sender draws each
//! node's wait, and each node reads its own alone. Of the packets a node holds at a time, whoever watches its links
//! cannot tell which is which as they leave.
//!
//! What a node still learns: the node before it, the node after it, and how many layers it took off before the
//! size ran out, so about where on the path it is. The one-way packet is the base: a payment's first leg and a
//! message are each one of these.
//!
//! A packet may ask for an answer (spec: "Network", two-way circuits): each layer's secret also gives its node a
//! key for the way back (`Back`). The path's last seals the answer in chunks of one size; each node on the way
//! back covers each chunk once more under its own key, so no chunk has a byte in common with what it was a link
//! before, and only the sender, who made every layer, takes the covers off and opens it. A node covers each chunk
//! number once: two chunks under one cover would show their difference to whoever saw both. A wallet reads the chain
//! this way: the node that serves the blocks sees a relay, and the relay that sees the wallet sees only chunks.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, AeadInOut, KeyInit, Nonce, Payload};
use hash::{Tag, hash};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024KeyPair, MlKem1024PublicKey};
use zeroize::Zeroizing;

/// Bytes of a node's key, and of a secret sealed to one.
pub const KEY: usize = 1568;
/// Bytes sealing adds.
const SEAL: usize = 16;
/// Bytes of a layer's sealed head: the next node's name, the length of what is inside and the node's wait.
const HEAD: usize = 32 + 4 + 2 + SEAL;
/// The sizes a packet may have, so its size says little of what it carries: a question, a small public payment, a
/// private payment of any shape, a large public one. Provisional.
pub const SIZES: [usize; 4] = [1 << 13, 1 << 16, 10 << 16, 1 << 20];
/// The longest message a packet carries past three nodes, in bytes.
pub const MOST: usize = SIZES[3] - 3 * (KEY + HEAD + SEAL) - 4;
/// The mean of a node's wait, in seconds: a third of a block on the public test network, so a payment is mined about
/// a block and a half after it leaves. Provisional.
const WAIT: f64 = 20.0;
/// The longest wait drawn for one node, in seconds. Provisional.
pub const LONGEST: u16 = 120;
/// The longest a node holds a packet, in seconds: what wallets drew up to before the waits were shortened, so their
/// payments still pass. Provisional, down to `LONGEST` once no wallet draws more.
pub const TAKEN: u16 = 600;
/// The longest a path's three nodes hold a packet together, in seconds: past it, a payment not in a block is sent
/// again. Provisional.
pub const HELD: u16 = 300;
/// Bytes of a chunk of an answer on its way back.
pub const CHUNK: usize = SIZES[1];
/// The most chunks one answer takes: more than the largest answer a wallet asks for.
pub const CHUNKS: u32 = 640;

/// What a packet is to the nodes it passes, bound into each of its layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A one-way packet.
    Packet,
    /// A packet that asks for an answer.
    Ask,
}

/// A node's key for the answer to one packet, from the secret of its layer: kept by each node on the path while
/// the answer may come, and by the sender for each. Wiped when dropped.
pub struct Back(Zeroizing<[u8; 32]>);

/// A node's name: its identity's (`keys::node_name`).
pub type Name = [u8; 32];

/// A node on a path: its name and its key.
pub type Hop = (Name, [u8; KEY]);

/// A node's key to open the layers wrapped for it, made fresh when the node starts, and its name.
pub struct Keys(MlKem1024KeyPair, Name);

/// What a node finds in its layer.
#[derive(Debug, PartialEq, Eq)]
pub enum Peeled {
    /// A packet for the node of this name, of the size the packet came at.
    Next(Name, Vec<u8>),
    /// The message: this node is the path's last.
    Last(Vec<u8>),
}

/// The two ciphers of a layer, the head's and the body's, from its secret and the name of the node it is for: each
/// key seals once, so the nonce is 0.
fn ciphers(secret: &[u8; 32], sealed: &[u8], name: &Name) -> [Aes256Gcm; 2] {
    let keys = Zeroizing::new(hash(Tag::Route, &[secret, sealed, name]));
    [&keys[..32], &keys[32..]].map(|key| Aes256Gcm::new_from_slice(key).expect("32 bytes is an AES-256 key"))
}

/// What a layer's head is sealed under: the packet's kind and size, which no node on the way can then change.
fn bound(kind: Kind, size: usize) -> Option<[u8; 5]> {
    let [a, b, c, d] = u32::try_from(size).ok()?.to_le_bytes();
    Some([u8::from(kind == Kind::Ask), a, b, c, d])
}

/// `bytes` and then random bytes drawn from `seed`, to `size` in all.
fn filled(mut bytes: Vec<u8>, size: usize, seed: &[u8; 32]) -> Vec<u8> {
    let more = size.saturating_sub(bytes.len());
    bytes.extend(hash::shake(136, seed).take(more));
    bytes
}

/// The waits of a private payment's three nodes, in seconds, drawn from `seed`, which must be fresh and secret. Each has
/// no memory (exponential): how long a packet has been held says nothing of when it leaves. All three are drawn again
/// while one is over `LONGEST` or they come to more than `HELD`. None is 0, which says that a packet does not wait.
#[must_use]
pub fn waits(seed: &[u8; 32]) -> [u16; 3] {
    let mut lots = hash::shake(136, seed);
    loop {
        let mut wait = || {
            let lot = u32::from_le_bytes(std::array::from_fn(|_| lots.next().unwrap_or_default()));
            -((f64::from(lot) + 1.0) / 4_294_967_296.0).ln() * WAIT
        };
        let drawn = [wait(), wait(), wait()];
        if drawn.iter().all(|wait| *wait <= f64::from(LONGEST)) && drawn.iter().sum::<f64>() <= f64::from(HELD) {
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "from 1 to `LONGEST`")]
            return drawn.map(|wait| wait.max(1.0) as u16);
        }
    }
}

/// Wraps `message` for the nodes of `path`, the first to open first, as a packet of `kind` and of the smallest of
/// `SIZES` that holds it, with each node's key for an answer, in the path's order. `waits` are the seconds each node
/// holds it, in the path's order, none for a node past their end. `random` gives fresh secret bytes, asked once a node
/// and once more. `None` if the path is empty, a key is not an ML-KEM key, or the message is too long for the largest
/// size.
pub fn wrap(
    path: &[Hop],
    waits: &[u16],
    message: &[u8],
    kind: Kind,
    mut random: impl FnMut() -> [u8; 32],
) -> Option<(Vec<u8>, Vec<Back>)> {
    // Each layer adds a sealed secret, a head and the body's seal; the size is chosen first, since each head holds it.
    let layers = path.len().checked_mul(KEY + HEAD + SEAL)?;
    let need = layers.checked_add(4)?.checked_add(message.len())?;
    let size = SIZES.into_iter().find(|size| *size >= need).filter(|_| !path.is_empty())?;
    let aad = bound(kind, size)?;
    // The message fills the packet under its innermost layer, its length in front, so the length each head holds
    // follows from the packet's size and the layer's place: the first node, which sees who sent the packet, read
    // a payment's length to the byte there, and a payment's length tells it from every other.
    let mut inside = [&u32::try_from(message.len()).ok()?.to_le_bytes()[..], message].concat();
    inside.resize(size - layers, 0);
    let (mut next, mut backs) = ([0; 32], vec![]);
    for (at, (name, key)) in path.iter().enumerate().rev() {
        if !is_key(key) {
            return None;
        }
        let (sealed, secret) = mlkem1024::encapsulate(&MlKem1024PublicKey::from(*key), random());
        let (secret, len) = (Zeroizing::new(secret), u32::try_from(inside.len()).ok()?);
        let [head, body] = ciphers(&secret, sealed.as_slice(), name);
        backs.insert(0, Back::of(&secret, sealed.as_slice()));
        let wait = waits.get(at).copied().unwrap_or_default();
        let said = [&next[..], &len.to_le_bytes(), &wait.to_le_bytes()].concat();
        let head = head.encrypt(&Nonce::<Aes256Gcm>::default(), Payload { msg: &said, aad: &aad }).ok()?;
        let body = body.encrypt(&Nonce::<Aes256Gcm>::default(), &inside[..]).ok()?;
        (inside, next) = ([&sealed.as_slice()[..], &head, &body].concat(), *name);
    }
    Some((filled(inside, size, &random()), backs))
}

/// Whether `key` is an ML-KEM-1024 key, which [`wrap`] can seal a layer to: a relay states its own, so it may be any
/// bytes.
#[must_use]
pub fn is_key(key: &[u8; KEY]) -> bool {
    mlkem1024::validate_public_key(&MlKem1024PublicKey::from(*key))
}

/// The answer `bytes` as the path's last sends it back under `back`: its length, then the bytes, sealed in chunks
/// of `CHUNK` bytes. `None` if it takes more than `CHUNKS`.
#[must_use]
pub fn answer(back: &Back, bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    let all = [&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes()[..], bytes].concat();
    let chunks: Vec<_> = (0u32..).zip(all.chunks(CHUNK - SEAL)).map(|(n, part)| back.seal(n, part)).collect();
    (chunks.len() <= CHUNKS as usize).then_some(chunks)
}

/// How many chunks the answer to a packet wrapped with `backs` comes in, from its first chunk: `None` if that is not
/// one.
#[must_use]
pub fn chunks(backs: &[Back], first: &[u8]) -> Option<usize> {
    let opened = opened(backs, 0, first)?;
    let len = usize::try_from(u64::from_le_bytes(*opened.first_chunk::<8>()?)).ok()?;
    Some(len.checked_add(8)?.div_ceil(CHUNK - SEAL))
}

/// The answer to a packet wrapped with `backs`, from its chunks as they came, each with its number: `None` until
/// all have come, or if one was changed on the way.
#[must_use]
pub fn read(backs: &[Back], chunks: &[(u32, Vec<u8>)]) -> Option<Vec<u8>> {
    let mut all = vec![];
    for (want, (n, chunk)) in (0u32..).zip(chunks) {
        all.extend(opened(backs, *n, chunk).filter(|_| *n == want)?);
    }
    let (len, bytes) = all.split_first_chunk::<8>()?;
    bytes.get(..usize::try_from(u64::from_le_bytes(*len)).ok()?).map(<[u8]>::to_vec)
}

/// Chunk `n` of an answer with each cover taken off and opened under the path's last key.
fn opened(backs: &[Back], n: u32, chunk: &[u8]) -> Option<Vec<u8>> {
    let (last, on) = backs.split_last()?;
    let mut chunk = chunk.to_vec();
    for back in on {
        back.cover(n, &mut chunk);
    }
    last.open(n, &chunk)
}

impl Back {
    /// The key from a layer's secret and what sealed it.
    fn of(secret: &[u8; 32], sealed: &[u8]) -> Self {
        let key = Zeroizing::new(hash(Tag::Route, &[secret, sealed, b"back"]));
        Self(Zeroizing::new(std::array::from_fn(|i| key[i])))
    }

    /// The cipher for chunk `n`, and its nonce: each key covers or seals a chunk number once.
    fn cipher(&self, n: u32) -> (Aes256Gcm, Nonce<Aes256Gcm>) {
        let mut nonce = Nonce::<Aes256Gcm>::default();
        nonce[..4].copy_from_slice(&n.to_le_bytes());
        (Aes256Gcm::new_from_slice(&self.0[..]).expect("32 bytes is an AES-256 key"), nonce)
    }

    /// Covers chunk `n` of an answer on its way back, as each node on the path does, or takes the cover off: the
    /// same either way. A cover is AES-256-GCM's stream with no tag, so it keeps the chunk's size: whoever changes
    /// a byte is caught by the last node's seal.
    pub fn cover(&self, n: u32, chunk: &mut [u8]) {
        let (cipher, nonce) = self.cipher(n);
        // Only a chunk over 64 GB is refused.
        let _ = cipher.encrypt_inout_detached(&nonce, b"", chunk.into());
    }

    /// Chunk `n` sealed, the rest of `CHUNK` filled with zeros first.
    fn seal(&self, n: u32, part: &[u8]) -> Vec<u8> {
        let (cipher, nonce) = self.cipher(n);
        let mut part = part.to_vec();
        part.resize(CHUNK - SEAL, 0);
        cipher.encrypt(&nonce, &part[..]).expect("a chunk is far below the GCM limit")
    }

    /// What chunk `n` sealed, or `None` if it was changed.
    fn open(&self, n: u32, chunk: &[u8]) -> Option<Vec<u8>> {
        let (cipher, nonce) = self.cipher(n);
        cipher.decrypt(&nonce, chunk).ok()
    }
}

impl Keys {
    /// The keys of the node named `name`, from `randomness`, which must be fresh and secret.
    #[must_use]
    pub fn new(randomness: [u8; 64], name: Name) -> Self {
        Self(mlkem1024::generate_key_pair(randomness), name)
    }

    /// The node's name.
    #[must_use]
    pub fn name(&self) -> &Name {
        &self.1
    }

    /// The key others wrap for this node with.
    #[must_use]
    pub fn public(&self) -> [u8; KEY] {
        *self.0.public_key().as_slice()
    }

    /// Opens this node's layer of `packet`, which came as `kind`, with its key for an answer and the seconds it is to
    /// hold what it found. `randomness` must be fresh: it fills the packet handed on. `None` if the packet is not of a
    /// size packets have, its layer was not wrapped for this node, under its key and its name, at this size and kind, or
    /// it asks for a wait over `TAKEN`, or for one with an answer; the bytes come from strangers.
    #[must_use]
    pub fn peel(&self, packet: &[u8], kind: Kind, randomness: &[u8; 32]) -> Option<(Peeled, Back, u16)> {
        let (sealed, rest) = packet.split_first_chunk::<KEY>().filter(|_| SIZES.contains(&packet.len()))?;
        let (head, rest) = rest.split_first_chunk::<HEAD>()?;
        let secret = Zeroizing::new(mlkem1024::decapsulate(self.0.private_key(), &MlKem1024Ciphertext::from(*sealed)));
        let [opens, body] = ciphers(&secret, sealed, &self.1);
        let aad = bound(kind, packet.len())?;
        let head = opens.decrypt(&Nonce::<Aes256Gcm>::default(), Payload { msg: &head[..], aad: &aad }).ok()?;
        let (next, len) = head.split_first_chunk::<32>()?;
        let (len, wait) = len.split_first_chunk::<4>()?;
        let (len, wait) = (usize::try_from(u32::from_le_bytes(*len)).ok()?, u16::from_le_bytes(wait.try_into().ok()?));
        if wait > if kind == Kind::Ask { 0 } else { TAKEN } {
            return None;
        }
        let inside = body.decrypt(&Nonce::<Aes256Gcm>::default(), rest.get(..len.checked_add(SEAL)?)?).ok()?;
        let peeled = if *next == [0; 32] {
            let (len, message) = inside.split_first_chunk::<4>()?;
            Peeled::Last(message.get(..usize::try_from(u32::from_le_bytes(*len)).ok()?)?.to_vec())
        } else {
            Peeled::Next(*next, filled(inside, packet.len(), randomness))
        };
        Some((peeled, Back::of(&secret, sealed), wait))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_node_of_a_path_opens_one_layer_and_the_last_reads_the_message() {
        let nodes = [1, 2, 3].map(|seed| Keys::new([seed; 64], [seed; 32]));
        let (path, mut count) = (nodes.each_ref().map(|node| (*node.name(), node.public())), 0);
        let random = || {
            count += 1;
            [count; 32]
        };
        let (message, mut packet) = (vec![7; 5_000], vec![]);
        packet.clone_from(&wrap(&path, &[], &message, Kind::Packet, random).unwrap().0);
        assert_eq!(packet.len(), SIZES[1], "three layers and 5 kB do not fit the smallest size");
        // Invariant: the packet has one size on every link and shares no run of bytes with what it was before.
        for (at, node) in nodes.iter().enumerate() {
            // A layer is the node's alone, and a changed byte of it opens nothing.
            assert!(nodes[(at + 1) % 3].peel(&packet, Kind::Packet, &[9; 32]).is_none());
            let mut changed = packet.clone();
            changed[KEY + HEAD + 3] ^= 1;
            assert!(
                node.peel(&changed, Kind::Packet, &[9; 32]).is_none()
                    && node.peel(&packet[1..], Kind::Packet, &[9; 32]).is_none()
            );
            // Each node fills with bytes of its own: the same randomness twice would show as the same filling.
            match node.peel(&packet, Kind::Packet, &[10 + u8::try_from(at).unwrap(); 32]).unwrap().0 {
                Peeled::Next(next, inside) => {
                    assert_eq!((next, inside.len()), (path[at + 1].0, packet.len()));
                    assert!(!packet.windows(32).any(|run| inside.windows(32).any(|other| run == other)));
                    packet = inside;
                }
                Peeled::Last(read) => assert_eq!((at, read), (2, message.clone())),
            }
        }
        // The message fills the packet under its innermost layer, whatever its length, so no layer's head tells a
        // short one from a long one: the packet's last byte is the sealed body's, and a change to it opens nothing.
        let mut packet = wrap(&path[2..], &[], &[5; 10], Kind::Packet, || [4; 32]).unwrap().0;
        assert_eq!(packet.len(), SIZES[0]);
        let read = nodes[2].peel(&packet, Kind::Packet, &[9; 32]).map(|(peeled, ..)| peeled);
        assert_eq!(read, Some(Peeled::Last(vec![5; 10])));
        *packet.last_mut().unwrap() ^= 1;
        assert!(nodes[2].peel(&packet, Kind::Packet, &[9; 32]).is_none());
        // No path, a key that is not one, or more than the largest size holds: nothing is wrapped.
        assert!(wrap(&[], &[], &message, Kind::Packet, || [4; 32]).is_none());
        assert!(wrap(&[([1; 32], [0xff; KEY])], &[], &message, Kind::Packet, || [4; 32]).is_none());
        assert!(wrap(&path, &[], &vec![0; MOST + 1], Kind::Packet, || [4; 32]).is_none());
        assert!(wrap(&path, &[], &vec![0; MOST], Kind::Packet, || [4; 32]).is_some());
    }

    #[test]
    fn a_packet_padded_trimmed_or_handed_on_as_the_other_kind_opens_to_nothing() {
        let nodes = [1, 2, 3].map(|seed| Keys::new([seed; 64], [seed; 32]));
        let path = nodes.each_ref().map(|node| (*node.name(), node.public()));
        let (packet, _) = wrap(&path, &[], b"a stem", Kind::Packet, || [6; 32]).unwrap();
        assert_eq!(packet.len(), SIZES[0]);
        let Some((Peeled::Next(_, inside), ..)) = nodes[0].peel(&packet, Kind::Packet, &[7; 32]) else { panic!() };
        // The first node pads what it hands on to the next size, so the last would know the packet by it.
        let padded = filled(inside.clone(), SIZES[1], &[8; 32]);
        assert!(nodes[1].peel(&padded, Kind::Packet, &[9; 32]).is_none(), "padded");
        let trimmed = filled(inside[..SIZES[0] - 1].to_vec(), SIZES[0] - 1, &[8; 32]);
        assert!(nodes[1].peel(&trimmed, Kind::Packet, &[9; 32]).is_none(), "trimmed");
        assert!(nodes[1].peel(&inside, Kind::Ask, &[9; 32]).is_none(), "handed on as asking for an answer");
        assert!(nodes[1].peel(&inside, Kind::Packet, &[9; 32]).is_some());
        // One wrapped at the size the message needs is that size on every link.
        let (big, _) = wrap(&path, &[], &vec![1; SIZES[1]], Kind::Ask, || [6; 32]).unwrap();
        assert_eq!(big.len(), SIZES[2]);
        assert!(
            nodes[0].peel(&big, Kind::Packet, &[7; 32]).is_none() && nodes[0].peel(&big, Kind::Ask, &[7; 32]).is_some()
        );
    }

    #[test]
    fn a_node_that_names_another_nodes_key_opens_nothing_and_neither_does_the_other() {
        // `copier` names `honest`'s key in its notice: a layer sealed for the copier is sealed to the
        // honest node's key under the copier's name, which the copier cannot open and the honest node will not.
        let (honest, copier) = (Keys::new([1; 64], [1; 32]), Keys::new([2; 64], [2; 32]));
        let for_copier = wrap(&[(*copier.name(), honest.public())], &[], b"check", Kind::Packet, || [3; 32]).unwrap().0;
        assert!(
            copier.peel(&for_copier, Kind::Packet, &[4; 32]).is_none()
                && honest.peel(&for_copier, Kind::Packet, &[4; 32]).is_none()
        );
        let for_honest = wrap(&[(*honest.name(), honest.public())], &[], b"check", Kind::Packet, || [3; 32]).unwrap().0;
        assert_eq!(honest.peel(&for_honest, Kind::Packet, &[4; 32]).unwrap().0, Peeled::Last(b"check".to_vec()));
    }

    #[test]
    fn an_answer_comes_back_covered_on_every_link_and_only_the_sender_opens_it() {
        let nodes = [1, 2, 3].map(|seed| Keys::new([seed; 64], [seed; 32]));
        let path = nodes.each_ref().map(|node| (*node.name(), node.public()));
        let (mut packet, backs) = wrap(&path, &[], b"headers after block 7", Kind::Ask, || [3; 32]).unwrap();
        let mut theirs = vec![];
        for node in &nodes {
            let (peeled, back, _) = node.peel(&packet, Kind::Ask, &[8; 32]).unwrap();
            theirs.push(back);
            match peeled {
                Peeled::Next(_, inside) => packet = inside,
                Peeled::Last(asked) => assert_eq!(asked, b"headers after block 7"),
            }
        }
        // Three chunks: the last node seals, each before it covers, and each link sees other bytes.
        let answer: Vec<u8> = (0..2 * CHUNK).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let mut chunks: Vec<(u32, Vec<u8>)> = (0u32..).zip(super::answer(&theirs[2], &answer).unwrap()).collect();
        assert_eq!(chunks.len(), 3);
        for back in theirs[..2].iter().rev() {
            for (n, chunk) in &mut chunks {
                let before = chunk.clone();
                back.cover(*n, chunk);
                assert_eq!(chunk.len(), CHUNK);
                assert!(!before.windows(32).any(|run| chunk.windows(32).any(|other| run == other)));
            }
        }
        assert_eq!(super::chunks(&backs, &chunks[0].1), Some(3));
        assert_eq!(read(&backs, &chunks), Some(answer.clone()));
        // Not all come, out of order, or one changed: nothing is read.
        assert_eq!(read(&backs, &chunks[..2]), None);
        let mut swapped = chunks.clone();
        swapped.swap(0, 1);
        assert_eq!(read(&backs, &swapped), None);
        chunks[1].1[5] ^= 1;
        assert_eq!(read(&backs, &chunks), None);
        // An answer longer than `CHUNKS` chunks is not sent.
        assert!(super::answer(&theirs[2], &vec![0; CHUNKS as usize * CHUNK]).is_none());
    }

    #[test]
    fn each_node_reads_its_own_wait_and_none_is_held_longer_than_it_may() {
        let nodes = [1, 2, 3, 4].map(|seed| Keys::new([seed; 64], [seed; 32]));
        let path = nodes.each_ref().map(|node| (*node.name(), node.public()));
        // A path of four, as a check that comes home: the second node reads the same length as on a path of three, so
        // nothing it can read tells the two apart.
        let lengths = [&path[..3], &path[..]].map(|path| {
            let mut packet = wrap(path, &[30, 0, LONGEST], b"a stem", Kind::Packet, || [6; 32]).unwrap().0;
            let mut lengths = vec![];
            for (node, asked) in nodes.iter().zip([30, 0, LONGEST, 0]).take(path.len()) {
                let sealed = packet.first_chunk::<KEY>().unwrap();
                let secret = mlkem1024::decapsulate(node.0.private_key(), &MlKem1024Ciphertext::from(*sealed));
                let head = Payload { msg: &packet[KEY..KEY + HEAD], aad: &bound(Kind::Packet, packet.len()).unwrap() };
                let head = ciphers(&secret, sealed, node.name())[0].decrypt(&Nonce::<Aes256Gcm>::default(), head);
                lengths.push(head.unwrap()[32..36].to_vec());
                let (peeled, _, wait) = node.peel(&packet, Kind::Packet, &[7; 32]).unwrap();
                assert_eq!(wait, asked);
                if let Peeled::Next(_, inside) = peeled {
                    packet = inside;
                }
            }
            lengths
        });
        assert_eq!(lengths[0][..], lengths[1][..3]);
        // Longer than a node holds one, or a question held at all: dropped.
        let (long, _) = wrap(&path, &[TAKEN + 1], b"a stem", Kind::Packet, || [6; 32]).unwrap();
        let (asks, _) = wrap(&path, &[1], b"a question", Kind::Ask, || [6; 32]).unwrap();
        assert!(nodes[0].peel(&long, Kind::Packet, &[7; 32]).is_none());
        assert!(nodes[0].peel(&asks, Kind::Ask, &[7; 32]).is_none());
    }

    #[test]
    fn the_waits_are_drawn_with_no_memory_and_within_their_limits() {
        let drawn: Vec<[u16; 3]> =
            (0..4_000u32).map(|i| waits(&std::array::from_fn(|k| i.to_le_bytes()[k % 4]))).collect();
        let all: Vec<u64> = drawn.iter().flatten().map(|wait| u64::from(*wait)).collect();
        assert!(
            drawn.iter().all(|three| three.iter().sum::<u16>() <= HELD && three.iter().all(|wait| *wait <= LONGEST))
        );
        // The limits and whole seconds take a little off the mean of 20 seconds; of those held a mean wait, as many
        // wait another as of all waited the first: about 37 in 100.
        let mean = all.iter().sum::<u64>() / all.len() as u64;
        assert!((18..20).contains(&mean), "a mean of {mean}");
        let past = |seconds| all.iter().filter(|wait| **wait >= seconds).count();
        let (once, twice) = (past(20) * 100 / all.len(), past(40) * 100 / past(20));
        assert!((34..40).contains(&once) && (32..40).contains(&twice), "{once} and {twice} in 100");
    }
}
