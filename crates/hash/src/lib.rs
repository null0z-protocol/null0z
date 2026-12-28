//! The coin's one hash: TupleHash256 (NIST SP 800-185) with a 512-bit output.
//!
//! Commitments, nullifiers, owner tags, tree nodes and block IDs are all `hash(tag, parts)` (spec: "Cryptographic
//! stack"). The tag is the cSHAKE customization string, so no two uses can stand in for each other ("Domain
//! separation"), and each part is length-encoded, so `("a", "bc")` and `("ab", "c")` hash apart.
//!
//! Beside it stands [`second`], BLAKE2b-512 under a name (RFC 7693; protocol 14, SHA-512 before): the hash of the
//! shadow commitments, which hold if Keccak falls (spec: "Changing a primitive quickly"). Its design owes nothing
//! to the standards body behind SHAKE256, ML-KEM and ML-DSA.

use blake2::{Blake2b512, Digest as _};
use cshake::CShake256;
use cshake::digest::{ExtendableOutput, Update};
use keccak::Keccak;

/// A 512-bit digest: only 512-bit outputs give category 5 collision resistance (spec: "Why 512-bit digests").
pub type Digest = [u8; 64];

/// What a hash is for. Every use has its own tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag {
    /// Note commitment `cm`.
    Cm,
    /// Nullifier `nf`.
    Nf,
    /// Nullifier of a note of value 0, which need not be in the tree, so it can never be a real note's.
    Dummy,
    /// An output's `rho`, from the transaction's first nullifier, so nullifiers never repeat.
    Rho,
    /// Owner tag, binding both spend keys and `nk`.
    Owner,
    /// Merkle tree node.
    Node,
    /// A leaf of the note tree: an output's two commitments as one.
    Leaf,
    /// Note encryption key and randomness, from the ML-KEM shared secret.
    Enc,
    /// Block ID, the hash of its header.
    Block,
    /// A key derived from the wallet seed.
    Key,
    /// Transaction ID: what the spend keys sign and the proof binds.
    Tx,
    /// The hidden half of a commitment: owner tag, `r` and lock.
    Inner,
    /// The note another is sold for, as that one's lock names it (spec: "Private sales").
    Sale,
    /// A private contract's program (spec: "Private contracts").
    Rule,
    /// A private contract's state.
    RuleState,
    /// What a caller tells a private contract's program, as the program is given it beside the words themselves.
    RuleTold,
    /// The owner of a private contract's note: its program, its state and its key.
    RuleOwner,
    /// The pad of such a note's seal under the contract's key.
    RuleKey,
    /// The pad of its seal for whom the note goes back to.
    RuleBack,
    /// Commitment to a block's coinbase and transactions, each proof by its hash.
    Txs,
    /// Transparent address `t_addr`, from the hashes of its two public keys.
    TAddr,
    /// A transparent public key as its address commits to it.
    TKey,
    /// Checksum of an address written as text.
    Check,
    /// The masks of [`jumble`].
    Jumble,
    /// The proof of work a transaction carries to be relayed.
    Stamp,
    /// The keys of a link between two nodes, from the ML-KEM shared secret.
    Link,
    /// A link's name, from what its two ends sent to open it: what an end signs to show the other who it is.
    /// And a node's, from its identity key: what a peer pins.
    Name,
    /// A node's name on a path, and the keys of a layer wrapped for it (`crates/route`).
    Route,
    /// A proof as a block commits to it: what stands where the proof has been dropped.
    Light,
    /// What an owner tag holds of the nullifier key (spec: "Keys and addresses").
    NkCm,
    /// A transparent address k of n keys sign for (spec: "Multisignature addresses").
    TMulti,
    /// A transparent address under a hash lock: its owner's with the secret, the refund's from a height.
    TLocked,
    /// A contract's transparent address: the hash of its code.
    TContract,
    /// A full contract's transparent address: its program and the first coin of who put it on the chain.
    TFull,
    /// What a full contract's program is on the chain.
    Program,
    /// What a block's calls to full contracts came to.
    Calls,
    /// What an owner tag or a transparent address holds of the enroll secret (spec: "A third switch").
    EnrollCm,
    /// What a transparent address holds beside its ML-DSA key: its SLH-DSA key's hash and its enroll commitment.
    TOther,
    /// The treasury's coin of a block, as a transparent input names it: no transaction made it.
    Treasury,
    /// A miner's reward paid in the open (`coinbase::public`).
    Mined,
    /// A header without its nonce, as its work blob carries it (`chain::blob`).
    Head,
    /// A released file, as its signatures name it.
    Release,
    /// A relay's notice, as its lasting key signs it, and the address no key opens that a relay's bond names.
    Relay,
    /// The lot that draws the relay a checker checks in a stretch, from its step and the stretch's first block.
    Lot,
    /// The seed of a relay's chain of steps, from its lasting identity's secret.
    CheckSeed,
    /// One step of a relay's chain, from the one before: each stretch opens the next one down.
    CheckStep,
    /// The seed of a relay's chain of links for its places in the draw, from its lasting identity's secret.
    LinkSeed,
    /// A relay's report on the relays it checked, as its lasting key signs it.
    Report,
    /// The root a header carries over every pool's tree (spec: "The pool schedule").
    Pools,
    /// What an owner tag holds of the move key, which may only move notes to the same owner (protocol 16).
    Move,
    /// The state a wallet with no notes has at a release's checkpoint, which the release carries
    /// (`chain::CHECKPOINT`).
    Checkpoint,
    /// The state a block is built on, as its header names it (spec: "The state in every block").
    State,
    /// What of that state a wallet needs.
    StateWallet,
    /// What of it only a node needs.
    StateNode,
    /// Where something stands in it: its kind and its name.
    Entry,
    /// What stands there.
    Content,
    /// A group of the nullifiers spent (`tree::Set`).
    SetSpent,
    /// A group of the entries.
    SetEntries,
    /// A group of the relays' bonds.
    SetBonds,
    /// The two halves of a set with more entries than a group has.
    Fork,
    /// A relay's word that it saw a payment of these coins first, as its lasting key signs it.
    Lock,
    /// A bond's return: its kind, the posting's first input and which return, so no other note shares its `rho`.
    Returned,
    /// A site's request to sign in, as the key of a transparent address signs it.
    Login,
    /// A relay's vote for a block after an earlier one, as its lasting key signs it.
    Vote,
    /// What a contract's code hashes: under a tag no rule of the chain uses.
    Contract,
    /// What a contract's code draws from: a block's ID (`contract::chance`).
    Chance,
    /// In what order relays propose the block after a final one (`turns::order`).
    Order,
    /// Which relay a place of the draw is (`turns::holder`).
    Place,
    /// One link of a relay's chain for its places, from the one before.
    PlaceLink,
    /// The draw's value, from the one before and a link.
    PlaceValue,
    /// A part of a relay's block, as the block's root takes it (`state::Block::txs_root`).
    Part,
    /// A transparent input's keys and signatures, as a block's root takes them in their place (`tx::TInput`).
    Signed,
    /// The first half of what a note says a token or an object is (`tx::Asset::id`).
    Asset,
    /// A file of what a relay signed last (`node`): whether it was written whole. No rule of the chain uses it.
    Kept,
    /// A file an NFT names, its pieces and the hashes over them (`crates/nft`): under a tag no rule of the chain uses.
    File,
}

/// What a second hash is for: the shadow of a [`Tag`]'s use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Second {
    /// `cm2`, an output's second commitment.
    Cm,
    /// `inner2`, its hidden half: the second owner tag, `r` and lock.
    Inner,
    /// `owner2`, an address's second owner tag.
    Owner,
    /// What `owner2` holds of the nullifier key.
    Nk,
    /// What `owner2` holds of the enroll secret.
    Enroll,
    /// What `owner2` holds of the move key.
    Move,
    /// The second half of a transparent address.
    TAddr,
    /// The second half of what a transparent address holds beside its ML-DSA key.
    TOther,
    /// The second half of a transparent address k of n keys sign for.
    TMulti,
    /// The second half of a transparent address under a hash lock.
    TLocked,
    /// The second half of a contract's transparent address.
    TContract,
    /// The second half of a full contract's transparent address.
    TFull,
    /// The second half of what a note says a token or an object is.
    Asset,
    /// The second owner tag of a private contract's note.
    Rule,
}

/// Hashes `parts` under `tag`.
#[must_use]
pub fn hash(tag: Tag, parts: &[&[u8]]) -> Digest {
    tuple_hash(name(tag), parts)
}

/// Jumbles `bytes` in place, or undoes it with `undo`: four Feistel rounds over the two halves (the left at most
/// 64 bytes), each masking one half with hashes of the other. Every byte out depends on every byte in, so an address
/// written as text cannot be matched at its two ends, as people compare, without matching all of it: a lookalike
/// costs a search over whole addresses (Zcash's `F4Jumble`, under this hash).
pub fn jumble(bytes: &mut [u8], undo: bool) {
    let (left, right) = bytes.split_at_mut((bytes.len() / 2).min(64));
    let rounds = if undo { [3, 2, 1, 0] } else { [0, 1, 2, 3] };
    for round in rounds {
        if round % 2 == 0 { mask(right, round, left) } else { mask(left, round, right) }
    }
}

/// XORs into `into` the hashes of `from` for `round`, one 64-byte block each.
fn mask(into: &mut [u8], round: u8, from: &[u8]) {
    for (block, chunk) in (0_u64..).zip(into.chunks_mut(64)) {
        let pad = hash(Tag::Jumble, &[&[round], &block.to_le_bytes(), from]);
        chunk.iter_mut().zip(pad).for_each(|(byte, pad)| *byte ^= pad);
    }
}

/// Hashes two digests under `tag` in one Keccak permutation: cSHAKE256 of `a || b`, no length encoding.
///
/// Fixed-length input needs no encoding to be unambiguous, and skipping it keeps the 128 bytes inside one
/// permutation's 136-byte rate. That matters in the spend proof, which hashes 40 tree nodes and a nullifier per input.
#[must_use]
pub fn pair(tag: Tag, a: &Digest, b: &Digest) -> Digest {
    let mut sponge = CShake256::new_with_function_name(b"", name(tag));
    sponge.update(a);
    sponge.update(b);
    let mut out = [0; 64];
    sponge.finalize_xof_into(&mut out);
    out
}

/// The Keccak state `pair` starts from: cSHAKE256's once it has absorbed `tag`. `pair` XORs its 128 bytes and the
/// padding into it and permutes once; the spend circuit does the same, with this as a constant.
#[must_use]
pub fn pair_start(tag: Tag) -> [u64; 25] {
    start(b"", tag)
}

/// The Keccak state `hash` starts from: its parts, each behind its length, are absorbed from here.
#[must_use]
pub fn hash_start(tag: Tag) -> [u64; 25] {
    start(b"TupleHash", tag)
}

/// cSHAKE256's state once it has absorbed its function name and `tag`: one block, permuted.
fn start(function: &[u8], tag: Tag) -> [u64; 25] {
    let bits = |s: &[u8]| left_encode(s.len() as u64 * 8);
    // bytepad(encode_string(function) || encode_string(tag), 136), where 136 is the rate.
    let mut block = [0u8; 136];
    let prefix = [&[1, 136], &bits(function)[..], function, &bits(name(tag)), name(tag)].concat();
    block[..prefix.len()].copy_from_slice(&prefix);
    let mut state = [0u64; 25];
    for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
        *lane = u64::from_le_bytes(*bytes);
    }
    Keccak::new().with_f1600(|f| f(&mut state));
    state
}

/// The second hash of `parts` under `name`: BLAKE2b-512, unkeyed, of a block that holds the name, then the parts
/// end to end. No lengths are encoded, so every use gives parts of fixed lengths, or one alone of any; the spend
/// circuit hashes the same bytes. Every use has parts, so the name's block is never the last.
#[must_use]
pub fn second(name: Second, parts: &[&[u8]]) -> Digest {
    Blake2b512::digest([&[&named(name)[..]], parts].concat().concat()).into()
}

/// BLAKE2b-512's state once it has taken the block of `name`: where [`second`] goes on from, a constant of the
/// spend circuit.
#[must_use]
pub fn second_start(name: Second) -> [u64; 8] {
    let mut start = BLAKE2B_IV;
    start[0] ^= 0x0101_0040; // the parameter block: a 64-byte digest, no key, sequential
    let block = named(name);
    let words = core::array::from_fn(|i| u64::from_le_bytes(block.as_chunks::<8>().0[i]));
    blake2b_compress(&start, &words, 128, false)
}

/// The initial words of `BLAKE2b`, SHA-512's.
#[rustfmt::skip]
const BLAKE2B_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b, 0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f, 0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179,
];

/// The order a round reads the message's words in (RFC 7693, section 2.7).
#[rustfmt::skip]
const SIGMA: [[usize; 16]; 10] = [
    [ 0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15],
    [14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3],
    [11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4],
    [ 7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8],
    [ 9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13],
    [ 2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9],
    [12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11],
    [13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10],
    [ 6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5],
    [10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0],
];

/// The compression of `BLAKE2b` (RFC 7693, section 3.2): the state after the message words `m`, `t` bytes taken in all,
/// `last` for the final block. Only for [`second_start`]; [`second`] is the `blake2` crate's, which keeps it to itself.
fn blake2b_compress(h: &[u64; 8], m: &[u64; 16], t: u64, last: bool) -> [u64; 8] {
    let mut v = [0; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t;
    if last {
        v[14] = !v[14];
    }
    for s in SIGMA.iter().cycle().take(12) {
        for (g, [a, b, c, d]) in [
            [0, 4, 8, 12],
            [1, 5, 9, 13],
            [2, 6, 10, 14],
            [3, 7, 11, 15],
            [0, 5, 10, 15],
            [1, 6, 11, 12],
            [2, 7, 8, 13],
            [3, 4, 9, 14],
        ]
        .into_iter()
        .enumerate()
        {
            for (x, r1, r2) in [(m[s[2 * g]], 32, 24), (m[s[2 * g + 1]], 16, 63)] {
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
                v[d] = (v[d] ^ v[a]).rotate_right(r1);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(r2);
            }
        }
    }
    core::array::from_fn(|i| h[i] ^ v[i] ^ v[i + 8])
}

/// The block [`second`] hashes first: the name, then zeros.
#[rustfmt::skip]
fn named(name: Second) -> [u8; 128] {
    let name: &[u8] = match name {
        Second::Cm        => b"cm2",
        Second::Inner     => b"inner2",
        Second::Owner     => b"owner2",
        Second::Nk        => b"nk2",
        Second::Enroll    => b"enroll2",
        Second::Move      => b"move2",
        Second::TAddr     => b"t_addr2",
        Second::TOther    => b"t_other2",
        Second::TMulti    => b"t_multi2",
        Second::TLocked   => b"t_locked2",
        Second::TContract => b"t_contract2",
        Second::TFull     => b"t_full2",
        Second::Asset     => b"asset2",
        Second::Rule      => b"rule2",
    };
    let mut block = [0; 128];
    block[..name.len()].copy_from_slice(name);
    block
}

/// SHAKE128 (`rate` 168) or SHAKE256 (136): `input` taken in `rate` bytes a permutation, then given out for as long
/// as it is read. ML-DSA's own hash, which the spend circuit follows step by step (spec: "Transaction and spend
/// circuit", statement 4); the coin's hashes are [`hash`] and [`pair`].
pub fn shake(rate: usize, input: &[u8]) -> impl Iterator<Item = u8> + use<> {
    let (mut state, mut padded) = ([0u64; 25], [input, &[0x1f]].concat());
    padded.resize(padded.len().next_multiple_of(rate), 0);
    if let Some(last) = padded.last_mut() {
        *last ^= 0x80;
    }
    for block in padded.chunks(rate) {
        for (i, byte) in block.iter().enumerate() {
            state[i / 8] ^= u64::from(*byte) << (8 * (i % 8));
        }
        Keccak::new().with_f1600(|f| f(&mut state));
    }
    std::iter::repeat_with(move || {
        let out: Vec<u8> = state.iter().flat_map(|word| word.to_le_bytes()).take(rate).collect();
        Keccak::new().with_f1600(|f| f(&mut state));
        out
    })
    .flatten()
}

/// The tag as the customization string. `hash` and `pair` also differ in cSHAKE's function name, so they never meet.
#[rustfmt::skip]
fn name(tag: Tag) -> &'static [u8] {
    match tag {
        Tag::Cm          => b"cm",
        Tag::Nf          => b"nf",
        Tag::Dummy       => b"dummy",
        Tag::Rho         => b"rho",
        Tag::Owner       => b"owner",
        Tag::Node        => b"node",
        Tag::Leaf        => b"leaf",
        Tag::Enc         => b"enc",
        Tag::Block       => b"block",
        Tag::Key         => b"key",
        Tag::Tx          => b"tx",
        Tag::Inner       => b"inner",
        Tag::Sale        => b"sale",
        Tag::Rule        => b"rule",
        Tag::RuleState   => b"rule_state",
        Tag::RuleTold    => b"rule_told",
        Tag::RuleOwner   => b"rule_owner",
        Tag::RuleKey     => b"rule_key",
        Tag::RuleBack    => b"rule_back",
        Tag::Txs         => b"txs",
        Tag::TAddr       => b"t_addr",
        Tag::TKey        => b"t_key",
        Tag::Check       => b"check",
        Tag::Jumble      => b"jumble",
        Tag::Stamp       => b"stamp",
        Tag::Link        => b"link",
        Tag::Name        => b"name",
        Tag::Route       => b"route",
        Tag::Light       => b"light",
        Tag::NkCm        => b"nk_cm",
        Tag::TMulti      => b"t_multi",
        Tag::TLocked     => b"t_locked",
        Tag::TContract   => b"t_contract",
        Tag::TFull       => b"t_full",
        Tag::Program     => b"program",
        Tag::Calls       => b"calls",
        Tag::EnrollCm    => b"enroll_cm",
        Tag::TOther      => b"t_other",
        Tag::Treasury    => b"treasury",
        Tag::Mined       => b"mined",
        Tag::Head        => b"head",
        Tag::Release     => b"release",
        Tag::Relay       => b"relay",
        Tag::Lot         => b"lot",
        Tag::CheckSeed   => b"check_seed",
        Tag::CheckStep   => b"check_step",
        Tag::LinkSeed    => b"link_seed",
        Tag::Report      => b"report",
        Tag::Pools       => b"pools",
        Tag::Move        => b"move",
        Tag::Checkpoint  => b"checkpoint",
        Tag::State       => b"state",
        Tag::StateWallet => b"state_wallet",
        Tag::StateNode   => b"state_node",
        Tag::Entry       => b"entry",
        Tag::Content     => b"content",
        Tag::SetSpent    => b"set_spent",
        Tag::SetEntries  => b"set_entries",
        Tag::SetBonds    => b"set_bonds",
        Tag::Fork        => b"fork",
        Tag::Lock        => b"lock",
        Tag::Returned    => b"returned",
        Tag::Login       => b"login",
        Tag::Vote        => b"vote",
        Tag::Contract    => b"contract",
        Tag::Chance      => b"chance",
        Tag::Order       => b"order",
        Tag::Place       => b"place",
        Tag::PlaceLink   => b"place_link",
        Tag::PlaceValue  => b"place_value",
        Tag::Part        => b"part",
        Tag::Signed      => b"signed",
        Tag::Asset       => b"asset",
        Tag::Kept        => b"kept",
        Tag::File        => b"file",
    }
}

/// TupleHash256 with a 512-bit output and customization string `s`.
fn tuple_hash(s: &[u8], parts: &[&[u8]]) -> Digest {
    let mut sponge = CShake256::new_with_function_name(b"TupleHash", s);
    for part in parts {
        sponge.update(&left_encode(part.len() as u64 * 8));
        sponge.update(part);
    }
    sponge.update(&right_encode(512));
    let mut out = [0; 64];
    sponge.finalize_xof_into(&mut out);
    out
}

/// `x` as its shortest big-endian bytes (at least one), followed by their count.
fn right_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let zeros = bytes[..7].iter().take_while(|&&b| b == 0).count();
    let mut out = bytes[zeros..].to_vec();
    out.extend(u8::try_from(8 - zeros));
    out
}

/// The same with the count in front.
fn left_encode(x: u64) -> Vec<u8> {
    let mut out = right_encode(x);
    out.rotate_right(1);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[expect(clippy::format_collect, reason = "test output only, speed does not matter")]
    fn hex(d: Digest) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    const A: &[u8] = &[0x00, 0x01, 0x02];
    const B: &[u8] = &[0x10, 0x11, 0x12, 0x13, 0x14, 0x15];
    const C: &[u8] = &[0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];

    /// NIST SP 800-185 TupleHash256 samples #4 to #6 (values from pycryptodome 4.7.0, which tests against them).
    #[test]
    fn nist_samples() {
        assert_eq!(
            hex(tuple_hash(b"", &[A, B])),
            "cfb7058caca5e668f81a12a20a2195ce97a925f1dba3e7449a56f82201ec6073\
             11ac2696b1ab5ea2352df1423bde7bd4bb78c9aed1a853c78672f9eb23bbe194"
        );
        assert_eq!(
            hex(tuple_hash(b"My Tuple App", &[A, B])),
            "147c2191d5ed7efd98dbd96d7ab5a11692576f5fe2a5065f3e33de6bba9f3aa1\
             c4e9a068a289c61c95aab30aee1e410b0b607de3620e24a4e3bf9852a1d4367e"
        );
        assert_eq!(
            hex(tuple_hash(b"My Tuple App", &[A, B, C])),
            "45000be63f9b6bfd89f54717670f69a9bc763591a4f05c50d68891a744bcc6e7\
             d6d5b5e82c018da999ed35b0bb49c9678e526abd8e85c13ed254021db9e790ce"
        );
    }

    #[test]
    fn jumbling_is_undone_and_one_byte_changes_both_ends() {
        let plain: Vec<u8> = (0..=255).cycle().take(1_700).collect();
        let mut jumbled = plain.clone();
        jumble(&mut jumbled, false);
        let mut back = jumbled.clone();
        jumble(&mut back, true);
        assert_eq!(back, plain);
        let mut other = plain.clone();
        other[900] ^= 1;
        jumble(&mut other, false);
        let (first, last) = (|b: &[u8]| b[..8].to_vec(), |b: &[u8]| b[b.len() - 8..].to_vec());
        assert!(first(&other) != first(&jumbled) && last(&other) != last(&jumbled));
    }

    #[test]
    fn tag_is_the_customization() {
        assert_eq!(
            hex(hash(Tag::Cm, &[b"a", b"bc"])),
            "499b03c19513147b2843154e197235ea38d0df91e2e568286068ea2ca11cd7af\
             eb9dd5bb0a66ff9b6011f983e8936e2e373403a6c0427f638ebc05fb470fdc9e"
        );
    }

    /// Two uses under one name would share their hashes: every name in the tables above is given once.
    #[test]
    fn no_two_uses_share_a_name() {
        let names: Vec<&str> =
            include_str!("lib.rs").lines().filter_map(|line| line.split_once("=> b\"")).map(|l| l.1).collect();
        let once: std::collections::BTreeSet<_> = names.iter().collect();
        assert!(names.len() > 50 && once.len() == names.len());
    }

    /// cSHAKE256 with customization "node", from pycryptodome 4.7.0.
    #[test]
    fn pair_is_plain_cshake() {
        assert_eq!(
            hex(pair(Tag::Node, &[1; 64], &[2; 64])),
            "ea7e0bd46429c15b1d934d9daabd34d3bd07bd2adfbfcef84812ad6fef4f253e\
             54b3a61b3dba3769fa860d086b62f46d56ba1604dd08cc2563bcfe01a400dc5c"
        );
        assert_ne!(pair(Tag::Node, &[1; 64], &[2; 64]), hash(Tag::Node, &[&[1; 64], &[2; 64]]));
    }

    #[test]
    fn parts_and_tags_never_run_together() {
        assert_ne!(hash(Tag::Cm, &[b"a", b"bc"]), hash(Tag::Cm, &[b"ab", b"c"]));
        assert_ne!(hash(Tag::Cm, &[b"x"]), hash(Tag::Nf, &[b"x"]));
    }

    #[test]
    fn encodings() {
        assert_eq!(right_encode(0), [0, 1]);
        assert_eq!(left_encode(512), [2, 2, 0]);
    }

    /// `pair` is one permutation of `pair_start` with the data and cSHAKE's padding mixed in by XOR, as the circuit
    /// has it.
    #[test]
    fn pair_is_one_permutation() {
        let (a, b) = ([0x11; 64], [0x22; 64]);
        for tag in [Tag::Node, Tag::Leaf, Tag::Nf, Tag::Dummy] {
            let mut state = pair_start(tag);
            for (lane, bytes) in state.iter_mut().zip([a, b].as_flattened().as_chunks::<8>().0) {
                *lane ^= u64::from_le_bytes(*bytes);
            }
            state[16] ^= 0x8000_0000_0000_0004;
            Keccak::new().with_f1600(|f| f(&mut state));
            let out: Vec<u8> = state[..8].iter().flat_map(|lane| lane.to_le_bytes()).collect();
            assert_eq!(out, pair(tag, &a, &b));
        }
    }

    /// BLAKE2b-512 of "abc" is RFC 7693's Appendix A; the name's block and "abc" is Python's hashlib; and `second`
    /// goes on from `second_start`.
    #[test]
    fn second_is_blake2b_under_a_name() {
        assert_eq!(
            hex(Blake2b512::digest(b"abc").into()),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(
            hex(second(Second::Cm, &[b"a", b"bc"])),
            "1ffd3ed256343741330ac87b239f5eac97fd6647239e666174c508a5cf739dff\
             aa8c8ad07d2c598a6813ae27d2bb1950de4f7961e2586f011732445e6a6750bf"
        );
        assert_ne!(second(Second::Cm, &[b"abc"]), second(Second::Inner, &[b"abc"]));
        // One more block from the start: "abc" and zeros, the last, 131 bytes in all.
        let mut block = [0; 16];
        block[0] = u64::from_le_bytes(*b"abc\0\0\0\0\0");
        let state = blake2b_compress(&second_start(Second::Cm), &block, 131, true);
        let out: Vec<u8> = state.iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(out, second(Second::Cm, &[b"abc"]));
    }

    /// `hash` is `hash_start` with the encoded parts, the output length and the padding absorbed.
    #[test]
    fn hash_goes_on_from_its_start() {
        let part = [0x33; 100];
        let message = [&left_encode(800)[..], &part, &right_encode(512), &[4]].concat();
        let mut block = [0u8; 136];
        block[..message.len()].copy_from_slice(&message);
        block[135] = 0x80;
        let mut state = hash_start(Tag::Cm);
        for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        Keccak::new().with_f1600(|f| f(&mut state));
        let out: Vec<u8> = state[..8].iter().flat_map(|lane| lane.to_le_bytes()).collect();
        assert_eq!(out, hash(Tag::Cm, &[&part]));
    }
}
