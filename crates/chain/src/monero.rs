//! Merge mining with Monero (spec: "Consensus", merge mining): a block's work may be a Monero block's, when that
//! block's coinbase commits to this one. The header's `aux` then carries the Monero block's hashing blob in parts,
//! its coinbase transaction, the branch from the coinbase to Monero's transaction root, and the branch from this
//! chain's commitment to the root of the merge-mining tag, as `P2Pool` lays out several chains under one tag. The
//! work is RandomX over that blob under the key Monero mined it with, judged against this chain's difficulty.

use crate::Header;
use hash::{Tag, hash};
use sha2::Sha256;
use sha3::{Digest as _, Keccak256};

/// The most outputs a coinbase may have here: `P2Pool` pays every miner of its window in one.
const OUTPUTS: u64 = 4_096;

/// A Monero block that commits to a block of this chain, as the header's `aux` carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The RandomX key the Monero block was mined under: the ID of a Monero block, which this chain cannot check.
    pub seed: [u8; 32],
    /// The Monero block's header: major and minor version, time (varints), the previous block's ID, the nonce.
    pub head: Vec<u8>,
    /// Transactions in the Monero block, its coinbase included.
    pub count: u64,
    /// The coinbase: its prefix, then the one byte of its `RingCT` type, which is none.
    pub coinbase: Vec<u8>,
    /// The hashes beside the coinbase's on its way to the Monero block's transaction root, leaf first.
    pub branch: Vec<[u8; 32]>,
    /// The hashes beside this chain's commitment on its way to the root in the merge-mining tag, leaf first.
    pub aux: Vec<[u8; 32]>,
}

impl Block {
    /// The bytes `aux` holds: the seed, the head and the coinbase after their lengths, the count, the two branches
    /// after theirs.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.seed.to_vec();
        b.extend(u16::try_from(self.head.len()).unwrap_or(u16::MAX).to_le_bytes());
        b.extend(&self.head);
        b.extend(self.count.to_le_bytes());
        b.extend(u32::try_from(self.coinbase.len()).unwrap_or(u32::MAX).to_le_bytes());
        b.extend(&self.coinbase);
        for branch in [&self.branch, &self.aux] {
            b.push(u8::try_from(branch.len()).unwrap_or(u8::MAX));
            b.extend(branch.iter().flatten());
        }
        b
    }

    /// What `bytes` encode, or `None` unless they are exactly what [`Block::encode`] makes of something.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Block> {
        let (seed, b) = bytes.split_first_chunk::<32>()?;
        let (len, b) = b.split_first_chunk::<2>()?;
        let (head, b) = b.split_at_checked(usize::from(u16::from_le_bytes(*len)))?;
        let (count, b) = b.split_first_chunk::<8>()?;
        let (len, b) = b.split_first_chunk::<4>()?;
        let (coinbase, mut b) = b.split_at_checked(usize::try_from(u32::from_le_bytes(*len)).ok()?)?;
        let mut branch = || {
            let (n, rest) = b.split_first()?;
            let (hashes, rest) = rest.split_at_checked(32 * usize::from(*n))?;
            b = rest;
            Some(hashes.as_chunks::<32>().0.to_vec())
        };
        let (branch, aux) = (branch()?, branch()?);
        let count = u64::from_le_bytes(*count);
        let block = Block { seed: *seed, head: head.to_vec(), count, coinbase: coinbase.to_vec(), branch, aux };
        (b.is_empty() && block.encode() == bytes).then_some(block)
    }

    /// The key and the bytes RandomX hashes for this Monero block's work, if its coinbase commits to
    /// `commitment`: Monero's hashing blob, the header, the transaction root and the count.
    #[must_use]
    pub fn blob(&self, commitment: &[u8; 32]) -> Option<([u8; 32], Vec<u8>)> {
        let mut head = &self.head[..];
        let (_major, _minor, _time) = (varint(&mut head)?, varint(&mut head)?, varint(&mut head)?);
        if head.len() != 32 + 4 {
            return None;
        }
        let mut tx = &self.coinbase[..];
        let (prefix, extra) = coinbase(&mut tx)?;
        let (params, root) = tag(extra).filter(|_| tx.is_empty())?;
        if rooted(*commitment, slot(params), &self.aux)? != root {
            return None;
        }
        let hashes = [keccak(prefix), keccak(&[0]), [0; 32]].concat();
        let root = rooted(keccak(&hashes), (0, self.count), &self.branch)?;
        let mut blob = [&self.head[..], &root].concat();
        put(&mut blob, self.count);
        Some((self.seed, blob))
    }

    /// The Monero block whose bytes are `blob` (header, coinbase, the hashes of its other transactions), mined
    /// under `seed`, with `aux` the hashes beside this chain's commitment under its merge-mining tag, as `P2Pool`
    /// hands them over; `None` if the bytes are not such a block.
    #[must_use]
    pub fn from_blob(blob: &[u8], seed: [u8; 32], aux: Vec<[u8; 32]>) -> Option<Block> {
        let mut b = blob;
        let (_major, _minor, _time) = (varint(&mut b)?, varint(&mut b)?, varint(&mut b)?);
        let (_prev_and_nonce, mut b) = b.split_at_checked(32 + 4)?;
        let head = blob[..blob.len() - b.len()].to_vec();
        let start = b;
        let (prefix, ..) = coinbase(&mut b)?;
        let coinbase = start[..start.len() - b.len()].to_vec();
        let others = varint(&mut b)?;
        let (hashes, rest) = b.as_chunks::<32>();
        if !rest.is_empty() || u64::try_from(hashes.len()).ok()? != others {
            return None;
        }
        let mined = keccak(&[keccak(prefix), keccak(&[0]), [0; 32]].concat());
        let leaves: Vec<[u8; 32]> = std::iter::once(mined).chain(hashes.iter().copied()).collect();
        Some(Block { seed, head, count: others + 1, coinbase, branch: branch(&leaves, 0), aux })
    }
}

/// The RandomX keys a chain's merged blocks used last, to bound how long one key serves (audit #1, protocol 15): the
/// two most recently used, the later last, each with the time of its first block. Nothing a merged block says of
/// Monero is taken on trust, its height least: a forged height once raised the bar for every later merged block
/// and a forged key held a Monero epoch, so one merged block could shut honest merge mining out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// The two keys used last and when each was first used, the later last; zeros before the first merged block.
    pub keys: [(u64, [u8; 32]); 2],
}

/// How long a key serves from its first merged block, in seconds of this chain's time: two of Monero's epochs at
/// its pace (2 * 2,048 * 120 s, about 5.7 days), so Monero's own key always fits for as long as Monero uses it and
/// no key serves long enough for a dataset built once into hardware to pay.
pub const LIFE: u64 = 2 * 2_048 * 120;

impl Seen {
    /// What has been seen after a merged block at `time` whose Monero block is `block`, or `None` if its key has
    /// served longer than [`LIFE`]. A key not held is new and always fits, so no block can keep Monero's next key
    /// out; it costs a block's work, and a header that falls short costs its sender the link.
    #[must_use]
    pub fn next(&self, block: &Block, time: u64) -> Option<Seen> {
        let fresh = |(since, _): (u64, [u8; 32])| time.saturating_sub(since) <= LIFE;
        let [before, last] = self.keys;
        match block.seed {
            key if key == last.1 => fresh(last).then_some(*self),
            key if key == before.1 => fresh(before).then_some(Seen { keys: [last, before] }),
            key => Some(Seen { keys: [last, (time, key)] }),
        }
    }

    /// The bytes [`Seen::decode`] reads.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let [(first, one), (second, two)] = self.keys;
        [&first.to_le_bytes()[..], &one, &second.to_le_bytes(), &two].concat()
    }

    /// What [`Seen::encode`] wrote, from exactly `LEN` bytes.
    #[must_use]
    pub fn decode(b: &[u8; Seen::LEN]) -> Seen {
        let n = |at: usize| u64::from_le_bytes(std::array::from_fn(|i| b[at + i]));
        let key = |at: usize| std::array::from_fn(|i| b[at + i]);
        Seen { keys: [(n(0), key(8)), (n(40), key(48))] }
    }

    /// Bytes of a `Seen`.
    pub const LEN: usize = 80;
}

/// The hashes beside leaf `index` on its way to the root of Monero's tree of `leaves` (`tree_hash`), leaf first.
#[must_use]
pub fn branch(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let count = leaves.len();
    let (mut level, mut at, mut out) = (leaves.to_vec(), index, vec![]);
    if count >= 3 && !count.is_power_of_two() {
        let half = 1 << count.ilog2();
        let kept = 2 * half - count;
        if at >= kept {
            out.push(leaves[kept + ((at - kept) ^ 1)]);
            at = kept + (at - kept) / 2;
        }
        level = leaves[..kept].to_vec();
        level.extend(leaves[kept..].chunks(2).map(|two| keccak(&two.concat())));
    }
    while level.len() > 1 {
        out.push(level[at ^ 1]);
        level = level.chunks(2).map(|two| keccak(&two.concat())).collect();
        at /= 2;
    }
    out
}

/// What a Monero coinbase commits to for the block with header `h`: the first half of a hash of its ID.
#[must_use]
pub fn commitment(h: &Header) -> [u8; 32] {
    let merged = hash(Tag::Merged, &[b"block", &h.id()]);
    std::array::from_fn(|i| merged[i])
}

/// This chain's `unique_id` under `P2Pool`'s merge mining, which picks its place among the chains a tag holds.
#[must_use]
pub fn chain_id() -> [u8; 32] {
    let name: &[u8] = if cfg!(feature = "public-test-network") { b"null0z testnet 1" } else { b"null0z testnet 0" };
    let id = hash(Tag::Merged, &[b"chain", name]);
    std::array::from_fn(|i| id[i])
}

/// Monero's hash: Keccak-256 with Keccak's padding, `cn_fast_hash`.
fn keccak(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}

/// Puts `value` on the end of `out` as a Monero varint.
pub fn put(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value.to_le_bytes()[0] | 0x80);
        value >>= 7;
    }
    out.push(value.to_le_bytes()[0]);
}

/// A Monero varint from the front of `b`: seven bits a byte, low first, at most ten bytes.
fn varint(b: &mut &[u8]) -> Option<u64> {
    let mut value = 0_u64;
    for shift in (0..64).step_by(7) {
        let (byte, rest) = b.split_first()?;
        *b = rest;
        value |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// A version 2 coinbase's prefix and its extra field, taken from the front of `tx` with the `RingCT` type after them, which must be none: one input that makes coins, outputs to keys, the extra field.
fn coinbase<'a>(tx: &mut &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    let start: &'a [u8] = tx;
    let mut b = start;
    let (version, _unlock) = (varint(&mut b)?, varint(&mut b)?);
    let inputs = varint(&mut b)?;
    let (gen_tag, rest) = b.split_first()?;
    b = rest;
    if version != 2 || inputs != 1 || *gen_tag != 0xff {
        return None;
    }
    varint(&mut b)?; // the Monero height, which this chain cannot check
    let outputs = varint(&mut b)?;
    if outputs > OUTPUTS {
        return None;
    }
    for _ in 0..outputs {
        varint(&mut b)?; // the amount
        let (kind, rest) = b.split_first()?;
        b = rest.get(
            match kind {
                2 => 32, // to a key
                3 => 33, // to a key, with its view tag
                _ => return None,
            }..,
        )?;
    }
    let len = usize::try_from(varint(&mut b)?).ok()?;
    let (extra, rest) = b.split_at_checked(len)?;
    let prefix = &start[..start.len() - rest.len()];
    let (none, rest) = rest.split_first()?;
    *tx = rest;
    (*none == 0).then_some((prefix, extra))
}

/// The merge-mining tag in a coinbase's extra field: its parameters and root. The fields before it must be ones
/// Monero knows, and there must be one tag.
fn tag(mut extra: &[u8]) -> Option<(u64, [u8; 32])> {
    let mut found = None;
    while let Some((kind, rest)) = extra.split_first() {
        extra = rest;
        let len = match kind {
            0 => return found.filter(|_| extra.iter().all(|byte| *byte == 0)), // padding to the end
            1 => 32,                                                           // the transaction's public key
            4 => usize::try_from(varint(&mut extra)?).ok()?.checked_mul(32)?,  // further public keys
            2 | 3 => usize::try_from(varint(&mut extra)?).ok()?,               // a nonce, the tag
            _ => return None,
        };
        let (field, rest) = extra.split_at_checked(len)?;
        extra = rest;
        if *kind == 3 {
            let mut field = field;
            let params = varint(&mut field)?;
            let root: [u8; 32] = field.try_into().ok()?;
            if found.replace((params, root)).is_some() {
                return None;
            }
        }
    }
    found
}

/// This chain's place among the chains of a tag with parameters `params`, and their number, as `P2Pool` encodes
/// them: three bits for the width of the number, the number less one, then the nonce that spread the chains.
fn slot(params: u64) -> (u64, u64) {
    let width = (params & 7) + 1;
    let chains = ((params >> 3) & ((1 << width) - 1)) + 1;
    if chains == 1 {
        return (0, 1);
    }
    let nonce = u32::try_from((params >> (3 + width)) & 0xffff_ffff).unwrap_or(0);
    let lot: [u8; 32] = Sha256::digest([&chain_id()[..], &nonce.to_le_bytes(), b"m"].concat()).into();
    (u64::from(u32::from_le_bytes([lot[0], lot[1], lot[2], lot[3]])) % chains, chains)
}

/// The root of Monero's tree of `count` leaves (`tree_hash`) with `leaf` at `index`, from the hashes beside it,
/// if they are exactly as many as the tree has levels there. A count that is not a power of two pairs the last
/// leaves first, until one is left.
fn rooted(leaf: [u8; 32], (index, count): (u64, u64), branch: &[[u8; 32]]) -> Option<[u8; 32]> {
    let mut beside = branch.iter();
    let pair = |h: [u8; 32], right: bool, beside: &mut std::slice::Iter<[u8; 32]>| {
        let other = beside.next()?;
        Some(keccak(&if right { [&other[..], &h].concat() } else { [&h[..], other].concat() }))
    };
    let (mut h, mut at, mut width) = (leaf, index, count);
    if index >= count {
        return None;
    }
    if count >= 3 && !count.is_power_of_two() {
        let half = 1 << count.ilog2(); // the largest power of two below the count
        let kept = 2 * half - count;
        if at >= kept {
            h = pair(h, (at - kept) % 2 == 1, &mut beside)?;
            at = kept + (at - kept) / 2;
        }
        width = half;
    }
    while width > 1 {
        h = pair(h, at % 2 == 1, &mut beside)?;
        (at, width) = (at / 2, width / 2);
    }
    beside.next().is_none().then_some(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_count_of_keys_too_large_to_multiply_is_no_tag() {
        // 2^59 further public keys, 32 bytes each: the multiplication overflowed, and with overflow checks on a
        // header from any peer stopped the thread that read it (audit #123).
        assert_eq!(tag(&[4, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x08]), None);
    }

    /// Monero's `tree_hash`, written as its code is: the leaves after the first `2 * cnt - count` paired, then
    /// halved to one.
    fn tree_hash(leaves: &[[u8; 32]]) -> [u8; 32] {
        match leaves.len() {
            1 => leaves[0],
            2 => keccak(&leaves.concat()),
            count => {
                let mut cnt = 2;
                while cnt < count {
                    cnt <<= 1;
                }
                cnt >>= 1;
                let mut ints: Vec<[u8; 32]> = leaves[..2 * cnt - count].to_vec();
                ints.extend(leaves[2 * cnt - count..].chunks(2).map(|two| keccak(&two.concat())));
                while ints.len() > 1 {
                    ints = ints.chunks(2).map(|two| keccak(&two.concat())).collect();
                }
                ints[0]
            }
        }
    }

    /// A Monero block whose coinbase's tag has `params` and `root`, with `others` transactions beside it.
    fn monero(params: u64, root: [u8; 32], others: u64) -> Block {
        let mut tx = vec![2, 60, 1, 0xff];
        put(&mut tx, 3_000_000);
        tx.extend([1, 0xc0, 0x84, 0x3d, 3]);
        tx.extend([7; 32]);
        tx.push(9); // the view tag
        let mut extra = vec![1];
        extra.extend([5; 32]);
        let mut tag = vec![];
        put(&mut tag, params);
        tag.extend(root);
        extra.push(3);
        put(&mut extra, tag.len() as u64);
        extra.extend(tag);
        extra.extend([2, 4, 0, 0, 0, 0]); // a nonce the pool fills
        put(&mut tx, extra.len() as u64);
        tx.extend(extra);
        tx.push(0);
        let (prefix, ..) = coinbase(&mut &tx[..]).unwrap();
        let mined = keccak(&[keccak(prefix), keccak(&[0]), [0; 32]].concat());
        let leaves: Vec<[u8; 32]> =
            std::iter::once(mined).chain((0..others).map(|i| [i.to_le_bytes()[0]; 32])).collect();
        let mut head = vec![16, 0];
        put(&mut head, 1_765_000_000);
        head.extend([8; 32]);
        head.extend(77_u32.to_le_bytes());
        let (seed, count) = ([6; 32], others + 1);
        Block { seed, head, count, coinbase: tx, branch: branch(&leaves, 0), aux: vec![] }
    }

    fn header() -> Header {
        Header {
            aux: vec![],
            version: 1,
            height: 5,
            prev: [1; 64],
            time: 9,
            difficulty: 1_000,
            tree: [2; 64],
            txs: [3; 64],
            nonce: 0,
        }
    }

    /// RandomX as the tests have it: a hash that meets any difficulty, for the key and bytes `expected` names.
    fn only(expected: ([u8; 32], Vec<u8>)) -> impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32] {
        move |key, bytes| if (*key, bytes.to_vec()) == expected { [0; 32] } else { [0xff; 32] }
    }

    #[test]
    fn a_monero_block_that_commits_to_a_header_is_its_work_and_no_other_s() {
        let mut h = header();
        for others in [0, 1, 2, 5, 12] {
            let merged = monero(0, commitment(&h), others);
            h.aux = merged.encode();
            assert_eq!(Block::decode(&h.aux), Some(merged.clone()));
            let (seed, blob) = merged.blob(&commitment(&h)).unwrap();
            assert_eq!(seed, [6; 32]);
            assert!(blob.starts_with(&merged.head) && blob.len() == merged.head.len() + 33);
            assert!(crate::worked(&h, &[0; 32], only((seed, blob.clone()))));
            // Another header, the same proof: committed to the first.
            let other = Header { nonce: 1, ..h.clone() };
            assert!(!crate::worked(&other, &[0; 32], only((seed, blob.clone()))));
            // A coinbase changed by one byte is not the one the tree holds.
            let mut bent = merged.clone();
            bent.coinbase[5] ^= 1;
            assert!(bent.blob(&commitment(&h)).is_none_or(|(_, bent)| bent != blob));
            // A count that does not fit the branch.
            assert!(Block { count: others + 2, ..merged.clone() }.blob(&commitment(&h)).is_none_or(|(_, b)| b != blob));
        }
        // Not this chain's key: the Monero block's.
        h.aux = vec![];
        assert!(crate::worked(&h, &[4; 32], only(([4; 32], crate::blob(&h).to_vec()))));
        h.aux = vec![1, 2, 3];
        assert!(!crate::worked(&h, &[4; 32], |_, _| [0; 32]), "an aux that is no Monero block");
    }

    #[test]
    fn a_block_as_p2pool_hands_it_over_is_the_block_its_parts_make() {
        for others in [0_u64, 1, 2, 7] {
            let parts = monero(0, [4; 32], others);
            let mut blob = [&parts.head[..], &parts.coinbase].concat();
            put(&mut blob, others);
            blob.extend((0..others).flat_map(|i| [i.to_le_bytes()[0]; 32]));
            assert_eq!(Block::from_blob(&blob, [6; 32], vec![]), Some(parts.clone()));
            assert_eq!(Block::from_blob(&blob[..blob.len() - 1], [6; 32], vec![]), None);
            blob.push(0);
            assert_eq!(Block::from_blob(&blob, [6; 32], vec![]), None);
        }
    }

    #[test]
    fn a_chain_is_found_at_its_place_among_several_under_one_tag() {
        let h = header();
        // Three chains: width 2 bits, the number less one, then a nonce.
        let nonce = 41_u64;
        let params = 1 | (2 << 3) | (nonce << 5);
        let (place, chains) = slot(params);
        assert_eq!(chains, 3);
        let mut leaves = vec![[1; 32], [2; 32], [3; 32]];
        leaves[usize::try_from(place).unwrap()] = commitment(&h);
        let mut merged = monero(params, tree_hash(&leaves), 3);
        merged.aux = branch(&leaves, usize::try_from(place).unwrap());
        assert!(merged.blob(&commitment(&h)).is_some());
        let mut wrong = merged.clone();
        wrong.aux.reverse();
        assert!(wrong.blob(&commitment(&h)).is_none());
        assert_eq!(slot(0), (0, 1), "one chain: the tag's root is its commitment");
    }

    /// A Monero block at Monero height `height` mined under `seed`.
    fn at(height: u64, seed: u8) -> Block {
        let block = monero(0, [0; 32], 0);
        let mut coinbase = vec![2, 60, 1, 0xff];
        put(&mut coinbase, height);
        coinbase.extend(&block.coinbase[8..]);
        Block { seed: [seed; 32], coinbase, ..block }
    }

    #[test]
    fn any_new_key_fits_a_key_serves_for_its_life_and_no_merged_block_shuts_another_out() {
        let first = Seen::default().next(&at(10_000, 1), 1_000).unwrap();
        assert_eq!(first.keys[1], (1_000, [1; 32]), "the first merged block's key, from its time");
        assert_eq!(first.next(&at(10_005, 1), 1_100), Some(first), "the same key");
        assert!(first.next(&at(10_005, 1), 1_000 + LIFE + 1).is_none(), "a key past its life");
        // A forger names a height far on and a key of its own: neither keeps the honest key out (audit #1).
        let forged = first.next(&at(10_000 + 100_000, 9), 1_200).unwrap();
        assert_eq!(forged.keys, [first.keys[1], (1_200, [9; 32])]);
        let honest = forged.next(&at(10_010, 1), 1_300).unwrap();
        assert_eq!(honest.keys, [(1_200, [9; 32]), (1_000, [1; 32])], "the key used last moves last, its age kept");
        let both = honest.next(&at(10_010, 9), 1_400).unwrap().next(&at(10_010, 8), 1_500).unwrap();
        assert_eq!(both.keys, [(1_200, [9; 32]), (1_500, [8; 32])], "two new keys push the honest one out");
        let back = both.next(&at(10_400, 1), 1_600).unwrap();
        assert_eq!(back.keys[1], (1_600, [1; 32]), "and it comes back as new");
        assert_eq!(Seen::decode(&back.encode().try_into().unwrap()), back);
    }

    #[test]
    fn keccak_is_monero_s() {
        // cn_fast_hash of nothing: Keccak-256 with Keccak's padding, not SHA3-256's.
        let empty = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
        assert_eq!(keccak(b"").iter().fold(String::new(), |hex, b| hex + &format!("{b:02x}")), empty);
    }

    #[test]
    fn every_leaf_of_every_tree_up_to_33_reaches_the_root() {
        for count in 1..=33_u64 {
            let leaves: Vec<[u8; 32]> = (0..count).map(|i| [u8::try_from(i).unwrap(); 32]).collect();
            let at = |index: usize| (u64::try_from(index).unwrap(), count);
            let root = tree_hash(&leaves);
            for (index, leaf) in leaves.iter().enumerate() {
                let beside = branch(&leaves, index);
                assert_eq!(rooted(*leaf, at(index), &beside), Some(root), "{index} of {count}");
                assert!(beside.is_empty() || rooted(*leaf, at(index), &beside[1..]).is_none());
                let mut more = beside.clone();
                more.push([0; 32]);
                assert_eq!(rooted(*leaf, at(index), &more), None);
            }
        }
    }
}
