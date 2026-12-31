//! Block headers, proof-of-work difficulty and timestamp rules (spec: "Monetary policy" and "Consensus").
//!
//! Difficulty is retargeted every block by ASERT from the chain's first block (aserti3-2d's absolute form, protocol
//! 14), with a fall within a long wait: a function of four numbers, so no rounding compounds from block to block.

use hash::{Digest, Tag, hash};

/// Seconds between blocks: 5 on the test network, 60 on the public one.
pub const TARGET: u64 = if cfg!(feature = "test-network") {
    5
} else if cfg!(feature = "public-test-network") {
    60
} else {
    300
};
/// ASERT's half-life: a chain a half-life behind its schedule has its difficulty halved. Thirty-six targets, three
/// hours at 300 s (protocol 14; twelve before): a miner that comes in while the difficulty is low and leaves when it
/// is high gains at most 9.5% a hash over those always there, against 20% at one hour and 7.3% at six, while
/// recovery after a large miner leaves grows with it (`docs/difficulty.md`; tested). Provisional.
pub const HALF_LIFE: u64 = 36 * TARGET;
/// The wait past which the difficulty a block needs falls as its time goes on, one half for every `HALF_LIFE`: six
/// targets, half an hour at 300 s, longer than all but one wait in four hundred while the hash rate holds.
pub const WAIT: u64 = 6 * TARGET;
/// How far ahead of a node's clock a block's time may be: two targets (2026-12-11; three times that before).
/// A block's own time lowers what it needs after a long wait, so a time set ahead gains at most this much of a
/// half-life: 2^(-1/18), 3.8% easier, once (a ninth at the one-hour half-life before protocol 14). Provisional.
pub const FUTURE_LIMIT: u64 = 2 * TARGET;
/// Blocks whose median time the next block must pass.
pub const MEDIAN_OF: usize = 11;
/// The first block's difficulty, and the floor.
pub const START: u64 = 1;
/// The block ASERT is anchored at for good (as Bitcoin Cash anchored at its fork): until it,
/// ASERT from the first block at `START` with the short half-life `RAMP`, which reaches any miners' rate within it;
/// after it, ASERT from its time and difficulty with `HALF_LIFE`. Anchored at `START` for good, a chain had to run
/// `HALF_LIFE` times `log2` of the miners' hashes a target ahead of its schedule, days at Monero's rate, and stayed
/// there. A day at 300 s. Provisional.
pub const ANCHOR: u64 = 288;
/// ASERT's half-life until `ANCHOR`: four targets, so a chain runs about `4 * log2(hashes a target)` targets ahead
/// while it climbs, 160 at five billion hashes a second, and has settled well before `ANCHOR`.
pub const RAMP: u64 = 4 * TARGET;
/// Blocks a RandomX key lasts: Monero's number.
pub const EPOCH: u64 = 2_048;
/// Blocks between the one whose ID becomes the key and the first mined under it: Monero's number.
pub const LAG: u64 = 64;

/// Block 0's time (spec: "Consensus"): the launch's, and on the public test network its last reset's, written into
/// each release. Placeholders on the main network and the local test network until the launch. A chain is reckoned
/// from it, so one that starts long after it runs at `START` until it is back on its schedule.
pub const GENESIS_TIME: u64 = if cfg!(feature = "test-network") {
    2_000_000
} else if cfg!(feature = "public-test-network") {
    1_798_286_400 // 2026-12-26 12:00 UTC, the reset of protocol 20
} else {
    1_000_000
};
/// Block 0's parent: the ID of a Monero block at the launch (or the reset), then zeros, so no chain can be begun
/// before it. Zeros on the main network until the launch.
#[rustfmt::skip]
pub const GENESIS_PREV: Digest = if cfg!(feature = "public-test-network") {
    // Monero block 3,836,265, 2026-12-26 07:31:09 UTC.
    let monero: [u8; 32] = [
        0x31, 0xcc, 0x00, 0xbf, 0xd2, 0x2e, 0x32, 0x69, 0x44, 0x0b, 0x7a, 0x89, 0x73, 0x13, 0xd1, 0xe2,
        0xae, 0x50, 0x2b, 0xf4, 0x5d, 0x0c, 0xa9, 0xa5, 0x86, 0x92, 0x75, 0x38, 0x65, 0x45, 0xb7, 0x92,
    ];
    let mut prev = [0; 64];
    let mut at = 0;
    while at < 32 {
        prev[at] = monero[at];
        at += 1;
    }
    prev
} else {
    [0; 64]
};
/// Block 0's ID, the only block 0 a chain may have, so every node starts with it: no node mines alone at a launch,
/// and no chain can be mined from block 0 in private and brought out heavier.
pub const GENESIS_ID: Digest = if cfg!(feature = "test-network") {
    TEST_ID
} else if cfg!(feature = "public-test-network") {
    PUBLIC_TEST_ID
} else {
    MAIN_ID
};
/// Block 0's ID on the test network.
#[rustfmt::skip]
const TEST_ID: Digest = [
    0x4c, 0x4f, 0x78, 0x01, 0x96, 0xed, 0x3c, 0x84, 0xb2, 0x55, 0x21, 0x4e, 0x31, 0x87, 0xb0, 0xe1,
    0xf5, 0x82, 0xb8, 0x8e, 0x09, 0xd0, 0xf5, 0x19, 0x8e, 0xa6, 0x0c, 0x39, 0x3d, 0xfa, 0xf7, 0x9d,
    0xb7, 0x94, 0xe7, 0xfa, 0x56, 0x93, 0xf0, 0xd0, 0xf4, 0x71, 0x18, 0xdc, 0xb3, 0x9a, 0x8f, 0xfa,
    0xc3, 0x67, 0x8f, 0xe6, 0x68, 0xfc, 0x43, 0x9b, 0x6c, 0xb7, 0x78, 0x19, 0xcd, 0x4b, 0x77, 0xf9,
];
/// Block 0's ID on the public test network.
#[rustfmt::skip]
const PUBLIC_TEST_ID: Digest = [
    0xe4, 0xbb, 0x3a, 0x63, 0x66, 0x7a, 0x28, 0x9a, 0xef, 0xa2, 0x13, 0xe6, 0x04, 0x09, 0x0f, 0x68,
    0x77, 0x54, 0x8d, 0x1e, 0x5f, 0xa7, 0xfe, 0xf0, 0x9e, 0x3b, 0xf4, 0xb0, 0x48, 0xdd, 0x11, 0x70,
    0xdf, 0x33, 0xb1, 0xb5, 0xc7, 0xfb, 0x2f, 0x65, 0x99, 0xb1, 0xb7, 0x26, 0x89, 0x55, 0xbd, 0x08,
    0x09, 0x8d, 0x37, 0x6a, 0xad, 0x7f, 0x9b, 0x8d, 0x49, 0x12, 0x06, 0xc2, 0x49, 0x70, 0xad, 0x2b,
];
/// Block 0's ID on the main network.
#[rustfmt::skip]
const MAIN_ID: Digest = [
    0xaa, 0x83, 0x45, 0x49, 0x2e, 0x0c, 0xcf, 0x5a, 0xca, 0x77, 0x96, 0x80, 0x98, 0x18, 0xae, 0xbb,
    0xcd, 0xd4, 0xa1, 0xf9, 0x96, 0x79, 0x1d, 0xe8, 0x19, 0xbb, 0x99, 0x1f, 0x60, 0x7b, 0x95, 0x9b,
    0x8c, 0x79, 0x18, 0x52, 0xca, 0x58, 0x28, 0x74, 0xdd, 0x95, 0x75, 0x5b, 0x0f, 0x84, 0x6d, 0x28,
    0x57, 0x70, 0x79, 0xf2, 0xba, 0x80, 0x9a, 0x3f, 0x54, 0xd4, 0xc2, 0xc0, 0x7d, 0x35, 0x77, 0x5f,
];

/// The checkpoint built into each release: a block's height, or its step once relays make them, its ID and the hash
/// (`Tag::Checkpoint`) of the state a wallet with no notes has after it, which the release carries beside. A wallet
/// takes the headers up to it without their work, and checks only that they chain to this ID; a wallet made after it
/// starts from the state. The program it runs is trusted already. At least 288 blocks under the tip when the release is
/// made, as deep as a node reorganizes by itself (a day on the main network; `wallet checkpoint` makes it); none for a
/// chain no release has seen that far. Provisional.
pub const CHECKPOINT: Option<(u64, Digest, Digest)> = None;

/// The chain's total work at its last block when the release is made (`End::total`; `wallet checkpoint` prints it),
/// below which a wallet believes no chain: not the work at `CHECKPOINT`, which a forged chain branching after it
/// shares for nothing. 0 for a chain no release has seen, and again after a reset. Provisional.
pub const WORK: u128 = if cfg!(feature = "public-test-network") { 603_472_247 } else { 0 };

/// Bytes of a header on the wire.
pub const HEADER: usize = 2 + 8 + 64 + 8 + 8 + 4 * 64 + 8;

/// What a miner commits to. The block ID is its hash; the proof of work is RandomX over its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Consensus rules version.
    pub version: u16,
    /// Blocks before this one.
    pub height: u64,
    /// The previous block's ID.
    pub prev: Digest,
    /// Seconds since the Unix epoch, as the miner claims.
    pub time: u64,
    /// The difficulty this block was mined at.
    pub difficulty: u64,
    /// The commitment tree root after this block.
    pub tree: Digest,
    /// The hash of the state the block is built on, the one the block before it left (`state::State::root`).
    pub state: Digest,
    /// The newest final block its miner knows: 64 zero bytes until relays vote.
    pub last: Digest,
    /// Commits to the block's transactions.
    pub txs: Digest,
    /// Varied by the miner.
    pub nonce: u64,
}

impl Header {
    /// The block ID: SHAKE256-512 of the header, as TupleHash with the `block` tag.
    #[must_use]
    pub fn id(&self) -> Digest {
        let n = |x: u64| x.to_le_bytes();
        let (height, time, difficulty, nonce) = (n(self.height), n(self.time), n(self.difficulty), n(self.nonce));
        let version = self.version.to_le_bytes();
        let (tree, state, last) = (&self.tree, &self.state, &self.last);
        hash(Tag::Block, &[&version, &height, &self.prev, &time, &difficulty, tree, state, last, &self.txs, &nonce])
    }

    /// The wire bytes: the fields in order, numbers little-endian.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let n = |x: u64| x.to_le_bytes();
        let (height, time, difficulty, nonce) = (n(self.height), n(self.time), n(self.difficulty), n(self.nonce));
        let version = self.version.to_le_bytes();
        let (tree, state, last) = (&self.tree, &self.state, &self.last);
        [&version[..], &height, &self.prev, &time, &difficulty, tree, state, last, &self.txs, &nonce].concat()
    }

    /// The header at the front of `bytes`, which are moved past it, or `None` if they are too few. Whether it
    /// is a valid one is for the block rules.
    #[must_use]
    pub fn decode(bytes: &mut &[u8]) -> Option<Header> {
        let (b, rest) = bytes.split_first_chunk::<HEADER>()?;
        let n = |at: usize| u64::from_le_bytes(std::array::from_fn(|i| b[at + i]));
        let digest = |at: usize| std::array::from_fn(|i| b[at + i]);
        *bytes = rest;
        Some(Header {
            version: u16::from_le_bytes([b[0], b[1]]),
            height: n(2),
            prev: digest(10),
            time: n(74),
            difficulty: n(82),
            tree: digest(90),
            state: digest(154),
            last: digest(218),
            txs: digest(282),
            nonce: n(346),
        })
    }
}

/// The end of a chain of headers, kept as what the next header is checked against.
#[derive(Clone)]
pub struct End {
    /// The last block's ID: 64 zero bytes for the chain with no blocks.
    pub id: Digest,
    /// The height the next block takes.
    pub height: u64,
    /// The chain's work: its sum of difficulty.
    pub total: u128,
    genesis: u64,
    anchor: (u64, u64),
    past: Vec<(u64, u64)>,
    keys: [Digest; 2],
}

impl End {
    /// The end of a chain whose last block is `id`, where `genesis` is its first block's time (any for the chain
    /// with no block), `anchor` its block `ANCHOR`'s time and difficulty (any below it), `past` is its last `MEDIAN_OF` blocks (or all there are) as `(time, difficulty)`, oldest
    /// first, and `keys` are the IDs of its last two blocks at a height that is a multiple of `EPOCH`, the later one
    /// last: zeros for one that is not there.
    #[must_use]
    pub fn new(
        id: Digest,
        height: u64,
        total: u128,
        (genesis, anchor): (u64, (u64, u64)),
        past: Vec<(u64, u64)>,
        keys: [Digest; 2],
    ) -> End {
        End { id, height, total, genesis, anchor, past, keys }
    }

    /// The last block's time, 0 for the chain with no blocks.
    #[must_use]
    pub fn time(&self) -> u64 {
        self.past.last().map_or(0, |(time, _)| *time)
    }

    /// The end as bytes, for a wallet to save: what [`End::new`] takes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let n = |x: u64| x.to_le_bytes();
        let (genesis, anchor) = ([n(self.genesis), n(self.anchor.0), n(self.anchor.1)].concat(), &self.keys);
        let head =
            [&self.id[..], &n(self.height), &self.total.to_le_bytes(), &genesis, &anchor[0], &anchor[1]].concat();
        let past = self.past.iter().flat_map(|&(time, difficulty)| [n(time), n(difficulty)].concat());
        head.into_iter().chain(past).collect()
    }

    /// The end [`End::encode`] wrote, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<End> {
        let (id, b) = b.split_first_chunk()?;
        let (height, b) = b.split_first_chunk()?;
        let (total, b) = b.split_first_chunk()?;
        let (genesis, b) = b.split_first_chunk()?;
        let (at, b) = b.split_first_chunk()?;
        let (anchored, b) = b.split_first_chunk()?;
        let (first, b) = b.split_first_chunk()?;
        let (second, b) = b.split_first_chunk()?;
        let (past, rest) = b.as_chunks::<16>();
        let n = |at: usize, pair: &[u8; 16]| u64::from_le_bytes(std::array::from_fn(|i| pair[at + i]));
        let past = past.iter().map(|pair| (n(0, pair), n(8, pair))).collect();
        let (height, total) = (u64::from_le_bytes(*height), u128::from_le_bytes(*total));
        let from = (u64::from_le_bytes(*genesis), (u64::from_le_bytes(*at), u64::from_le_bytes(*anchored)));
        rest.is_empty().then(|| End::new(*id, height, total, from, past, [*first, *second]))
    }

    /// The RandomX key the next block is mined under: the first half of the ID of this chain's block at
    /// [`key_height`], and zeros for the first block, which has none before it.
    #[must_use]
    pub fn key(&self) -> [u8; 32] {
        let last_epoch = self.height.saturating_sub(1) & !(EPOCH - 1);
        let id = &self.keys[usize::from(key_height(self.height) == last_epoch)];
        std::array::from_fn(|i| id[i])
    }

    /// The time a contract is told in the next block ([`median`]).
    #[must_use]
    pub fn told(&self) -> u64 {
        median(&self.past.iter().map(|&(time, _)| time).collect::<Vec<_>>())
    }

    /// The earliest time the next block may have.
    #[must_use]
    pub fn earliest(&self) -> u64 {
        self.told() + 1
    }

    /// The difficulty the next block must carry if its time is `time`.
    #[must_use]
    pub fn difficulty(&self, time: u64) -> u64 {
        let times: Vec<u64> = self.past.iter().map(|&(time, _)| time).collect();
        difficulty(self.genesis, self.anchor, self.height, &times, time)
    }

    /// Adds `h` if it has the parent (block 0: is the one, `GENESIS_ID`), height, difficulty and time this chain
    /// requires next, and names no final block below the height relays vote from; which block it may name from
    /// there on takes the chain's blocks to judge. Its proof of work is for the caller to check ([`worked`]).
    pub fn push(&mut self, h: &Header, now: u64) -> bool {
        let times: Vec<u64> = self.past.iter().map(|&(time, _)| time).collect();
        let fits = (if h.height == 0 { h.id() == GENESIS_ID } else { h.prev == self.id })
            && (h.last == [0; 64] || (money::VOTES_FROM..).contains(&h.height))
            && h.height == self.height
            && h.difficulty == self.difficulty(h.time)
            && time_ok(h.time, &times, now);
        if fits {
            self.past.drain(..self.past.len().saturating_sub(MEDIAN_OF - 1));
            self.past.push((h.time, h.difficulty));
            if h.height == 0 {
                self.genesis = h.time;
            }
            if h.height == ANCHOR {
                self.anchor = (h.time, h.difficulty);
            }
            if h.height.is_multiple_of(EPOCH) {
                self.keys = [self.keys[1], h.id()];
            }
            (self.id, self.height, self.total) =
                (h.id(), h.height.wrapping_add(1), self.total + u128::from(h.difficulty));
        }
        fits
    }

    /// Goes on by the block `id`, of this time and difficulty, that runs code once relays make the blocks. Which block
    /// may follow, and what its height is, is then for the caller to know.
    pub fn runs(&mut self, id: Digest, at: (u64, u64)) {
        self.past.drain(..self.past.len().saturating_sub(MEDIAN_OF - 1));
        self.past.push(at);
        self.id = id;
    }
}

/// Whether `h` carries the work it claims. `work` is RandomX as a function of key and bytes.
pub fn worked(h: &Header, key: &[u8; 32], work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32]) -> bool {
    meets(&work_of(h, key, work), h.difficulty)
}

/// The work hash of `h`: RandomX under `key`, this chain's ([`End::key`]), over its work [`blob`].
pub fn work_of(h: &Header, key: &[u8; 32], work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32]) -> [u8; 32] {
    work(key, &blob(h))
}

/// Bytes in a header's work blob.
pub const BLOB: usize = 80;
/// Where a miner writes its four bytes of the nonce in the blob.
pub const NONCE_AT: usize = 39;

/// What a header's work is RandomX over (protocol 15), the nonce where RandomX miners write it: `head`, a hash of
/// every field but the nonce, with the nonce's 8 bytes placed at byte [`NONCE_AT`] in it, the
/// low 4 the miner's and the high 4 the node's or a pool's, then the difficulty. A Stratum job is this blob;
/// a miner changes bytes 39 to 42 alone.
#[must_use]
pub fn blob(h: &Header) -> [u8; BLOB] {
    let n = |x: u64| x.to_le_bytes();
    let (version, height, time, difficulty) = (h.version.to_le_bytes(), n(h.height), n(h.time), n(h.difficulty));
    let head = hash(Tag::Head, &[&version, &height, &h.prev, &time, &difficulty, &h.tree, &h.state, &h.last, &h.txs]);
    let (front, back) = head.split_at(NONCE_AT);
    let bytes = [front, &h.nonce.to_le_bytes(), back, &difficulty].concat();
    bytes.try_into().unwrap_or([0; BLOB])
}

/// The height of the block whose ID keys RandomX for the block at `height`, as Monero has it: the key changes every
/// `EPOCH` blocks, to the ID of a block `LAG` back, so that miners can make the next key's tables ahead of time.
#[must_use]
pub fn key_height(height: u64) -> u64 {
    if height <= EPOCH + LAG { 0 } else { (height - LAG - 1) & !(EPOCH - 1) }
}

/// Whether a 256-bit proof-of-work hash (little-endian) meets `difficulty`: `hash * difficulty < 2^256`, Monero's rule.
#[must_use]
pub fn meets(work: &[u8; 32], difficulty: u64) -> bool {
    if difficulty == 0 {
        return false; // Monero lets 0 pass anything; here no header may claim it
    }
    let carry = work
        .as_chunks::<8>()
        .0
        .iter()
        .fold(0u128, |carry, limb| (u128::from(u64::from_le_bytes(*limb)) * u128::from(difficulty) + carry) >> 64);
    carry == 0
}

/// The difficulty a block at `height` whose time is `time` must carry, `recent` being its last blocks' times (the
/// parent's last, at least `MEDIAN_OF` where there are), `genesis` the
/// chain's first block's time and `anchor` block `ANCHOR`'s time and difficulty, read only above it (spec,
/// "Consensus", difficulty): aserti3-2d's absolute form, from the first block at `START` with `RAMP` up to `ANCHOR`
/// and from `anchor` with `HALF_LIFE` after it. The anchor's difficulty times two to the power of how far the parent
/// is behind the schedule of a block a `TARGET` from the anchor, in half-lives, then halved for every half-life this
/// block's time is past `WAIT` after the parent. A function of these numbers alone, worked from the anchor each time:
/// per-block ASERT from the parent truncated at each step and stuck at 16 or below after a stall. The
/// fall within a wait is undone by the next block, whose parent's time counts in full.
#[must_use]
pub fn difficulty(genesis: u64, anchor: (u64, u64), height: u64, recent: &[u64], time: u64) -> u64 {
    let Some(parent) = height.checked_sub(1) else { return START };
    let last = recent.last().copied().unwrap_or(0);
    let (from, (at, d), half_life) =
        if height > ANCHOR { (ANCHOR, anchor, HALF_LIFE) } else { (0, (genesis, START), RAMP) };
    // Block `ANCHOR`, which every later block is reckoned from, is reckoned from the median of the last times, a
    // block (n - 1) / 2 back on the schedule: one time set ahead would anchor the chain low for good.
    let (back, then) = if height == ANCHOR {
        ((recent.len().min(MEDIAN_OF) as u64).saturating_sub(1) / 2, median(recent))
    } else {
        (0, last)
    };
    let behind =
        i128::from(TARGET) * i128::from(parent.saturating_sub(back) - from) - (i128::from(then) - i128::from(at));
    let waited = (i128::from(time) - i128::from(last) - i128::from(WAIT)).max(0);
    pow2(d, behind - waited, half_life).max(START)
}

/// `d` times two to the power of `seconds / half_life`, in integers: the fraction by the cubic of Bitcoin Cash's
/// aserti3-2d, within 0.013% of the true power, so every node gets the same number.
fn pow2(d: u64, seconds: i128, half_life: u64) -> u64 {
    let e = (seconds * 65_536).div_euclid(i128::from(half_life));
    let (shift, f) = (e.div_euclid(65_536).clamp(-128, 128), e.rem_euclid(65_536));
    let factor = 65_536 + ((195_766_423_245_049 * f + 971_821_376 * f * f + 5_127 * f * f * f + (1 << 47)) >> 48);
    let scaled = u128::from(d) * u128::try_from(factor).unwrap_or(65_536);
    let by = u32::try_from(shift.unsigned_abs()).unwrap_or(128);
    let shifted = match shift {
        0.. if scaled.leading_zeros() < by => u128::MAX,
        0.. => scaled.checked_shl(by).unwrap_or(0), // by 128 only when `d` is 0
        _ => scaled.checked_shr(by).unwrap_or(0),
    };
    u64::try_from(shifted >> 16).unwrap_or(u64::MAX)
}

/// Whether a block at `height`, of the time `time`, is too old at `now` on a chain of `blocks` to go on from by relays'
/// votes (`money::HELD`): by the clock, or by the blocks since, which may come faster than their target.
#[must_use]
pub fn outlived(block: (u64, u64), blocks: u64, now: u64) -> bool {
    older(block, money::HELD, blocks, now)
}

/// As [`outlived`], for a wallet whose last block is that mined one and which can check the work of what follows
/// instead: once a bond of its relays may no longer be locked (`money::word`).
#[must_use]
pub fn unlocked(block: (u64, u64), blocks: u64, now: u64) -> bool {
    older(block, money::word(block.0), blocks, now)
}

fn older((height, time): (u64, u64), held: u64, blocks: u64, now: u64) -> bool {
    now > time.saturating_add(held * TARGET) || blocks > height.saturating_add(held + 1)
}

/// Whether `time` may follow blocks with these times (latest last): later than the median of the last eleven, and no
/// more than the future limit ahead of `now`.
#[must_use]
pub fn time_ok(time: u64, recent: &[u64], now: u64) -> bool {
    time > median(recent) && time <= now.saturating_add(FUTURE_LIMIT)
}

/// The median of the last `MEDIAN_OF` of `recent`, the later of the two middle ones if they are even: 0 for none. On a
/// chain it never falls, for each block's time is later than it, while a block's own may lie before its parent's.
#[must_use]
pub fn median(recent: &[u64]) -> u64 {
    let mut last: Vec<u64> = recent.iter().rev().take(MEDIAN_OF).copied().collect();
    last.sort_unstable();
    last.get(last.len() / 2).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The difficulty the block after `chain`, its blocks' `(time, difficulty)` from the first, needs at `time`.
    fn next(chain: &[(u64, u64)], time: u64) -> u64 {
        let anchor = chain.get(usize::try_from(ANCHOR).unwrap()).copied().unwrap_or_default();
        let times: Vec<u64> = chain.iter().rev().take(MEDIAN_OF).rev().map(|&(time, _)| time).collect();
        difficulty(chain[0].0, anchor, chain.len() as u64, &times, time)
    }

    /// Grows `chain` by `blocks` a miner of `rate` hashes a second finds, each in the time its difficulty takes on
    /// average.
    fn mine(chain: &mut Vec<(u64, u64)>, rate: u64, blocks: u64) {
        for _ in 0..blocks {
            let last = chain[chain.len() - 1].0;
            let time = last + (next(chain, last + 1) / rate).max(1);
            chain.push((time, next(chain, time)));
        }
    }

    #[test]
    #[expect(clippy::cast_precision_loss, reason = "compared in floating point, every number far below 2^52")]
    fn a_new_chain_comes_to_its_miners_pace_by_the_anchor_and_keeps_its_schedule_from_it() {
        // Anchored at the first block, the chain ran 18 half-lives ahead at a thousand hashes
        // a second and about 40 at Monero's rate, for good.
        for rate in [1_000, 5_000_000_000] {
            let mut chain = vec![(1_000_000, START)];
            mine(&mut chain, rate, 3_000);
            let steady = (rate * TARGET) as f64;
            let (at, d) = chain[usize::try_from(ANCHOR).unwrap()];
            assert!((d as f64 / steady - 1.0).abs() < 0.1, "anchored at {d}, the miners' {steady}");
            let late = &chain[2_000..];
            let pace = (late[late.len() - 1].0 - late[0].0) as f64 / (late.len() - 1) as f64;
            assert!((pace - TARGET as f64).abs() < TARGET as f64 * 0.02, "a block in {pace} s");
            assert!(late.iter().all(|&(_, d)| (d as f64 - steady).abs() < steady * 0.1), "about {steady}");
            let due = at + (chain.len() as u64 - 1 - ANCHOR) * TARGET;
            assert!(chain[chain.len() - 1].0.abs_diff(due) < HALF_LIFE / 4, "on the anchor's schedule");
        }
        assert_eq!(difficulty(1_000_000, (0, 0), 0, &[], 0), START, "the first block");
        assert_eq!(difficulty(1_000_000, (0, 0), 1, &[1_000_000], 1_000_000 + TARGET), START, "the second, on time");
    }

    #[test]
    #[expect(clippy::cast_precision_loss, reason = "compared in floating point, every number far below 2^52")]
    fn after_a_stall_it_comes_back_to_the_pace_in_the_blocks_the_stall_lost() {
        // Per-block ASERT stuck at 16 or below after a stall, and 1,000 hashes a second
        // made 200,000 blocks in 9 hours. From the anchor no rounding compounds.
        let (mut chain, rate) = (vec![(1_000_000, START)], 1_000);
        mine(&mut chain, rate, 3_000);
        let (last, d) = chain[chain.len() - 1];
        // No block for 288 targets, a day at 300 s, then one at its end, under what the fall within the wait leaves.
        let stall = 288 * TARGET;
        let first = next(&chain, last + stall);
        assert!(first < d / 64);
        chain.push((last + stall, first));
        let from = chain.len();
        mine(&mut chain, rate, 3_000);
        let after = &chain[from..];
        let back = after.iter().position(|&(_, x)| x as f64 > d as f64 * 0.9).unwrap();
        let skipped = stall / TARGET;
        assert!(
            (back as u64) <= skipped + 4 * HALF_LIFE / TARGET,
            "back to pace after {back} blocks, the stall lost {skipped}"
        );
        let hours = (after[back].0 - last - stall) as f64 / 3_600.0;
        assert!(hours < 4.0 * HALF_LIFE as f64 / 3_600.0, "in {hours} h");
        assert!(after[back..].iter().all(|&(_, x)| x as f64 > d as f64 * 0.8), "and stays there");
    }

    /// A relay that lost its votes counts headers dated up to a half-life past the future limit (`Peer::shows` in
    /// `peer`), and signs nothing below them: what each must cost whoever makes them to keep it silent.
    #[test]
    fn a_header_dated_a_half_life_ahead_costs_half_a_block_past_the_ramp_and_next_to_nothing_on_it() {
        let (ahead, rate) = (FUTURE_LIMIT + HALF_LIFE, 1_000_000_000);
        // A chain on schedule, its last block at `tip`: what the first header above needs, dated as late as may be,
        // and then each on one so dated.
        let above = |genesis: u64, anchor: (u64, u64), tip: u64, last: u64| {
            let first = difficulty(genesis, anchor, tip + 1, &[last], last + ahead);
            let next = (2..=36).map(move |up| difficulty(genesis, anchor, tip + up, &[last + ahead], last + ahead));
            std::iter::once(first).chain(next)
        };
        for tip in [ANCHOR + 1, 2 * ANCHOR + 1, 10_000] {
            let last = (tip - ANCHOR) * TARGET;
            assert_eq!(difficulty(0, (0, rate), tip, &[last - TARGET], last), rate, "on schedule");
            let price = above(0, (0, rate), tip, last).min().unwrap();
            assert!(price >= rate * 49 / 100, "{price} of {rate} at {tip}");
        }
        // Invariant: on the ramp it is no price, so no relay votes where a branch from there may still be shown to it
        // (`FROM` in the node's `finals.rs`). The chain runs ahead of its schedule there by what the miners' rate asks.
        let (tip, early) = (ANCHOR / 2, 20 * RAMP);
        let last = 1_000_000 + tip * TARGET - early;
        let due = difficulty(1_000_000, (0, 0), tip, &[last - TARGET], last);
        assert!(due >= 1 << 20, "{due}");
        assert!(above(1_000_000, (0, 0), tip, last).next().unwrap() < due / 200);
    }

    #[test]
    #[expect(clippy::cast_precision_loss, reason = "compared in floating point, every number far below 2^52")]
    fn it_falls_within_a_wait_and_a_time_set_wrong_moves_only_the_next_block() {
        let half = i64::try_from(HALF_LIFE).unwrap();
        for x in [-40 * half, -half, -1, 0, 1, 7, half / 3, 5 * half] {
            let want = 1e12 * 2f64.powf(x as f64 / HALF_LIFE as f64);
            let got = pow2(1_000_000_000_000, i128::from(x), HALF_LIFE) as f64;
            assert!((got - want).abs() <= want * 2e-4 + 1.0, "2^x within 0.02% at {x}: {got} against {want}");
        }
        assert_eq!(pow2(u64::MAX, i128::from(HALF_LIFE), HALF_LIFE), u64::MAX, "saturates");
        // A chain 20 half-lives ahead of its anchor's schedule needs about 2^20 times the anchor's difficulty.
        let (genesis, anchor, height) = (0, (1_000_000, 1), ANCHOR + 10_000);
        let last = anchor.0 + (height - 1 - ANCHOR) * TARGET - 20 * HALF_LIFE;
        let d = difficulty(genesis, anchor, height, &[last], last + TARGET);
        assert!(d.abs_diff(1 << 20) <= 1 << 7, "{d}");
        assert_eq!(
            difficulty(genesis, anchor, height, &[last], last + WAIT),
            d,
            "no fall within a wait shorter than WAIT"
        );
        let halved = difficulty(genesis, anchor, height, &[last], last + WAIT + HALF_LIFE);
        assert!(halved.abs_diff(d / 2) <= d / 5_000, "halved a half-life past WAIT: {halved} against {d}");
        // A parent stamped a target late makes its child easier by a 36th of a half; the grandchild, whose parent is
        // on time again, needs what it would have.
        let lied = difficulty(genesis, anchor, height, &[last + TARGET], last + 2 * TARGET);
        assert!(lied < d && lied.abs_diff(pow2(d, -i128::from(TARGET), HALF_LIFE)) <= 1);
        assert_eq!(difficulty(genesis, anchor, height + 1, &[last + TARGET], last + 2 * TARGET), d);
        // Before the anchor, the same from the first block with the short half-life.
        let early = difficulty(1_000, (0, 0), ANCHOR, &[1_000 + (ANCHOR - 1) * TARGET - 5 * RAMP], 0);
        assert!(early.abs_diff(32 * START) <= 1, "{early}");
        // Block `ANCHOR` is reckoned from the median of the last times, so one stamped ten targets ahead
        // moves it not at all, where alone it made the anchor 29% easier for good.
        let on_time: Vec<u64> = (ANCHOR - 11..ANCHOR).map(|h| 1_000 + h * TARGET).collect();
        let mut ahead = on_time.clone();
        ahead[10] += 10 * TARGET;
        let anchored = |times: &[u64]| difficulty(1_000, (0, 0), ANCHOR, times, times[10] + TARGET);
        assert_eq!(anchored(&ahead), anchored(&on_time));
        assert_eq!(anchored(&on_time), START, "on time from the first block, `START`");
        // Times at the ends of the range do not overflow.
        for (genesis, last, time) in [(0, u64::MAX, u64::MAX), (u64::MAX, 0, 0), (0, 0, u64::MAX)] {
            for anchor in [(0, 0), (u64::MAX, u64::MAX), (0, u64::MAX)] {
                assert!(difficulty(genesis, anchor, u64::MAX, &[last], time) >= START);
                assert!(difficulty(genesis, anchor, ANCHOR, &[last; 11], time) >= START);
            }
        }
    }

    /// What a miner of `times` the steady miners' hash rate gains in blocks a hash by mining only while the
    /// difficulty is below `on` of the steady one and until it passes `off`, against the miners always there:
    /// the mean over `seeds` runs of `blocks` blocks, each found after an exponential draw of hashes.
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a simulation's counts, far below 2^52"
    )]
    fn hopper_gain(times: f64, (on, off): (f64, f64), seeds: u64, blocks: u64) -> f64 {
        let rate = 1_000.0;
        let steady = rate * TARGET as f64;
        let mut gain = 0.0;
        for seed in 1..=seeds {
            let mut state = seed << 40; // streams 2^40 draws apart
            let mut unit = || {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64 + 1e-18
            };
            // Brought to the steady miners' pace first, so the run starts in their equilibrium.
            let mut chain = vec![(1_000_000, START)];
            mine(&mut chain, rate as u64, 2_000);
            let (genesis, anchor) = (chain[0].0, chain[usize::try_from(ANCHOR).unwrap()]);
            let (mut height, mut last) = (chain.len() as u64, chain[chain.len() - 1].0);
            let (mut hopping, mut found, mut time_on) = (false, [0.0; 2], 0.0);
            for _ in 0..blocks {
                let d = difficulty(genesis, anchor, height, &[last], last + 1) as f64;
                hopping = if hopping { d < off * steady } else { d < on * steady };
                let total = rate * if hopping { 1.0 + times } else { 1.0 };
                let gap = (-unit().ln() * d / total).max(1.0);
                time_on += if hopping { gap } else { 0.0 };
                let hopper = hopping && unit() < times / (1.0 + times);
                found[usize::from(hopper)] += 1.0;
                (height, last) = (height + 1, last + gap as u64);
            }
            let elapsed = (last - chain[chain.len() - 1].0) as f64;
            if time_on > 0.0 {
                gain += (found[1] / (time_on * rate * times)) / (found[0] / (elapsed * rate)) - 1.0;
            }
        }
        gain / seeds as f64
    }

    #[test]
    fn a_miner_hopping_on_and_off_gains_little() {
        let rules = [(1.0, [1.0, 1.3]), (1.0, [0.8, 1.1]), (10.0, [1.0, 1.3]), (10.0, [0.8, 1.1])];
        let gains = rules.map(|(times, [on, off])| hopper_gain(times, (on, off), 128, 20_000));
        eprintln!("HOP {HALF_LIFE} s: {gains:?}");
        assert!(gains.iter().all(|&gain| gain < 0.10), "{rules:?}: {gains:?}");
    }

    #[test]
    fn the_key_changes_every_epoch_to_a_block_a_lag_back() {
        let heights = [0, 1, EPOCH + LAG, EPOCH + LAG + 1, 2 * EPOCH + LAG, 2 * EPOCH + LAG + 1, 3 * EPOCH];
        assert_eq!(heights.map(key_height), [0, 0, 0, EPOCH, EPOCH, 2 * EPOCH, 2 * EPOCH]);
        // A chain grown header by header, and its end as a node builds it from the blocks it knows.
        assert_eq!(End::new([0; 64], 0, 0, (0, (0, 0)), vec![], [[0; 64]; 2]).key(), [0; 32], "block 0's");
        let first = (GENESIS_TIME, START);
        let mut end = End::new(GENESIS_ID, 1, START.into(), (GENESIS_TIME, (0, 0)), vec![first], [[0; 64], GENESIS_ID]);
        let mut ids = vec![GENESIS_ID];
        // On time from the first block, so every block at `START` and the anchor too.
        let anchor = (GENESIS_TIME + ANCHOR * TARGET, START);
        for height in 1..2 * EPOCH + 2 * LAG {
            let time = GENESIS_TIME + height * TARGET;
            let (prev, difficulty) = (end.id, difficulty(GENESIS_TIME, anchor, height, &[time - TARGET], time));
            let header = Header {
                version: 0,
                height,
                prev,
                time,
                difficulty,
                tree: [0; 64],
                state: [0; 64],
                last: [0; 64],
                txs: [0; 64],
                nonce: 0,
            };
            assert!(end.push(&header, time) && end.past.last().unwrap().0 == time);
            ids.push(header.id());
            let id = |height: u64| ids[usize::try_from(height).unwrap()];
            assert_eq!(end.key(), id(key_height(height + 1))[..32], "for the block at {}", height + 1);
            let epoch = |back: u64| (height / EPOCH).checked_sub(back).map_or([0; 64], |n| id(n * EPOCH));
            let built = End::new(end.id, end.height, end.total, (GENESIS_TIME, anchor), vec![], [epoch(1), epoch(0)]);
            assert_eq!(built.key(), end.key());
        }
    }

    #[test]
    fn work_meets_difficulty() {
        let mut work = [0u8; 32];
        work[31] = 0x80; // 2^255
        assert!(meets(&work, 1));
        assert!(!meets(&work, 2));
        assert!(!meets(&[0; 32], 0), "difficulty 0 is never met");
        work[31] = 0x7f;
        assert!(meets(&work, 2));
    }

    #[test]
    fn time_rules() {
        let recent: Vec<u64> = (1..=20).map(|i| i * TARGET).collect();
        let median = recent[14]; // the 6th of the last 11
        assert!(!time_ok(median, &recent, 10_000));
        assert!(time_ok(median + 1, &recent, 10_000));
        assert!(time_ok(10_000 + FUTURE_LIMIT, &recent, 10_000));
        assert!(!time_ok(10_000 + FUTURE_LIMIT + 1, &recent, 10_000));
    }

    #[test]
    fn a_header_reads_back_and_only_whole() {
        let header = Header {
            version: 1,
            height: 2,
            prev: [3; 64],
            time: 4,
            difficulty: 5,
            tree: [6; 64],
            state: [4; 64],
            last: [3; 64],
            txs: [7; 64],
            nonce: 8,
        };
        let bytes = [header.encode(), vec![9]].concat();
        assert_eq!(bytes.len(), HEADER + 1);
        let mut rest = &bytes[..];
        assert!(Header::decode(&mut rest).as_ref() == Some(&header) && rest == [9]);
        assert!(Header::decode(&mut &bytes[..HEADER - 1]).is_none(), "cut short");
    }

    #[test]
    fn the_earliest_time_is_the_first_the_rules_take() {
        let end = End::new([0; 64], 2, 2, (100, (0, 0)), vec![(100, 1), (105, 1)], [[0; 64]; 2]);
        assert_eq!(end.earliest(), 106, "two blocks: the later of the two middle times, and one more");
        let times = [100, 105];
        assert!(time_ok(end.earliest(), &times, 105) && !time_ok(end.earliest() - 1, &times, 105));
    }

    #[test]
    fn the_median_never_falls_while_the_times_go_up_and_down() {
        // Each block as early as it may be, or late, in every order of eleven and so from the first block on.
        for order in 0..1_u32 << MEDIAN_OF {
            let (mut times, mut before, mut fell) = (vec![], 0, false);
            for at in 0..3 * MEDIAN_OF {
                let late = order >> (at % MEDIAN_OF) & 1 == 1;
                let time = if late { times.last().unwrap_or(&100) + 50 } else { median(&times) + 1 };
                assert!(time_ok(time, &times, time));
                fell |= times.last().is_some_and(|last| time < *last);
                times.push(time);
                assert!(median(&times) >= before, "{times:?}");
                before = median(&times);
            }
            assert!(fell || order == 0 || order == (1 << MEDIAN_OF) - 1, "{times:?}");
        }
    }

    #[test]
    fn an_end_takes_the_next_header_and_none_with_last_set() {
        let end = End::new([5; 64], 2, 2, (100, (0, 0)), vec![(100, 1), (105, 1)], [[0; 64]; 2]);
        let time = end.earliest();
        let next = Header {
            version: 1,
            height: 2,
            prev: [5; 64],
            time,
            difficulty: difficulty(100, (0, 0), 2, &[100, 105], time),
            tree: [6; 64],
            state: [4; 64],
            last: [0; 64],
            txs: [7; 64],
            nonce: 8,
        };
        assert!(end.clone().push(&next, time));
        assert!(!end.clone().push(&Header { last: [3; 64], ..next }, time));
    }

    #[test]
    fn an_end_saved_reads_back_and_only_whole() {
        let end = End::new([5; 64], 9, 10, (100, (7, 8)), vec![(100, 1), (105, 2)], [[6; 64], [7; 64]]);
        let bytes = end.encode();
        assert_eq!(End::decode(&bytes).unwrap().encode(), bytes);
        assert!(End::decode(&bytes[..bytes.len() - 1]).is_none());
    }

    #[test]
    fn the_id_covers_every_field() {
        let h = Header {
            version: 1,
            height: 2,
            prev: [3; 64],
            time: 4,
            difficulty: 5,
            tree: [6; 64],
            state: [4; 64],
            last: [3; 64],
            txs: [7; 64],
            nonce: 8,
        };
        assert_ne!(h.id(), Header { nonce: 9, ..h.clone() }.id());
        assert_ne!(h.id(), Header { tree: [0; 64], ..h.clone() }.id());
        assert_ne!(h.id(), Header { state: [0; 64], ..h.clone() }.id());
        assert_ne!(h.id(), Header { last: [0; 64], ..h.clone() }.id());
    }

    #[test]
    fn the_work_blob_covers_every_field_and_leaves_the_miner_four_bytes_at_39() {
        let h = Header {
            version: 1,
            height: 2,
            prev: [3; 64],
            time: 4,
            difficulty: 5,
            tree: [6; 64],
            state: [4; 64],
            last: [3; 64],
            txs: [7; 64],
            nonce: 0,
        };
        let base = blob(&h);
        let changed = [
            Header { version: 9, ..h.clone() },
            Header { height: 9, ..h.clone() },
            Header { prev: [9; 64], ..h.clone() },
            Header { time: 9, ..h.clone() },
            Header { difficulty: 9, ..h.clone() },
            Header { tree: [9; 64], ..h.clone() },
            Header { state: [9; 64], ..h.clone() },
            Header { last: [9; 64], ..h.clone() },
            Header { txs: [9; 64], ..h.clone() },
        ];
        for other in &changed {
            let other = blob(other);
            assert_ne!(other[..NONCE_AT], base[..NONCE_AT], "the field shows before the nonce");
            assert_ne!(other[NONCE_AT + 8..], base[NONCE_AT + 8..], "and after it");
        }
        // A pool sets the high four bytes for each miner; the miner turns the low four, and nothing else moves.
        let pooled = Header { nonce: 0xdead_beef << 32, ..h.clone() };
        let mined = Header { nonce: (0xdead_beef << 32) | 0x0102_0304, ..h.clone() };
        let (pooled, mined) = (blob(&pooled), blob(&mined));
        assert_eq!(pooled[NONCE_AT + 4..NONCE_AT + 8], 0xdead_beef_u32.to_le_bytes());
        assert_eq!(mined[NONCE_AT..NONCE_AT + 4], 0x0102_0304_u32.to_le_bytes());
        let moved: Vec<usize> = (0..BLOB).filter(|&i| pooled[i] != mined[i]).collect();
        assert!(moved.iter().all(|i| (NONCE_AT..NONCE_AT + 4).contains(i)), "{moved:?}");
        assert_eq!(base[..NONCE_AT], pooled[..NONCE_AT], "the nonce is not in `head`");
        // The work is RandomX over the blob, so any field changes it.
        let seen = |h: &Header| work_of(h, &[1; 32], |_, bytes| bytes[..32].try_into().unwrap());
        assert!(changed.iter().all(|other| seen(other) != seen(&h)));
    }

    /// An ID says which network only because it covers block 0, so no two networks share one. That each is its own
    /// block 0's is the test in `state`, run in every build.
    #[test]
    fn each_network_has_a_block_0_of_its_own() {
        assert!(TEST_ID != PUBLIC_TEST_ID && TEST_ID != MAIN_ID && PUBLIC_TEST_ID != MAIN_ID);
    }
}
