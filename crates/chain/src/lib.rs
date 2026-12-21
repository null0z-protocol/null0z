//! Block headers, proof-of-work difficulty and timestamp rules (spec: "Monetary policy" and "Consensus").
//!
//! Difficulty is retargeted every block by ASERT from the chain's first block (aserti3-2d's absolute form, protocol
//! 14), with a fall within a long wait: a function of four numbers, so no rounding compounds from block to block.

pub mod monero;

use hash::{Digest, Tag, hash};
use monero::Block as Monero;

/// Seconds between blocks: 5 on the test network, 60 on the public one.
pub const TARGET: u64 = if cfg!(feature = "test-network") {
    5
} else if cfg!(feature = "public-test-network") {
    60
} else {
    300
};
/// The height from which a merged block's RandomX key must not have served past its life
/// ([`monero::Seen::next`]): set ahead on the public test network, whose blocks before it were taken without a key
/// rule (protocol 2, 2026-12-11), and from the first block elsewhere.
pub const KEYS_FROM: u64 = if cfg!(feature = "public-test-network") { 400 } else { 0 };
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
    1_797_600_600 // 2026-12-18 13:30 UTC, the reset of protocol 18
} else {
    1_000_000
};
/// Block 0's parent: the ID of a Monero block at the launch (or the reset), then zeros, so no chain can be begun
/// before it. The ID is what commits, and `aux` is not in it. Zeros on the main network until the launch.
#[rustfmt::skip]
pub const GENESIS_PREV: Digest = if cfg!(feature = "public-test-network") {
    // Monero block 3,830,638, 2026-12-18 12:47:38 UTC.
    let monero: [u8; 32] = [
        0x66, 0xf8, 0x06, 0xac, 0xdf, 0xae, 0xc4, 0x30, 0x56, 0x23, 0x08, 0xa7, 0x4b, 0x73, 0x1d, 0xfb,
        0x3d, 0x55, 0xf6, 0x86, 0xf7, 0x2f, 0x06, 0x72, 0x76, 0x41, 0x54, 0xa5, 0xdb, 0xc1, 0xd9, 0x6a,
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
#[rustfmt::skip]
pub const GENESIS_ID: Digest = if cfg!(feature = "test-network") {
    [
        0xcd, 0xea, 0x81, 0x34, 0xd4, 0x03, 0xf3, 0x49, 0x1f, 0x21, 0x55, 0x84, 0xba, 0xac, 0xb3, 0x0f,
        0x81, 0x5c, 0xe9, 0xc3, 0xa8, 0x16, 0x13, 0x68, 0xa4, 0x1f, 0xfc, 0x16, 0x3d, 0x55, 0x88, 0x30,
        0x19, 0x32, 0x20, 0x11, 0x69, 0xfe, 0xcb, 0x9b, 0xb8, 0x05, 0x08, 0xba, 0x56, 0xdc, 0xd6, 0x29,
        0x66, 0xc8, 0x03, 0x74, 0xb9, 0x08, 0xe9, 0x68, 0x2d, 0x9f, 0x28, 0x93, 0x07, 0x3b, 0x6b, 0x07,
    ]
} else if cfg!(feature = "public-test-network") {
    [
        0xaa, 0xb5, 0x3e, 0xce, 0xc0, 0x17, 0x3c, 0x1b, 0x23, 0x8a, 0x69, 0xe9, 0xe9, 0xc1, 0xff, 0x79,
        0x8a, 0x91, 0x5e, 0xad, 0xc9, 0xe0, 0x70, 0xa9, 0x3c, 0x40, 0x18, 0x49, 0x5b, 0xb9, 0x3d, 0x03,
        0xff, 0xd0, 0x4a, 0x8f, 0x57, 0xac, 0x56, 0xc3, 0xab, 0x73, 0x42, 0x16, 0xb0, 0xad, 0x28, 0x66,
        0x44, 0x54, 0xd7, 0x7e, 0xb0, 0xcc, 0xb4, 0x74, 0xd3, 0x27, 0x2f, 0x19, 0x26, 0x10, 0x9b, 0xef,
    ]
} else {
    [
        0x1b, 0xd0, 0xda, 0xa5, 0x18, 0xd3, 0xfb, 0x3b, 0xbc, 0xf9, 0xb3, 0xd9, 0xda, 0x29, 0x69, 0x39,
        0xb7, 0x66, 0x5f, 0xe6, 0xcd, 0x40, 0x1a, 0x29, 0x29, 0x62, 0x83, 0x1c, 0x66, 0x9d, 0x3b, 0xee,
        0xd2, 0x96, 0x9e, 0x01, 0x2b, 0x1c, 0x56, 0x01, 0xdd, 0x78, 0xda, 0x2b, 0xfd, 0x3d, 0x43, 0x66,
        0x11, 0xb2, 0x1d, 0x3d, 0xbe, 0xe6, 0x1b, 0x51, 0x99, 0xa1, 0x35, 0x5f, 0x50, 0x2f, 0x99, 0x75,
    ]
};

/// The checkpoint built into each release: a block's height, its ID, what the chain's merged blocks had shown of
/// Monero by it (`monero::Seen::encode`), and the hash (`Tag::State`) of the state a wallet with no notes has after
/// it, which the release carries beside. A wallet takes the headers up to it bare, without `aux` or work, and checks
/// only that they chain to this ID, which every field but `aux` is in; a wallet made after it starts from the state.
/// The program it runs is trusted already. At least 288 blocks under the tip when the release is made, as deep as a
/// node reorganizes by itself (a day on the main network; `wallet checkpoint` makes it); none for a chain no release
/// has seen that far. Provisional.
pub const CHECKPOINT: Option<(u64, Digest, [u8; monero::Seen::LEN], Digest)> = if cfg!(feature = "public-test-network")
{
    // Release 22, on the public test network's chain begun 2026-12-18 13:30 UTC (protocol 18); servers 1 and 2 gave the same
    // state, and servers 1 to 3 and node 5 the same block.
    Some((
        3682,
        [
            141, 145, 104, 212, 233, 133, 36, 96, 211, 182, 37, 207, 67, 174, 71, 67, 221, 62, 245, 137, 137, 91, 53,
            31, 56, 220, 134, 223, 15, 197, 84, 234, 139, 2, 6, 170, 52, 6, 86, 234, 53, 103, 38, 141, 95, 135, 148,
            97, 32, 20, 225, 209, 105, 204, 106, 205, 57, 85, 62, 104, 83, 112, 2, 86,
        ],
        [
            208, 63, 37, 107, 0, 0, 0, 0, 126, 52, 26, 121, 206, 127, 86, 46, 43, 30, 71, 49, 19, 126, 105, 57, 229,
            28, 55, 170, 159, 225, 234, 26, 179, 159, 172, 167, 59, 119, 244, 156, 224, 113, 39, 107, 0, 0, 0, 0, 254,
            157, 160, 173, 78, 120, 102, 207, 160, 55, 252, 144, 125, 19, 244, 133, 235, 86, 56, 5, 168, 162, 43, 145,
            14, 116, 79, 177, 94, 150, 125, 155,
        ],
        [
            9, 235, 113, 136, 168, 78, 88, 225, 160, 200, 175, 198, 75, 81, 194, 14, 74, 36, 67, 186, 229, 174, 210,
            97, 249, 120, 175, 97, 11, 52, 32, 184, 2, 12, 216, 21, 171, 167, 53, 38, 27, 228, 189, 221, 30, 198, 149,
            238, 65, 75, 139, 142, 152, 11, 247, 41, 84, 246, 47, 56, 66, 218, 48, 149,
        ],
    ))
} else {
    None
};

/// The chain's total work at its last block when the release is made (`End::total`; `wallet checkpoint` prints it),
/// below which a wallet believes no chain: not the work at `CHECKPOINT`, which a forged chain branching after it
/// shares for nothing. 0 for a chain no release has seen, and again after a reset. Provisional.
pub const WORK: u128 = if cfg!(feature = "public-test-network") { 902_148_468 } else { 0 };

/// Bytes of a header on the wire with nothing in `aux`.
pub const HEADER: usize = 2 + 8 + 64 + 8 + 8 + 64 + 64 + 8 + 2;

/// The most bytes of a header's merge-mining proof. A `P2Pool` coinbase pays every miner of its window, some 40
/// bytes each. Provisional.
pub const AUX: usize = 1 << 20;
/// The length of `aux` on the wire that says four bytes of length follow: a longer one does not fit in two.
const LONG: u16 = u16::MAX;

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
    /// Commits to the block's transactions.
    pub txs: Digest,
    /// Varied by the miner.
    pub nonce: u64,
    /// Empty, or the Monero block that commits to this one and whose work is this block's ([`monero::Block`], merge
    /// mining, spec: "Consensus"). Not in the ID, which is what the Monero block commits to.
    pub aux: Vec<u8>,
}

impl Header {
    /// The block ID: SHAKE256-512 of the header, as TupleHash with the `block` tag.
    #[must_use]
    pub fn id(&self) -> Digest {
        let n = |x: u64| x.to_le_bytes();
        let (height, time, difficulty, nonce) = (n(self.height), n(self.time), n(self.difficulty), n(self.nonce));
        let version = self.version.to_le_bytes();
        hash(Tag::Block, &[&version, &height, &self.prev, &time, &difficulty, &self.tree, &self.txs, &nonce])
    }

    /// The wire bytes: the fields in order, numbers little-endian, `aux` after its length in two bytes, or, from
    /// `LONG` bytes on, after `LONG` and its length in four.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let n = |x: u64| x.to_le_bytes();
        let (height, time, difficulty, nonce) = (n(self.height), n(self.time), n(self.difficulty), n(self.nonce));
        let version = self.version.to_le_bytes();
        let aux = match u16::try_from(self.aux.len()) {
            Ok(short) if short < LONG => short.to_le_bytes().to_vec(),
            _ => [&LONG.to_le_bytes()[..], &u32::try_from(self.aux.len()).unwrap_or(u32::MAX).to_le_bytes()].concat(),
        };
        [&version[..], &height, &self.prev, &time, &difficulty, &self.tree, &self.txs, &nonce, &aux, &self.aux].concat()
    }

    /// The header at the front of `bytes`, which are moved past it, or `None` if they are too few or its `aux`
    /// is over [`AUX`]. Whether it is a valid one is for the block rules.
    #[must_use]
    pub fn decode(bytes: &mut &[u8]) -> Option<Header> {
        let (b, rest) = bytes.split_first_chunk::<HEADER>()?;
        let n = |at: usize| u64::from_le_bytes(std::array::from_fn(|i| b[at + i]));
        let digest = |at: usize| std::array::from_fn(|i| b[at + i]);
        let (len, rest) = match u16::from_le_bytes([b[226], b[227]]) {
            LONG => {
                let (len, rest) = rest.split_first_chunk::<4>()?;
                (usize::try_from(u32::from_le_bytes(*len)).ok().filter(|len| *len >= usize::from(LONG))?, rest)
            }
            short => (usize::from(short), rest),
        };
        let (aux, rest) = rest.split_at_checked(len.min(AUX + 1))?;
        *bytes = rest;
        (aux.len() <= AUX).then(|| Header {
            version: u16::from_le_bytes([b[0], b[1]]),
            height: n(2),
            prev: digest(10),
            time: n(74),
            difficulty: n(82),
            tree: digest(90),
            txs: digest(154),
            nonce: n(218),
            aux: aux.to_vec(),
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
    seen: monero::Seen,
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
        End { id, height, total, genesis, anchor, past, keys, seen: monero::Seen::default() }
    }

    /// The same end, its merged blocks having shown `seen`.
    #[must_use]
    pub fn seen(self, seen: monero::Seen) -> End {
        End { seen, ..self }
    }

    /// What its merged blocks have shown of Monero.
    #[must_use]
    pub fn monero(&self) -> monero::Seen {
        self.seen
    }

    /// The end as bytes, for a wallet to save: what [`End::new`] takes, then what its merged blocks have shown
    /// and a byte 1, which an end saved before has not, so that its length tells the two apart.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let n = |x: u64| x.to_le_bytes();
        let (genesis, anchor) = ([n(self.genesis), n(self.anchor.0), n(self.anchor.1)].concat(), &self.keys);
        let head =
            [&self.id[..], &n(self.height), &self.total.to_le_bytes(), &genesis, &anchor[0], &anchor[1]].concat();
        let past = self.past.iter().flat_map(|&(time, difficulty)| [n(time), n(difficulty)].concat());
        head.into_iter().chain(past).chain(self.seen.encode()).chain([1]).collect()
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
        let (b, seen) = match b.split_last() {
            Some((1, b)) if b.len() % 16 == monero::Seen::LEN % 16 => {
                let (b, seen) = b.split_last_chunk()?;
                (b, monero::Seen::decode(seen))
            }
            _ => (b, monero::Seen::default()),
        };
        let (past, rest) = b.as_chunks::<16>();
        let n = |at: usize, pair: &[u8; 16]| u64::from_le_bytes(std::array::from_fn(|i| pair[at + i]));
        let past = past.iter().map(|pair| (n(0, pair), n(8, pair))).collect();
        let (height, total) = (u64::from_le_bytes(*height), u128::from_le_bytes(*total));
        let from = (u64::from_le_bytes(*genesis), (u64::from_le_bytes(*at), u64::from_le_bytes(*anchored)));
        rest.is_empty().then(|| End::new(*id, height, total, from, past, [*first, *second]).seen(seen))
    }

    /// The RandomX key the next block is mined under: the first half of the ID of this chain's block at
    /// [`key_height`], and zeros for the first block, which has none before it.
    #[must_use]
    pub fn key(&self) -> [u8; 32] {
        let last_epoch = self.height.saturating_sub(1) & !(EPOCH - 1);
        let id = &self.keys[usize::from(key_height(self.height) == last_epoch)];
        std::array::from_fn(|i| id[i])
    }

    /// The earliest time the next block may have.
    #[must_use]
    pub fn earliest(&self) -> u64 {
        median(&self.past.iter().map(|&(time, _)| time).collect::<Vec<_>>()) + 1
    }

    /// Adds `h` if it has the parent (block 0: is the one, `GENESIS_ID`), height, difficulty and time this chain
    /// requires next, and, merged, a
    /// RandomX key that has not served past its life (from `KEYS_FROM`). Its proof of work is for the caller to check.
    pub fn push(&mut self, h: &Header, now: u64) -> bool {
        let times: Vec<u64> = self.past.iter().map(|&(time, _)| time).collect();
        let seen = if h.aux.is_empty() {
            Some(self.seen)
        } else {
            let next = Monero::decode(&h.aux).map(|monero| self.seen.next(&monero, h.time));
            next.and_then(|next| {
                if h.height.checked_sub(KEYS_FROM).is_some() { next } else { Some(next.unwrap_or(self.seen)) }
            })
        };
        let fits = seen.is_some()
            && (if h.height == 0 { h.id() == GENESIS_ID } else { h.prev == self.id })
            && h.height == self.height
            && h.difficulty == difficulty(self.genesis, self.anchor, h.height, &times, h.time)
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
            self.seen = seen.unwrap_or_default();
        }
        fits
    }
}

/// Whether `h` carries the work it claims: RandomX under `key`, this chain's, over its work [`blob`], or, merge-mined,
/// under the Monero block's key over that block's hashing blob, if its coinbase commits to `h`. `work` is RandomX
/// as a function of key and bytes.
pub fn worked(h: &Header, key: &[u8; 32], work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32]) -> bool {
    work_of(h, key, work).is_some_and(|hash| meets(&hash, h.difficulty))
}

/// The work hash of `h` as [`worked`] judges it, or `None` if its `aux` holds no Monero block that commits to it.
pub fn work_of(h: &Header, key: &[u8; 32], work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32]) -> Option<[u8; 32]> {
    if h.aux.is_empty() {
        return Some(work(key, &blob(h)));
    }
    let blob = Monero::decode(&h.aux)?.blob(&monero::commitment(h))?;
    Some(work(&blob.0, &blob.1))
}

/// Bytes in a header's work blob.
pub const BLOB: usize = 80;
/// Where a miner writes its four bytes of the nonce in the blob, as a Monero miner does in Monero's blob.
pub const NONCE_AT: usize = 39;

/// What a header's work is RandomX over (protocol 15), shaped so standard Monero miners can mine it: `head`, a
/// hash of every field but the nonce and `aux`, with the nonce's 8 bytes placed at byte [`NONCE_AT`] in it, the
/// low 4 the miner's and the high 4 the node's or a pool's, then the difficulty. A Stratum job is this blob;
/// a miner changes bytes 39 to 42 alone. Merge-mined headers are judged by Monero's blob instead.
#[must_use]
pub fn blob(h: &Header) -> [u8; BLOB] {
    let n = |x: u64| x.to_le_bytes();
    let (version, height, time, difficulty) = (h.version.to_le_bytes(), n(h.height), n(h.time), n(h.difficulty));
    let head = hash(Tag::Head, &[&version, &height, &h.prev, &time, &difficulty, &h.tree, &h.txs]);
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

/// Whether `time` may follow blocks with these times (latest last): later than the median of the last eleven, and no
/// more than the future limit ahead of `now`.
#[must_use]
pub fn time_ok(time: u64, recent: &[u64], now: u64) -> bool {
    time > median(recent) && time <= now.saturating_add(FUTURE_LIMIT)
}

/// The median of the last `MEDIAN_OF` of `recent`, the later of the two middle ones if they are even: 0 for none.
fn median(recent: &[u64]) -> u64 {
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
        // No block for a day, then one at its end, under what the fall within the wait leaves.
        let stall = 86_400;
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
                aux: vec![],
                version: 0,
                height,
                prev,
                time,
                difficulty,
                tree: [0; 64],
                txs: [0; 64],
                nonce: 0,
            };
            assert!(end.push(&header, time));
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
    fn the_merge_mining_field_travels_outside_the_id_and_holds_a_monero_block_or_nothing() {
        let header = |aux: Vec<u8>| Header {
            aux,
            version: 0,
            height: 1,
            prev: [0; 64],
            time: TARGET,
            difficulty: 1,
            tree: [0; 64],
            txs: [0; 64],
            nonce: 0,
        };
        let (plain, held) = (header(vec![]), header(vec![7; AUX]));
        // It travels with the header and is not in the ID, which a parent chain's block is to commit to; its
        // length takes two bytes below `LONG` and six from it.
        for (h, extra) in
            [(&plain, 0), (&held, AUX + 4), (&header(vec![1; 65_534]), 65_534), (&header(vec![1; 65_535]), 65_539)]
        {
            assert_eq!(h.encode().len(), HEADER + extra);
            let bytes = [h.encode(), vec![9]].concat();
            let mut rest = &bytes[..];
            assert!(Header::decode(&mut rest).as_ref() == Some(h) && rest == [9]);
        }
        assert_eq!(plain.id(), held.id());
        assert_eq!(plain.encode().len(), HEADER);
        // Invariant: bytes cut short are no header, and a field that holds no Monero block joins no chain.
        assert!(Header::decode(&mut &held.encode()[..HEADER + AUX + 3]).is_none());
        let long = header(vec![7; AUX + 1]).encode();
        assert!(Header::decode(&mut &long[..]).is_none(), "over the limit");
        let mut bent = header(vec![1; 3]).encode();
        bent.splice(HEADER - 2..HEADER, [0xff, 0xff, 3, 0, 0, 0]);
        assert!(Header::decode(&mut &bent[..]).is_none(), "a short length written long");
        let end = End::new([0; 64], 1, 0, (0, (0, 0)), vec![], [[0; 64]; 2]);
        assert!(end.clone().push(&plain, TARGET) && !end.clone().push(&held, TARGET));
    }

    #[test]
    fn the_earliest_time_is_the_first_the_rules_take() {
        let end = End::new([0; 64], 2, 2, (100, (0, 0)), vec![(100, 1), (105, 1)], [[0; 64]; 2]);
        assert_eq!(end.earliest(), 106, "two blocks: the later of the two middle times, and one more");
        let times = [100, 105];
        assert!(time_ok(end.earliest(), &times, 0) && !time_ok(end.earliest() - 1, &times, 0));
    }

    #[test]
    fn an_end_saved_with_what_its_merged_blocks_showed_reads_back_and_one_saved_before_too() {
        let seen = monero::Seen { keys: [(1, [2; 32]), (3, [4; 32])] };
        let end = End::new([5; 64], 9, 10, (100, (7, 8)), vec![(100, 1), (105, 2)], [[6; 64], [7; 64]]).seen(seen);
        let back = End::decode(&end.encode()).unwrap();
        assert_eq!((back.encode(), back.monero()), (end.encode(), seen));
        let before = &end.encode()[..end.encode().len() - monero::Seen::LEN - 1];
        let old = End::decode(before).unwrap();
        assert_eq!((old.height, old.past.len(), old.monero()), (9, 2, monero::Seen::default()));
    }

    #[test]
    fn the_id_covers_every_field() {
        let h = Header {
            aux: vec![],
            version: 1,
            height: 2,
            prev: [3; 64],
            time: 4,
            difficulty: 5,
            tree: [6; 64],
            txs: [7; 64],
            nonce: 8,
        };
        assert_ne!(h.id(), Header { nonce: 9, ..h.clone() }.id());
        assert_ne!(h.id(), Header { tree: [0; 64], ..h.clone() }.id());
    }

    #[test]
    fn the_work_blob_covers_every_field_and_leaves_the_miner_four_bytes_at_39() {
        let h = Header {
            aux: vec![],
            version: 1,
            height: 2,
            prev: [3; 64],
            time: 4,
            difficulty: 5,
            tree: [6; 64],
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
        let seen = |h: &Header| work_of(h, &[1; 32], |_, bytes| bytes[..32].try_into().unwrap()).unwrap();
        assert!(changed.iter().all(|other| seen(other) != seen(&h)));
    }
}
