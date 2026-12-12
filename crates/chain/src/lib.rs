//! Block headers, proof-of-work difficulty and timestamp rules (spec: "Monetary policy" and "Consensus").
//!
//! Difficulty is retargeted every block with LWMA-1, Zawy's linearly weighted moving average, which Monero-family
//! chains run. The window and the future time limit are provisional until the timestamp-attack
//! simulations the spec asks for set them.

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
/// The height from which a merged block's RandomX key must be one Monero's schedule allows
/// ([`monero::Seen::next`]): set ahead on the public test network, whose blocks before it were taken without the
/// rule (protocol 2, 2026-12-11), and from the first block elsewhere.
pub const KEYS_FROM: u64 = if cfg!(feature = "public-test-network") { 400 } else { 0 };
/// The height from which [`difficulty`] follows ASERT and falls within a long wait (protocol 4, 2026-12-11): set
/// ahead on the public test network; elsewhere once LWMA has had its window, which brings a new chain from `START`
/// to its miners' pace faster than ASERT's steps can.
pub const ASERT_FROM: u64 = if cfg!(feature = "public-test-network") { 500 } else { WINDOW as u64 + 1 };
/// ASERT's half-life: a chain a half-life behind its schedule has its difficulty halved. Twelve targets, an hour at
/// 300 s, measured against a miner ten to a thousand times the rest arriving and leaving (`docs/difficulty.md`).
/// Provisional.
pub const HALF_LIFE: u64 = 12 * TARGET;
/// The wait past which the difficulty a block needs falls as its time goes on, one half for every `HALF_LIFE`: six
/// targets, half an hour at 300 s, longer than all but one wait in four hundred while the hash rate holds.
pub const WAIT: u64 = 6 * TARGET;
/// Blocks LWMA averages over, before `ASERT_FROM`.
pub const WINDOW: usize = 60;
/// How far ahead of a node's clock a block's time may be: two targets (2026-12-11; it was `WINDOW * TARGET / 20`).
/// A block's own time lowers what it needs after a long wait, so a time set ahead gains at most this much of a
/// half-life: a ninth easier, once. Provisional.
pub const FUTURE_LIMIT: u64 = 2 * TARGET;
/// Blocks whose median time the next block must pass.
pub const MEDIAN_OF: usize = 11;
/// Difficulty until there are blocks to average.
pub const START: u64 = 1;
/// Blocks a RandomX key lasts: Monero's number.
pub const EPOCH: u64 = 2_048;
/// Blocks between the one whose ID becomes the key and the first mined under it: Monero's number.
pub const LAG: u64 = 64;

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
    past: Vec<(u64, u64)>,
    keys: [Digest; 2],
    seen: monero::Seen,
}

impl End {
    /// The end of a chain whose last block is `id`, where `past` is its last `WINDOW + 1` blocks (or all there are)
    /// as `(time, difficulty)`, oldest first, and `keys` are the IDs of its last two blocks at a height that is a
    /// multiple of `EPOCH`, the later one last: zeros for one that is not there.
    #[must_use]
    pub fn new(id: Digest, height: u64, total: u128, past: Vec<(u64, u64)>, keys: [Digest; 2]) -> End {
        End { id, height, total, past, keys, seen: monero::Seen::default() }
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
        let head = [&self.id[..], &n(self.height), &self.total.to_le_bytes(), &self.keys[0], &self.keys[1]].concat();
        let past = self.past.iter().flat_map(|&(time, difficulty)| [n(time), n(difficulty)].concat());
        head.into_iter().chain(past).chain(self.seen.encode()).chain([1]).collect()
    }

    /// The end [`End::encode`] wrote, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<End> {
        let (id, b) = b.split_first_chunk()?;
        let (height, b) = b.split_first_chunk()?;
        let (total, b) = b.split_first_chunk()?;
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
        rest.is_empty().then(|| End::new(*id, height, total, past, [*first, *second]).seen(seen))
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

    /// Adds `h` if it has the parent, height, difficulty and time this chain requires next, and, merged, a
    /// RandomX key Monero's schedule allows (from `KEYS_FROM`). Its proof of work is for the caller to check.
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
            && h.prev == self.id
            && h.height == self.height
            && h.difficulty == difficulty(&self.past, h.height, h.time)
            && time_ok(h.time, &times, now);
        if fits {
            self.past.drain(..self.past.len().saturating_sub(WINDOW));
            self.past.push((h.time, h.difficulty));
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

/// Whether `h` carries the work it claims: RandomX under `key`, this chain's, over its own bytes, or, merge-mined,
/// under the Monero block's key over that block's hashing blob, if its coinbase commits to `h`. `work` is RandomX
/// as a function of key and bytes.
pub fn worked(h: &Header, key: &[u8; 32], work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32]) -> bool {
    work_of(h, key, work).is_some_and(|hash| meets(&hash, h.difficulty))
}

/// The work hash of `h` as [`worked`] judges it, or `None` if its `aux` holds no Monero block that commits to it.
pub fn work_of(h: &Header, key: &[u8; 32], work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32]) -> Option<[u8; 32]> {
    if h.aux.is_empty() {
        return Some(work(key, &h.encode()));
    }
    let blob = Monero::decode(&h.aux)?.blob(&monero::commitment(h))?;
    Some(work(&blob.0, &blob.1))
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

/// The difficulty a block at `height` whose time is `time` must carry after `blocks`, the last `WINDOW + 1` (or all
/// there are) as `(time, difficulty)`, oldest first.
///
/// From `ASERT_FROM` (spec, "Consensus", difficulty): ASERT, relative to the parent, and the fall within a wait. The
/// parent's difficulty times `2^((T - min(gap, WAIT)) / HALF_LIFE)`, `gap` its time less its own parent's, then
/// halved for every `HALF_LIFE` this block's time is past `WAIT` after the parent. A gap counts only up to `WAIT`
/// toward the next block because the fall within the block has already counted the rest; over a chain the two
/// together are ASERT from its anchor, and a time set wrong is undone by the next block's. Before: LWMA.
#[must_use]
pub fn difficulty(blocks: &[(u64, u64)], height: u64, time: u64) -> u64 {
    let ([.., (before, _), (last, d)], true) = (blocks, height >= ASERT_FROM) else { return next_difficulty(blocks) };
    let gap = i128::from(*last) - i128::from(*before);
    let base = pow2(*d, i128::from(TARGET) - gap.min(i128::from(WAIT)));
    let waited = i128::from(time) - i128::from(*last) - i128::from(WAIT);
    pow2(base, -waited.max(0)).max(START)
}

/// `d` times two to the power of `seconds / HALF_LIFE`, in integers: the fraction by the cubic of Bitcoin Cash's
/// aserti3-2d, within 0.013% of the true power, so every node gets the same number.
fn pow2(d: u64, seconds: i128) -> u64 {
    let e = (seconds * 65_536).div_euclid(i128::from(HALF_LIFE));
    let (shift, f) = (e.div_euclid(65_536).clamp(-128, 128), e.rem_euclid(65_536));
    let factor = 65_536 + ((195_766_423_245_049 * f + 971_821_376 * f * f + 5_127 * f * f * f + (1 << 47)) >> 48);
    let scaled = u128::from(d) * u128::try_from(factor).unwrap_or(65_536);
    let by = u32::try_from(shift.unsigned_abs()).unwrap_or(128);
    let shifted = match shift {
        0.. if scaled.leading_zeros() < by => u128::MAX,
        0.. => scaled << by,
        _ => scaled.checked_shr(by).unwrap_or(0),
    };
    u64::try_from(shifted >> 16).unwrap_or(u64::MAX)
}

/// LWMA: the next block's difficulty from the last `WINDOW + 1` blocks (or all there are) as `(time, difficulty)`,
/// oldest first.
///
/// Each solve time is weighted by how recent it is. Times are made to move forward (a block that claims to be older
/// than its parent counts as one second after it), no solve counts for more than six targets, and the weighted sum
/// has Zawy's floor of `N * N * T / 20`, so lying about time moves the difficulty only a little.
#[must_use]
pub fn next_difficulty(blocks: &[(u64, u64)]) -> u64 {
    let blocks = &blocks[blocks.len().saturating_sub(WINDOW + 1)..];
    let Some((&(first, _), rest)) = blocks.split_first() else { return START };
    if rest.is_empty() {
        return START;
    }
    let (mut previous, mut weighted, mut total) = (first, 0u128, 0u128);
    for (i, &(time, difficulty)) in (1u128..).zip(rest) {
        let time = time.max(previous.saturating_add(1));
        weighted += i * u128::from((time - previous).min(6 * TARGET));
        total += u128::from(difficulty);
        previous = time;
    }
    let n = rest.len() as u128;
    let weighted = weighted.max(n * n * u128::from(TARGET) / 20);
    let next = total * u128::from(TARGET) * (n + 1) / (2 * weighted);
    u64::try_from(next).unwrap_or(u64::MAX).max(START)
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

    /// A chain at constant difficulty `d` whose blocks came every `gap` seconds.
    fn chain(gap: u64, d: u64) -> Vec<(u64, u64)> {
        (0..=WINDOW as u64).map(|i| (1_000_000 + i * gap, d)).collect()
    }

    #[test]
    fn on_target_it_holds() {
        assert_eq!(next_difficulty(&chain(TARGET, 1_000_000)), 1_000_000);
    }

    #[test]
    fn it_follows_hashrate() {
        assert_eq!(next_difficulty(&chain(TARGET / 2, 1_000_000)), 2_000_000);
        assert_eq!(next_difficulty(&chain(TARGET * 2, 1_000_000)), 500_000);
    }

    #[test]
    fn lying_about_time_moves_it_little() {
        let mut blocks = chain(TARGET, 1_000_000);
        blocks[WINDOW].0 += 1_000_000;
        let raised = next_difficulty(&blocks);
        assert!(raised > 800_000, "one far-future block cannot crash the difficulty: {raised}");
        blocks[WINDOW].0 = 0;
        assert!(next_difficulty(&blocks) > 0, "a time before its parent does not break it");
        blocks[WINDOW].0 = u64::MAX;
        blocks[WINDOW - 1].0 = u64::MAX;
        assert!(next_difficulty(&blocks) > 0, "times at the very end do not overflow");
    }

    #[test]
    fn same_second_blocks_raise_it_at_most_tenfold() {
        let burst: Vec<(u64, u64)> = (0..=WINDOW as u64).map(|_| (1_000_000, 1_000_000)).collect();
        assert!(next_difficulty(&burst) <= 10_200_000);
    }

    #[test]
    fn a_new_chain_starts() {
        assert_eq!(next_difficulty(&[]), START);
        assert_eq!(next_difficulty(&[(5, START), (5 + TARGET, START)]), START);
    }

    #[test]
    fn the_key_changes_every_epoch_to_a_block_a_lag_back() {
        let heights = [0, 1, EPOCH + LAG, EPOCH + LAG + 1, 2 * EPOCH + LAG, 2 * EPOCH + LAG + 1, 3 * EPOCH];
        assert_eq!(heights.map(key_height), [0, 0, 0, EPOCH, EPOCH, 2 * EPOCH, 2 * EPOCH]);
        // A chain grown header by header, and its end as a node builds it from the blocks it knows.
        let (mut end, mut ids) = (End::new([0; 64], 0, 0, vec![], [[0; 64]; 2]), vec![]);
        assert_eq!(end.key(), [0; 32]);
        for height in 0..2 * EPOCH + 2 * LAG {
            let (prev, time, difficulty) = (end.id, 1_000_000 + height * TARGET, next_difficulty(&end.past));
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
            let built = End::new(end.id, end.height, end.total, vec![], [epoch(1), epoch(0)]);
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
    #[allow(clippy::cast_precision_loss)] // compared in floating point, every number far below 2^52
    fn asert_holds_at_the_target_pace_falls_within_a_wait_and_undoes_a_time_set_wrong() {
        let half = i64::try_from(HALF_LIFE).unwrap();
        for x in [-40 * half, -half, -1, 0, 1, 7, half / 3, 5 * half] {
            let want = 1e12 * 2f64.powf(x as f64 / HALF_LIFE as f64);
            let got = pow2(1_000_000_000_000, i128::from(x)) as f64;
            assert!((got - want).abs() <= want * 2e-4 + 1.0, "2^x within 0.02% at {x}: {got} against {want}");
        }
        assert_eq!(pow2(u64::MAX, i128::from(HALF_LIFE)), u64::MAX, "saturates");
        let at = |gaps: &[u64]| {
            let mut blocks = vec![(1_000_000 - TARGET, 1_000_000), (1_000_000, 1_000_000)];
            for gap in gaps {
                let time = blocks.last().unwrap().0 + gap;
                blocks.push((time, difficulty(&blocks, ASERT_FROM, time)));
            }
            blocks
        };
        let steady = at(&[TARGET; 20]);
        assert!(steady.iter().all(|&(_, d)| d.abs_diff(1_000_000) <= 1), "{steady:?}");
        let (last, d) = *steady.last().unwrap();
        assert_eq!(difficulty(&steady, ASERT_FROM, last + WAIT), d, "no fall within a wait shorter than WAIT");
        let halved = difficulty(&steady, ASERT_FROM, last + WAIT + HALF_LIFE);
        assert!(halved.abs_diff(d / 2) <= d / 5_000, "halved an hour past WAIT: {halved} against {d}");
        // A block set a target ahead and the next on time: the chain is where it would be without the lie.
        let lied = at(&[TARGET, 2 * TARGET, 0, TARGET]);
        assert!(lied.last().unwrap().1.abs_diff(1_000_000) <= 1_000, "{lied:?}");
        // A wait of a day, the fall within it and the step after count as ASERT over the whole day.
        let day = at(&[86_400, TARGET]);
        let whole = 1e6 * 2f64.powf(-((86_400 - TARGET) as f64) / HALF_LIFE as f64);
        assert!((day[3].1 as f64 - whole).abs() <= whole * 1e-3 + 1.0, "{day:?} against {whole}");
        assert_eq!(difficulty(&[], ASERT_FROM, 0), START);
    }

    #[test]
    fn the_merge_mining_field_travels_outside_the_id_and_holds_a_monero_block_or_nothing() {
        let header = |aux: Vec<u8>| Header {
            aux,
            version: 0,
            height: 0,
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
        let end = End::new([0; 64], 0, 0, vec![], [[0; 64]; 2]);
        assert!(end.clone().push(&plain, TARGET) && !end.clone().push(&held, TARGET));
    }

    #[test]
    fn the_earliest_time_is_the_first_the_rules_take() {
        let end = End::new([0; 64], 2, 2, vec![(100, 1), (105, 1)], [[0; 64]; 2]);
        assert_eq!(end.earliest(), 106, "two blocks: the later of the two middle times, and one more");
        let times = [100, 105];
        assert!(time_ok(end.earliest(), &times, 0) && !time_ok(end.earliest() - 1, &times, 0));
    }

    #[test]
    fn an_end_saved_with_what_its_merged_blocks_showed_reads_back_and_one_saved_before_too() {
        let seen = monero::Seen { height: 7, time: 8, keys: [(1, [2; 32]), (3, [4; 32])] };
        let end = End::new([5; 64], 9, 10, vec![(100, 1), (105, 2)], [[6; 64], [7; 64]]).seen(seen);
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
}
