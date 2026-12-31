//! Every block a node knows, and which chain of them is the active one (spec: "Consensus", "Blocks", "Tracing
//! counterfeit coins").
//!
//! The active chain is the one with the most work: the largest sum of difficulty. A block is fully checked only when
//! its chain becomes the heaviest, by taking the active chain back to the fork point and applying the other branch.
//! Until then it must be within the size limit, carry the height, difficulty and time its own chain requires, and
//! show the work for that difficulty, so storing it costs its sender what mining it there would. Of two chains with
//! equal work the one seen first stays.
//!
//! A node keeps the blocks of the last `KEEP` heights (`crates/store`), a week whoever makes them, and what undoes
//! the last `KEEP` blocks. About once a day it saves a snapshot (the state, the undo data and the headers of its last
//! blocks) and deletes the block files it no longer needs, unless it is an archive node. Opening reads the snapshot and
//! takes in the blocks that came after it. The headers of final blocks below those it keeps lie in files of their own
//! (`settled`).
//!
//! A block's proofs are nearly all of its bytes and are needed once, to check it, so they are kept apart from the
//! rest of it and for less time: those of the blocks since the snapshot before the last, one to two days. An
//! older block is still its header's without them (`Block::light`): a wallet can read it and a node can put it
//! back on its chain, but only an archive node can hand it to a node that must check it. Once relays make the blocks
//! they are kept by time ([`Forks::lets_go`]): for over `turns::KEPT` seconds, and until no block they are of may still
//! become final. A block that a node hears of after that it takes without them, on the votes' word alone
//! ([`Forks::without`]).
//!
//! How far back a chain may branch off is not a rule of the chain, but no node takes by itself one that leaves
//! its own more than `DEEPEST` blocks back; below that the most work wins. An archive node follows such a chain by
//! applying its blocks again from the first. A pruned node no longer has them, so it answers
//! `Refused::Deep`, which tells the peer-to-peer code to fetch the chain again from an archive node.
//!
//! Once relays vote (`money::VOTES_FROM`) a block their votes made final is never left: [`Forks::finish`] marks it,
//! and from then on only chains through it count, whatever work another has. What proves it final is the node's to
//! judge; here it is bytes kept with the block's ID in the file `final`.
//!
//! Once relays make the blocks (`money::RELAYS_FROM`) the active chain is that of the blocks that run code, told apart
//! by number and no more by height, and the mined chain goes on beside it (`beside`).
//!
//! Not here yet: that fetching; a database for the state, which is held in memory and written whole. A block
//! whose parent is not known is refused, and `crates/peer` asks for blocks parent first, and only for a chain
//! whose headers have shown more work, so cheap blocks on an old part of the chain are never asked for.

use chain::{End, Header};
use hash::Digest;
use state::{Block, Machine, Reject, State, Undo};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use store::{At, Store};
use tx::{Proved, Tx, take};

mod beside;
mod settled;

pub use beside::RIPE;
use beside::{Run, relayed};
use settled::Line;

/// How many heights a pruned node keeps the blocks of, about a week: once relays make them a height is a step of time
/// and has many. Of as many blocks, not heights, it keeps what undoes them: some hours of the relays', and far more
/// than the `DEEPEST` it gives up by itself.
pub const KEEP: usize = if cfg!(test) { 12 } else { 2_016 };
/// Heights between snapshots: about a day.
const EVERY: u64 = if cfg!(test) { 5 } else { 288 };

/// How far below its tip a chain may branch off and this node still take it by itself when it has more work: a day
/// of mined blocks. A longer private chain is how a miner with most of the work rewrites history
/// (`docs/difficulty.md`); a node that refuses it keeps its own, and its operator, who sees the other chain's tip, decides.
/// Provisional (release 9).
pub const DEEPEST: u64 = if cfg!(test) { 40 } else { 288 };

/// The first block and the one the difficulty is anchored at.
const EARLY: [u64; 2] = [0, chain::ANCHOR];

/// Why a block was not taken.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Its parent is not known.
    Orphan,
    /// It is over the size limit, or its height, difficulty or time is not what its parent's chain requires.
    Header,
    /// Its proof of work does not meet its difficulty.
    Work,
    /// It names a final block, or as a relay's block a mined one, that is not known here as that: it is to be taken
    /// again once that is.
    Last,
    /// It branches off below the blocks this pruned node still has, or more than `DEEPEST` below its tip. Not a
    /// verdict on the block: if peers show that chain to have the most work, the node must fetch it from the first
    /// block and check it, or its operator choose it.
    Deep,
    /// It is of a later step than the block the release names, once relays make them, on a chain without that one
    /// ([`Forks::names`]). Not a verdict on the block, nor on who sent it.
    Astray,
    /// Its chain had the most work, but one of the chain's blocks broke this rule. That block and those built on it
    /// in this chain are forgotten.
    Invalid(Reject),
    /// The block files or the snapshot could not be written or read, or this computer could not judge a block
    /// ([`Reject::Machine`] as `ErrorKind::OutOfMemory`).
    Disk(ErrorKind),
    /// The program failed on the block, or on one of its chain, as it judged that ([`Reject::Fault`]). Not a verdict on
    /// the block, nor on who sent it.
    Fault,
}

impl From<Reject> for Refused {
    fn from(why: Reject) -> Refused {
        match why {
            Reject::Machine => Refused::Disk(ErrorKind::OutOfMemory),
            Reject::Fault => Refused::Fault,
            why => Refused::Invalid(why),
        }
    }
}

impl From<io::Error> for Refused {
    fn from(e: io::Error) -> Refused {
        Refused::Disk(e.kind())
    }
}

/// What became of a block handed to [`Forks::finish`].
#[derive(Debug, PartialEq, Eq)]
pub enum Finished {
    /// It is the last final block from now on. Whether the active chain changed for it.
    Final(bool),
    /// Nothing changed: the block is not known here, or does not stand above the last final block on a chain
    /// through it.
    Not,
    /// Its chain leaves the active one further back than this node goes by itself (`DEEPEST`, or the blocks a pruned
    /// node can take back): nothing changed, and its operator decides.
    Deep,
}

/// Whether a block lacks what proves its shielded transactions: its merge is only a hash, or it has none and a
/// proof is only a hash.
fn unproven(block: &Block) -> bool {
    block.merge.len() == 64 || block.merge.is_empty() && block.txs.iter().any(Tx::pruned)
}

/// Whether a block held with a merge made after it was mined has a merge of the proofs it stands for. Anyone can
/// attach a merge to an honest block, and one kept under the block's ID would be blamed on the peer that later
/// brings the block it waits for, so it is checked before it is kept. A merge made later is of
/// payments no transparent coin pays into.
fn late_holds(block: &Block, proof_ok: &impl Fn(Proved<'_>) -> bool) -> bool {
    if block.merge.is_empty() || block.header.txs == block.txs_root() {
        return true;
    }
    let of: Vec<_> = block.txs.iter().filter(|tx| tx.shielded() && tx.pruned()).map(|tx| (tx, 0)).collect();
    of.iter().all(|(tx, _)| tx.t_inputs.is_empty()) && proof_ok(Proved::Merge(&of, &block.merge))
}

/// The block tree and the state at the tip of its heaviest valid chain.
#[expect(clippy::struct_excessive_bools, reason = "four things that are so or not, each apart from the others")]
pub struct Forks {
    dir: PathBuf,
    archive: bool,
    state: State,
    machine: Arc<Machine>,
    store: Store,
    /// The proofs of each block, as one record.
    proofs: Store,
    /// Merges made after their blocks were mined (`docs/block.md`): a block's ID, then what its record of proofs
    /// holds once the merge stands for those it is of. Never deleted: this is what an old block is checked by.
    merges: Store,
    /// Where each block's merge is in `merges`.
    late: HashMap<Digest, At>,
    /// The active chain's blocks below this height need their record of proofs no more.
    shed: usize,
    /// The bytes of blocks read from the disk since the start.
    drawn: AtomicU64,
    /// The lowest height the active chain was reorganized at since [`Forks::reorganized`] was last asked.
    low: usize,
    /// The blocks known here that are not in the files of `active` and `tickets`.
    blocks: HashMap<Digest, Known>,
    active: Line,
    /// The time and difficulty of the blocks at the heights [`EARLY`] once they are in the files: what follows any
    /// block is measured from them.
    early: [Option<(u64, u64)>; 2],
    /// This node's mined chain from `money::RELAYS_FROM` on, beside the active one.
    tickets: Line,
    /// Blocks from there on that broke a rule as they were to run.
    bad: HashSet<Digest>,
    /// Blocks the program failed on as it judged them ([`Reject::Fault`]), or stopped half way through, the oldest first
    /// and at most `FAULTS`, as the file `refused` names them: not judged again, and no chain is taken for its work alone
    /// that has one above the last final block. One that the votes make final is judged once more: whether it was, or is
    /// just now, is said beside.
    faults: Vec<(Digest, bool)>,
    /// The height and ID of the block the state was last changed by, or judged.
    judging: (u64, Digest),
    /// What undoes the last blocks of the active chain, at most `KEEP` of them.
    undos: VecDeque<Undo>,
    /// The state's height at the last snapshot.
    saved: u64,
    /// Whether the caller writes the snapshots ([`Forks::save_aside`]), not [`Forks::add`].
    aside: bool,
    /// Whether each final block's proof is written with it once relays make the blocks ([`Forks::marks_alone`]).
    proven: bool,
    /// The last block the relays' votes made final: only chains through it count.
    last: Option<Last>,
    /// The final block the release names: a chain as high as it counts only with it.
    named: Option<(u64, Digest)>,
    /// The step and ID of the block the release names, if it is one since relays make them ([`Forks::names`]).
    release: Option<(u64, Digest)>,
    /// The first block that was of a later step on a chain without that one.
    astray: Option<Digest>,
    /// A block shown to be final that is not here yet: the chain through it is fetched whatever its work.
    wanted: Option<Digest>,
    /// Blocks off the active chain that the state took whole since this node opened.
    checked: HashSet<Digest>,
    /// Blocks whose payments' proofs are not checked as they run: they were, or votes made the blocks final while this
    /// node was away ([`Forks::trusts`]).
    trusted: HashSet<Digest>,
    /// Whether proofs are kept by time: once a snapshot is written of a chain on which relays make the blocks, for
    /// opening checks again what came before that and after the last.
    timed: bool,
    /// When the file proofs are added to was begun, and since when each of those before it takes no more, by this
    /// node's clock and since it opened.
    begun: u64,
    ended: HashMap<u32, u64>,
}

/// The relays that vote, each with the coins it counts, in the order of their names.
pub type Voters = Vec<([u8; 32], u64)>;

/// The last final block of a node.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Last {
    /// Its height and ID.
    pub at: (u64, Digest),
    /// Who votes on the block after it: kept with it, for however many blocks come before that one is final.
    pub voters: Voters,
    /// What proves it final, as [`Forks::finish`] was handed it.
    pub proof: Vec<u8>,
}

/// The last final block of the node whose directory is `dir`, if it has one.
///
/// # Errors
/// If the file cannot be read, or is none.
pub fn last(dir: &Path) -> io::Result<Option<Last>> {
    match fs::read(dir.join("final")) {
        Ok(bytes) => Ok(Some(Last::decode(&bytes).ok_or(ErrorKind::InvalidData)?)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// A snapshot made in memory by [`Forks::snapshot`], for its caller to write with the forks let go.
pub struct Snapshot {
    /// The file's parts in order: its start, the state, then the undos and headers.
    parts: [Vec<u8>; 3],
    dir: PathBuf,
    /// The floors it was made at, and the first file of proofs written after it.
    floors: Floors,
    proofs: u32,
    /// Whether relays make the blocks on its chain.
    relayed: bool,
}

/// The lowest heights a node still holds blocks and undo data for, on the mined chain and as steps of the relays'
/// blocks.
#[derive(Clone, Copy)]
struct Floors(u64, u64);

impl Floors {
    /// Whether a block of header `h` is at or above its own.
    fn hold(self, h: &Header) -> bool {
        h.height >= if h.difficulty == 0 { self.1 } else { self.0 }
    }
}

impl Snapshot {
    /// Writes the snapshot beside the old one and renames it over it, so a crash leaves one of the two whole.
    ///
    /// # Errors
    /// If the disk fails: the snapshot before stays whole.
    pub fn write(&self) -> io::Result<()> {
        let new = self.dir.join("snapshot.new");
        let mut file = File::create(&new)?;
        for part in &self.parts {
            file.write_all(part)?;
        }
        file.sync_all()?;
        fs::rename(new, self.dir.join("snapshot"))
    }
}

#[derive(Clone)]
struct Known {
    header: Header,
    /// Sum of difficulty from genesis to this block.
    total: u128,
    /// Where the block is in the block files, if its file has not been deleted.
    at: At,
    /// Its place among those that run code, if it is of a time in which relays make the blocks and does.
    run: Option<Box<Run>>,
}

/// Where the proofs are said to be of a block that came without them.
const NOWHERE: At = (u32::MAX, 0);

/// The most bytes [`Known::encode`] makes.
const RECORD: usize = chain::HEADER + 16 + 4 + 8 + 1 + Run::BYTES;

impl Known {
    /// Its place among the blocks that run code, `id` being its own.
    fn run(&self, id: &Digest) -> Option<Run> {
        let h = &self.header;
        if relayed(h) {
            self.run.as_deref().copied()
        } else {
            Some(Run { number: h.height, prev: h.prev, mined: (h.height, *id) })
        }
    }

    fn encode(&self) -> Vec<u8> {
        let Known { header, total, at, run } = self;
        let mut b = [&header.encode()[..], &total.to_le_bytes(), &at.0.to_le_bytes(), &at.1.to_le_bytes()].concat();
        if relayed(header) {
            b.push(u8::from(run.is_some()));
            b.extend(run.iter().flat_map(|run| run.encode()));
        }
        b
    }

    /// What [`Known::encode`] wrote, from the front of `b`.
    fn decode(b: &mut &[u8]) -> Option<Known> {
        let header = Header::decode(b)?;
        let total = u128::from_le_bytes(*take(b)?);
        let at = (u32::from_le_bytes(*take(b)?), u64::from_le_bytes(*take(b)?));
        let run = match relayed(&header).then(|| take::<1>(b)) {
            None | Some(Some([0])) => None,
            Some(Some([1])) => Some(Box::new(Run::decode(b)?)),
            Some(_) => return None,
        };
        Some(Known { header, total, at, run })
    }
}

impl Forks {
    /// Opens the node's directory, making it if it is not there: reads the snapshot, then takes in every block that
    /// came after it, or block 0 (`state::genesis`) into a directory with none. An archive node keeps every block file. `machine` and `proof_ok` are as for [`State::apply`]. No
    /// block read back is too new: each was held against the clock when it was first taken, and a clock set back
    /// since must not cut the chain short. A block the program fails on is left out, with what stands on it, and one it
    /// failed on before is not judged ([`Forks::refused`]).
    ///
    /// # Errors
    /// If the directory cannot be opened or read, or holds a snapshot or a block that does not parse.
    pub fn open(
        dir: &Path,
        archive: bool,
        machine: Arc<Machine>,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
    ) -> io::Result<Forks> {
        fs::create_dir_all(dir)?;
        let (from, settled, state, undos, blocks) = match fs::read(dir.join("snapshot")) {
            Ok(bytes) => snapshot(&bytes).ok_or(ErrorKind::InvalidData)?,
            Err(e) if e.kind() == ErrorKind::NotFound => (0, [0; 2], State::default(), VecDeque::new(), HashMap::new()),
            Err(e) => return Err(e),
        };
        let headers = dir.join("headers");
        fs::create_dir_all(&headers)?;
        let (mut active, tickets) =
            (Line::open(&headers, "active", settled[0])?, Line::open(&headers, "mined", settled[1])?);
        let (mut last, mut at) = (vec![], state.tip());
        while ((active.len() + last.len()) as u64) < state.blocks()
            && let Some(run) = blocks.get(&at).cloned().or_else(|| tickets.find(&at)).and_then(|known| known.run(&at))
        {
            last.push(at);
            at = run.prev;
        }
        let joins = active.len() == 0 || active.last() == Some(at);
        if (active.len() + last.len()) as u64 != state.blocks() || !joins {
            return Err(active.failed().unwrap_or(ErrorKind::InvalidData).into());
        }
        active.extend(last.into_iter().rev());
        // The last mined block that a final one took in is in the snapshot, so one that stands on the last in the file
        // is too.
        let stands = |known: &Known| known.header.difficulty > 0 && Some(known.header.prev) == tickets.last();
        if tickets.len() > 0 && !blocks.values().any(stands) {
            return Err(tickets.failed().unwrap_or(ErrorKind::InvalidData).into());
        }
        let (store, records) = Store::open(dir, from)?;
        fs::create_dir_all(dir.join("proofs"))?;
        let (proofs, _) = Store::open(&dir.join("proofs"), 0)?;
        fs::create_dir_all(dir.join("merges"))?;
        let (merges, kept) = Store::open(&dir.join("merges"), 0)?;
        let of = |at| Ok::<_, io::Error>((*merges.read(at)?.first_chunk().ok_or(ErrorKind::InvalidData)?, at));
        let late = kept.into_iter().map(of).collect::<io::Result<_>>()?;
        let (last, timed) = (self::last(dir)?, state.course().is_some());
        let named = chain::CHECKPOINT.map(|(height, id, _)| (height, id));
        let named = named.filter(|at| (money::VOTES_FROM..money::RELAYS_FROM).contains(&at.0));
        let (faults, saved, shed, low) = (faults(dir, last.is_some())?, state.height(), 0, usize::MAX);
        let mut forks = Forks {
            dir: dir.to_path_buf(),
            archive,
            state,
            machine,
            store,
            proofs,
            merges,
            late,
            shed,
            drawn: AtomicU64::new(0),
            low,
            blocks,
            active,
            early: [None; 2],
            tickets,
            bad: HashSet::new(),
            faults,
            judging: (0, [0; 64]),
            undos,
            saved,
            aside: false,
            proven: true,
            last,
            named,
            release: None,
            astray: None,
            wanted: None,
            checked: HashSet::new(),
            trusted: HashSet::new(),
            timed,
            begun: 0,
            ended: HashMap::new(),
        };
        forks.dates();
        for at in records {
            let (block, work) = forks.read(at, true)?;
            if let Err(Refused::Disk(kind)) = forks.take(&block, |_, _| work, Some(at), u64::MAX, &proof_ok) {
                return Err(kind.into());
            }
        }
        // Every chain starts with block 0, the one in the code. Its difficulty is `START`, which every hash meets.
        // It is every chain's, the final block's too, so it is taken whatever is final.
        if forks.active.len() == 0 {
            let last = forks.last.take();
            match forks.take(&state::genesis(), |_, _| [0; 32], None, u64::MAX, &proof_ok) {
                Err(Refused::Disk(kind)) => return Err(kind.into()),
                Err(_) => return Err(ErrorKind::InvalidData.into()),
                Ok(_) => {}
            }
            forks.last = last;
        }
        // The snapshot may be of a chain this node left for the final block's since.
        if let Some(saved) = forks.last.take() {
            // The blocks up to the final one were checked before the file `final` named it, or taken by votes, and
            // their proofs may be gone. Those above it are checked again.
            forks.trusts_down(saved.at.1);
            if let Err(Refused::Disk(kind)) = forks.turns(&saved.at.1, u64::MAX, &proof_ok) {
                return Err(kind.into());
            }
            forks.last = Some(saved);
            forks.trusted.clear();
        }
        forks.asks_anew();
        // The end of the mined chain beside it is not in the snapshot.
        if let Err(Refused::Disk(kind)) = forks.beside(true, u64::MAX, &proof_ok) {
            return Err(kind.into());
        }
        // A chain found with a header missing may not be the one it was.
        forks.failed().map_or(Ok(forks), |kind| Err(kind.into()))
    }

    /// Why a header could not be read from the files since [`Forks::anew`], if one could not: what was found out since
    /// says nothing of a block, nor of who sent it.
    #[must_use]
    pub fn failed(&self) -> Option<ErrorKind> {
        self.active.failed().or_else(|| self.tickets.failed())
    }

    /// Forgets that a header could not be read, before what is found out next.
    pub fn anew(&mut self) {
        self.active.anew();
        self.tickets.anew();
    }

    /// Does `act`, and answers `Refused::Disk` in place of any other refusal if a header could not be read for it.
    fn whole<T>(&mut self, act: impl FnOnce(&mut Forks) -> Result<T, Refused>) -> Result<T, Refused> {
        self.anew();
        let done = act(self);
        match self.failed() {
            Some(kind) if done.is_err() => Err(Refused::Disk(kind)),
            _ => done,
        }
    }

    /// The height and ID of the block over which a panic left the state half changed ([`State::half`]), if one did, or
    /// of the one below it if that was still being made: these forks answer nothing right any more, and are to be
    /// opened again from the disk, where nothing of it was written.
    #[must_use]
    pub fn half(&self) -> Option<(u64, Digest)> {
        self.state.half().then_some(self.judging)
    }

    /// The blocks above the last final one that the program failed on, or stopped half way through, as it judged them.
    /// The file `refused` names them, so that a node which starts again does not run into the same one. Each is judged
    /// once more when the votes make it final, and no more if the program fails on it then: whether it was is said beside.
    pub fn refused(&self) -> impl Iterator<Item = (&Digest, bool)> {
        self.faults.iter().filter(|(id, _)| self.above(id)).map(|(id, tried)| (id, *tried))
    }

    /// Whether the block `id` is refused unjudged, for the program failed on it.
    #[must_use]
    pub fn refuses(&self, id: &Digest) -> bool {
        self.faults.iter().any(|(of, _)| of == id)
    }

    /// Refuses the block `id` from now on, for the program failed on it, and writes that down.
    fn fails(&mut self, id: Digest) -> io::Result<()> {
        if self.refuses(&id) {
            return Ok(());
        }
        self.faults.push((id, false));
        self.faults.drain(..self.faults.len().saturating_sub(FAULTS));
        self.notes()
    }

    /// Writes the file `refused`, or deletes it if there is nothing for it to name.
    fn notes(&self) -> io::Result<()> {
        if self.faults.is_empty() {
            let gone = fs::remove_file(self.dir.join("refused"));
            return gone.or_else(|e| if e.kind() == ErrorKind::NotFound { Ok(()) } else { Err(e) });
        }
        let bytes = self.faults.iter().flat_map(|(id, tried)| id.iter().copied().chain([u8::from(*tried)]));
        put(&self.dir, "refused", &bytes.collect::<Vec<_>>())
    }

    /// Has `act` change the state by the block `id`. If it stops half way through, the block is refused from then on:
    /// the node stops, and opens again without it.
    fn changes<T>(&mut self, id: &Digest, act: impl FnOnce(&mut State, &Machine) -> T) -> T {
        let done = catch_unwind(AssertUnwindSafe(|| act(&mut self.state, &self.machine)));
        done.unwrap_or_else(|panic| {
            if self.state.half() && self.known(id).is_some() {
                let _ = self.fails(*id); // it stops whether that is written down or not
            }
            resume_unwind(panic)
        })
    }

    /// Says that the state's last block is the one it is about to be changed by.
    fn judges_tip(&mut self) {
        let tip = self.state.tip();
        self.judging = (self.header(&tip).map_or(0, |h| h.height), tip);
    }

    /// Has `act` judge `block`, unless the program failed on it before: whoever sends it again, or blocks on it, has
    /// none of the work done anew. One this node holds is remembered, and only whole and with its header's own body: the
    /// ID is of the header alone, and another body under it must not keep the true one out. The root takes in each proof
    /// and signature by its hash, so a whole body with its header's root is that block to the byte.
    fn judges(
        &mut self,
        block: &Block,
        act: impl FnOnce(&mut State, &Machine) -> Result<Undo, Reject>,
    ) -> Result<Undo, Refused> {
        let id = block.header.id();
        let failed = self.faults.iter().position(|(of, _)| *of == id);
        if let Some(at) = failed {
            let on_it = |last: Digest| self.number(&id).is_some_and(|number| self.passes(&last, (number, id)));
            check(self.wanted.is_some_and(on_it) && !self.faults[at].1, Refused::Fault)?;
            // Written down before that: should the node stop over it again, it is not judged a third time.
            self.faults[at].1 = true;
            self.notes()?;
        }
        self.judging = (block.header.height, id);
        let judged = self.changes(&id, act);
        let own = || block.txs.iter().all(Tx::whole) && block.header.txs == block.txs_root();
        if !matches!(judged, Err(Reject::Fault)) && failed.is_some() {
            self.faults.retain(|(of, _)| *of != id);
            let _ = self.notes(); // what the file still says of it is of a block that is final
        } else if matches!(judged, Err(Reject::Fault)) && self.known(&id).is_some() && own() {
            self.fails(id)?;
        }
        Ok(judged?)
    }

    /// The last final block ([`Forks::finish`]).
    #[must_use]
    pub fn last(&self) -> Option<&Last> {
        self.last.as_ref()
    }

    /// Names the block of the `release` by its step and ID, if it is one since relays make them. No block of a later
    /// step runs from now on on a chain without it: a release is made once that block is final, so such a chain is not
    /// the network's, whoever votes there. What ran before stays.
    pub fn names(&mut self, release: Option<(u64, Digest)>) {
        self.release = release.filter(|(height, _)| money::relays_make(*height));
        self.astray = self.active.last().filter(|tip| self.passed(tip));
    }

    /// The step and ID of the block the release names, if it is one since relays make them.
    #[must_use]
    pub fn release(&self) -> Option<(u64, Digest)> {
        self.release
    }

    /// The first block of a later step than the release's that this node met on a chain without that one, for as long
    /// as its own has not that either.
    #[must_use]
    pub fn astray(&self) -> Option<Digest> {
        self.astray.filter(|_| self.release.is_some_and(|(_, id)| !self.on(&id)))
    }

    /// Whether the active chain's block `id` is of a later step than the release's, which is not on that chain.
    fn passed(&self, id: &Digest) -> bool {
        self.release.is_some_and(|(step, named)| self.step(id) > Some(step) && !self.on(&named))
    }

    /// The block last handed to [`Forks::finish`], while it is not here: the chain through it is to be fetched,
    /// though it may have less work than this node's.
    #[must_use]
    pub fn wanted(&self) -> Option<Digest> {
        self.wanted.filter(|id| self.known(id).is_none())
    }

    /// Whether this node has checked the block `id` whole: it is on the active chain, or on one that was since the
    /// node opened.
    #[must_use]
    pub fn checked(&self, id: &Digest) -> bool {
        self.on(id) || self.checked.contains(id)
    }

    /// Whether the block `id` may be made final next: this node has checked it whole, and it stands above the last
    /// final block on a chain through it.
    #[must_use]
    pub fn good(&self, id: &Digest) -> bool {
        self.checked(id) && self.above(id)
    }

    /// Who votes on the block after the active chain's block `id`: the relays registered once it was the last, by
    /// bonds that stood `age` blocks before it. Once relays make the blocks, those of `turns::STOOD` places before it,
    /// in the order drawn for them to propose. None for a block that is not on the active chain, or further back than
    /// this node can take its chain.
    #[must_use]
    pub fn voters(&self, id: &Digest, age: u64) -> Option<Voters> {
        let height = self.run(id)?.number;
        let at = usize::try_from(height).ok().filter(|_| self.on(id))?;
        let from = self.undos.len().checked_sub(self.active.len() - 1 - at)?;
        if let Some(course) = self.state.course_before(self.undos.range(from..)) {
            return Some(course.proposers(height));
        }
        let since = height.checked_sub(age);
        Some(since.map_or_default(|since| self.state.bonded_before(self.undos.range(from..), since)))
    }

    /// Makes the block `id` final, as the relays' votes in `proof` say it is: from now on only chains through it
    /// count, whatever work another has. If it is not on the active chain, the heaviest chain through it becomes the
    /// active one at once, though it has less work, and so is checked whole. `proof` is kept with it in the file
    /// `final`, and who votes next ([`Forks::voters`], with `age`), so a node that starts again forgets neither. `now`
    /// and `proof_ok` are as for [`Forks::add`].
    ///
    /// # Errors
    /// If it or a block below it breaks a rule or has the program fail, or the disk fails: the block is then not final
    /// here. One above it that does is left out, with those on it.
    pub fn finish(
        &mut self,
        id: &Digest,
        proof: &[u8],
        age: u64,
        now: u64,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
    ) -> Result<Finished, Refused> {
        let ended = self.whole(|forks| forks.ends(id, proof, age, now, &proof_ok));
        self.trusted.clear();
        ended
    }

    /// Has the next [`Forks::finish`] take the block `id` without its payments' proofs, on the word of the votes that
    /// make it final. Every other rule is checked. An archive node takes none so: it has the proofs of every block, or
    /// a fault in them could not be traced.
    pub fn trusts(&mut self, id: Digest) {
        if !self.archive {
            self.trusted.insert(id);
        }
    }

    /// Trusts the block `at` and those under it down to the active chain.
    fn trusts_down(&mut self, mut at: Digest) {
        while !self.on(&at)
            && let Some(run) = self.run(&at)
        {
            self.trusted.insert(at);
            at = run.prev;
        }
    }

    /// Whether this node keeps every block with its proofs.
    #[must_use]
    pub fn archives(&self) -> bool {
        self.archive
    }

    fn ends(
        &mut self,
        id: &Digest,
        proof: &[u8],
        age: u64,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
    ) -> Result<Finished, Refused> {
        self.wanted = Some(*id);
        let turned = self.turns(id, now, proof_ok)?;
        let (Finished::Final(_), Some(voters)) = (&turned, self.voters(id, age)) else { return Ok(turned) };
        let at = (self.run(id).map_or(0, |run| run.number), *id);
        let mut last = Last { at, voters, proof: vec![] };
        let whole = self.proven || !money::relays_make(at.0);
        if whole {
            last.proof = proof.to_vec();
        }
        last.write(&self.dir).map_err(|e| Refused::Disk(e.kind()))?;
        last.proof = proof.to_vec();
        self.last = Some(last);
        self.beside(false, now, proof_ok)?;
        Ok(turned)
    }

    /// Makes the heaviest chain through the block `id` the active one, if it is not on that already.
    fn turns(
        &mut self,
        id: &Digest,
        now: u64,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
    ) -> Result<Finished, Refused> {
        let Some(run) = self.run(id).filter(|_| self.above(id)) else { return Ok(Finished::Not) };
        let on = self.on(id);
        if !on {
            let mined = self.header(id).is_some_and(|h| h.difficulty > 0);
            let way = |forks: &Forks| if mined { forks.heaviest(Some(id)) } else { Some(*id) };
            let Some(mut tip) = way(self) else { return Ok(Finished::Not) };
            loop {
                let deep = if mined { self.leaves(&tip) } else { self.gives_up(&run) };
                if deep {
                    return Ok(Finished::Deep);
                }
                let switched = if mined { self.follow(tip, now, &proof_ok) } else { self.switch(tip, now, &proof_ok) };
                let Err(why) = switched else { break };
                // If this block passed, one above it did not, which is known now: the next heaviest chain has its turn.
                let next = way(self).filter(|next| *next != tip && self.checked(id));
                tip = match (why, next) {
                    (Refused::Deep, _) => return Ok(Finished::Deep),
                    (Refused::Invalid(_) | Refused::Fault, Some(next)) => next,
                    (why, _) => return Err(why),
                };
            }
            self.undos.drain(..self.undos.len().saturating_sub(KEEP));
        }
        Ok(Finished::Final(!on))
    }

    /// Whether the block `id` is on the active chain.
    fn on(&self, id: &Digest) -> bool {
        let number = self.run(id).and_then(|run| usize::try_from(run.number).ok());
        number.is_some_and(|number| self.at(number) == Some(*id))
    }

    /// Whether the chain ending in the block `id` goes through the last final block, and has the block the release
    /// names where that stands: no other counts. Before any is final the chain with no block does too. A mined chain
    /// goes through a relay's block if it has the last mined one that came in with it.
    #[must_use]
    pub fn holds(&self, id: &Digest) -> bool {
        let Some(height) = self.header(id).map(|h| h.height) else {
            return self.last.is_none() && self.end(id).is_some();
        };
        let through = |fixed: (u64, Digest)| {
            let (at, block) = self.run(&fixed.1).map_or(fixed, |run| run.mined);
            height >= at && self.ancestor(id, at) == block
        };
        self.last.as_ref().is_none_or(|last| through(last.at))
            && self.named.is_none_or(|named| height < named.0 || through(named))
    }

    /// How many of the active chain's last blocks are not on the chain that ends in the block `id`: what a change over
    /// to that one gives up. None if it leads to no block of the active chain.
    #[must_use]
    pub fn against(&self, id: &Digest) -> Option<u64> {
        let mut at = *id;
        while !self.on(&at) {
            at = self.run(&at)?.prev;
        }
        Some(self.active.len() as u64 - 1 - self.run(&at)?.number)
    }

    /// Whether the block `id` stands above the last final block on a chain through it, and took in no other mined block
    /// than the one the release names at that one's height.
    fn above(&self, id: &Digest) -> bool {
        let Some(Run { number, mined, .. }) = self.run(id) else { return false };
        let through = |(height, block): (u64, Digest)| mined.0 < height || self.ancestor(&mined.1, height) == block;
        self.last.as_ref().is_none_or(|last| number > last.at.0 && self.passes(id, last.at))
            && self.named.is_none_or(through)
    }

    /// The state at the active tip.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The ID of the active chain's block at `height`, if it is that long: its `height`th once relays make the blocks.
    #[must_use]
    pub fn at(&self, height: usize) -> Option<Digest> {
        self.active.get(height)
    }

    /// The header of a block this node knows.
    #[must_use]
    pub fn header(&self, id: &Digest) -> Option<Header> {
        self.known(id).map(|known| known.header.clone())
    }

    /// What this node knows of the block `id`: from memory, or from the files.
    fn known(&self, id: &Digest) -> Option<Cow<'_, Known>> {
        let settled = || self.active.find(id).or_else(|| self.tickets.find(id)).map(Cow::Owned);
        self.blocks.get(id).map(Cow::Borrowed).or_else(settled)
    }

    /// The bytes of blocks and headers read from the disk since the start: before and after a question, what it cost,
    /// for the answer may be a small part of what was read for it.
    #[must_use]
    pub fn drawn(&self) -> u64 {
        self.drawn.load(Relaxed) + self.active.drawn() + self.tickets.drawn()
    }

    /// A known block, if this node still holds it and its proofs.
    #[must_use]
    pub fn block(&self, id: &Digest) -> Option<Block> {
        Some(self.read(self.known(id)?.at, true).ok()?.0).filter(|block| !unproven(block))
    }

    /// A known block without its proofs, if its file has not been deleted.
    #[must_use]
    pub fn light(&self, id: &Digest) -> Option<Block> {
        let at = self.known(id)?.at;
        // A merge made later shows as its hash, so who asks takes the block whole: the proofs it stands for are
        // held as their hashes alone.
        if self.late.contains_key(id) {
            return Block::decode(&self.read(at, true).ok()?.0.light());
        }
        Some(self.read(at, false).ok()?.0)
    }

    /// The first block of the active chain at height `from` or above that a merge can be made for: one held
    /// whole, with no merge, and two payments of one shape that no transparent coin pays into. Its
    /// height, the block, and which of its transactions those are: the rest keep their proofs.
    /// Who merges takes the block and works without the chain: `proof::merge::merged` is minutes of work.
    #[must_use]
    pub fn unmerged(&self, from: usize) -> Option<(usize, Block, Vec<usize>)> {
        (from..self.active.len()).find_map(|height| {
            let block = self.block(&self.at(height)?).filter(|block| block.merge.is_empty())?;
            let of: Vec<usize> = (0..block.txs.len()).filter(|&at| block.txs[at].t_inputs.is_empty()).collect();
            let merges = tx::merges(&of.iter().map(|&at| &block.txs[at]).collect::<Vec<_>>());
            let of: Vec<usize> = of.into_iter().zip(merges).filter_map(|(at, merges)| merges.then_some(at)).collect();
            (!of.is_empty()).then_some((height, block, of))
        })
    }

    /// The lowest height the active chain was reorganized at since this was last asked, if it was: a node that
    /// walks the chain goes back there.
    pub fn reorganized(&mut self) -> Option<usize> {
        Some(std::mem::replace(&mut self.low, usize::MAX)).filter(|low| *low != usize::MAX)
    }

    /// Keeps `merge`, the merge of the transactions `of` of `block` as [`Forks::unmerged`] gave them, to stand in
    /// place of their proofs from now on.
    ///
    /// # Errors
    /// If the disk fails.
    pub fn merged(&mut self, mut block: Block, of: &[usize], merge: &[u8]) -> io::Result<()> {
        for &at in of {
            let tx = block.txs.get_mut(at).ok_or(ErrorKind::InvalidInput)?;
            tx.proof = hash::hash(hash::Tag::Light, &[&tx.proof]).to_vec();
        }
        let proofs = block.txs.iter().map(|tx| &tx.proof[..]).chain([merge]);
        let record: Vec<u8> = proofs.flat_map(|proof| [&len(proof)[..], proof].concat()).collect();
        let id = block.header.id();
        let at = self.merges.append(&[&id[..], &record].concat())?;
        self.late.insert(id, at);
        Ok(())
    }

    /// Deletes the records of proofs that merges have made needless: those of the active chain's blocks up to
    /// the first that has a proof and no merge. For a node that keeps every block and merges them in order.
    ///
    /// # Errors
    /// If the disk fails.
    pub fn shed(&mut self) -> io::Result<()> {
        let mut first = self.proofs.newest();
        while let Some(id) = self.active.get(self.shed) {
            let record = self.store.read(self.known(&id).ok_or(ErrorKind::NotFound)?.at)?;
            let (file, block) = (record[32..].first_chunk().copied(), record.get(44..).and_then(Block::decode));
            let (Some(file), Some(block)) = (file, block) else { return Err(ErrorKind::InvalidData.into()) };
            if !self.late.contains_key(&id) && block.txs.iter().any(|tx| !tx.proof.is_empty()) {
                first = u32::from_le_bytes(file);
                break;
            }
            self.shed += 1;
        }
        self.proofs.keep(&(first..self.proofs.newest()).collect())
    }

    /// The transactions of the active chain whose proof `proof_ok` refuses, each as its height and ID, and those
    /// it cannot judge: a merge proved them and their own proofs are gone, so a fault in the merge is not traced
    /// here. Handed a verifier with a fault mended, it finds every transaction that got in through
    /// the fault. `None` if a block of the chain is no longer held: only an archive node can trace.
    #[must_use]
    pub fn forged(&self, proof_ok: impl Fn(&Tx, u64) -> bool) -> Option<(Traced, Traced)> {
        let (mut forged, mut merged) = (vec![], vec![]);
        for number in 0..self.active.len() {
            let id = self.at(number)?;
            let height = self.header(&id)?.height;
            for tx in self.block(&id)?.txs.iter().filter(|tx| tx.shielded()) {
                if tx.pruned() {
                    merged.push((height, tx.id()));
                } else if !proof_ok(tx, height) {
                    forged.push((height, tx.id()));
                }
            }
        }
        Some((forged, merged))
    }

    /// The end of the chain at block `id`, for checking headers that follow it. 64 zero bytes, or what block 0
    /// commits to in their place (`chain::GENESIS_PREV`), name the chain with no block, which every chain starts from: a node that holds blocks still measures another chain from its
    /// first block, or two nodes that each mined before they met could never agree.
    #[must_use]
    pub fn end(&self, id: &Digest) -> Option<End> {
        let Some(last) = self.known(id) else {
            let none = *id == [0; 64] || *id == chain::GENESIS_PREV;
            return none.then(|| End::new(*id, 0, 0, (0, (0, 0)), vec![], [[0; 64]; 2]));
        };
        if last.header.difficulty == 0 {
            return None; // no mined block stands on a relay's
        }
        let mut past = vec![];
        let mut at = *id;
        while past.len() < chain::MEDIAN_OF
            && let Some(header) = self.header(&at)
        {
            past.push((header.time, header.difficulty));
            at = header.prev;
        }
        past.reverse();
        let epoch = last.header.height & !(chain::EPOCH - 1);
        let keys = [
            epoch.checked_sub(chain::EPOCH).map_or([0; 64], |before| self.ancestor(id, before)),
            self.ancestor(id, epoch),
        ];
        let meets = self.meets(id);
        let early = |of: usize| {
            let kept = self.early[of].filter(|_| meets >= Some(EARLY[of]));
            let dated = || self.header(&self.ancestor(id, EARLY[of])).map(|h| (h.time, h.difficulty));
            kept.or_else(dated).unwrap_or_default()
        };
        let genesis = early(0).0;
        let anchor = if last.header.height >= chain::ANCHOR { early(1) } else { (0, 0) };
        let from = (genesis, anchor);
        Some(End::new(*id, last.header.height.wrapping_add(1), last.total, from, past, keys))
    }

    /// The height of the last block of this node's mined chain that the one that ends with block `id` goes through.
    fn meets(&self, id: &Digest) -> Option<u64> {
        let mut at = *id;
        loop {
            let header = self.header(&at)?;
            if self.mined_at(header.height) == Some(at) {
                return Some(header.height);
            }
            at = header.prev;
        }
    }

    /// The block at `height` on the mined chain that ends with block `id`: zeros if this node does not know it.
    fn ancestor(&self, id: &Digest, height: u64) -> Digest {
        let mut at = *id;
        while let Some(header) = self.header(&at) {
            if header.height == height {
                return at;
            }
            if self.mined_at(header.height) == Some(at) {
                return self.mined_at(height).unwrap_or([0; 64]);
            }
            at = header.prev;
        }
        [0; 64]
    }

    /// Blocks of the mined chain that tell a peer where this node is: the last, then back by 1, 2, 4 and so on,
    /// with the block `DEEPEST` back among them, then the first. A peer's headers start at the first it holds, and
    /// the chain they make is judged deep from there (`far`): without that block a fork 256 to 287 back was met at
    /// 511 and left, though `take` takes it.
    #[must_use]
    pub fn locator(&self) -> Vec<Digest> {
        let (mut ids, mut back) = (vec![], 0);
        while let Some(id) = self.mined().checked_sub(1 + back).and_then(|height| self.mined_at(height)) {
            ids.push(id);
            back = if back < DEEPEST && back * 2 + 1 > DEEPEST { DEEPEST } else { back * 2 + 1 };
        }
        ids.extend(self.at(0).filter(|first| ids.last() != Some(first)));
        ids
    }

    /// Up to `most` headers of the mined chain: those after the first block of `locator` that is on it, or from the
    /// chain's first block if none is. Those of blocks long final are read from the disk ([`Forks::drawn`]).
    #[must_use]
    pub fn after(&self, locator: &[Digest], most: usize) -> Vec<Header> {
        let (mut height, mut headers) = (self.past(locator), vec![]);
        while headers.len() < most
            && let Some((line, at)) = self.line(height)
        {
            // The active chain is the mined one below `money::RELAYS_FROM` alone.
            let left = money::RELAYS_FROM.checked_sub(height).filter(|left| *left > 0).unwrap_or(u64::MAX);
            let room = (most - headers.len()).min(usize::try_from(left).unwrap_or(usize::MAX));
            let run = line.run(at, room);
            height += run.len().max(1) as u64;
            if run.is_empty() {
                let Some(header) = line.get(at).and_then(|id| self.header(&id)) else { break };
                headers.push(header);
            }
            headers.extend(run.into_iter().map(|known| known.header));
        }
        headers
    }

    /// The height after the first block of `locator` that is on the mined chain, 0 if none is.
    fn past(&self, locator: &[Digest]) -> u64 {
        let on_chain = |id: &Digest| {
            let height = self.header(id).filter(|h| h.difficulty > 0)?.height;
            (self.mined_at(height) == Some(*id)).then_some(height + 1)
        };
        locator.iter().find_map(on_chain).unwrap_or(0)
    }

    /// Takes in `block` and makes its chain the active one if it now has the most work. Returns whether the tip
    /// changed. `work` is RandomX: the hash, under the key it is given, of the header bytes it is given. `proof_ok`
    /// and `now` are as for [`State::apply`].
    ///
    /// # Errors
    /// Why the block was refused. The active chain is then as it was, unless the disk failed.
    pub fn add(
        &mut self,
        block: &Block,
        work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32],
        now: u64,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
    ) -> Result<bool, Refused> {
        let changed = self.whole(|forks| forks.take(block, work, None, now, &proof_ok))?;
        if !self.aside && self.due() {
            self.save().map_err(|e| Refused::Disk(e.kind()))?;
        }
        Ok(changed)
    }

    /// Leaves the snapshots every `EVERY` blocks to the caller, who writes them with the forks let go when
    /// [`Forks::due`] says one is (a node, whose chain is locked while a snapshot is written). The first is due
    /// `early` blocks (at most `EVERY`) sooner, so nodes that started together do not all write at one height.
    pub fn save_aside(&mut self, early: u64) {
        self.aside = true;
        self.saved = self.saved.saturating_sub(early % EVERY);
    }

    /// Once relays make the blocks, a final block is written down without its proof (`alone`): for a node no decision
    /// waits for, and for a relay that has the proof in a file of its own. A relay needs it, for with all relays cut
    /// off at once nobody else could show it to one of them that is a block behind. [`Forks::save`] writes it for both.
    pub fn marks_alone(&mut self, alone: bool) {
        self.proven = !alone;
    }

    /// Takes the `proof` of the last final block, if that is the one at `at` and its proof is not here: a node that was
    /// cut off has the block without it ([`Forks::marks_alone`]). The caller has checked it. [`Forks::save`] writes it.
    pub fn regains(&mut self, at: (u64, Digest), proof: &[u8]) {
        if let Some(last) = self.last.as_mut().filter(|last| last.at == at && last.proof.is_empty()) {
            last.proof = proof.to_vec();
        }
    }

    /// Whether a snapshot is due: `EVERY` blocks since the last.
    #[must_use]
    pub fn due(&self) -> bool {
        self.state.height() >= self.saved + EVERY
    }

    /// `add`, for a block that is already in the block files if `at` says where.
    fn take(
        &mut self,
        block: &Block,
        work: impl FnOnce(&[u8; 32], &[u8]) -> [u8; 32],
        at: Option<At>,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
    ) -> Result<bool, Refused> {
        let (id, header) = (block.header.id(), block.header.clone());
        if self.known(&id).is_some() {
            return Ok(false);
        }
        state::unmerged(block).map_err(Refused::Invalid)?;
        let back = relayed(&header) && at.is_some();
        if header.difficulty == 0 {
            // No work, so only a voter's word for it brings one in, and that is not heard here.
            return at.map_or(Err(Refused::Header), |at| self.put_back(header, at));
        }
        let (total, key) = self.fits(&header, now)?;
        let run = if relayed(&header) { self.stands(block, at.is_none())?.map(Box::new) } else { None };
        let work = chain::work_of(&header, &key, work);
        if !chain::meets(&work, header.difficulty) {
            return Err(Refused::Work);
        }
        let at = at.map_or_else(|| self.keeps(block, &work, proof_ok), Ok)?;
        self.blocks.insert(id, Known { header, total, at, run });
        // Of a chain that leaves the last final block a block is kept and no more, with no blame for who sent it:
        // they may not know of the votes. One through it replaces an active chain that is not, whatever its work:
        // a node that opens on a snapshot from before it changed chains. Those beside the active chain are gone
        // through together once all are read back.
        if back || !self.leads(&id, total) {
            return Ok(false);
        }
        if self.leaves(&id) && !self.outweighs(total) {
            return Err(Refused::Deep);
        }
        self.follow(id, now, proof_ok)?;
        self.undos.drain(..self.undos.len().saturating_sub(KEEP));
        Ok(true)
    }

    /// Writes `block` with its `work` to the block files, and its proofs beside it, if it is whole and its header's
    /// own: another body kept under the header's ID would stand in the way of the true one.
    fn keeps(&mut self, block: &Block, work: &[u8; 32], proof_ok: &impl Fn(Proved<'_>) -> bool) -> Result<At, Refused> {
        let fits = block.encode().len() <= tx::BLOCK + tx::PROOFS;
        check(fits && !unproven(block) && block.rooted() && late_holds(block, proof_ok), Refused::Header)?;
        // The merge after the proofs: both are dropped together.
        let proofs = block.txs.iter().map(|tx| &tx.proof).chain([&block.merge]);
        let proofs: Vec<u8> = proofs.flat_map(|proof| [&len(proof)[..], proof].concat()).collect();
        let at = self.proofs.append(&proofs)?;
        self.records(block, work, at)
    }

    /// Writes `block` with its `work` to the block files, its proofs being `at` in theirs.
    fn records(&mut self, block: &Block, work: &[u8; 32], (file, start): At) -> Result<At, Refused> {
        let record = [&work[..], &file.to_le_bytes(), &start.to_le_bytes(), &block.light()].concat();
        Ok(self.store.append(&record)?)
    }

    /// Deletes the files of proofs that took no more for `turns::KEPT` seconds and a sixth up to `now`, but none with
    /// the proofs of a block that may still become final, and begins a new one six times in `turns::KEPT`. A node that
    /// was away takes a block of just under that age with its proofs alone, and has the sixth to ask for them. Nothing
    /// before relays make the blocks, nor on an archive node.
    ///
    /// # Errors
    /// If the disk fails: it is tried again when the next file is due.
    pub fn lets_go(&mut self, now: u64) -> io::Result<()> {
        if self.archive || !self.timed || now < self.begun.saturating_add(turns::KEPT / 6) {
            return Ok(());
        }
        self.begun = now;
        self.proofs.turn()?;
        let over = self.last.as_ref().map(|last| last.at.0);
        let open = self.blocks.iter().filter(|(id, known)| known.run(id).is_some_and(|run| Some(run.number) > over));
        let mut keep: HashSet<u32> = open.map(|(_, known)| self.proofs_in(known.at)).collect::<io::Result<_>>()?;
        for file in self.proofs.older()? {
            if now < self.ended.entry(file).or_insert(now).saturating_add(turns::KEPT + turns::KEPT / 6) {
                keep.insert(file);
            }
        }
        self.ended.retain(|file, _| keep.contains(file));
        self.proofs.keep(&keep)
    }

    /// Forgets the relays' blocks above the last final one that came without their proofs, and those on them: whether
    /// this node may take them so is found again as they are asked for.
    fn asks_anew(&mut self) {
        let over = self.last.as_ref().map(|last| last.at.0);
        let above = |(id, known): &(&Digest, &Known)| {
            known.header.difficulty == 0 && known.run(id).is_some_and(|run| Some(run.number) > over)
        };
        let without = |(_, known): &(&Digest, &Known)| self.proofs_in(known.at).is_ok_and(|file| file == NOWHERE.0);
        let mut gone: Vec<Digest> = self.blocks.iter().filter(above).filter(without).map(|(id, _)| *id).collect();
        while let Some(gone_one) = gone.pop() {
            self.blocks.remove(&gone_one);
            let on_it = |known: &Known| known.header.difficulty == 0 && known.header.prev == gone_one;
            gone.extend(self.blocks.iter().filter(|(_, known)| on_it(known)).map(|(id, _)| *id));
        }
    }

    /// The number of the file that has the proofs of the block recorded at `at`.
    fn proofs_in(&self, at: At) -> io::Result<u32> {
        let file = self.store.read(at)?.get(32..36).and_then(|file| file.try_into().ok()).map(u32::from_le_bytes);
        file.ok_or_else(|| ErrorKind::InvalidData.into())
    }

    /// Whether a chain that goes on from `end` branches off below the blocks this node keeps: it takes it only
    /// from the disk, and a peer's headers for it are not worth a RandomX hash.
    #[must_use]
    pub fn deep(&self, end: &End) -> bool {
        !self.archive && end.height < self.floor()
    }

    /// Whether a chain that goes on from `end` leaves the active one more than `DEEPEST` blocks below its end.
    #[must_use]
    pub fn far(&self, end: &End) -> bool {
        end.height.saturating_add(DEEPEST) < self.mined()
    }

    /// Whether a chain of `total` work is taken though it leaves the active one more than `DEEPEST` back: it has
    /// twice the active chain's work from the first block. A miner with most of the work cannot double a chain's
    /// whole work in a private one; a node that was first shown a cheap chain of `DEEPEST` blocks leaves it for
    /// the real one.
    #[must_use]
    pub fn outweighs(&self, total: u128) -> bool {
        total / 2 >= self.total()
    }

    /// Whether the chain ending in `tip` leaves the active one more than `DEEPEST` blocks below its end.
    fn leaves(&self, tip: &Digest) -> bool {
        let Some(below) = self.mined().checked_sub(DEEPEST) else { return false };
        self.mined_at(below) != Some(self.ancestor(tip, below))
    }

    /// The lowest height a node still holds mined blocks for.
    fn floor(&self) -> u64 {
        self.mined().saturating_sub(KEEP as u64)
    }

    /// The work of the chain up to a block with this header and the RandomX key it is mined under, if the header is
    /// what its parent's chain requires next.
    fn fits(&self, h: &Header, now: u64) -> Result<(u128, [u8; 32]), Refused> {
        let end = self.end(&h.prev);
        if let Some(kind) = self.failed() {
            return Err(Refused::Disk(kind));
        }
        let mut end = end.ok_or(Refused::Orphan)?;
        if self.deep(&end) || self.cut(&h.prev) {
            return Err(Refused::Deep);
        }
        let key = end.key();
        if end.push(h, now) { Ok((end.total, key)) } else { Err(Refused::Header) }
    }

    /// Whether the chain ending at block `id` reaches back into blocks this node has dropped, so its end would be
    /// measured with a short past or a key of zeros: a header on it is then `Deep`, to be fetched from an archive
    /// node, not refused as breaking a rule and its sender blamed.
    fn cut(&self, id: &Digest) -> bool {
        let Some(last) = self.header(id) else { return false };
        let mut at = *id;
        for _ in 0..chain::MEDIAN_OF {
            match self.header(&at) {
                Some(header) if header.height == 0 => break,
                Some(header) => at = header.prev,
                None => return true,
            }
        }
        let epoch = last.height & !(chain::EPOCH - 1);
        let gone = |height| self.ancestor(id, height) == [0; 64];
        gone(epoch) || epoch.checked_sub(chain::EPOCH).is_some_and(gone)
    }

    /// Makes the chain ending in `tip` the active one, or puts the old one back and forgets the block that failed.
    fn switch(
        &mut self,
        tip: Digest,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
    ) -> Result<(), Refused> {
        let mut branch = vec![];
        let mut at = tip;
        let fork = loop {
            let Some(run) = self.run(&at) else {
                self.forget(&branch); // built on a block that was forgotten for breaking a rule
                return Err(Refused::Invalid(Reject::Prev));
            };
            let number = usize::try_from(run.number).unwrap_or(usize::MAX);
            if self.at(number) == Some(at) {
                break number + 1;
            }
            branch.push(at);
            if number == 0 {
                break 0;
            }
            at = run.prev;
        };
        // Of blocks in the files none is left, whatever `final` says now.
        check(fork >= self.active.settled(), Refused::Deep)?;
        // Blocks that come in below where `shed` and a merging node have reached are looked at again.
        if fork < self.active.len() {
            (self.shed, self.low) = (self.shed.min(fork), self.low.min(fork));
        }
        let deep = self.active.len() - fork > self.undos.len();
        if deep && !self.archive {
            return Err(Refused::Deep);
        }
        let mut old = self.active.split_off(fork);
        old.reverse();
        self.checked.extend(&old);
        if deep {
            // A failure here (the disk, the clock) leaves the old chain to put back, not a shorter one.
            let kept = (std::mem::take(&mut self.state), std::mem::take(&mut self.undos));
            if let Err(why) = self.again(now) {
                (self.state, self.undos) = kept;
                self.active.extend(old.into_iter().rev());
                return Err(why);
            }
        } else {
            self.undo(old.len());
        }
        let Err((bad, why)) = self.extend(branch.iter().rev(), now, proof_ok, true) else { return Ok(()) };
        self.undo(self.active.len() - fork);
        self.checked.extend(self.active.split_off(fork));
        // Only a block that breaks a rule is forgotten, and those built on it: one not read from the disk, or
        // whose proofs are dropped, is still the block its header names.
        if matches!(why, Refused::Invalid(_)) {
            let built_on_it = branch.iter().position(|id| *id == bad).map_or(0, |at| at + 1);
            self.forget(&branch[..built_on_it]);
        }
        // Already checked once, so the proofs are not verified again. If the clock has gone back so far that an
        // old block is now from the future, or the disk fails, the chain stays shorter until a block arrives.
        let _ = self.extend(old.iter().rev(), now, &|_| true, false);
        Err(why)
    }

    /// Builds the state of the active chain from its first block, for a fork below the undo data. The blocks were
    /// checked once, so their proofs are not verified again.
    fn again(&mut self, now: u64) -> Result<(), Refused> {
        (self.state, self.undos) = (State::default(), VecDeque::new());
        for number in 0..self.active.len() {
            let id = self.at(number).ok_or(Refused::Disk(ErrorKind::NotFound))?;
            let undo = self.runs(&id, now, &|_| true, false)?;
            self.undos.push_back(undo);
            self.undos.drain(..self.undos.len().saturating_sub(KEEP));
        }
        Ok(())
    }

    /// Takes the last `blocks` blocks off the state.
    fn undo(&mut self, blocks: usize) {
        for undo in self.undos.split_off(self.undos.len() - blocks).into_iter().rev() {
            self.judges_tip();
            let (_, tip) = self.judging;
            self.changes(&tip, |state, _| state.undo(undo));
        }
    }

    /// Forgets blocks that break a rule or stand on one that does. From `money::RELAYS_FROM` on they are marked
    /// instead: a mined one is still on the mined chain, where its reward may come in though its payments never do.
    /// None if a header could not be read: they may break none.
    fn forget(&mut self, ids: &[Digest]) {
        if self.failed().is_some() {
            return;
        }
        for id in ids {
            if self.header(id).is_some_and(|h| relayed(&h)) {
                self.bad.insert(*id);
            } else {
                self.blocks.remove(id);
            }
        }
    }

    /// Applies known blocks to the tip in order ([`Forks::runs`]), stopping at the first that breaks a rule or cannot
    /// be read.
    fn extend<'a>(
        &mut self,
        ids: impl Iterator<Item = &'a Digest>,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
        proven: bool,
    ) -> Result<(), (Digest, Refused)> {
        for id in ids {
            let undo = self.runs(id, now, proof_ok, proven).map_err(|why| (*id, why))?;
            self.active.push(*id);
            self.undos.push_back(undo);
            // One that ran before the release was named is put back as any other.
            if proven && self.passed(id) && !self.checked.contains(id) {
                self.undo(1);
                self.active.split_off(self.active.len() - 1);
                self.astray.get_or_insert(*id);
                return Err((*id, Refused::Astray));
            }
        }
        Ok(())
    }

    /// Applies the known block `id` to the state, and returns what undoes it. `proven` says `proof_ok` checks proofs:
    /// then a block whose proofs this node has dropped is `Refused::Deep`, to be fetched again, unless it is trusted.
    fn runs(
        &mut self,
        id: &Digest,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
        proven: bool,
    ) -> Result<Undo, Refused> {
        let at = self.known(id).ok_or(Refused::Disk(ErrorKind::NotFound))?.at;
        let trusted = self.trusted.contains(id);
        let (block, work) = self.read(at, proven && !trusted)?;
        check(!proven || trusted || !unproven(&block), Refused::Deep)?;
        let proof_ok = |asked: Proved<'_>| trusted || proof_ok(asked);
        match self.run(id).filter(|_| relayed(&block.header)) {
            Some(run) => {
                let mined = self.taken_in(&run)?;
                let mined: Vec<&Block> = mined.iter().collect();
                self.judges(&block, |state, machine| state.relayed(&block, &mined, now, proof_ok, machine))
            }
            None => self.judges(&block, |state, machine| state.apply(&block, &work, now, proof_ok, machine)),
        }
    }

    /// The block recorded at `at` and its work, with its proofs if `proofs` asks for them and they are still held.
    fn read(&self, at: At, proofs: bool) -> io::Result<(Block, [u8; 32])> {
        let record = self.store.read(at)?;
        self.drawn.fetch_add(record.len() as u64, Relaxed);
        let mut b = &record[..];
        let (work, file, start) = (take(&mut b).copied(), take(&mut b).copied(), take(&mut b).copied());
        let block = Block::decode(b).zip(work).zip(file.zip(start));
        let ((mut block, work), (file, start)) = block.ok_or(ErrorKind::InvalidData)?;
        // Without its proofs, the block is read alone: its proofs record may be tens of megabytes.
        if !proofs {
            return Ok((block, work));
        }
        // A merge made later stands before the proofs: it is less to send and less to check.
        let held = match self.late.get(&block.header.id()) {
            Some(&at) => self.merges.read(at).map(|record| record[64..].to_vec()),
            None => self.proofs.read((u32::from_le_bytes(file), u64::from_le_bytes(start))),
        };
        match held {
            Ok(held) => {
                self.drawn.fetch_add(held.len() as u64, Relaxed);
                let mut held = &held[..];
                for kept in block.txs.iter_mut().map(|tx| &mut tx.proof).chain([&mut block.merge]) {
                    let len = take(&mut held).map(|len| u32::from_le_bytes(*len) as usize);
                    let (proof, rest) = len.and_then(|len| held.split_at_checked(len)).ok_or(ErrorKind::InvalidData)?;
                    (*kept, held) = (proof.to_vec(), rest);
                }
            }
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            Err(_) => {} // the file was deleted with the blocks of its day
        }
        Ok((block, work))
    }

    /// Writes the snapshot, then drops what a node no longer needs: headers of side branches below the floor,
    /// block files with nothing at or above it, and the proofs of every block before the last snapshot. Blocks
    /// that arrive from now on go to a new file, which is where opening starts reading. Done every `EVERY` blocks,
    /// and when a node is asked to stop, so it opens without taking those blocks again. The last final block's proof is
    /// written with it.
    ///
    /// # Errors
    /// If the disk fails: the snapshot before stays whole.
    pub fn save(&mut self) -> io::Result<()> {
        let snapshot = self.snapshot()?;
        snapshot.write()?;
        self.last.as_ref().map_or(Ok(()), |last| last.write(&self.dir))?;
        self.saved(&snapshot)
    }

    /// The snapshot [`Forks::save`] writes, made in memory for the caller to write ([`Snapshot::write`]) and hand
    /// back to [`Forks::saved`]. Headers of side branches below the floor are dropped, those of final blocks there go to
    /// the files, and blocks that arrive from now on go to a new file, which is where opening starts reading.
    ///
    /// # Errors
    /// If a new block file cannot be made, or the headers not be written, or the state is [`Forks::half`] changed.
    pub fn snapshot(&mut self) -> io::Result<Snapshot> {
        if self.half().is_some() {
            return Err(io::Error::other("the state is half changed"));
        }
        let (from, proofs) = (self.store.turn()?, self.proofs.turn()?);
        let floors = Floors(self.floor(), self.state.height().saturating_sub(KEEP as u64));
        self.settle(floors)?;
        let old = |(id, known): (&Digest, &Known)| {
            (!self.archive && !floors.hold(&known.header) && !self.on_chain(id)).then_some(*id)
        };
        let old: Vec<Digest> = self.blocks.iter().filter_map(old).collect();
        for id in &old {
            self.blocks.remove(id);
        }
        let blocks = &self.blocks;
        self.checked.retain(|id| blocks.contains_key(id));
        self.bad.retain(|id| blocks.contains_key(id));

        // In parts, so the state, which is most of it, is in memory once more and not twice.
        let state = self.state.encode();
        let mut start = [NEW.to_le_bytes(), from.to_le_bytes()].concat();
        for number in [self.active.settled(), self.tickets.settled(), state.len()] {
            start.extend((number as u64).to_le_bytes());
        }
        let mut b = (self.undos.len() as u64).to_le_bytes().to_vec();
        for undo in self.undos.iter().map(Undo::encode) {
            b.extend((undo.len() as u64).to_le_bytes());
            b.extend(undo);
        }
        b.extend(self.blocks.values().flat_map(Known::encode));
        self.saved = self.state.height();
        let relayed = self.state.course().is_some();
        Ok(Snapshot { parts: [start, state, b], dir: self.dir.clone(), floors, proofs, relayed })
    }

    /// Moves the headers of final blocks below the `floors` to the files, on both chains: every block of the active
    /// one up to the last final one is final, and of the mined one up to the last that came in with that. Those two
    /// stay in memory, for whatever comes next stands on them.
    fn settle(&mut self, floors: Floors) -> io::Result<()> {
        let last = self.last.as_ref().map(|last| last.at.1).filter(|id| self.on(id));
        let Some(Run { number, mined, .. }) = last.and_then(|id| self.run(&id)) else { return Ok(()) };
        let below = |id: &Digest| self.known(id).is_some_and(|known| !floors.hold(&known.header));
        let count = |line: &Line, end: u64| {
            let numbers = (line.settled()..line.len()).take_while(|at| (*at as u64) < end);
            numbers.take_while(|at| line.get(*at).is_some_and(|id| below(&id))).count()
        };
        let through = self.mined_at(mined.0) == Some(mined.1);
        let beside = if through { mined.0.saturating_sub(money::RELAYS_FROM) } else { 0 };
        let (run, beside) = (count(&self.active, number), count(&self.tickets, beside));
        // A mined block that carries payments is on both, and one of them may have it in its files already.
        let (blocks, tickets) = (&self.blocks, &self.tickets);
        for id in self.active.settle(run, |id| blocks.get(id).cloned().or_else(|| tickets.find(id)))? {
            self.blocks.remove(&id);
        }
        let (blocks, active) = (&self.blocks, &self.active);
        for id in self.tickets.settle(beside, |id| blocks.get(id).cloned().or_else(|| active.find(id)))? {
            self.blocks.remove(&id);
        }
        self.dates();
        Ok(())
    }

    /// Keeps what [`EARLY`] names of the blocks that are in the files now.
    fn dates(&mut self) {
        let dated = |height| {
            let (line, at) = self.line(height)?;
            line.nth(at).map(|(_, known)| (known.header.time, known.header.difficulty))
        };
        self.early = EARLY.map(dated);
    }

    /// Whether the block `id` is on the active chain or on this node's mined one.
    fn on_chain(&self, id: &Digest) -> bool {
        let mined = |h: &Header| h.difficulty > 0 && self.mined_at(h.height) == Some(*id);
        self.on(id) || self.header(id).is_some_and(|h| mined(&h))
    }

    /// Drops, once `snapshot` is written, what a node no longer needs: block files with nothing at or above its
    /// floor, and the proofs of every block before it, unless those go by time from now on ([`Forks::lets_go`]).
    ///
    /// # Errors
    /// If a file cannot be deleted.
    pub fn saved(&mut self, snapshot: &Snapshot) -> io::Result<()> {
        if self.archive {
            return Ok(());
        }
        let (floors, proofs) = (snapshot.floors, snapshot.proofs);
        let needed = self.blocks.values().filter(|known| floors.hold(&known.header));
        self.store.keep(&needed.map(|known| known.at.0).collect())?;
        self.timed = snapshot.relayed;
        if self.timed {
            return Ok(());
        }
        // The proofs of side branches above the floor stay too, so a switch onto one within `KEEP` blocks
        // needs no archive node.
        let side = self.blocks.iter().filter(|(id, known)| floors.hold(&known.header) && !self.on_chain(id));
        let files = side.filter_map(|(_, known)| self.proofs_in(known.at).ok());
        let kept = files.chain([proofs - 1]).collect();
        self.proofs.keep(&kept)
    }
}

/// Moves the chain kept in `dir` into a folder of its own in it, `unread-<seconds>`, so a node that cannot read
/// it starts again from nothing and fetches the chain anew instead of stopping: what a build whose snapshot or
/// records changed shape needs. The node's other files, its identity and its peers, stay. Returns the folder.
///
/// # Errors
/// If the folder cannot be made or a file cannot be moved.
pub fn set_aside(dir: &Path) -> io::Result<PathBuf> {
    let seconds = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let aside = dir.join(format!("unread-{seconds}"));
    fs::create_dir(&aside)?;
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let text = name.to_string_lossy();
        let chain = ["snapshot", "snapshot.new", "headers", "proofs", "merges", "aux", "final"].contains(&&*text)
            || text.ends_with(".blocks");
        if chain {
            fs::rename(dir.join(&name), aside.join(&name))?;
        }
    }
    Ok(aside)
}

/// The first four bytes of a snapshot: no block file is numbered so.
const NEW: u32 = u32::MAX - 1;
/// The same of one from before the headers of final blocks had files of their own: it has every header itself.
const WHOLE: u32 = u32::MAX;

/// Transactions of the chain, each as its height and ID: what [`Forks::forged`] finds.
pub type Traced = Vec<(u64, Digest)>;

/// What a snapshot holds: the block file to read on from, how many blocks of the active chain and of the mined one
/// beside it are in the files of headers, the state, the undo data and the known blocks.
type Opened = (u32, [u64; 2], State, VecDeque<Undo>, HashMap<Digest, Known>);

/// Reads the snapshot `Forks::save` wrote.
fn snapshot(mut b: &[u8]) -> Option<Opened> {
    let b = &mut b;
    let form = u32::from_le_bytes(*take(b)?);
    let from = u32::from_le_bytes(*take(b)?);
    let settled = match form {
        NEW => [number(b)?, number(b)?],
        WHOLE => [0; 2],
        _ => return None,
    };
    let state = State::decode(part(b)?)?;
    let undos = (0..number(b)?).map(|_| Undo::decode(part(b)?)).collect::<Option<_>>()?;
    let mut blocks = HashMap::new();
    while !b.is_empty() {
        let known = Known::decode(b)?;
        blocks.insert(known.header.id(), known);
    }
    Some((from, settled, state, undos, blocks))
}

impl Last {
    /// Writes the file `final` in `dir`.
    fn write(&self, dir: &Path) -> io::Result<()> {
        put(dir, "final", &self.encode())
    }

    /// What the file `final` holds.
    fn encode(&self) -> Vec<u8> {
        let count = u64::try_from(self.voters.len()).unwrap_or(u64::MAX);
        let mut b = [&self.at.0.to_le_bytes()[..], &self.at.1, &count.to_le_bytes()].concat();
        self.voters.iter().for_each(|(name, coins)| b.extend(name.iter().chain(&coins.to_le_bytes())));
        [b, self.proof.clone()].concat()
    }

    fn decode(mut b: &[u8]) -> Option<Last> {
        let b = &mut b;
        let (at, count) = ((number(b)?, *take(b)?), number(b)?);
        let voters = (0..count).map(|_| Some((*take(b)?, number(b)?))).collect::<Option<_>>()?;
        Some(Last { at, voters, proof: b.to_vec() })
    }
}

/// The most blocks the file `refused` names. Provisional.
const FAULTS: usize = 64;

/// What the file `refused` in `dir` names. With nothing `voted` final none could be judged once more, so the file is
/// gone then: the start after this one judges them again.
fn faults(dir: &Path, voted: bool) -> io::Result<Vec<(Digest, bool)>> {
    let bytes = match fs::read(dir.join("refused")) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
        bytes => bytes?,
    };
    if !voted {
        fs::remove_file(dir.join("refused"))?;
    }
    let mut b = &bytes[..];
    Ok(std::iter::from_fn(|| Some((*take(&mut b)?, take::<1>(&mut b)? == &[1]))).collect())
}

/// Writes the file `name` in `dir`: beside the old one and renamed over it, so a crash leaves one of the two whole.
fn put(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let new = dir.join(format!("{name}.new"));
    let mut file = File::create(&new)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(new, dir.join(name))
}

fn check(holds: bool, refused: Refused) -> Result<(), Refused> {
    if holds { Ok(()) } else { Err(refused) }
}

/// A proof's length as it is written before it.
fn len(proof: &[u8]) -> [u8; 4] {
    u32::try_from(proof.len()).unwrap_or(u32::MAX).to_le_bytes()
}

fn number(b: &mut &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(*take(b)?))
}

/// The next part of `b`, which follows its length.
fn part<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(number(b)?).ok()?;
    let (part, rest) = b.split_at_checked(len)?;
    *b = rest;
    Some(part)
}

#[cfg(test)]
mod tests {
    mod headers;
    #[cfg(feature = "relay-blocks")]
    mod relayed;

    use super::*;
    use std::sync::LazyLock;

    static MINER: LazyLock<keys::Address> = LazyLock::new(|| keys::address(&[9; 32], 0));
    const WORK: [u8; 32] = [0; 32]; // meets any difficulty
    const NOW: u64 = chain::GENESIS_TIME + 1_000_000;

    /// The next block on `state`, told apart from its rivals by `nonce`, paying the miner `extra` too much.
    fn block(state: &State, nonce: u64, extra: u64) -> Block {
        with(state, nonce, extra, vec![])
    }

    /// [`block`], holding `txs`.
    fn with(state: &State, nonce: u64, extra: u64, txs: Vec<Tx>) -> Block {
        let height = state.height();
        if height == 0 {
            return state::genesis(); // every chain's first
        }
        let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height) + extra)], [1; 32]);
        let header = Header {
            version: state::VERSION,
            height,
            prev: state.tip(),
            time: chain::GENESIS_TIME + height * chain::TARGET,
            difficulty: state.difficulty(chain::GENESIS_TIME + height * chain::TARGET),
            tree: state.tree_after(&txs).unwrap(),
            state: state.root(),
            last: [0; 64],
            txs: [0; 64],
            nonce,
        };
        let mut b = Block {
            header,
            coinbase,
            reports: vec![],
            wrongs: vec![],
            txs,
            merge: vec![],
            results: vec![],
            link: None,
            round: 0,
        };
        b.header.txs = b.txs_root();
        b
    }

    /// A payment on `state` whose proof is the one byte `proof`.
    fn spend(state: &State, proof: u8) -> Tx {
        let note =
            note::Note { value: 1, thing: note::Thing::NONE, rho: [proof; 64], memo: [0; note::MEMO], lock: None };
        Tx {
            version: tx::VERSION,
            anchor: state.tree().root(),
            not_before: state.height(),
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![[proof; 64], [proof + 100; 64]],
            outputs: vec![note::send(&note, &MINER, [3; 32]), note::send(&note, &MINER, [4; 32])],
            t_inputs: vec![],
            t_outputs: vec![],
            fee: 0,
            proof: vec![proof],
            bond: None,
            carried: vec![],
            calls: vec![],
            full: None,
            seals: vec![],
        }
    }

    /// Mines `blocks` on `state`, a miner's own view of one branch, and returns them in order.
    fn mine(state: &mut State, blocks: usize, nonce: u64) -> Vec<Block> {
        let mined = (0..blocks).map(|_| {
            let b = block(state, nonce, 0);
            state.apply(&b, &WORK, NOW, |_| true, &Machine::here()).unwrap();
            b
        });
        mined.collect()
    }

    fn add(forks: &mut Forks, b: &Block) -> Result<bool, Refused> {
        forks.add(b, |_, _| WORK, NOW, |_| true)
    }

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("coin-forks-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn open(dir: &Path) -> Forks {
        Forks::open(dir, false, Machine::here().into(), |_| true).unwrap()
    }

    #[test]
    fn a_chain_this_build_cannot_read_is_set_aside_and_the_node_starts_from_nothing() {
        let dir = dir("unread");
        drop(open(&dir));
        for (name, bytes) in [("snapshot", &b"a shape from another build"[..]), ("identity", &[7; 32][..])] {
            fs::write(dir.join(name), bytes).unwrap();
        }
        fs::create_dir(dir.join("aux")).unwrap(); // as a chain that carried another's blocks left it
        let refused = Forks::open(&dir, false, Machine::here().into(), |_| true).err().map(|e| e.kind());
        assert_eq!(refused, Some(ErrorKind::InvalidData));
        let aside = set_aside(&dir).unwrap();
        assert_eq!(open(&dir).state().height(), 1, "fetched anew from block 0");
        assert!(aside.join("snapshot").exists() && aside.join("0000000000.blocks").exists(), "kept, not deleted");
        assert!(aside.join("aux").exists() && !dir.join("aux").exists());
        assert_eq!(fs::read(dir.join("identity")).unwrap(), [7; 32], "the node's identity stays");
    }

    /// A node and a miner's view after `shared` blocks that every branch in the test builds on.
    fn start(dir: &Path, shared: usize) -> (Forks, State) {
        let (mut forks, mut state) = (open(dir), State::default());
        for b in mine(&mut state, shared, 0) {
            assert_eq!(add(&mut forks, &b), Ok(b.header.height > 0), "block 0 is there from the start");
        }
        (forks, state)
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut files: Vec<String> =
            fs::read_dir(dir).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
        files.sort();
        files
    }

    #[test]
    fn headers_are_given_from_after_the_block_named_as_many_as_asked_for() {
        let dir = dir("after");
        let (mut forks, mut state) = (open(&dir), State::default());
        for b in &mine(&mut state, 3, 0) {
            add(&mut forks, b).unwrap();
        }
        let all = forks.after(&[], 9);
        assert!(all.len() == 3 && all[0].height == 0, "from the first block");
        assert_eq!(forks.after(&[], 2), all[..2]);
        assert_eq!(forks.after(&[[9; 64], all[1].id()], 9), all[2..], "a block not on the chain is passed over");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_chain_with_the_most_work_becomes_active_and_is_there_after_a_restart() {
        let dir = dir("most-work");
        let (mut forks, mut ours) = start(&dir, 2);
        let mut theirs = ours.clone();
        for b in mine(&mut ours, 3, 0) {
            assert_eq!(add(&mut forks, &b), Ok(true));
        }
        let mut rival = mine(&mut theirs, 4, 1);
        let last = rival.pop().unwrap();
        for b in rival {
            assert_eq!(add(&mut forks, &b), Ok(false), "no more work than ours, so ours stays");
        }
        assert!(*forks.state() == ours);
        assert_eq!(add(&mut forks, &last), Ok(true));
        assert!(*forks.state() == theirs, "exactly the state of a node that only ever saw the other chain");

        for b in mine(&mut ours, 2, 0) {
            let _ = add(&mut forks, &b);
        }
        assert!(*forks.state() == ours, "and back again, onto blocks set aside earlier");

        drop(forks);
        assert!(*open(&dir).state() == ours, "read back from the snapshot and the blocks after it");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_snapshot_left_aside_is_written_by_the_caller_and_read_back() {
        let dir = dir("aside");
        let (mut forks, mut ours) = start(&dir, 2);
        forks.save_aside(2);
        let blocks = mine(&mut ours, usize::try_from(EVERY).unwrap() - 2, 0);
        let written = || fs::metadata(dir.join("snapshot")).and_then(|file| file.modified()).ok();
        let before = written();
        for b in blocks {
            assert_eq!(add(&mut forks, &b), Ok(true));
        }
        assert!(forks.due() && written() == before, "due, and not written by `add`");
        let snapshot = forks.snapshot().unwrap();
        assert!(!forks.due());
        for b in mine(&mut ours, 1, 0) {
            assert_eq!(add(&mut forks, &b), Ok(true), "a block comes while the snapshot is written");
        }
        snapshot.write().unwrap();
        forks.saved(&snapshot).unwrap();
        drop(forks);
        assert!(*open(&dir).state() == ours, "read back from the snapshot and the block after it");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_heavier_chain_with_a_bad_block_is_refused_and_ours_put_back() {
        let dir = dir("bad-block");
        let (mut forks, mut ours) = start(&dir, 2);
        let mut theirs = ours.clone();
        for b in mine(&mut ours, 2, 0) {
            add(&mut forks, &b).unwrap();
        }
        for b in mine(&mut theirs, 2, 1) {
            add(&mut forks, &b).unwrap();
        }
        let greedy = block(&theirs, 1, 1);
        let id = greedy.header.id();
        assert_eq!(add(&mut forks, &greedy), Err(Refused::Invalid(Reject::Coinbase)));
        assert!(*forks.state() == ours);
        let mut child = block(&theirs, 1, 0);
        (child.header.height, child.header.prev) = (child.header.height + 1, id);
        assert_eq!(add(&mut forks, &child), Err(Refused::Orphan), "forgotten, so nothing can build on it");

        let honest = block(&theirs, 1, 0);
        assert_eq!(add(&mut forks, &honest), Ok(true), "the same branch, honestly extended, wins");
        theirs.apply(&honest, &WORK, NOW, |_| true, &Machine::here()).unwrap();
        drop(forks);
        assert!(*open(&dir).state() == theirs, "the bad block is in the file and is refused again");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Red if a panic over a block of a heavier chain leaves this node on a shorter one, or if a state half changed is
    /// written down.
    #[test]
    fn a_panic_over_a_heavier_chain_puts_ours_back_and_a_half_changed_state_is_never_saved() {
        let dir = dir("panic");
        let (mut forks, mut ours) = start(&dir, 2);
        let mut theirs = ours.clone();
        for b in mine(&mut ours, 1, 0) {
            add(&mut forks, &b).unwrap();
        }
        for b in mine(&mut theirs, 1, 1) {
            add(&mut forks, &b).unwrap();
        }
        let paid = with(&theirs, 1, 0, vec![spend(&theirs, 1)]);
        let judged = forks.add(&paid, |_, _| WORK, NOW, |_| panic!("a check that fails"));
        assert_eq!(judged, Err(Refused::Fault), "no word on the block");
        theirs.apply(&paid, &WORK, NOW, |_| true, &Machine::here()).unwrap();
        let on_it = block(&theirs, 1, 0);
        let judged = forks.add(&on_it, |_, _| WORK, NOW, |_| panic!("the block below is judged again"));
        assert_eq!(judged, Ok(false), "it is kept, and its chain not taken for its work");
        assert_eq!(forks.faults.len(), 1, "the one the program failed on, and none on it");
        assert!(*forks.state() == ours && forks.half().is_none() && forks.header(&paid.header.id()).is_some());
        forks.save().unwrap();
        // The state of no block has none to take off: the panic comes once the change has begun.
        forks.state = State::default();
        let undone = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| forks.undo(1)));
        assert!(undone.is_err() && forks.half().is_some() && forks.save().is_err());
        drop(forks);
        assert!(*open(&dir).state() == ours, "opened again from what was written before");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Red if a block in the files that the program fails on keeps the node from opening, or the chain from going on
    /// beside it, or if a disk that fails is taken for such a block.
    #[test]
    fn a_node_opens_past_a_block_the_program_fails_on_and_not_past_a_disk_that_fails() {
        let dir = dir("opens-past");
        let (mut forks, ours) = start(&dir, 2);
        let mut theirs = ours.clone();
        let paid = with(&theirs, 0, 0, vec![spend(&theirs, 1)]);
        assert_eq!(add(&mut forks, &paid), Ok(true));
        theirs.apply(&paid, &WORK, NOW, |_| true, &Machine::here()).unwrap();
        let on_it = mine(&mut theirs, 1, 0).remove(0);
        assert_eq!(add(&mut forks, &on_it), Ok(true));
        drop(forks);

        let fails = || Forks::open(&dir, false, Machine::here().into(), |_| panic!("a check that fails"));
        let mut forks = fails().unwrap();
        assert!(*forks.state() == ours, "the chain ends before that one");
        assert!(forks.refused().eq([(&paid.header.id(), false)]) && forks.refuses(&paid.header.id()));
        assert!(forks.header(&on_it.header.id()).is_some(), "and both are kept");
        let mut beside = ours.clone();
        for b in mine(&mut beside, 2, 1) {
            assert_eq!(add(&mut forks, &b), Ok(true), "it goes on beside them");
        }
        drop(forks);
        assert!(*open(&dir).state() == beside, "refused at the next start, and with nothing final at that one alone");
        assert!(*open(&dir).state() == theirs, "judged anew, and well: the first of two with as much work");
        assert!(*fails().unwrap().state() == beside, "or it opens on the other");

        assert_eq!(Refused::from(io::Error::other("a disk")), Refused::Disk(ErrorKind::Other));
        let proofs = dir.join("proofs").join(files(&dir.join("proofs")).remove(0));
        File::options().write(true).open(proofs).unwrap().set_len(0).unwrap();
        assert_eq!(fails().err().map(|e| e.kind()), Some(ErrorKind::UnexpectedEof));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Red if a block that breaks a rule, or that the program fails on, keeps the one below it, which the votes made
    /// final, from being so here at the first try.
    #[test]
    fn a_final_block_is_taken_at_once_though_those_above_it_break_a_rule_or_have_the_program_fail() {
        let dir = dir("below-fault");
        let (mut forks, mut ours) = start(&dir, 2);
        let mut theirs = ours.clone();
        for b in mine(&mut ours, 2, 0) {
            assert_eq!(add(&mut forks, &b), Ok(true));
        }
        let last = with(&theirs, 1, 0, vec![spend(&theirs, 1)]);
        theirs.apply(&last, &WORK, NOW, |_| true, &Machine::here()).unwrap();
        let (paid, greedy) = (with(&theirs, 1, 0, vec![spend(&theirs, 2)]), block(&theirs, 2, 1));
        for b in [&last, &paid, &greedy] {
            assert_eq!(add(&mut forks, b), Ok(false), "no more work than ours");
        }
        let id = last.header.id();
        let fails_on = |forks: &mut Forks, proof: u8| {
            forks.finish(&id, b"votes", 0, NOW, |asked| match asked {
                Proved::Tx(tx, _) if tx.proof == [proof] => panic!("a check that fails"),
                _ => true,
            })
        };
        assert_eq!(fails_on(&mut forks, 1), Err(Refused::Fault), "on the block itself");
        assert!(*forks.state() == ours && forks.refuses(&id) && forks.last().is_none());
        assert_eq!(fails_on(&mut forks, 2), Ok(Finished::Final(true)));
        assert!(*forks.state() == theirs && forks.refused().eq([(&paid.header.id(), false)]));
        assert_eq!(forks.header(&greedy.header.id()), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Red if a node runs at every start into a block it stopped half way through, or if refusing that keeps it off the
    /// chain the votes made final, or if it is judged a third time.
    #[test]
    fn a_block_the_node_stopped_half_way_through_is_refused_until_it_is_final_and_judged_once_more_then() {
        for well in [true, false] {
            let dir = dir("refused");
            let (mut forks, ours) = start(&dir, 2);
            assert_eq!(finish(&mut forks, &ours.tip()), Ok(Finished::Final(false)));
            let (mut theirs, mut beside) = (ours.clone(), ours);
            assert_eq!(add(&mut forks, &mine(&mut beside, 1, 1)[0]), Ok(true));
            let paid = with(&theirs, 0, 0, vec![spend(&theirs, 1)]);
            assert_eq!(add(&mut forks, &paid), Ok(false), "no more work than the other: not judged yet");
            let undo = theirs.apply(&paid, &WORK, NOW, |_| true, &Machine::here()).unwrap();
            // The state of no block has none to take off: the panic comes once the change has begun.
            let half = |state: &mut State, _: &Machine| {
                *state = State::default();
                state.undo(undo);
                Err(Reject::Fault)
            };
            let judged = catch_unwind(AssertUnwindSafe(|| forks.judges(&paid, half)));
            assert!(judged.is_err() && forks.half().is_some());
            drop(forks);

            let (mut forks, id) = (open(&dir), paid.header.id());
            assert!(*forks.state() == beside && forks.refused().eq([(&id, false)]));
            let on_it = mine(&mut theirs, 1, 0).remove(0);
            assert_eq!(add(&mut forks, &on_it), Ok(false), "more work, and not taken for that");
            if well {
                assert_eq!(finish(&mut forks, &on_it.header.id()), Ok(Finished::Final(true)));
                assert!(*forks.state() == theirs && !forks.refuses(&id) && !dir.join("refused").exists());
                drop(forks);
                assert!(*open(&dir).state() == theirs);
            } else {
                let failed = forks.finish(&on_it.header.id(), b"votes", 0, NOW, |_| panic!("a check that fails"));
                assert_eq!(failed, Err(Refused::Fault));
                for _ in 0..2 {
                    assert_eq!(finish(&mut forks, &on_it.header.id()), Err(Refused::Fault), "not a third time");
                    assert!(*forks.state() == beside && forks.refused().eq([(&id, true)]));
                    drop(forks);
                    forks = open(&dir);
                }
                // Another block in its place is final: nothing is said of that one any more.
                assert_eq!(finish(&mut forks, &beside.tip()), Ok(Finished::Final(false)));
                assert!(forks.refused().next().is_none());
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Red if a body that makes the program fail, sent under an honest block's header, keeps the honest block out.
    #[test]
    fn a_body_the_program_fails_on_under_another_blocks_header_does_not_keep_that_block_out() {
        let dir = dir("false-body");
        let (mut forks, ours) = start(&dir, 2);
        let good = with(&ours, 0, 0, vec![spend(&ours, 1)]);
        let mut other = with(&ours, 0, 0, vec![spend(&ours, 2)]);
        other.header = good.header.clone();
        // The good block to the byte but for its one proof, whole as it is: the root takes in the proof's hash.
        let mut changed = Block::decode(&good.encode()).unwrap();
        changed.txs[0].proof[0] ^= 1;
        assert!(changed.txs[0].whole() && changed.header.id() == good.header.id() && !changed.rooted());
        let sent = forks.add(&other, |_, _| WORK, NOW, |_| panic!("no check of a false body is made"));
        assert_eq!(sent, Err(Refused::Header), "it is held against its header before it is judged");
        // Should one be judged all the same, it marks nothing; nor does the true body without its proofs.
        let light = Block::decode(&good.light()).unwrap();
        for b in [&other, &changed, &light] {
            assert!(forks.judges(b, |_, _| Err(Reject::Fault)).is_err() && forks.faults.is_empty());
        }
        assert_eq!(add(&mut forks, &good), Ok(true), "the block itself is taken");
        for b in [&other, &changed, &light] {
            assert!(forks.judges(b, |_, _| Err(Reject::Fault)).is_err() && forks.faults.is_empty(), "held or not");
        }
        assert!(forks.judges(&good, |_, _| Err(Reject::Fault)).is_err() && forks.refuses(&good.header.id()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_heavier_chain_from_block_1_replaces_one_mined_apart() {
        let dir = dir("apart");
        let (mut forks, ours) = start(&dir, 2);
        let mut theirs = State::default();
        let apart = mine(&mut theirs, 3, 1);
        assert!(forks.end(&[0; 64]).is_some(), "a chain is measured from no block whatever this node holds");
        assert_eq!(add(&mut forks, &apart[0]), Ok(false));
        assert_eq!(add(&mut forks, &apart[1]), Ok(false));
        assert!(*forks.state() == ours, "no more work yet");
        assert_eq!(add(&mut forks, &apart[2]), Ok(true));
        assert!(*forks.state() == theirs);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Bytes of every block file in `dir`.
    fn stored(dir: &Path) -> u64 {
        let files = fs::read_dir(dir).unwrap().map(Result::unwrap);
        files.filter(|f| f.path().extension().is_some_and(|e| e == "blocks")).map(|f| f.metadata().unwrap().len()).sum()
    }

    #[test]
    fn a_block_is_stored_only_if_it_fits_its_own_chain() {
        let dir = dir("fits");
        let (mut forks, mut ours) = (open(&dir), State::default());
        let mut other = state::genesis();
        other.header.time += 1;
        assert_eq!(add(&mut forks, &other), Err(Refused::Header), "no block 0 but the one in the code");
        ours.apply(&state::genesis(), &WORK, NOW, |_| true, &Machine::here()).unwrap();
        let quick = |state: &State| {
            let mut b = block(state, 0, 0);
            b.header.time = chain::GENESIS_TIME + state.height(); // a second apart, so the difficulty rises above 1
            b.header.difficulty = state.difficulty(b.header.time);
            b
        };
        let (first, second) = (quick(&ours), block(&ours, 5, 0));
        ours.apply(&first, &WORK, NOW, |_| true, &Machine::here()).unwrap();
        let third = quick(&ours);
        assert_eq!(add(&mut forks, &third), Err(Refused::Orphan));
        assert_eq!(add(&mut forks, &first), Ok(true));
        assert_eq!(add(&mut forks, &first), Ok(false), "known already");
        assert_eq!(add(&mut forks, &second), Ok(false), "another block 1 is a branch of its own");
        add(&mut forks, &third).unwrap();
        ours.apply(&third, &WORK, NOW, |_| true, &Machine::here()).unwrap();

        let mut next = quick(&ours);
        while next.header.difficulty == 1 {
            add(&mut forks, &next).unwrap(); // until the chain is a half-life ahead of its schedule
            ours.apply(&next, &WORK, NOW, |_| true, &Machine::here()).unwrap();
            next = quick(&ours);
        }
        let kept = stored(&dir);
        assert_eq!(forks.add(&next, |_, _| [0xff; 32], NOW, |_| true), Err(Refused::Work));
        let header = |change: fn(&mut Header)| {
            let mut b = quick(&ours);
            change(&mut b.header);
            b
        };
        for wrong in [
            header(|h| h.difficulty -= 1),
            header(|h| h.height += 1),
            header(|h| h.time = NOW + chain::FUTURE_LIMIT + 1),
        ] {
            assert_eq!(add(&mut forks, &wrong), Err(Refused::Header));
        }
        assert_eq!(stored(&dir), kept, "none of those");
        assert_eq!(add(&mut forks, &next), Ok(true));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_node_drops_old_proofs_and_keeps_the_rest_of_each_block() {
        let dir = dir("proofs");
        let mut forks = Forks::open(&dir, false, Machine::here().into(), |_| true).unwrap();
        let mut state = State::default();
        for b in mine(&mut state, 2, 0) {
            add(&mut forks, &b).unwrap();
        }
        let first = with(&state, 0, 0, vec![spend(&state, 1)]);
        state.apply(&first, &WORK, NOW, |_| true, &Machine::here()).unwrap();
        add(&mut forks, &first).unwrap();
        assert!(forks.block(&first.header.id()).unwrap().encode() == first.encode(), "held whole at first");
        // A block that carries a merge is refused before it is kept, whole or light: nothing of it is stored.
        let pruned = |proof| Tx { proof: vec![proof; 64], ..spend(&state, proof) };
        let mut merged = with(&state, 0, 0, vec![pruned(2), pruned(3)]);
        merged.merge = vec![7; 100];
        merged.header.txs = merged.txs_root();
        let kept = stored(&dir);
        for b in [&merged, &Block::decode(&merged.light()).unwrap()] {
            assert_eq!(add(&mut forks, b), Err(Refused::Invalid(Reject::Merged)));
        }
        assert!(stored(&dir) == kept && forks.header(&merged.header.id()).is_none());
        // A block of three payments, held whole until its proofs go.
        let second = with(&state, 0, 0, vec![spend(&state, 4), spend(&state, 5), spend(&state, 6)]);
        state.apply(&second, &WORK, NOW, |_| true, &Machine::here()).unwrap();
        add(&mut forks, &second).unwrap();
        let mut rival = state.clone();
        let days = usize::try_from(2 * EVERY).unwrap();
        for b in mine(&mut state, days, 0) {
            add(&mut forks, &b).unwrap();
        }
        assert!(forks.block(&first.header.id()).is_none(), "its proofs went with the second snapshot");
        let light = forks.light(&first.header.id()).unwrap();
        assert!(light.encode() == first.light() && light.txs_root() == first.header.txs, "the rest is its header's");
        assert!(forks.block(&second.header.id()).is_none(), "and the second's");
        // A rival chain with more work takes the old one off and is refused: the old one goes back without proofs.
        let mut blocks = mine(&mut rival, days, 1);
        blocks.push(block(&rival, 1, 1));
        assert_eq!(forks.reorganized(), None);
        let refused: Vec<_> = blocks.iter().map(|b| add(&mut forks, b)).collect();
        assert!(forks.reorganized().is_some() && forks.reorganized().is_none(), "sent back once");
        assert_eq!(refused.last(), Some(&Err(Refused::Invalid(Reject::Coinbase))));
        assert!(*forks.state() == state);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_node_that_keeps_every_block_sheds_the_proofs_its_merges_stand_for() {
        let dir = dir("shed");
        let (mut forks, mut state) =
            (Forks::open(&dir, true, Machine::here().into(), |_| true).unwrap(), State::default());
        for b in mine(&mut state, 2, 0) {
            add(&mut forks, &b).unwrap();
        }
        let paid = with(&state, 0, 0, vec![spend(&state, 1), spend(&state, 2)]);
        state.apply(&paid, &WORK, NOW, |_| true, &Machine::here()).unwrap();
        add(&mut forks, &paid).unwrap();
        for b in mine(&mut state, usize::try_from(EVERY).unwrap(), 0) {
            add(&mut forks, &b).unwrap();
        }
        let files = || fs::read_dir(dir.join("proofs")).unwrap().count();
        // Nothing is shed before the merge is made: the block's proofs are all that proves it.
        forks.shed().unwrap();
        assert_eq!((files(), forks.block(&paid.header.id()).unwrap().merge.len()), (2, 0));
        let (_, held, of) = forks.unmerged(0).unwrap();
        forks.merged(held, &of, &[7; 100]).unwrap();
        forks.shed().unwrap();
        assert_eq!(files(), 1, "the file of its proofs is gone");
        drop(forks);
        // Invariant: the block is still held whole, by its merge, and the chain is checked again from it.
        let forks = Forks::open(&dir, true, Machine::here().into(), |_| true).unwrap();
        let held = forks.block(&paid.header.id()).unwrap();
        assert!(held.merge == [7; 100] && held.txs.iter().all(Tx::pruned) && *forks.state() == state);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_mended_verifier_finds_the_forged_transactions() {
        let (dir, pruned) = (dir("forged"), dir("forged-pruned"));
        let mut forks = Forks::open(&dir, true, Machine::here().into(), |_| true).unwrap();
        let mut state = State::default();
        let mut blocks = mine(&mut state, 2, 0);
        for proof in [1, 2, 3] {
            let b = with(&state, 0, 0, vec![spend(&state, proof)]);
            state.apply(&b, &WORK, NOW, |_| true, &Machine::here()).unwrap();
            blocks.push(b);
        }
        let ids: Vec<Digest> = blocks.iter().map(|b| b.txs.first().map_or([0; 64], Tx::id)).collect();
        for b in &blocks {
            assert_eq!(add(&mut forks, b), Ok(b.header.height > 0), "block 0 is there from the start");
        }
        assert_eq!(forks.forged(|_, _| true), Some((vec![], vec![])));
        // The fault let proofs of an even first byte through.
        assert_eq!(forks.forged(|tx, _| tx.proof[0] % 2 == 1), Some((vec![(3, ids[3])], vec![])));
        let fourth = Some((vec![(4, ids[4])], vec![]));
        assert_eq!(forks.forged(|_, height| height != 4), fourth, "the height is the block's");

        let (mut forks, mut state) = start(&pruned, 1);
        for b in mine(&mut state, 2 * KEEP, 0) {
            assert_eq!(add(&mut forks, &b), Ok(true));
        }
        assert_eq!(forks.forged(|_, _| true), None, "a pruned node has dropped the old blocks");
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&pruned).unwrap();
    }

    #[test]
    fn a_pruned_node_keeps_a_week_of_blocks_and_an_archive_node_follows_the_most_work_to_any_depth() {
        let (dir, archive) = (dir("pruned"), dir("archive"));
        let (mut forks, mut ours) = start(&dir, 3);
        let mut all = Forks::open(&archive, true, Machine::here().into(), |_| true).unwrap();
        let (deep, mut blocks) = (ours.clone(), mine(&mut State::default(), 3, 0));
        blocks.extend(mine(&mut ours, 2 * KEEP, 0));
        let mut shallow = ours.clone();
        blocks.extend(mine(&mut ours, 3, 0));
        for b in &blocks {
            let _ = (add(&mut forks, b), add(&mut all, b));
        }
        assert!(*forks.state() == ours && *all.state() == ours);
        assert!(!files(&dir).contains(&"0000000000.blocks".into()), "the oldest blocks are gone: {:?}", files(&dir));
        assert!(files(&dir).len() < files(&archive).len() && files(&archive).contains(&"0000000000.blocks".into()));

        drop(forks);
        let mut forks = open(&dir);
        assert!(*forks.state() == ours, "the snapshot and the blocks after it");
        assert_eq!(add(&mut forks, &block(&deep, 1, 0)), Err(Refused::Deep));
        for b in mine(&mut shallow, 4, 1) {
            let _ = add(&mut forks, &b);
        }
        assert!(*forks.state() == shallow, "a reorganization after a restart, with undo data from the snapshot");

        let mut heavier = deep.clone();
        for b in mine(&mut heavier, 2 * KEEP + 4, 1) {
            let _ = add(&mut all, &b);
        }
        assert!(*all.state() == heavier, "from below the undo data, by applying the chain again from its first block");
        drop(all);
        assert!(*Forks::open(&archive, true, Machine::here().into(), |_| true).unwrap().state() == heavier);
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&archive).unwrap();
    }

    #[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a node goes back 288 blocks")]
    #[test]
    fn a_node_first_shown_a_cheap_chain_leaves_it_for_one_of_twice_the_work() {
        let archive = dir("cheap");
        let mut all = Forks::open(&archive, true, Machine::here().into(), |_| true).unwrap();
        let (mut cheap, mut real, deepest) = (State::default(), State::default(), usize::try_from(DEEPEST).unwrap());
        for b in mine(&mut cheap, deepest + 2, 0) {
            let _ = add(&mut all, &b);
        }
        assert!(*all.state() == cheap);
        let mut refused = false;
        for b in mine(&mut real, 3 * (deepest + 2), 1) {
            refused |= add(&mut all, &b) == Err(Refused::Deep);
        }
        assert!(refused, "not at a little more work");
        assert!(*all.state() == real, "at twice the work the node is on the real chain");
        fs::remove_dir_all(&archive).unwrap();
    }

    fn finish(forks: &mut Forks, id: &Digest) -> Result<Finished, Refused> {
        forks.finish(id, b"votes", 0, NOW, |_| true)
    }

    /// The last final block's height and ID.
    fn at(forks: &Forks) -> Option<(u64, Digest)> {
        forks.last().map(|last| last.at)
    }

    #[test]
    fn a_final_block_is_never_left_whatever_work_another_chain_has() {
        let dir = dir("final");
        let (mut forks, mut ours) = start(&dir, 3);
        let mut theirs = ours.clone();
        let mined = mine(&mut ours, 2, 0);
        for b in &mined {
            assert_eq!(add(&mut forks, b), Ok(true));
        }
        let block = mined[0].header.id();
        assert_eq!(finish(&mut forks, &[7; 64]), Ok(Finished::Not), "not known here");
        assert!(forks.good(&block) && forks.last().is_none() && forks.wanted() == Some([7; 64]));
        assert_eq!(finish(&mut forks, &block), Ok(Finished::Final(false)));
        let last = Last { at: (3, block), voters: vec![], proof: b"votes".to_vec() };
        assert!(forks.last() == Some(&last) && forks.wanted().is_none());
        // Invariant: the last final block only goes up, along its own chain.
        assert!(!forks.good(&block) && forks.good(&mined[1].header.id()));
        for lower in [block, forks.at(2).unwrap()] {
            assert_eq!(finish(&mut forks, &lower), Ok(Finished::Not));
        }
        // A heavier chain that leaves it is kept, never taken, and none of its blocks is made final.
        for b in mine(&mut theirs, 6, 1) {
            assert_eq!(add(&mut forks, &b), Ok(false));
            assert!(!forks.good(&b.header.id()));
        }
        assert_eq!(finish(&mut forks, &theirs.tip()), Ok(Finished::Not));
        assert!(*forks.state() == ours && at(&forks) == Some((3, block)));
        for b in mine(&mut ours, 1, 0) {
            assert_eq!(add(&mut forks, &b), Ok(true), "its own chain goes on with less work");
        }
        // Who votes on the block after one: the relays registered when it was the last.
        assert_eq!(forks.voters(&block, 0), Some(vec![]));
        assert_eq!(forks.voters(&theirs.tip(), 0), None, "of the active chain only");
        drop(forks);
        let mut forks = open(&dir);
        assert!(*forks.state() == ours && forks.last() == Some(&last), "after a restart too");
        for b in mine(&mut theirs, 1, 1) {
            assert_eq!(add(&mut forks, &b), Ok(false));
        }
        assert!(*forks.state() == ours);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn who_votes_next_is_kept_with_the_final_block_however_deep_it_lies() {
        let dir = dir("final-voters");
        let (mut forks, mut ours) = start(&dir, 3);
        let block = forks.at(2).unwrap();
        assert_eq!(finish(&mut forks, &block), Ok(Finished::Final(false)));
        for b in mine(&mut ours, KEEP + 2, 0) {
            assert_eq!(add(&mut forks, &b), Ok(true));
        }
        assert_eq!(forks.voters(&block, 0), None, "no more to be read off the chain");
        drop(forks);
        let last = Last { at: (2, block), voters: vec![([1; 32], 5), ([2; 32], 7)], proof: b"votes".to_vec() };
        fs::write(dir.join("final"), last.encode()).unwrap();
        assert_eq!(super::last(&dir).unwrap(), Some(last.clone()));
        assert_eq!(open(&dir).last(), Some(&last));
        assert!((0..last.encode().len() - 5).all(|len| Last::decode(&last.encode()[..len]).is_none()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_chain_with_another_block_where_the_release_names_one_does_not_count() {
        let dir = dir("final-named");
        let (mut forks, mut ours) = start(&dir, 3);
        let mut theirs = ours.clone();
        let mined = mine(&mut ours, 3, 0);
        forks.named = Some((4, mined[1].header.id()));
        let others = mine(&mut theirs, 5, 1);
        assert_eq!(add(&mut forks, &others[0]), Ok(true), "below it any chain counts");
        for b in &others[1..] {
            assert_eq!(add(&mut forks, b), Ok(false));
        }
        assert_eq!(add(&mut forks, &mined[0]), Ok(false), "no more work than the other");
        assert_eq!(add(&mut forks, &mined[1]), Ok(true), "one through it, whatever the work beyond");
        assert_eq!(add(&mut forks, &mined[2]), Ok(true));
        assert!(*forks.state() == ours);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_node_on_another_chain_changes_to_the_final_blocks_though_it_has_less_work() {
        let dir = dir("final-over");
        let (mut forks, mut ours) = start(&dir, 3);
        let mut theirs = ours.clone();
        let light = mine(&mut theirs, 2, 1);
        for b in &light {
            assert_eq!(add(&mut forks, b), Ok(true));
        }
        // Seven more: with them a snapshot is written of the chain this node then leaves.
        for b in mine(&mut ours, 7, 0) {
            let _ = add(&mut forks, &b);
        }
        assert!(*forks.state() == ours);
        let block = light[0].header.id();
        assert!(forks.good(&block), "checked while it was the active chain");
        assert_eq!(finish(&mut forks, &block), Ok(Finished::Final(true)));
        assert!(*forks.state() == theirs, "the heaviest chain through it");
        for b in mine(&mut ours, 1, 0) {
            assert_eq!(add(&mut forks, &b), Ok(false), "the chain it left grows on, and is not taken again");
        }
        drop(forks);
        let mut forks = open(&dir);
        assert!(*forks.state() == theirs && at(&forks) == Some((3, block)), "after a restart");
        for b in mine(&mut theirs, 1, 1) {
            assert_eq!(add(&mut forks, &b), Ok(true));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_block_whose_chain_leaves_this_nodes_too_far_back_is_not_made_final_by_itself() {
        let dir = dir("final-deep");
        let (mut forks, mut ours) = start(&dir, 3);
        let mut theirs = ours.clone();
        let light = mine(&mut theirs, 1, 1);
        assert_eq!(add(&mut forks, &light[0]), Ok(true));
        for b in mine(&mut ours, KEEP + 2, 0) {
            let _ = add(&mut forks, &b);
        }
        assert_eq!(finish(&mut forks, &light[0].header.id()), Ok(Finished::Deep));
        assert!(*forks.state() == ours && forks.last().is_none() && !dir.join("final").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_node_takes_by_itself_a_chain_that_leaves_its_own_more_than_a_day_back() {
        let archive = dir("deepest");
        let mut all = Forks::open(&archive, true, Machine::here().into(), |_| true).unwrap();
        let mut ours = State::default();
        for b in mine(&mut ours, 3, 0) {
            let _ = add(&mut all, &b);
        }
        let (mut theirs, deepest) = (ours.clone(), usize::try_from(DEEPEST).unwrap());
        for b in mine(&mut ours, deepest + 1, 0) {
            assert_eq!(add(&mut all, &b), Ok(true));
        }
        let mut refused = false;
        for b in mine(&mut theirs, deepest + 4, 1) {
            refused |= add(&mut all, &b) == Err(Refused::Deep);
        }
        assert!(refused && *all.state() == ours, "heavier, but it branches off more than DEEPEST back");
        // A fork at most DEEPEST back is met no deeper than that, so a peer's chain from it is not judged far.
        let height = |id: &Digest| all.end(id).unwrap().height;
        let locator = all.locator();
        assert!(locator.windows(2).all(|two| height(&two[0]) > height(&two[1])), "from the last block down");
        let met = |depth: u64| locator.iter().find(|id| ours.height() - height(id) >= depth).unwrap();
        assert!((1..=DEEPEST).all(|depth| !all.far(&all.end(met(depth)).unwrap())));
        assert!(all.far(&all.end(met(DEEPEST + 1)).unwrap()), "and one deeper is far");
        fs::remove_dir_all(&archive).unwrap();
    }
}
