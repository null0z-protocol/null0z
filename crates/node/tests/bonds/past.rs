//! The bonds' run past the height from which relays make the blocks: posted before it and after, and returned in blocks
//! of the relays that pass one step or many, in mined ones that a vote makes final, and in mined ones that are undone,
//! by heavier ones or by the relays' next. Which of these comes when is drawn, each time the same by one [`SEED`].

use super::{Holder, Run, WORK, When, agree, aside, lot, reports};
use chain::{GENESIS_TIME, Header, TARGET};
use coinbase::Registry;
use coinbase::bonds::{Held, Return};
use forks::{Finished, Forks};
use hash::{Digest, Tag, hash};
use keys::node_name;
use money::{LINKS_FROM, RELAYS_FROM, TERM};
use state::{Block, Machine, State};
use std::collections::{BTreeMap, BTreeSet};
use std::iter::successors;
use turns::{ALONE, Course, Link, MINED};
use tx::{Claim, Entry};
use wallet::{Kept, Ledger};

/// What every draw goes by: another number is another run.
const SEED: u64 = 1;
/// The step from which no bond is posted or renamed.
const POSTS: u64 = 240;
/// The last end of a bond posted before relays make the blocks, which is renewed there: one that ends later is left.
const RENEWED: u64 = RELAYS_FROM + TERM;
/// How many steps ahead a return is looked for: further than the first mined block with payments is from the last final
/// one.
const NEAR: u64 = MINED / TARGET + 4;
/// More blocks than the run has.
const MOST: u64 = 900;

/// A return of a bond: its entry, and which of the two.
type Of = (Entry, u8);

/// The run, and what only this one asks of it.
struct Past {
    run: Run,
    /// The last number a block or a draw went by.
    n: u64,
    /// The returns minted on the chain.
    minted: BTreeSet<Of>,
    /// The bonds held as relays began to make the blocks.
    old: BTreeSet<Entry>,
    /// How many times a return was looked for and found.
    found: u64,
}

/// Where the chain, the wallets and the returns stood after a block.
struct Stood {
    state: State,
    views: [Vec<u8>; 2],
    minted: BTreeSet<Of>,
}

/// The returns that the steps after `ran` up `to` another mint, if nothing but time passes, each with its step.
fn mints(relays: &Registry, (ran, to): (u64, u64), lot: &Digest) -> Vec<(u64, Return)> {
    let (mut relays, mut minted) = (relays.clone(), vec![]);
    for step in ran + 1..=to {
        relays.next((step, lot), &[], &[], &[]).unwrap();
        minted.extend(relays.returned.iter().map(|ret| (step, ret.clone())));
    }
    minted
}

/// A block of `time` that names `last`, with nothing in it.
fn blank(time: u64, last: Digest) -> Block {
    let zero = [0; 64];
    let header = Header {
        version: state::VERSION,
        height: 0,
        prev: zero,
        time,
        difficulty: 0,
        tree: zero,
        state: zero,
        last,
        txs: zero,
        nonce: 0,
    };
    let coinbase = coinbase::pay(0, &[], [0; 32]);
    Block {
        header,
        coinbase,
        reports: vec![],
        wrongs: vec![],
        txs: vec![],
        merge: vec![],
        results: vec![],
        link: None,
        round: 0,
    }
}

impl Run {
    /// The mined blocks after `from` up to `to`, in their order.
    fn between(&self, from: Digest, to: Digest) -> Vec<Block> {
        let back = successors(Some(to), |id| Some(self.forks.header(id)?.prev)).take_while(|id| *id != from);
        let mut mined: Vec<Block> = back.map(|id| self.forks.light(&id).unwrap()).collect();
        mined.reverse();
        mined
    }
}

impl Past {
    /// A number under `of`, 0 if that is none.
    fn draw(&mut self, of: u64) -> u64 {
        self.n += 1;
        lot(self.n, 255, of.max(1))
    }

    /// What the next block on `state` is made with, if it is of this `time`.
    fn when(&mut self, state: &State, time: u64) -> When {
        self.n += 1;
        let word = (time + Claim::LASTS / 2, state.height() >= LINKS_FROM);
        When { n: self.n, time, word, over: (state.height() >= POSTS).then_some(RENEWED) }
    }

    fn stood(&self) -> Stood {
        let views = self.run.holders.each_ref().map(|holder| holder.ledger.encode().to_vec());
        Stood { state: self.run.forks.state().clone(), views, minted: self.minted.clone() }
    }

    /// The wallets go back to where they stood: they followed blocks that are the chain's no more.
    fn back_to(&mut self, stood: &Stood) {
        for (holder, view) in self.run.holders.iter_mut().zip(&stood.views) {
            holder.ledger = Ledger::decode(holder.viewer.clone(), view).unwrap();
        }
        self.minted.clone_from(&stood.minted);
    }

    /// The last final block and its time.
    fn last(&self) -> (Digest, u64) {
        let id = self.run.forks.last().unwrap().at.1;
        (id, self.run.forks.header(&id).unwrap().time)
    }

    /// The time from which mined blocks carry payments again.
    fn opens(&self) -> u64 {
        turns::opens(self.run.forks.header(&self.last().0).as_ref())
    }

    /// The time at which `step` begins.
    fn at(&self, step: u64) -> u64 {
        let anchor = self.run.forks.state().course().unwrap().anchor();
        anchor.time + (step - anchor.height) * TARGET
    }

    /// A mined block of `time` on `prev` that names the last final one, with its reward alone.
    fn ticket(&mut self, prev: Digest, time: u64) -> Block {
        self.n += 1;
        let (mut block, end) = (blank(time, self.last().0), self.run.forks.end(&prev).unwrap());
        let reward = (self.run.miner(end.height), money::reward(end.height));
        block.coinbase = coinbase::pay(end.height, &[reward], [1; 32]);
        let header = &mut block.header;
        (header.height, header.prev) = (end.height, prev);
        (header.difficulty, header.nonce) = (end.difficulty(time), self.n);
        block.header.txs = block.txs_root();
        block
    }

    /// The link of the place open at `time`, by the relay whose it is, seven times of eight.
    fn link(&mut self, course: &Course, time: u64) -> Option<Link> {
        let (place, by) = course.open(time)?;
        let name = by?;
        let (until, down) = (course.until(&name, place)?, course.down(&name, place)?);
        let relay = self.run.relays.iter().find(|relay| node_name(relay.key()) == name)?;
        let link = *turns::link(&name, &relay.links(until), down);
        (self.draw(8) > 0).then_some(link)
    }

    /// `block` as the next on `state`, with what the wallets do in it, the relays' reports and now and then a wrong.
    fn filled(&mut self, state: &State, mut block: Block) -> Block {
        let when = self.when(state, block.header.time);
        let steps = (state.height(), state.course().unwrap().step(when.time));
        block.txs = self.run.acts(state, &when);
        block.reports = reports(state, &self.run.relays, steps, when.n);
        block.wrongs = self.run.wrongs(state, &when);
        state.clone().completes(&mut block, &Machine::here()).unwrap();
        block
    }

    /// The relays make a block of `time` on `state`, that of the last final one, and it is final at once.
    fn relayed(&mut self, state: &State, time: u64) {
        let mut block = blank(time, self.run.forks.ripest().unwrap());
        block.link = self.link(state.course().unwrap(), time);
        let block = self.filled(state, block);
        let (id, named) = (block.header.id(), block.header.last);
        assert_eq!(self.run.forks.proposed(&block, u64::MAX, |_| true, |_| {}), Ok(()));
        assert_eq!(self.run.forks.finish(&id, b"votes", 0, u64::MAX, |_| true), Ok(Finished::Final(true)));
        let after = self.run.forks.state().clone();
        self.takes((state, &after), &block, named);
        if block.link.is_some() {
            self.run.met("a link shown");
        }
    }

    /// Mines a block of `time` on `prev` that carries payments again, the next on `state`. Gives the state after it,
    /// and whether the node goes by it.
    fn mines(&mut self, state: &State, prev: Digest, time: u64) -> (State, bool) {
        let block = self.ticket(prev, time);
        let block = self.filled(state, block);
        let mined = self.run.between(state.course().unwrap().mined().1, prev);
        let all: Vec<&Block> = mined.iter().chain([&block]).collect();
        let mut after = state.clone();
        after.relayed(&block, &all, u64::MAX, |_| true, &Machine::here()).unwrap();
        let leads = self.run.add(&block);
        self.takes((state, &after), &block, prev);
        (after, leads)
    }

    /// The wallets read `block`, with the mined ones up to `named` whose rewards come in with it, and are held against
    /// the state `after` it. A return enters its pool in the step after the one that minted it, be it in this block or
    /// in a later one.
    fn takes(&mut self, (before, after): (&State, &State), block: &Block, named: Digest) {
        self.run.did(before, block);
        let mined = self.run.between(before.course().unwrap().mined().1, named);
        let (steps, relays) = ((before.height(), after.height()), &self.run.holders[0].ledger.relays);
        let (had, fresh) = (aside(relays), mints(relays, steps, before.course().unwrap().draw().value()));
        let waited: Vec<(u64, Return)> = relays.returned.iter().map(|ret| (steps.0, ret.clone())).collect();
        let (waits, lands): (Vec<_>, Vec<_>) = waited.iter().chain(&fresh).cloned().partition(|(at, _)| *at == steps.1);

        let copy = |block: &Block| Block::decode(&block.encode()).unwrap();
        for holder in &mut self.run.holders {
            let read = holder.ledger.runs(copy(block), mined.iter().map(copy).collect());
            assert!(read.is_some(), "step {}, its tree too", steps.1);
            holder.ledger = Ledger::decode(holder.viewer.clone(), &holder.ledger.encode()).unwrap();
        }
        let waiting = &self.run.holders[0].ledger.relays.returned;
        assert!(waiting.iter().eq(waits.iter().map(|(_, ret)| ret)));
        for (at, ret) in &fresh {
            assert!(self.minted.insert((ret.entry, ret.index)), "step {at}: a return that was minted before");
        }
        let gone = before.bonds().iter().filter(|(at, _)| after.bonds().get(at).is_none());
        for (at, held) in gone {
            assert!(held.value == 0 || self.minted.contains(&(*at, 1)), "a bond gone with what it held");
        }
        let lands: Vec<Return> = lands.into_iter().map(|(_, ret)| ret).collect();
        self.run.landed(&lands, steps);

        let shares: u64 = (steps.0 + 1..=steps.1).map(money::relay_share).sum();
        let fees: u64 = block.txs.iter().map(|tx| tx.fee).sum();
        let left: u64 = lands.iter().map(|ret| ret.value).sum();
        agree(after, &self.run.holders, block, had + shares + fees - left);
        assert!(State::decode(&after.encode()).as_ref() == Some(after), "saved and opened");
        self.run.counted((before, after), steps);
        if fresh.iter().any(|(at, _)| *at < steps.1) {
            self.run.met("ended among the steps of a block");
        }
        for _ in lands.iter().filter(|ret| self.old.contains(&ret.entry)) {
            self.run.met("posted before relays made the blocks and returned after");
        }
    }

    /// Now and then, and the first time, the node and the wallets stop and start again from their files: `after` says
    /// what block.
    fn restarts(&mut self, after: &'static str) {
        if self.run.met.contains_key(after) && self.draw(40) > 0 {
            return;
        }
        if self.draw(2) == 0 {
            self.run.forks.save().unwrap();
        }
        let forks = Forks::open(&self.run.dir, false, Machine::here().into(), |_| true).unwrap();
        let had = &self.run.forks;
        assert!(forks.state() == had.state(), "{after}");
        assert!(forks.last() == had.last() && forks.mined_tip() == had.mined_tip(), "{after}");
        self.run.forks = forks;
        for (at, holder) in (0u8..).zip(&mut self.run.holders) {
            let (file, key) = (self.run.dir.with_extension(format!("wallet-{at}")), wallet::store_key(&holder.seed));
            let nonce = *hash(Tag::Lot, &[&self.n.to_le_bytes(), &[at]]).first_chunk().unwrap();
            std::fs::write(&file, wallet::store(&key, Kept::View, &holder.ledger.encode(), nonce)).unwrap();
            let view = wallet::stored(&key, Kept::View, &std::fs::read(&file).unwrap()).unwrap();
            holder.ledger = Ledger::decode(holder.viewer.clone(), &view).unwrap();
            std::fs::remove_file(&file).unwrap();
        }
        self.run.met(after);
    }

    /// Seconds from the last final block to the next: few while bonds are posted, more while they stand, and few again
    /// while a list of voters has a name that no bond has any more, for each block settles one place of the draw.
    fn stride(&mut self, state: &State) -> u64 {
        let listed = |held: &Held| held.names.iter().any(|(.., to)| *to == u64::MAX);
        if state.bonds().registered().is_empty() && state.bonds().iter().any(|(_, held)| listed(held)) {
            1 + self.draw(2)
        } else if state.height() < POSTS {
            1 + self.draw(12)
        } else if self.draw(8) == 0 {
            ALONE + self.draw(80)
        } else {
            TARGET + self.draw(41)
        }
    }

    /// The next final block, with up to two mined ones before it; or, if a return is due soon, that in one of four ways
    /// by turns: the relays pass it in one block, or none of theirs is final for long ([`Past::alone`]). That comes now
    /// and then without one too.
    fn goes_on(&mut self) {
        let (state, (_, last)) = (self.run.forks.state().clone(), self.last());
        for _ in 0..self.draw(3) {
            let tip = self.run.forks.mined_tip().unwrap();
            let time = self.run.forks.end(&tip).unwrap().earliest().max(last + self.draw(TARGET));
            if time < self.opens() {
                let block = self.ticket(tip, time);
                assert!(self.run.add(&block) && *self.run.forks.state() == state, "beside the others");
                self.run.met("mined with its reward alone");
                self.restarts("started again after a mined block with its reward alone");
            }
        }
        let (ran, relays) = (state.height(), &self.run.holders[0].ledger.relays);
        let due = mints(relays, (ran, ran + NEAR), state.course().unwrap().draw().value());
        let due = due.first().map(|(step, _)| *step);
        self.found += u64::from(due.is_some());
        let way = if due.is_some() {
            self.found % 4
        } else if self.draw(28) == 0 {
            1 + self.draw(3)
        } else {
            0
        };
        if way > 0 {
            return self.alone(due, way);
        }
        let time = match due {
            Some(due) => self.at(due + 1) + self.draw(3 * TARGET),
            None => last + self.stride(&state),
        };
        self.relayed(&state, time);
        self.restarts("started again after a relays' block");
    }

    /// No block of the relays is final for long, so mined ones carry payments, past the step `due` if a return is due
    /// then. In the first way heavier ones undo them, in the second the relays' next final block, and in the third they
    /// are made final; what undid them in the first is then either.
    fn alone(&mut self, due: Option<u64>, way: u64) {
        let (stood, (_, last)) = (self.stood(), self.last());
        let tip = self.run.forks.mined_tip().unwrap();
        let from = self.run.forks.end(&tip).unwrap().earliest().max(self.opens());
        let due = due.map(|due| self.at(due));
        let mut time = due.map_or(from, |due| from.max(due)) + self.draw(TARGET);
        let mut state = stood.state.clone();
        for _ in 0..2 + self.draw(2) {
            let on = self.run.forks.mined_tip().unwrap();
            let (after, leads) = self.mines(&state, on, time);
            assert!(leads && *self.run.forks.state() == after, "the chain goes on with it");
            (state, time) = (after, time + TARGET + self.draw(TARGET));
        }
        self.restarts("started again after a mined block with payments");

        // What undoes them is dated before the step the return is due in, or after it.
        let early = due.filter(|_| self.draw(2) == 0);
        if way == 1 {
            let undone = self.undone(&stood);
            let mut on = tip;
            let mut at = early.filter(|due| from < *due).map_or(time, |_| from);
            let mut leads = false;
            state = stood.state.clone();
            while !leads {
                (state, leads) = self.mines(&state, on, at);
                (on, at) = (state.tip(), at + 1 + self.draw(TARGET));
            }
            assert!(*self.run.forks.state() == state, "as if the first had never been");
            self.gone(&undone, "a return undone by heavier mined blocks");
        }
        if way == 3 || way == 1 && self.draw(2) == 0 {
            let end = self.run.forks.mined_tip().unwrap();
            let votes = self.run.forks.finish(&end, b"votes", 0, u64::MAX, |_| true);
            assert_eq!(votes, Ok(Finished::Final(false)));
            self.run.met("made final with their payments");
            if due.is_some() {
                self.run.met("returned in mined blocks made final");
            }
        } else {
            let undone = self.undone(&stood);
            let after = early.map_or(time, |due| last + 1 + self.draw(due.saturating_sub(last + 1)));
            self.relayed(&stood.state, after);
            self.gone(&undone, "a return undone by the relays' next block");
        }
    }

    /// The wallets go back to where they `stood`. Gives the returns the chain minted since.
    fn undone(&mut self, stood: &Stood) -> Vec<Of> {
        let since = self.minted.difference(&stood.minted).copied().collect();
        self.back_to(stood);
        since
    }

    /// Each of the returns `undone` that the chain has not minted again is in its bonds as before, and waited for by
    /// its owner's wallet, which holds no note of it. `how` says what undid them.
    fn gone(&mut self, undone: &[Of], how: &'static str) {
        for at in undone {
            self.run.met(how);
            if self.minted.contains(at) {
                self.run.met("a return undone and minted at once again");
                continue;
            }
            assert!(self.run.forks.state().bonds().get(&at.0).is_some());
            let waits = |holder: &Holder| holder.ledger.returns.iter().any(|(entry, index, _)| (*entry, *index) == *at);
            assert_eq!(self.run.holders.iter().filter(|holder| waits(holder)).count(), 1);
            self.run.met("a return undone and minted later");
        }
    }
}

/// How often what is asked of each side of the height came to pass, by its name.
type Met = BTreeMap<&'static str, u32>;

/// Both runs of blocks met everything there is to be shown.
fn all_met(before: &Met, after: &Met) {
    let each = ["posted", "renamed", "copied", "paid", "noted again"];
    let restarts = [
        "started again after a relays' block",
        "started again after a mined block with its reward alone",
        "started again after a mined block with payments",
    ];
    let returns = [
        "ended among the steps of a block",
        "posted before relays made the blocks and returned after",
        "returned in mined blocks made final",
        "a return undone by heavier mined blocks",
        "a return undone by the relays' next block",
        "a return undone and minted at once again",
        "a return undone and minted later",
    ];
    let bonds = ["left", "revoked", "wronged", "cut", "renewed", "returned", "returned and spent", "a link shown"];
    let after_all = each.iter().chain(&restarts).chain(&returns).chain(&bonds);
    let lacks: Vec<_> = after_all.filter(|what| !after.contains_key(*what)).collect();
    assert!(lacks.is_empty(), "never past the height: {lacks:?}");
    let before_all = each.iter().chain(&["started again after a mined block"]);
    let lacks: Vec<_> = before_all.filter(|what| !before.contains_key(*what)).collect();
    assert!(lacks.is_empty(), "never before it: {lacks:?}");
}

#[test]
fn bonds_on_both_sides_of_the_height_come_back_once_whatever_undoes_their_returns() {
    println!("seed {SEED}");
    let run = Run::new("bonds-past", 10..18);
    let mut past = Past { run, n: SEED << 32, minted: BTreeSet::new(), old: BTreeSet::new(), found: 0 };
    while past.run.forks.state().course().is_none() {
        let state = past.run.forks.state().clone();
        let when = past.when(&state, GENESIS_TIME + state.height() * TARGET);
        past.run.mined(&when);
        past.restarts("started again after a mined block");
    }
    let tip = past.run.forks.state().tip();
    assert_eq!(past.run.forks.finish(&tip, b"votes", 0, u64::MAX, |_| true), Ok(Finished::Final(false)));
    past.old = past.run.forks.state().bonds().iter().map(|(at, _)| *at).collect();
    let before = std::mem::take(&mut past.run.met);
    println!("before the height: {before:?}");

    let ended = |run: &Run| run.forks.state().bonds().iter().next().is_none();
    while !ended(&past.run) || !past.run.holders[0].ledger.relays.returned.is_empty() {
        past.goes_on();
        let state = past.run.forks.state();
        assert!(state.blocks() < MOST, "the bonds do not end");
        if state.blocks().is_multiple_of(25) {
            println!("step {}, block {}: {:?}", state.height(), state.blocks(), past.run.met);
        }
    }
    println!("{:?}", past.run.met);
    all_met(&before, &past.run.met);
    past.run.ended(|run, ledger, block| {
        let Some(ran) = &ledger.ran else { return ledger.add(block, u64::MAX, |_, _| WORK) };
        let own = block.header.difficulty == 0;
        let named = if own { block.header.last } else { block.header.prev };
        let mined = run.between(ran.course.mined().1, named);
        ledger.runs(block, mined).is_some()
    });
}
