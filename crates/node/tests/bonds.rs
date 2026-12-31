//! Relays' bonds through their whole life, a node's chain and two wallets side by side block by block (spec: "How a
//! relay is paid"): posted, changed, paid, wronged, cut, renewed and returned, with blocks undone where a return is
//! minted. Only on the test network, whose term is 520 blocks: 52,416 elsewhere. With the feature `short-terms` the run
//! goes past the height from which a term is 20 blocks. A second run (`past`) goes on past the height from which relays
//! make the blocks.
#![cfg(feature = "test-network")]

use coinbase::Registry;
use coinbase::bonds::{Held, Return};
use coinbase::checks::Report;
use coinbase::wrong::{PLACE, Proof, ROUTE, Said, Votes, Wrong, voted};
use finality::{Message, Said::First};
use forks::Forks;
use hash::{Digest, Tag, hash};
use keys::{Address, Identity, TAddr, node_name};
use money::{COIN, STRETCH, TERM, WEEK};
use state::{Block, Reject, State};
use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use std::path::PathBuf;
use tx::{Bond, Claim, Entry, TOutput, Tx};
use wallet::{Ledger, Payment, Posting, Public, Spent, Viewer};

#[cfg(feature = "relay-blocks")]
#[path = "bonds/past.rs"]
mod past;

/// The last block a bond is posted or renamed in; after it every one is left, so the run ends with none.
const LAST: u64 = TERM + 4 * WEEK;
/// What a posting puts at its owner's address, for the changes' fees.
const SIGNS: u64 = 1_000_000;
/// The public bytes of a posting with the coin beside it.
const POSTED: usize = tx::POST + 8 + keys::T_ADDR;
const WORK: [u8; 32] = [0; 32]; // meets any difficulty

/// What a block is made with beside the state it is on.
struct When {
    /// The number its draws go by.
    n: u64,
    time: u64,
    /// Until when the word of a relay with no bond is good, and whether words carry the end of a chain of links.
    word: (u64, bool),
    /// No bond is posted or renamed any more, and those that end after this height are left.
    over: Option<u64>,
}

/// The block at `height` of the run whose blocks are all mined.
fn mined(height: u64) -> When {
    let time = chain::GENESIS_TIME + height * chain::TARGET;
    let word = (chain::GENESIS_TIME + Claim::LASTS / 2, false);
    When { n: height, time, word, over: (height > LAST).then_some(0) }
}

/// The word of `relay` that `owner` may hold its bond `until` then, with the end of a chain of links if it is `linked`.
fn word(relay: &Identity, owner: &TAddr, (until, linked): (u64, bool), lot: u8) -> Claim {
    let end = linked.then(|| *turns::link(&node_name(relay.key()), &relay.links(until), 0));
    Claim::linked(relay, owner, until, end, [lot; 32])
}

/// The public bytes of a posting with that word.
fn bytes(claim: &Claim) -> usize {
    POSTED + claim.end.as_ref().map_or(0, |end| end.len())
}

/// A wallet: its seed, its view, its changes' addresses and the entries it posted.
struct Holder {
    seed: [u8; 32],
    /// What opens its notes and its address 0, made once: a key takes a tenth of a second or more.
    viewer: Viewer,
    address: Address,
    ledger: Ledger,
    owners: Vec<TAddr>,
    posted: HashSet<Entry>,
}

impl Holder {
    fn new(seed: u8) -> Holder {
        let seed = [seed; 32];
        let owners = wallet::BONDS.map(|i| keys::t_address(&keys::transparent(&seed, i))).collect();
        let (viewer, address) = (Viewer::new(&seed, 1), keys::address(&seed, 0));
        let ledger = Ledger::new(viewer.clone());
        let mut holder = Holder { seed, viewer, address, ledger, owners, posted: HashSet::new() };
        holder.ledger.bond_addrs.clone_from(&holder.owners);
        holder
    }

    /// Takes `block` into the view, then saves and opens it, so nothing is kept but what is written.
    fn take(&mut self, block: &Block) {
        let block = Block::decode(&block.encode()).unwrap();
        let height = block.header.height;
        assert!(self.ledger.add(block, u64::MAX, |_, _| WORK), "block {height}, its tree too");
        self.ledger = Ledger::decode(self.viewer.clone(), &self.ledger.encode()).unwrap();
    }

    /// A payment of `coins` to no one but `t_to` and `bond`, for `fee`.
    fn spend(&self, coins: &[Spent<'_>], t_to: Vec<TOutput>, bond: Option<Posting>, fee: u64, lot: u8) -> Tx {
        let pay = Payment { coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond, passing: None };
        let anchor = self.ledger.anchor_of(coins[0].0.pool);
        let (mut tx, _) = wallet::spend(&self.seed, pay, anchor, self.ledger.end.height, [lot; 32]).unwrap();
        tx.proof = vec![1];
        tx
    }

    /// Posts a bond of `value` for `relay`, if the wallet has the coins and an address free.
    fn post(&self, relay: &Identity, value: u64, until: (u64, bool), lot: u8) -> Option<Tx> {
        let taken = |owner: &TAddr| self.ledger.relays.bonds.iter().any(|(_, bond)| bond.owner == *owner);
        let (address, owner) = (wallet::BONDS.start..).zip(&self.owners).find(|(_, owner)| !taken(owner))?;
        let claim = word(relay, owner, until, lot);
        let (coins, fee) = wallet::choose(self.ledger.free(), 0, value + SIGNS, bytes(&claim), self.ledger.scale())?;
        let signs = vec![TOutput { value: SIGNS, t_addr: *owner }];
        Some(self.spend(&coins, signs, Some(Posting { claim, address, value }), fee, lot))
    }

    /// `posting` as this wallet, which did not make it, could copy it into a payment of its own: the `whole` of it, the
    /// owner's signature with it, or the relay's word and the owner's key with the returns sealed to this wallet.
    fn copies(&self, posting: &Tx, whole: bool) -> Option<Tx> {
        let value = posting.bond.as_ref()?.posts();
        let Some(Bond::Post { claim, key, other, signature, .. }) = &posting.bond else { return None };
        let (coins, fee) = wallet::choose(self.ledger.free(), 0, value, bytes(claim), self.ledger.scale())?;
        let bond = Posting { claim: claim.clone(), address: wallet::BONDS.start, value };
        let mut copy = self.spend(&coins, vec![], Some(bond), fee, 3);
        let Some(Bond::Post { key: of, other: beside, signature: signed, .. }) = &mut copy.bond else { return None };
        of.clone_from(key);
        *beside = *other;
        if whole {
            signed.clone_from(signature);
        }
        Some(copy)
    }

    /// Makes `change` to the bond its owner's address `owner` signs for.
    fn change(&self, change: Bond, owner: &TAddr, lot: u8) -> Option<Tx> {
        let open = tx::open_bytes(1, 1, 1, self.ledger.end.height) + change.encode().len();
        let fee = wallet::fee_at(0, 0, open, self.ledger.scale())?;
        let coin: &Public = self.ledger.signs.iter().find(|coin| self.ledger.signer(coin) == Some(owner))?;
        let back = vec![TOutput { value: coin.value.checked_sub(fee)?, t_addr: *owner }];
        wallet::pay(&self.seed, std::slice::from_ref(coin), back, Some(change), fee, self.ledger.end.height, [lot; 32])
    }

    /// Pays the rewards and returns due to itself in common values: in one block of six, since a payment's keys take a
    /// second to make, or at once with a return among them.
    fn renote(&self, lot: u8) -> Option<Tx> {
        if !lot.is_multiple_of(6) && !self.ledger.free().any(|(coin, _)| coin.returned) {
            return None;
        }
        let most = tx::SHAPES[tx::SHAPES.len() - 1].0;
        let coins: Vec<Spent<'_>> = self
            .ledger
            .free()
            .filter(|(coin, _)| coin.pool == self.ledger.newest())
            .take(most)
            .map(|(coin, path)| (coin, *path))
            .collect();
        let sum = coins.iter().map(|(coin, _)| coin.note.value).sum();
        let fee =
            wallet::spread(coins.len(), sum, 0, self.ledger.scale()).filter(|fee| !coins.is_empty() && *fee < sum)?;
        Some(self.spend(&coins, vec![], None, fee, lot))
    }

    /// The value of the notes it holds that are bonds' returns and came at a height after `from` up to `to`.
    fn returned(&self, (from, to): (u64, u64)) -> Vec<u64> {
        let came = |height: u64| from < height && height <= to;
        let returned = self.ledger.notes.iter().filter(|(coin, _)| coin.returned && came(coin.height));
        let mut values: Vec<u64> = returned.map(|(coin, _)| coin.note.value).collect();
        values.sort_unstable();
        values
    }
}

/// A number under `of` drawn for `what` by the number `n`: a block's height where all are mined.
fn lot(n: u64, what: u8, of: u64) -> u64 {
    let lot = hash(Tag::Lot, &[b"bonds", &n.to_le_bytes(), &[what]]);
    u64::from_le_bytes(*lot.first_chunk().unwrap()) % of
}

/// The next block on `state`, told apart from its rivals by `nonce`.
fn block(state: &State, to: &Address, txs: Vec<Tx>, said: (Vec<Report>, Vec<Wrong>), nonce: u64) -> Block {
    let (height, fees) = (state.height(), txs.iter().map(|tx| tx.fee).sum::<u64>());
    let time = chain::GENESIS_TIME + height * chain::TARGET;
    let header = chain::Header {
        version: state::VERSION,
        height,
        prev: state.tip(),
        time,
        difficulty: state.difficulty(time),
        tree: state.tree_after(&txs).unwrap(),
        state: state.root(),
        last: [0; 64],
        txs: [0; 64],
        nonce,
    };
    let coinbase = coinbase::pay(height, &[(to.clone(), money::reward(height) + fees)], [1; 32]);
    let mut block = Block {
        header,
        coinbase,
        reports: said.0,
        wrongs: said.1,
        txs,
        merge: vec![],
        results: vec![],
        link: None,
        round: 0,
    };
    block.header.txs = block.txs_root();
    block
}

/// What the relays say of each other in the block of draw `n` that takes the chain of `state` from the height `ran`
/// `to` another, if the next stretch begins on the way: each reports the one it was drawn to check, most passed, and
/// now and then one says nothing.
fn reports(state: &State, relays: &[Identity], (ran, to): (u64, u64), n: u64) -> Vec<Report> {
    let stretch = ran / STRETCH;
    if to / STRETCH != stretch + 1 {
        return vec![];
    }
    let report = |(i, relay): (u8, &Identity)| {
        let (passed, me) = (lot(n, i, 12) > 0, node_name(relay.key()));
        let chain = state.checks().chain(&me)?;
        let step = *relay.step(chain.until, chain.index(stretch)?);
        let (id, field) = state.checks().stretch();
        let name = coinbase::checks::lot(&step, id, field, &me)?;
        let (key, signature) = (Box::new(*relay.key()), Box::new([0; keys::T_SIGNATURE]));
        let mut report = Report { key, stretch, step, name, passed, signature };
        report.signature = Box::new(relay.report(&report.signed(), [1; 32]));
        (lot(n, 32 + i, 15) > 0).then_some(report)
    };
    (0..).zip(relays).filter_map(report).collect()
}

/// The proof that `relay` signed two notices for this `time`.
fn noticed(relay: &Identity, time: u64) -> Wrong {
    let said = |route: u8| {
        let (bond, place, route) = ([1; 64], [2; PLACE], Box::new([route; ROUTE]));
        let signature = relay.notice(&coinbase::wrong::signed(&bond, &place, &route, time), [5; 32]);
        Said { bond, place, route, time, signature: Box::new(signature) }
    };
    Wrong { key: Box::new(*relay.key()), proof: Proof::Notices([said(1), said(2)]) }
}

/// The proof that `relay` voted for two blocks in one round when the block of the number `after` was the last final
/// one.
fn twice(relay: &Identity, after: u64) -> Wrong {
    let after = (after, [7; 64]);
    let said = [1, 2].map(|block| {
        let message = Message { round: 0, said: First(Some([block; 64]), None) };
        (message, Box::new(relay.vote(&voted(&after, message), [5; 32])))
    });
    Wrong { key: Box::new(*relay.key()), proof: Proof::Votes(Votes { after, said }) }
}

/// What a holder does in the next block on `state`, or nothing.
fn act(state: &State, holder: &Holder, relays: &[Identity], which: u8, when: &When) -> Option<Tx> {
    let n = when.n;
    let (what, pick) = (lot(n, 64 + which, 24), lot(n, 96 + which, relays.len() as u64));
    let (mark, free) = (u8::try_from(lot(n, 128 + which, 256)).unwrap(), &relays[usize::try_from(pick).unwrap()]);
    let taken = state.bonds().registered().iter().any(|(_, bond)| bond.name == node_name(free.key()));
    let held: Vec<(Entry, TAddr)> = holder.ledger.bonds().map(|(at, bond)| (*at, bond.owner)).collect();
    let one = held.get(usize::try_from(lot(n, 160 + which, held.len().max(1) as u64)).unwrap());
    let change = |change: &dyn Fn(Entry, &TAddr) -> Bond| {
        let (at, owner) = one?;
        holder.change(change(*at, owner), owner, mark)
    };
    let tx = match what {
        _ if let Some(over) = when.over => {
            let stays = |held: &Held| !held.leaving && !held.returning && !held.revoked && held.end > over;
            let staying = |bond: &&(Entry, TAddr)| state.bonds().get(&bond.0).is_some_and(stays);
            let leave = held.iter().find(staying).map(|(at, owner)| holder.change(Bond::Leave(*at), owner, mark));
            leave.unwrap_or_else(|| holder.renote(mark))
        }
        0..8 if !taken => holder.post(free, state.bond() + lot(n, 192 + which, 3 * COIN), when.word, mark),
        // To a relay with no bond, or with a later word to its own relay, which gives it a new chain of checks.
        8..12 => change(&|at, owner| {
            let own =
                state.bonds().get(&at).and_then(|held| relays.iter().find(|relay| node_name(relay.key()) == held.name));
            let (relay, until) = match own {
                Some(relay) if taken => (relay, when.time + Claim::LASTS / 2),
                _ => (free, when.word.0),
            };
            Bond::Rename(at, word(relay, owner, (until, when.word.1), mark))
        }),
        // The second wallet's bonds stand to be renewed.
        12 if which == 0 && n.is_multiple_of(3) => change(&|at, _| Bond::Leave(at)),
        13 if which == 0 && n.is_multiple_of(4) => change(&|at, _| Bond::Revoke(at)),
        _ => holder.renote(mark),
    };
    tx.filter(|tx| state.admits(tx, |_| true).is_ok())
}

/// The coins a registry has: in the relays' pool, set aside for voting, in the bonds and in returns on their way.
fn aside(relays: &Registry) -> u64 {
    relays.pool + relays.votes.pot + relays.bonds.total() + relays.returned.iter().map(|ret| ret.value).sum::<u64>()
}

/// The registry both wallets keep is the node's, and no coin is made or lost in it: `came` is what it has after `block`
/// but for what that posts.
fn agree(state: &State, holders: &[Holder; 2], block: &Block, came: u64) {
    for holder in holders {
        let relays = &holder.ledger.relays;
        assert!(relays.pool == state.relay_pool() && relays.bond == state.bond());
        assert!(relays.checks == *state.checks() && relays.bonds == *state.bonds());
    }
    let posted: u64 = block.txs.iter().filter_map(|tx| Some(tx.bond.as_ref()?.posts())).sum();
    let [one, other] = holders.each_ref().map(|holder| &holder.ledger.relays);
    assert!(one == other, "what is set aside for voting and the returns too");
    assert_eq!(aside(one), came + posted, "block {}", block.header.height);
}

/// The notes of a wallet.
fn notes(holder: &Holder) -> Vec<(Digest, u64, bool)> {
    holder.ledger.notes.iter().map(|(coin, _)| (coin.nullifier, coin.note.value, coin.returned)).collect()
}

/// The run: the node's chain in `dir`, the two wallets, the relays, and how often each thing came to pass.
struct Run {
    dir: PathBuf,
    forks: Forks,
    holders: [Holder; 2],
    relays: Vec<Identity>,
    met: BTreeMap<&'static str, u32>,
}

impl Run {
    /// The chain that has no block but the first, in a directory of this `name`.
    fn new(name: &str, relays: Range<u8>) -> Run {
        let dir = std::env::temp_dir().join(format!("null0z-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let forks = Forks::open(&dir, false, state::Machine::here().into(), |_| true).unwrap();
        let relays = relays.map(|seed| Identity::new([seed; 32])).collect();
        let mut run = Run { dir, forks, holders: [Holder::new(1), Holder::new(2)], relays, met: BTreeMap::new() };
        run.read(&run.forks.block(&run.forks.state().tip()).unwrap());
        run
    }

    fn met(&mut self, what: &'static str) {
        *self.met.entry(what).or_default() += 1;
    }

    /// Gives the node `block`. Says whether it is its last block now.
    fn add(&mut self, block: &Block) -> bool {
        let added = self.forks.add(block, |_, _| WORK, u64::MAX, |_| true);
        added.unwrap_or_else(|e| {
            panic!(
                "block {}: {e:?} {:?}",
                block.header.height,
                block.txs.iter().map(|tx| tx.bond.as_ref().map(|b| (b.name(), b.encode().len()))).collect::<Vec<_>>()
            )
        })
    }

    fn read(&mut self, block: &Block) {
        for holder in &mut self.holders {
            holder.take(block);
        }
    }

    /// The next mined block on `state`, with what the wallets do in it, the relays' reports and now and then a wrong.
    fn next(&mut self, state: &State, when: &When) -> Block {
        let height = state.height();
        let said = (reports(state, &self.relays, (height - 1, height), when.n), self.wrongs(state, when));
        let made = block(state, &self.miner(height), self.acts(state, when), said, 0);
        self.did(state, &made);
        made
    }

    /// What the wallets do in the next block on `state`.
    fn acts(&self, state: &State, when: &When) -> Vec<Tx> {
        let name = |tx: &Tx| tx.bond.as_ref().and_then(Bond::name);
        let mut txs: Vec<Tx> = vec![];
        for (which, holder) in (0..).zip(&self.holders) {
            let tx = act(state, holder, &self.relays, which, when);
            txs.extend(tx.filter(|tx| name(tx).is_none() || txs.iter().all(|other| name(other) != name(tx))));
        }
        txs
    }

    /// Counts what is in `made`, the next block on `state`, before the wallets read it. A posting in it is no one
    /// else's to copy.
    fn did(&mut self, state: &State, made: &Block) {
        let txs = &made.txs;
        for tx in txs {
            self.met(match &tx.bond {
                Some(Bond::Post { .. }) => "posted",
                Some(Bond::Leave(_)) => "left",
                Some(Bond::Rename(..)) => "renamed",
                Some(Bond::Revoke(_)) => "revoked",
                None => "noted again",
            });
            let Some(owner) = tx.bond.as_ref().and_then(Bond::owner) else { continue };
            let thief = self.holders.iter().find(|holder| !holder.owners.contains(&owner)).unwrap();
            if let Some(copy) = thief.copies(tx, self.met["posted"].is_multiple_of(2)) {
                assert_eq!(state.admits(&copy, |_| true), Err(Reject::Signature), "a copied posting");
                self.met("copied");
            }
        }
        let spent: HashSet<_> = txs.iter().flat_map(|tx| &tx.nullifiers).collect();
        let notes = self.holders.iter().flat_map(|holder| &holder.ledger.notes);
        let returns = notes.filter(|(coin, _)| coin.returned && spent.contains(&coin.nullifier)).count();
        for _ in 0..returns {
            self.met("returned and spent");
        }
        for holder in &mut self.holders {
            let owner = |tx: &Tx| tx.bond.as_ref().and_then(Bond::owner);
            let own = |tx: &&Tx| owner(tx).is_some_and(|owner| holder.owners.contains(&owner));
            let own: Vec<Entry> = txs.iter().filter(own).map(Tx::id).collect();
            holder.posted.extend(own);
        }
        for wrong in &made.wrongs {
            self.met(if matches!(wrong.proof, Proof::Notices(_)) { "wronged" } else { "cut" });
        }
    }

    /// Now and then a wrong or two, of votes on a decision a while ago, by whichever bond had the name then.
    fn wrongs(&self, state: &State, when: &When) -> Vec<Wrong> {
        let pick = usize::try_from(lot(when.n, 224, self.relays.len() as u64)).unwrap();
        let after = state.blocks().saturating_sub(1 + lot(when.n, 227, money::HOLD));
        let mut wrongs = vec![];
        for (which, one) in [(225, 20), (228, 60), (229, 90)] {
            if lot(when.n, which, one) > 0 {
                continue;
            }
            let relay = &self.relays[(pick + usize::from(which)) % self.relays.len()];
            wrongs.push(if which == 225 { noticed(relay, when.time) } else { twice(relay, after) });
            if !state.takes(&wrongs, when.time) {
                wrongs.pop();
            }
        }
        wrongs
    }

    /// Makes the next block of a chain all mined, which the node and both wallets take and are held against each other
    /// by. Gives the state and the wallets' views before it, and the block.
    fn mined(&mut self, when: &When) -> (State, [Vec<u8>; 2], Block) {
        let state = self.forks.state().clone();
        let made = self.next(&state, when);
        let (height, before) = (made.header.height, state.relay_pool() + state.bonds().total());
        let kept = self.holders.each_ref().map(|holder| holder.ledger.encode().to_vec());
        assert!(self.add(&made), "block {height}");
        self.read(&made);
        let after = self.forks.state().clone();
        agree(&after, &self.holders, &made, before + money::relay_share(height));
        assert!(State::decode(&after.encode()).as_ref() == Some(&after), "saved and opened");
        self.counted((&state, &after), (height - 1, height));
        if height.is_multiple_of(100) {
            println!("block {height}: {:?}", self.met);
        }
        (state, kept, made)
    }

    fn miner(&self, height: u64) -> Address {
        self.holders[usize::from(height.is_multiple_of(2))].address.clone()
    }

    /// Counts what a block that took the chain from the height `from` `to` another did to the bonds of the state before
    /// it.
    fn counted(&mut self, (before, after): (&State, &State), (from, to): (u64, u64)) {
        let was = |at: &Entry| before.bonds().get(at);
        let after = after.bonds();
        let paid = after.iter().any(|(at, held)| was(at).is_some_and(|was| was.value < held.value));
        let renewed = after.iter().any(|(at, held)| was(at).is_some_and(|was| held.end > was.end && !held.returning));
        if paid {
            assert!(to / WEEK > from / WEEK, "paid at a period's end alone");
            self.met("paid");
        }
        if renewed {
            self.met("renewed");
        }
    }

    /// After `made`, the next block on `before`, minted returns: half the time it is undone by two others, and the
    /// wallets read those from `kept`, where they stood before it. The node is opened again from its files between the
    /// return's block and the next.
    fn returned(&mut self, before: &State, made: &Block, kept: &[Vec<u8>; 2]) {
        let height = made.header.height;
        let mut returned = self.holders[0].ledger.relays.returned.clone();
        let undone = !self.met.contains_key("undone") || lot(height, 226, 2) == 0;
        if undone {
            self.met("undone");
            let mut other = before.clone();
            for (holder, view) in self.holders.iter_mut().zip(kept) {
                holder.ledger = Ledger::decode(holder.viewer.clone(), view).unwrap();
            }
            for nonce in [1, 2] {
                let at = other.height();
                let said = (reports(&other, &self.relays, (at - 1, at), at), vec![]);
                let rival = block(&other, &self.miner(height), vec![], said, nonce);
                other.apply(&rival, &WORK, u64::MAX, |_| true, &state::Machine::here()).unwrap();
                assert_eq!(self.add(&rival), nonce == 2, "the heavier chain is taken once it is the heavier");
                self.read(&rival);
                // Its own returns: other reports, or another wrong, may have made them worth other pay.
                if nonce == 1 {
                    returned.clone_from(&self.holders[0].ledger.relays.returned);
                }
            }
            assert!(*self.forks.state() == other, "as if the first had never been");
        }
        self.forks = Forks::open(&self.dir, false, state::Machine::here().into(), |_| true).unwrap();
        if !undone {
            let state = self.forks.state();
            let at = state.height();
            let said = (reports(state, &self.relays, (at - 1, at), at), vec![]);
            let next = block(state, &self.miner(height), vec![], said, 0);
            assert!(self.add(&next));
            self.read(&next);
        }
        self.landed(&returned, (height, height + 1));
    }

    /// Each of the returns that entered their pools at a height after `from` up to `to` is its owner's note, at the
    /// value the chain gave it, and no one else's.
    fn landed(&mut self, returned: &[Return], (from, to): (u64, u64)) {
        for which in 0..2 {
            let holder = &self.holders[which];
            let own = returned.iter().filter(|ret| holder.posted.contains(&ret.entry) && ret.value > 0);
            let mut own: Vec<u64> = own.map(|ret| ret.value).collect();
            own.sort_unstable();
            assert_eq!(holder.returned((from, to)), own, "after the height {from}, up to {to}");
            for _ in own {
                self.met("returned");
            }
        }
    }

    /// Every bond came back, and each wallet read again from its words holds the same notes, its blocks without the
    /// proofs, as a node serves them: `read` gives it one.
    fn ended(&self, read: impl Fn(&Run, &mut Ledger, Block) -> bool) {
        assert_eq!(self.forks.state().bonds().iter().count(), 0, "every bond came back");
        for holder in &self.holders {
            assert!(holder.ledger.returns.is_empty() && holder.ledger.bonds().next().is_none());
            let mut again = Holder::new(holder.seed[0]);
            for number in 0..usize::try_from(self.forks.state().blocks()).unwrap() {
                let block = self.forks.light(&self.forks.at(number).unwrap()).unwrap();
                assert!(read(self, &mut again.ledger, block), "block {number}");
            }
            assert!(notes(&again).len() > 1 && notes(&again) == notes(holder));
        }
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

// With relays' blocks from an early height its chain is longer than the mined one: `past` has that run.
#[cfg_attr(feature = "relay-blocks", ignore = "its blocks are all mined")]
#[test]
fn bonds_posted_changed_paid_wronged_renewed_and_returned_keep_node_and_wallets_as_one() {
    let mut run = Run::new("bonds", 10..15);
    while run.forks.state().height() < LAST + TERM + money::HOLD + 2 * WEEK {
        let (state, kept, made) = run.mined(&mined(run.forks.state().height()));
        if !run.holders[0].ledger.relays.returned.is_empty() {
            run.returned(&state, &made, &kept);
        }
    }
    let all = ["posted", "left", "renamed", "revoked", "wronged", "cut", "paid", "renewed", "undone", "returned"];
    let all = [&all[..], &["noted again", "returned and spent", "copied"]].concat();
    assert!(all.iter().all(|what| run.met.contains_key(what)), "one never came to pass: {:?}", run.met);
    run.ended(|_, ledger, block| ledger.add(block, u64::MAX, |_, _| WORK));
    println!("{:?}", run.met);
}
