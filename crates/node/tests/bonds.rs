//! Relays' bonds through their whole life, a node's chain and two wallets side by side block by block (spec: "How a
//! relay is paid"): posted, changed, paid, wronged, cut, renewed and returned, with blocks undone where a return is
//! minted. Only on the test network, whose term is 520 blocks: 52,416 elsewhere. With the feature `short-terms` the run
//! goes past the height from which a term is 20 blocks.
#![cfg(feature = "test-network")]

use coinbase::checks::Report;
use coinbase::wrong::{PLACE, Proof, ROUTE, Said, Votes, Wrong, voted};
use finality::{Message, Said::First};
use forks::Forks;
use hash::{Tag, hash};
use keys::{Address, Identity, TAddr, node_name};
use money::{COIN, STRETCH, TERM, WEEK};
use state::{Block, Reject, State};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use tx::{Bond, Claim, Entry, TOutput, Tx};
use wallet::{Ledger, Payment, Posting, Public, Spent, Viewer};

/// The last block a bond is posted or renamed in; after it every one is left, so the run ends with none.
const LAST: u64 = TERM + 4 * WEEK;
/// What a posting puts at its owner's address, for the changes' fees.
const SIGNS: u64 = 1_000_000;
/// The public bytes of a posting with the coin beside it.
const POSTED: usize = tx::POST + 8 + keys::T_ADDR;
const WORK: [u8; 32] = [0; 32]; // meets any difficulty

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
    fn post(&self, relay: &Identity, value: u64, lot: u8) -> Option<Tx> {
        let taken = |owner: &TAddr| self.ledger.relays.bonds.iter().any(|(_, bond)| bond.owner == *owner);
        let (address, owner) = (wallet::BONDS.start..).zip(&self.owners).find(|(_, owner)| !taken(owner))?;
        let (coins, fee) = wallet::choose(self.ledger.free(), 0, value + SIGNS, POSTED, self.ledger.scale())?;
        let claim = Claim::new(relay, owner, chain::GENESIS_TIME + Claim::LASTS / 2, [lot; 32]);
        let signs = vec![TOutput { value: SIGNS, t_addr: *owner }];
        Some(self.spend(&coins, signs, Some(Posting { claim, address, value }), fee, lot))
    }

    /// `posting` as this wallet, which did not make it, could copy it into a payment of its own: the `whole` of it, the
    /// owner's signature with it, or the relay's word and the owner's key with the returns sealed to this wallet.
    fn copies(&self, posting: &Tx, whole: bool) -> Option<Tx> {
        let value = posting.bond.as_ref()?.posts();
        let Some(Bond::Post { claim, key, other, signature, .. }) = &posting.bond else { return None };
        let (coins, fee) = wallet::choose(self.ledger.free(), 0, value, POSTED, self.ledger.scale())?;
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

    /// The value of the notes it holds that are bonds' returns, by the block they came in.
    fn returned(&self, height: u64) -> Vec<u64> {
        let returned = self.ledger.notes.iter().filter(|(coin, _)| coin.returned && coin.height == height);
        let mut values: Vec<u64> = returned.map(|(coin, _)| coin.note.value).collect();
        values.sort_unstable();
        values
    }
}

/// A number under `of` drawn for `what` at `height`.
fn lot(height: u64, what: u8, of: u64) -> u64 {
    let lot = hash(Tag::Lot, &[b"bonds", &height.to_le_bytes(), &[what]]);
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
    let mut block =
        Block { header, coinbase, reports: said.0, wrongs: said.1, txs, merge: vec![], results: vec![], link: None };
    block.header.txs = block.txs_root();
    block
}

/// What the relays say of each other as a stretch ends: each reports the one it was drawn to check, most passed, and
/// now and then one says nothing.
fn reports(state: &State, relays: &[Identity]) -> Vec<Report> {
    let height = state.height();
    if !height.is_multiple_of(STRETCH) {
        return vec![];
    }
    let report = |(i, relay): (u8, &Identity)| {
        let (passed, me, stretch) = (lot(height, i, 12) > 0, node_name(relay.key()), height / STRETCH - 1);
        let chain = state.checks().chain(&me)?;
        let step = *relay.step(chain.until, chain.index(stretch)?);
        let (id, field) = state.checks().stretch();
        let name = coinbase::checks::lot(&step, id, field, &me)?;
        let (key, signature) = (Box::new(*relay.key()), Box::new([0; keys::T_SIGNATURE]));
        let mut report = Report { key, stretch, step, name, passed, signature };
        report.signature = Box::new(relay.report(&report.signed(), [1; 32]));
        (lot(height, 32 + i, 15) > 0).then_some(report)
    };
    (0..).zip(relays).filter_map(report).collect()
}

/// The proof that `relay` signed two notices for the next block's time.
fn noticed(state: &State, relay: &Identity) -> Wrong {
    let time = chain::GENESIS_TIME + state.height() * chain::TARGET;
    let said = |route: u8| {
        let (bond, place, route) = ([1; 64], [2; PLACE], Box::new([route; ROUTE]));
        let signature = relay.notice(&coinbase::wrong::signed(&bond, &place, &route, time), [5; 32]);
        Said { bond, place, route, time, signature: Box::new(signature) }
    };
    Wrong { key: Box::new(*relay.key()), proof: Proof::Notices([said(1), said(2)]) }
}

/// The proof that `relay` voted for two blocks in one round when the block at height `after` was the last final one.
fn twice(relay: &Identity, after: u64) -> Wrong {
    let after = (after, [7; 64]);
    let said = [1, 2].map(|block| {
        let message = Message { round: 0, said: First(Some([block; 64]), None) };
        (message, Box::new(relay.vote(&voted(&after, message), [5; 32])))
    });
    Wrong { key: Box::new(*relay.key()), proof: Proof::Votes(Votes { after, said }) }
}

/// What a holder does in the next block on `state`, or nothing.
fn act(state: &State, holder: &Holder, relays: &[Identity], which: u8) -> Option<Tx> {
    let height = state.height();
    let (what, pick) = (lot(height, 64 + which, 24), lot(height, 96 + which, relays.len() as u64));
    let (mark, free) = (u8::try_from(lot(height, 128 + which, 256)).unwrap(), &relays[usize::try_from(pick).unwrap()]);
    let taken = state.bonds().registered().iter().any(|(_, bond)| bond.name == node_name(free.key()));
    let held: Vec<(Entry, TAddr)> = holder.ledger.bonds().map(|(at, bond)| (*at, bond.owner)).collect();
    let one = held.get(usize::try_from(lot(height, 160 + which, held.len().max(1) as u64)).unwrap());
    let change = |change: &dyn Fn(Entry, &TAddr) -> Bond| {
        let (at, owner) = one?;
        holder.change(change(*at, owner), owner, mark)
    };
    let tx = match what {
        _ if height > LAST => {
            let staying = |bond: &&(Entry, TAddr)| {
                state.bonds().get(&bond.0).is_some_and(|held| !held.leaving && !held.returning && !held.revoked)
            };
            let leave = held.iter().find(staying).map(|(at, owner)| holder.change(Bond::Leave(*at), owner, mark));
            leave.unwrap_or_else(|| holder.renote(mark))
        }
        0..8 if !taken => holder.post(free, state.bond() + lot(height, 192 + which, 3 * COIN), mark),
        // To a relay with no bond, or with a later word to its own relay, which gives it a new chain of checks.
        8..12 => change(&|at, owner| {
            let own =
                state.bonds().get(&at).and_then(|held| relays.iter().find(|relay| node_name(relay.key()) == held.name));
            let (relay, until) = match own {
                Some(relay) if taken => (relay, chain::GENESIS_TIME + height * chain::TARGET + Claim::LASTS / 2),
                _ => (free, chain::GENESIS_TIME + Claim::LASTS / 2),
            };
            Bond::Rename(at, Claim::new(relay, owner, until, [mark; 32]))
        }),
        // The second wallet's bonds stand to be renewed.
        12 if which == 0 && height.is_multiple_of(3) => change(&|at, _| Bond::Leave(at)),
        13 if which == 0 && height.is_multiple_of(4) => change(&|at, _| Bond::Revoke(at)),
        _ => holder.renote(mark),
    };
    tx.filter(|tx| state.admits(tx, |_| true).is_ok())
}

/// The registry both wallets keep is the node's, and no coin is made or lost between the relays' pool and the bonds:
/// `before` is the two together before `block`.
fn agree(state: &State, holders: &[Holder; 2], block: &Block, before: u64) {
    for holder in holders {
        let relays = &holder.ledger.relays;
        assert!(relays.pool == state.relay_pool() && relays.bond == state.bond());
        assert!(relays.checks == *state.checks() && relays.bonds == *state.bonds());
    }
    let posted: u64 = block.txs.iter().filter_map(|tx| Some(tx.bond.as_ref()?.posts())).sum();
    let returned: u64 = holders[0].ledger.relays.returned.iter().map(|ret| ret.value).sum();
    let height = block.header.height;
    let after = state.relay_pool() + state.bonds().total() + returned;
    assert_eq!(after, before + money::relay_share(height) + posted, "block {height}");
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

    /// The next block on `state`, with what the wallets do in it, the relays' reports and now and then a wrong.
    fn next(&mut self, state: &State) -> Block {
        let height = state.height();
        let name = |tx: &Tx| tx.bond.as_ref().and_then(Bond::name);
        let mut txs: Vec<Tx> = vec![];
        for (which, holder) in (0..).zip(&self.holders) {
            let tx = act(state, holder, &self.relays, which);
            txs.extend(tx.filter(|tx| name(tx).is_none() || txs.iter().all(|other| name(other) != name(tx))));
        }
        for tx in &txs {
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
                assert_eq!(state.admits(&copy, |_| true), Err(Reject::Signature), "block {height}: a copied posting");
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
        let pick = usize::try_from(lot(height, 224, self.relays.len() as u64)).unwrap();
        // Now and then a wrong or two, of votes on a decision a while ago, by whichever bond had the name then.
        let after = height.saturating_sub(1 + lot(height, 227, money::HOLD));
        let mut wrongs = vec![];
        for (which, one) in [(225, 20), (228, 60), (229, 90)] {
            if lot(height, which, one) > 0 {
                continue;
            }
            let relay = &self.relays[(pick + usize::from(which)) % self.relays.len()];
            wrongs.push(if which == 225 { noticed(state, relay) } else { twice(relay, after) });
            if state.takes(&wrongs, chain::GENESIS_TIME + height * chain::TARGET) {
                self.met(if which == 225 { "wronged" } else { "cut" });
            } else {
                wrongs.pop();
            }
        }
        let said = (reports(state, &self.relays), wrongs);
        block(state, &self.miner(height), txs, said, 0)
    }

    fn miner(&self, height: u64) -> Address {
        self.holders[usize::from(height.is_multiple_of(2))].address.clone()
    }

    /// Counts what `made` did to the bonds `before` held.
    fn counted(&mut self, before: &State, made: &Block) {
        let was = |at: &Entry| before.bonds().get(at);
        let after = self.forks.state().bonds();
        let paid = after.iter().any(|(at, held)| was(at).is_some_and(|was| was.value < held.value));
        let renewed = after.iter().any(|(at, held)| was(at).is_some_and(|was| held.end > was.end));
        if paid {
            assert!(made.header.height.is_multiple_of(WEEK), "paid at a period's end alone");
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
                let rival = block(&other, &self.miner(height), vec![], (reports(&other, &self.relays), vec![]), nonce);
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
            let next = block(state, &self.miner(height), vec![], (reports(state, &self.relays), vec![]), 0);
            assert!(self.add(&next));
            self.read(&next);
        }
        // Each return is its owner's note in the block after, at the value the chain gave it, and no one else's.
        for which in 0..2 {
            let holder = &self.holders[which];
            let own = returned.iter().filter(|ret| holder.posted.contains(&ret.entry) && ret.value > 0);
            let mut own: Vec<u64> = own.map(|ret| ret.value).collect();
            own.sort_unstable();
            let held = holder.returned(height + 1);
            assert_eq!(held, own, "block {height}");
            for _ in own {
                self.met("returned");
            }
        }
    }
}

#[test]
fn bonds_posted_changed_paid_wronged_renewed_and_returned_keep_node_and_wallets_as_one() {
    let dir = std::env::temp_dir().join(format!("null0z-bonds-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let forks = Forks::open(&dir, false, state::Machine::here().into(), |_| true).unwrap();
    let relays = (10..15).map(|seed| Identity::new([seed; 32])).collect();
    let mut run = Run { dir, forks, holders: [Holder::new(1), Holder::new(2)], relays, met: BTreeMap::new() };
    run.read(&run.forks.block(&run.forks.state().tip()).unwrap());

    while run.forks.state().height() < LAST + TERM + money::HOLD + 2 * WEEK {
        let state = run.forks.state().clone();
        let made = run.next(&state);
        let before = state.relay_pool() + state.bonds().total();
        let kept = run.holders.each_ref().map(|holder| holder.ledger.encode().to_vec());
        assert!(run.add(&made), "block {}", made.header.height);
        run.read(&made);
        agree(run.forks.state(), &run.holders, &made, before);
        assert!(State::decode(&run.forks.state().encode()).as_ref() == Some(run.forks.state()), "saved and opened");
        run.counted(&state, &made);
        if made.header.height.is_multiple_of(100) {
            println!("block {}: {:?}", made.header.height, run.met);
        }
        if !run.holders[0].ledger.relays.returned.is_empty() {
            run.returned(&state, &made, &kept);
        }
    }

    assert_eq!(run.forks.state().bonds().iter().count(), 0, "every bond came back");
    let all = ["posted", "left", "renamed", "revoked", "wronged", "cut", "paid", "renewed", "undone", "returned"];
    let all = [&all[..], &["noted again", "returned and spent", "copied"]].concat();
    assert!(all.iter().all(|what| run.met.contains_key(what)), "one never came to pass: {:?}", run.met);
    for holder in &run.holders {
        assert!(holder.ledger.returns.is_empty() && holder.ledger.bonds().next().is_none());
        // The chain read again from the words holds the same notes, its blocks without the proofs, as a node serves them.
        let mut again = Holder::new(holder.seed[0]);
        for height in 0..usize::try_from(run.forks.state().height()).unwrap() {
            let block = run.forks.light(&run.forks.at(height).unwrap()).unwrap();
            assert!(again.ledger.add(block, u64::MAX, |_, _| WORK));
        }
        let notes = |holder: &Holder| {
            let notes = holder.ledger.notes.iter();
            notes.map(|(coin, _)| (coin.nullifier, coin.note.value, coin.returned)).collect::<Vec<_>>()
        };
        assert!(notes(&again).len() > 1 && notes(&again) == notes(holder));
    }
    std::fs::remove_dir_all(&run.dir).unwrap();
    println!("{:?}", run.met);
}
