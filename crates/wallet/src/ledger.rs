//! The wallet's view of the chain (spec: "Wallets"): the trees, its notes and coins with their paths, what it sent
//! and what is due, block by block, and the store it is sealed in.

use crate::node::STATE;
use crate::offer::Lot;
use crate::public::{Came, came, mark};
use crate::ran::Ran;
use crate::ruled::{self, Contracted, Whose};
use crate::spending::LAST;
use crate::told::{self, Told};
use crate::trade::{self, Lock};
use crate::{
    AGAIN, COIN, Checkpoint, Coin, MOVE, Owned, PAID, PUBLIC, Paid, Public, RECEIVED, RETURN, Received, SETTLED, Saved,
    Sent, Viewer, deed, fee_at, mined, transparent,
};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use chain::End;
use coinbase::bonds::{Held, Return};
use coinbase::registry::Votes;
use coinbase::{Coinbase, Registry};
use hash::{Digest, Tag, hash};
use keys::{Seed, TAddr};
use note::{Note, Output};
use state::Block;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use tree::{Branches, DEPTH, Tree};
use tx::{Asset, Entry, Tx, take};
use zeroize::Zeroizing;

/// The blocks whose fullness sets the fee (`Ledger::scale`).
pub(crate) const SEEN: usize = 12;

/// One private payment in this many is of a larger shape than it needs ([`Ledger::room`]).
const WIDE: u8 = 4;

/// About how many payments fill a block: the proofs' limit, `tx::PROOFS`, holds about 98 with their merge.
pub(crate) const FULL: usize = 96;

/// The wallet's view of a chain, made block by block from the first: the commitment tree, and the wallet's unspent
/// notes with their paths under its newest root (spec: "Wallets"). Of what a node checks it checks each header (its
/// parent, time, difficulty and proof of work) and that the block is the one the header names, so a node that lies
/// about the chain must do the chain's work; it checks no transaction.
pub struct Ledger {
    pub(crate) viewer: Viewer,
    /// Each pool's tree, the first pool's first.
    trees: Vec<Tree>,
    /// What brings the path of an offered note up to each tree's root ([`sale`](crate::sale)).
    pub(crate) branches: Vec<Branches>,
    /// The coinbases of the last blocks, whose rewards are not yet in the tree: `money::MATURITY` at most, until relays
    /// make the blocks.
    pub(crate) maturing: VecDeque<Coinbase>,
    /// The end of the chain taken: its last block's ID (zeros for none), the number of blocks, and its work. Once
    /// relays make the blocks the height is the step that runs, in which the next block may still come.
    pub end: End,
    /// What follows from the relays' blocks for the next, once they make them ([`Ledger::runs`]).
    pub ran: Option<Ran>,
    /// The unspent notes of value, a mined reward among them once it has matured.
    pub notes: Vec<Coin>,
    /// The transactions the wallet sent that can still be mined, oldest first.
    pub sent: Vec<Sent>,
    /// Every payment the wallet sent, oldest first.
    pub paid: Vec<Paid>,
    /// The wallet's transparent addresses, `keys::t_address` of each index from 0, kept because making one is
    /// slow. Empty until the wallet sets them: then no transparent coin is looked for.
    pub t_addrs: Vec<TAddr>,
    /// The addresses the change of public payments goes to, `keys::t_address` of each index from `CHANGE`, each used
    /// once: the wallet adds to them as they are used ([`Ledger::next`]).
    pub change_addrs: Vec<TAddr>,
    /// How many of `change_addrs` the wallet has sent change to, mined or not.
    pub given: u32,
    /// The addresses made for sites (`SITES`), looked for as `t_addrs` are. Not kept in a saved view.
    pub sites: Sites,
    /// The unspent transparent coins paid to `t_addrs`, `change_addrs` and `sites`.
    pub public: Vec<Public>,
    /// Commitments still looked for, each at its place in the tree: one is dropped when the tree takes it there.
    /// What a disclosure shows is checked so. Not kept in a saved view.
    pub sought: Vec<(u64, Digest)>,
    /// The secrets that claims of locked transparent coins showed in the blocks taken since this view was made
    /// or read: what `swap-watch` looks in. Not saved.
    pub shown: Vec<[u8; 32]>,
    /// The relays' part of the chain's state, kept as a node keeps it: what the wallet draws its paths from, so no
    /// node chooses them for it, and what the returns of its bonds come out of.
    pub relays: Registry,
    /// The returns of bonds that come to this wallet, each with its entry and which of the two it is, from the posting
    /// that sealed it until it is minted. Its value is the one posted: the chain gives the one minted.
    pub returns: Vec<(Entry, u8, Owned)>,
    /// The addresses whose keys sign the changes of the wallet's bonds, `keys::t_address` of each of `BONDS`. Empty
    /// until the wallet sets them.
    pub bond_addrs: Vec<TAddr>,
    /// The unspent coins at `bond_addrs`, put there by a posting: a change of the bond spends one.
    pub signs: Vec<Public>,
    /// Every transparent coin a transaction paid to `t_addrs`, `change_addrs` or `sites` and every one a transaction spent,
    /// oldest first: what an exchange's calls list (`wallet rpc`).
    pub moves: Vec<Move>,
    /// Every transparent coin the blocks read spent, anyone's, with its block's height, for as long as a relay's word
    /// holds (`peer::ENDS`): a payment on its way that spends one will not come. Not kept in the store, whose view is
    /// blocks behind the chain's end.
    pub gone: Vec<(u64, (Digest, u32))>,
    /// The notes paid to the wallet, change and others' saved notes aside, that a block since spent, oldest
    /// first: unspent ones are in `notes`.
    pub received: Vec<Received>,
    /// How many transactions each of the last `SEEN` blocks read held, or steps once relays make the blocks, newest
    /// last.
    pub(crate) busy: VecDeque<usize>,
    /// The unspent transparent coins paid to `t_addrs`, `change_addrs` and `sites` that carry a token or an object, each with
    /// what it carries: none of them pays a fee (`public`).
    pub items: Vec<(Public, Asset)>,
    /// What the tokens and objects in `notes` are, as far as the wallet knows: a note holds a hash of it. The amount in
    /// each says nothing. Not kept in a saved view.
    pub forms: Vec<Asset>,
    /// What the wallet offers in the open ([`offer`](crate::offer)), neither sold nor taken back.
    pub offers: Vec<Lot>,
    /// What became of its tokens and objects, oldest first ([`told`](crate::told)).
    pub history: Vec<Told>,
    /// The coins locked for the wallet's trades ([`trade`](crate::trade)), unspent.
    pub locks: Vec<Lock>,
    /// The secrets claims of `locks` showed: a seller's, to take the payment with.
    pub opened: Vec<[u8; 32]>,
    /// The private contracts the wallet follows ([`ruled`](crate::ruled)).
    pub contracts: Vec<Contracted>,
    /// The unspent notes of private contracts that come back to this wallet, whether it knows the contract or not.
    pub backs: Vec<Coin>,
}

/// A transparent coin of the wallet's, paid to it or spent, in a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Move {
    /// The transaction that paid it or spent it.
    pub tx: Digest,
    /// Which of the paying transaction's transparent outputs it is, or was.
    pub index: u32,
    /// Which of the wallet's transparent addresses it was paid to.
    pub address: u32,
    /// Amount in smallest units.
    pub value: u64,
    /// The block's height, or its step once relays make them: [`Ledger::number_of`] counts blocks.
    pub height: u64,
    /// Whether it was spent: then `tx` spent it.
    pub spent: bool,
}

/// The transparent addresses whose keys sign the changes of a wallet's bonds, one a bond, used for nothing else, so
/// bonds name no address the wallet is paid at: far past those an exchange gives out, one a customer from 0 up.
pub const BONDS: std::ops::Range<u32> = 1 << 30..(1 << 30) + 16;

/// The transparent addresses made for sites the person signs in to, one a site: past those of bonds, and below those of
/// change.
pub const SITES: std::ops::Range<u32> = 3 << 29..CHANGE;

/// Addresses made for sites, each with its index: shared with the program, so one made while the chain is read is
/// looked for from the next block on.
pub type Sites = Arc<Mutex<Vec<(u32, TAddr)>>>;

/// The index of the first transparent address that change goes to: far from those given out, so that no one who was
/// given an address is paid a wallet's change.
pub const CHANGE: u32 = 1 << 31;

/// The most change addresses given out past the last one paid: payments that wait, and some never mined.
pub const AHEAD: usize = 32;

/// The transparent coins a store lists as come and gone (`Ledger::moves`), and whether bytes were left over.
pub(crate) fn moves(b: &[u8]) -> Option<(Vec<Move>, bool)> {
    let (moves, worn) = b.as_chunks::<MOVE>();
    let moves = moves.iter().map(|b| {
        let b = &mut &b[..];
        let (tx, index, address) = (*take(b)?, u32::from_le_bytes(*take(b)?), u32::from_le_bytes(*take(b)?));
        let (value, height, [gone]) = (u64::from_le_bytes(*take(b)?), u64::from_le_bytes(*take(b)?), *take(b)?);
        Some(Move { tx, index, address, value, height, spent: gone == 1 })
    });
    Some((moves.collect::<Option<_>>()?, !worn.is_empty()))
}

/// The notes received and spent as [`Ledger::encode`] wrote them, after marking each of `paid` public as `kinds`
/// says, and with its deed, which a store from before deeds were kept has none of: `None` if either is torn.
pub(crate) fn received(paid: &mut [Paid], kinds: &[u8], b: &[u8]) -> Option<Vec<Received>> {
    let (kinds, deeds) = kinds.split_at_checked(paid.len())?;
    deed::read(paid, deeds)?;
    for (paid, kind) in paid.iter_mut().zip(kinds) {
        (paid.public, paid.open, paid.ended) = (*kind == 1, kind & 2 > 0, *kind == 6);
    }
    let (each, torn) = b.as_chunks::<RECEIVED>();
    let each = each.iter().map(|b| {
        let b = &mut &b[..];
        let [position, height, value] = take::<24>(b)?.as_chunks().0.first_chunk()?.map(u64::from_le_bytes);
        let [mined] = *take(b)?;
        Some(Received { position, height, value, mined: mined == 1, memo: *take(b)? })
    });
    each.collect::<Option<_>>().filter(|_| torn.is_empty())
}

impl Ledger {
    /// A view of no blocks yet, for the notes `viewer` finds.
    #[must_use]
    pub fn new(viewer: Viewer) -> Ledger {
        let end = End::new([0; 64], 0, 0, (0, (0, 0)), vec![], [[0; 64]; 2]);
        let (trees, branches, maturing) = (vec![Tree::default()], vec![Branches::default()], VecDeque::new());
        let (notes, sent, paid) = (vec![], vec![], vec![]);
        Ledger {
            viewer,
            trees,
            branches,
            maturing,
            end,
            ran: None,
            notes,
            sent,
            paid,
            t_addrs: vec![],
            change_addrs: vec![],
            given: 0,
            sites: Sites::default(),
            public: vec![],
            sought: vec![],
            shown: vec![],
            relays: Registry::default(),
            returns: vec![],
            bond_addrs: vec![],
            signs: vec![],
            moves: vec![],
            gone: vec![],
            received: vec![],
            busy: VecDeque::new(),
            items: vec![],
            forms: vec![],
            offers: vec![],
            history: vec![],
            locks: vec![],
            opened: vec![],
            contracts: vec![],
            backs: vec![],
        }
    }

    /// The wallet's own bonds: those whose owner's key and returns are both this wallet's. One with another's returns
    /// was posted by them in its name.
    pub fn bonds(&self) -> impl Iterator<Item = (&Entry, &Held)> {
        let returns = |at: &Entry| self.returns.iter().any(|(entry, ..)| entry == at);
        self.relays.bonds.iter().filter(move |(at, bond)| self.bond_addrs.contains(&bond.owner) && returns(at))
    }

    /// How many of `change_addrs` there are up to the last one a block paid.
    fn paid_to(&self) -> usize {
        let used = self.moves.iter().filter_map(|coin| coin.address.checked_sub(CHANGE)).max();
        used.map_or(0, |last| last as usize + 1)
    }

    /// Which change address a payment made now uses, where the caller knows of `given` given before: one after every
    /// address given, mined or not, and fewer than `AHEAD` past the last one a block paid, so a wallet read back from
    /// its words finds it. With `AHEAD` payments waiting, the last is used again.
    #[must_use]
    pub fn next(&self, given: u32) -> usize {
        let paid = self.paid_to();
        paid.max(self.given.max(given) as usize).min(paid + AHEAD - 1)
    }

    /// Whether the chain may hold change at addresses after `change_addrs`, which were not looked for: a payment uses
    /// one fewer than `AHEAD` past the last paid. Of a wallet read back from its words alone, as one that pays keeps
    /// twice as many ahead.
    #[must_use]
    pub fn worn(&self) -> bool {
        self.change_addrs.len() < self.paid_to() + AHEAD
    }

    /// Whether `address` is one a payer may have been given: of `t_addrs` or `sites`.
    #[must_use]
    pub fn given_out(&self, address: &TAddr) -> bool {
        let sites = self.sites.lock().unwrap_or_else(PoisonError::into_inner);
        self.t_addrs.iter().chain(sites.iter().map(|(_, own)| own)).any(|own| own == address)
    }

    /// The transparent address numbered `index`, if it is one a payer may have been given: of `t_addrs` or `sites`.
    #[must_use]
    pub fn payable(&self, index: u32) -> Option<TAddr> {
        let sites = self.sites.lock().unwrap_or_else(PoisonError::into_inner);
        let site = || sites.iter().find(|(at, _)| *at == index).map(|(_, address)| *address);
        self.t_addrs.get(index as usize).copied().or_else(site)
    }

    /// Whether `address` is one of the wallet's transparent addresses.
    #[must_use]
    pub fn holds(&self, address: &TAddr) -> bool {
        let sites = self.sites.lock().unwrap_or_else(PoisonError::into_inner);
        let mut own = self.t_addrs.iter().chain(&self.change_addrs).chain(&self.bond_addrs);
        own.any(|own| own == address) || sites.iter().any(|(_, own)| own == address)
    }

    /// The address of `bond_addrs` that `coin`, one of `signs`, is at.
    #[must_use]
    pub fn signer(&self, coin: &Public) -> Option<&TAddr> {
        self.bond_addrs.get(coin.address.checked_sub(BONDS.start)? as usize)
    }

    /// Each relay registered now with its bond's owner and the height its name has been registered since
    /// (`coinbase::Held::since`): what a first relay's age and group are read from.
    #[must_use]
    pub fn since(&self) -> Vec<([u8; 32], TAddr, u64)> {
        self.relays.bonds.registered().iter().map(|(_, bond)| (bond.name, bond.owner, bond.since)).collect()
    }

    /// How many times the floor a payment's fee should be, from how full the last blocks read were, as Bitcoin's
    /// wallets estimate it: a node drops and a miner passes over the lowest fee per byte when blocks fill, so a
    /// floor fee waits while they are full. The floor below half full, then twice it for each eighth fuller, up
    /// to 16 times when full. Provisional (no rule of the chain changes).
    #[must_use]
    pub fn scale(&self) -> u64 {
        let average = self.busy.iter().sum::<usize>() / self.busy.len().max(1);
        1 << (8 * average / FULL).saturating_sub(4).min(4)
    }

    /// Every relay registered at the end of the chain taken, once each, with the coins it counts, as a node has them
    /// (`state::State::bonded`): what its word on a payment weighs.
    #[must_use]
    pub fn bonded_now(&self) -> Vec<([u8; 32], u64)> {
        self.relays.bonds.counts()
    }

    /// A view of no blocks yet, or of the release's checkpoint for a wallet born after it, that keeps this one's
    /// transparent addresses of each kind, its list of payments sent, none of them mined, and what they spend: for a
    /// chain that is not the one this view followed.
    #[must_use]
    pub fn again(self, birthday: Option<u64>) -> Ledger {
        let paid = self.paid.into_iter().map(|paid| Paid { mined: None, ..paid }).collect();
        // What was sent may be mined on that chain too, and its anchor's end there is yet to be seen.
        let sent = self.sent.into_iter().map(|sent| Sent { ends: None, ..sent }).collect();
        let (t_addrs, change_addrs, bond_addrs) = (self.t_addrs, self.change_addrs, self.bond_addrs);
        Ledger {
            sent,
            paid,
            t_addrs,
            change_addrs,
            bond_addrs,
            given: self.given,
            sites: self.sites,
            contracts: self
                .contracts
                .into_iter()
                .map(|known| Contracted { held: vec![], paid_in: vec![], ..known })
                .collect(),
            ..Ledger::born(self.viewer, birthday)
        }
    }

    /// The view a wallet starts from: the release's state at its checkpoint if `birthday` is at or above the
    /// checkpoint and the state is the one the release names, else none, from the first block. Any doubt reads
    /// from the first block.
    #[must_use]
    pub fn born(viewer: Viewer, birthday: Option<u64>) -> Ledger {
        Self::from_state(viewer.clone(), birthday, chain::CHECKPOINT, STATE).unwrap_or_else(|| Ledger::new(viewer))
    }

    /// The view `state` holds, if it is the one `checkpoint` names and `birthday` is at or above its height.
    #[must_use]
    pub fn from_state(
        viewer: Viewer,
        birthday: Option<u64>,
        checkpoint: Option<Checkpoint>,
        state: &[u8],
    ) -> Option<Ledger> {
        let (height, id, hashed) = checkpoint?;
        if birthday? < height || hash(Tag::Checkpoint, &[state]) != hashed {
            return None;
        }
        let ledger = Ledger::decode(viewer, state)?;
        (ledger.last_height() == height && ledger.end.id == id).then(|| ledger.chained())
    }

    /// The height of the last block: its step, once relays make them.
    #[must_use]
    pub fn last_height(&self) -> u64 {
        self.end.height.saturating_sub(self.ran.is_none().into())
    }

    /// The number of the next block, as a node counts them: its height while each height has one block.
    #[must_use]
    pub fn number(&self) -> u64 {
        self.ran.as_ref().map_or(self.end.height, |ran| ran.number)
    }

    /// The number of the block that `coin` moved in.
    #[must_use]
    pub fn number_of(&self, coin: &Move) -> u64 {
        let number = self.ran.as_ref().and_then(|ran| ran.numbers.get(&coin.tx));
        number.copied().unwrap_or(coin.height)
    }

    /// How many blocks deep the `number`th block is: 1 for the last.
    #[must_use]
    pub fn depth(&self, number: u64) -> u64 {
        self.number().saturating_sub(number)
    }

    /// This view's chain-wide parts alone, the wallet's own left empty: what every view of one chain shares.
    #[must_use]
    pub fn chained(&self) -> Ledger {
        Ledger {
            trees: self.trees.clone(),
            branches: self.branches.clone(),
            // A coinbase is copied by its bytes: it holds notes, which are not copied otherwise.
            maturing: self.maturing.iter().filter_map(|coinbase| Coinbase::decode(&coinbase.encode())).collect(),
            end: self.end.clone(),
            ran: self.ran.clone().map(|mut ran| {
                ran.numbers.clear();
                ran
            }),
            relays: self.relays.clone(),
            busy: self.busy.clone(),
            ..Ledger::new(self.viewer.clone())
        }
    }

    /// The root of the newest pool's tree after the last block: the anchor for a transaction made now.
    #[must_use]
    pub fn anchor(&self) -> Digest {
        self.anchor_of(self.newest())
    }

    /// The root of `pool`'s tree after the last block: the anchor for spending its notes.
    #[must_use]
    pub fn anchor_of(&self, pool: u32) -> Digest {
        self.trees.get(pool as usize).map_or_else(|| Tree::default().root(), Tree::root)
    }

    /// The pool the next block makes notes in.
    #[must_use]
    pub fn newest(&self) -> u32 {
        money::pool_at(self.end.height)
    }

    /// The notes to move to the newest pool by a block at the next height: each in a pool before the newest, at a
    /// height drawn for it between the next pool's opening and its own sealing, so a wallet's moves do not go
    /// together; and any sealed before at once. The draw is
    /// under `nk`: a move shows its nullifier, and a draw from that alone would tell anyone how late each move
    /// came, which sets a wallet catching up apart from the rest. A note a transaction still
    /// waiting spends is not due again, nor one worth no more than a move's fee.
    #[must_use]
    pub fn due(&self) -> Vec<&Coin> {
        self.movable().filter(|(coin, _)| self.due_at(coin) <= self.end.height).collect()
    }

    /// The height from which the last of the notes a payment cannot spend, of sealed pools, can move, and how many
    /// moves it takes until that one has, one at a time in the order they come due, those of pools not yet sealed
    /// among them: what a person waiting to spend them is told. `None` with
    /// none.
    #[must_use]
    pub fn moved_by(&self) -> Option<(u64, usize)> {
        let older = |coin: &Owned| money::sealed(coin.pool, self.end.height);
        let mut queue: Vec<(u64, bool)> =
            self.movable().map(|(coin, _)| (self.due_at(coin).max(self.end.height), older(coin))).collect();
        queue.sort_by_key(|(at, _)| *at);
        let last = queue.iter().rposition(|(_, older)| *older)?;
        Some((queue[last].0, last + 1))
    }

    /// Takes into this ledger what `kept`, the wallet's store as a payment just left it, has sent that this one does
    /// not list yet, so the payment shows before the chain is followed again. One sent more than `SETTLED` blocks
    /// below this view's end was in the store it was read from: if it is not listed, its time ran out, which the
    /// store, of an earlier block, may not show. So a payment is never made from a view further below one that is
    /// open and read than that.
    pub fn sent_since(&mut self, kept: &Ledger) {
        // The block a transaction of the wallet's public coins is in, which those coins tell.
        let block = |sent: &Sent| {
            let own = |coin: &&Move| coin.spent && sent.id == Some(coin.tx);
            self.moves.iter().find(own).map(|coin| coin.height)
        };
        let mined = |sent: &&Sent| {
            let paid = self.paid.iter().any(|paid| paid.by(sent) && paid.mined.is_some());
            paid || block(sent).is_some()
        };
        // What one mined spent is gone, and with it whatever else would spend that: neither a cancel nor the payment it
        // ended is told by a payment mined, and a transparent one taken in again would hold its other coins for good.
        let gone: HashSet<&Digest> = kept.sent.iter().filter(mined).flat_map(|sent| &sent.spends).collect();
        // So is a coin this view saw come and holds no longer, whoever spent it: another copy of the wallet may have. A
        // mining reward is seen only as it goes.
        let came = |of: &Digest| self.moves.iter().any(|coin| !coin.spent && mark(coin.tx, coin.index) == *of);
        let held = |of: &Digest| self.public.iter().any(|coin| coin.mark() == *of);
        // A payment this view saw end is over, whatever took its coin.
        let seen = |key: &Digest| self.paid.iter().any(|paid| paid.ended && paid.nullifier == *key);
        let taken = |of: &Digest| gone.contains(of) || came(of) && !held(of);
        let ended = |sent: &Sent| seen(&sent.key) || sent.spends.iter().any(taken);
        // By the ID too: one made anew of a note whose first payment ran out has that one's key.
        let listed = |of: &Sent| self.sent.iter().any(|sent| (sent.key, sent.id) == (of.key, of.id));
        let late = |sent: &&Sent| sent.at + SETTLED as u64 >= self.end.height;
        let news = kept.sent.iter().filter(late).filter(|sent| !listed(sent) && !ended(sent));
        let sent: Vec<_> = news.cloned().collect();
        // A payment made while this view was read may be in a block it has taken: called over and not mined, it would be
        // paid again.
        let at = |paid: &Paid| block(kept.sent.iter().find(|sent| paid.by(sent))?);
        let names = |paid: &Paid| (paid.nullifier, paid.id, paid.owner);
        let known = |paid: &Paid| self.paid.iter().any(|of| names(of) == names(paid));
        let paid = kept.paid.iter().filter(|paid| paid.mined.is_none() && !known(paid));
        // One whose coin this view saw go to another payment, or the store did.
        let over = |paid: &Paid| kept.sent.iter().any(|sent| sent.key == paid.nullifier && ended(sent));
        let paid = paid.map(|paid| {
            let mined = at(paid);
            Paid { mined, ended: mined.is_none() && (paid.ended || paid.open && over(paid)), ..paid.clone() }
        });
        let paid: Vec<Paid> = paid.collect();
        self.sent.extend(sent);
        self.paid.extend(paid);
    }

    /// The height from which `coin` is due to move (`Ledger::due`): its drawn height between the opening of the pool
    /// after its own and its own pool's sealing (`money::OPENINGS`), a `PERIOD` at least, or now once that is past; never while its pool
    /// is the newest. A note made in its pool after the next opened (a payment from the pool before keeps its notes
    /// there) is drawn over what is left before the sealing, so it moves while a payment can still spend it; with less
    /// than `LAST` left, in the `PERIOD` after, not close behind the payment that made it. The draw is the note's own,
    /// the same whenever it is asked for.
    pub(crate) fn due_at(&self, coin: &Owned) -> u64 {
        let Some(&(opens, sealed)) = money::OPENINGS.get(coin.pool as usize) else { return u64::MAX };
        let made_after = coin.height >= opens;
        let (from, span) = match sealed.checked_sub(coin.height) {
            // At least a `PERIOD`: an opening sealed at once, as in an emergency, would have every wallet move all its
            // notes in one block, which ties them together by their time.
            _ if !made_after => (opens, (sealed - opens).max(money::PERIOD)),
            Some(left) if left > LAST => (coin.height + 1, left - 1),
            _ => (sealed.max(coin.height + 1), money::PERIOD),
        };
        if from + span <= self.end.height {
            return self.end.height;
        }
        let lot = hash::hash(hash::Tag::Lot, &[&*self.viewer.nk, &coin.nullifier, &coin.pool.to_le_bytes()]);
        from + u64::from_le_bytes(*lot.first_chunk().unwrap_or(&[0; 8])) % span.max(1)
    }

    /// How many payments a private payment of `amount` to `pays` others makes room for. One in [`WIDE`] that a shape of
    /// 2 would do for goes in one of 4, the rest of it notes of value 0: the call of a private contract is of that shape,
    /// and is one of all of them. The draw is under `nk`, from the first note spent, so the fee a person is told is the
    /// one paid, and a payment made again has the shape it had. A wallet too short of coins for the larger fee makes no
    /// room.
    #[must_use]
    pub fn room(&self, pays: usize, amount: u64) -> usize {
        let wide = pays.max(2);
        let chosen = crate::choose(self.free(), wide, amount, 0, self.scale());
        let first = chosen.as_ref().and_then(|(coins, _)| coins.first());
        let lot = first.map(|(coin, _)| hash::hash(hash::Tag::Lot, &[&*self.viewer.nk, b"room", &coin.nullifier]));
        if lot.is_some_and(|lot| lot[0] % WIDE == 0) { wide } else { pays }
    }

    /// The notes a move may take: in any pool before the newest, however old (no pool closes, spec: "The pool
    /// schedule"), plain, spent by no transaction still waiting, and worth more than a move's fee: a
    /// note that cannot pay it, first among the due, stopped every move behind it.
    pub fn movable(&self) -> impl Iterator<Item = &Coin> {
        let (newest, pays) = (self.newest(), fee_at(1, 0, 0, self.scale()).unwrap_or(u64::MAX));
        // No move takes what a note holds beside its coins with it.
        let coins = move |note: &note::Note| note.lock.is_none() && note.value > pays && note.thing.amount == 0;
        let plain = move |coin: &Owned| coins(&coin.note) && self.unsent(&coin.nullifier);
        self.notes.iter().filter(move |(coin, _)| coin.pool < newest && plain(coin))
    }

    /// Whether `coin` is locked to this wallet under another's lock, as a swap pays: this wallet's with the
    /// secret, the payer's again from the lock's height, and no part of the balance until claimed.
    #[must_use]
    pub fn swapped(&self, coin: &Owned) -> bool {
        self.own(coin) && !self.viewer.spendable(&coin.note)
    }

    /// Whether `coin` was paid to this wallet: if not, another wallet saved it with this one as its backup.
    #[must_use]
    pub fn own(&self, coin: &Owned) -> bool {
        crate::sale::selling(coin) || self.viewer.addresses.iter().any(|(_, tag, _)| *tag == coin.owner)
    }

    /// Whether `coin` is change: an output of a payment this wallet sent, as its `rho` shows. A report
    /// leaves it out, since it would show the payer's own transaction.
    #[must_use]
    pub fn change(&self, coin: &Owned) -> bool {
        let most = tx::SHAPES[tx::SHAPES.len() - 1].1;
        self.paid.iter().any(|paid| (0..).take(most).any(|index| note::rho(&paid.nullifier, index) == coin.note.rho))
    }

    /// The wallet's mining rewards not yet in the tree, each with its value and the height it can be spent from.
    #[must_use]
    pub fn ripening(&self) -> Vec<(u64, u64)> {
        let each = self.maturing.iter().flat_map(|coinbase| {
            let found = self.viewer.scan(coinbase.rewards.iter().map(|reward| (0, &reward.output)));
            found.into_iter().map(|coin| (coin.note.value, coinbase::matures_at(coinbase.height)))
        });
        each.collect()
    }

    /// Whether no transaction still waiting spends the note or coin `mark` names.
    #[must_use]
    pub fn unsent(&self, mark: &Digest) -> bool {
        self.sent.iter().all(|sent| !sent.spends.contains(mark))
    }

    /// Whether `paid` can still be mined: until it is, or can be no longer, it counts as waiting.
    #[must_use]
    pub fn waits(&self, paid: &Paid) -> bool {
        paid.mined.is_none() && !paid.outdated(&self.paid) && self.sent.iter().any(|sent| paid.by(sent))
    }

    /// Whether the list cannot tell if `paid` was mined: kept with no ID, its note spent, and another payment made of
    /// that note too.
    #[must_use]
    pub fn unsure(&self, paid: &Paid) -> bool {
        let held = || self.notes.iter().any(|(coin, _)| coin.nullifier == paid.nullifier);
        paid.mined.is_none() && paid.outdated(&self.paid) && !held()
    }

    /// Whether a payment sent after the one of `key` spends something it spends, as a cancel does
    /// ([`Ledger::cancels`]): of the two the wallet sends only the later again, or it would race itself.
    #[must_use]
    pub fn cancelled(&self, key: &Digest) -> bool {
        let mut sent = self.sent.iter().skip_while(|sent| sent.key != *key);
        let Some(first) = sent.next() else { return false };
        sent.any(|later| later.spends.iter().any(|mark| first.spends.contains(mark)))
    }

    /// What cancels the payment of `key`: the largest of its own public coins, to go back to the wallet, and the
    /// fee. A payment in the open names no anchor, so no age ends it, and one that no block can take would hold its
    /// coins for good. Once one of them is spent it can never be mined, and the rest are free; letting them go by the
    /// clock could pay twice. `None` for one that ends by itself, was sent less than `AGAIN` blocks ago, or is being
    /// cancelled already.
    #[must_use]
    pub fn cancels(&self, key: &Digest) -> Option<(Public, u64)> {
        let old = |sent: &&Sent| sent.pool.is_none() && sent.at.saturating_add(AGAIN) <= self.end.height;
        let sent = self.sent.iter().find(|sent| sent.key == *key).filter(old)?;
        self.back(sent).filter(|_| !self.cancelled(key))
    }

    /// The largest of the wallet's own public coins that `sent` spends and the fee to pay it back, if it leaves what an
    /// output holds.
    fn back(&self, sent: &Sent) -> Option<(Public, u64)> {
        let own = self.public.iter().filter(|coin| sent.spends.contains(&coin.mark()));
        let coin = own.max_by_key(|coin| coin.value)?;
        let fee = fee_at(0, 0, tx::open_bytes(1, 1, 1, self.end.height), self.scale())?;
        (coin.value >= fee.checked_add(tx::LEAST)?).then(|| (coin.clone(), fee))
    }

    /// Whether the coin `mark` names, with what it carries, may go into another action: no transaction waiting spends
    /// it, or only one sent `AGAIN` blocks ago that no coin cancels, as where a site pays the fee: that one may never be
    /// mined, and would hold it for good. The other action spends the same coin, so only one of the two is ever mined.
    #[must_use]
    pub fn takes(&self, mark: &Digest) -> bool {
        let old = |sent: &Sent| sent.at.saturating_add(AGAIN) <= self.end.height;
        self.sent.iter().all(|sent| !sent.spends.contains(mark) || old(sent) && self.back(sent).is_none())
    }

    /// The transparent coins no payment sent and not yet mined spends: a second payment of one would never be mined.
    pub fn loose(&self) -> impl Iterator<Item = &Public> {
        self.public.iter().filter(|coin| self.unsent(&coin.mark()))
    }

    /// The notes a payment may spend: in a pool not sealed, and spent by no transaction still waiting. One in a
    /// sealed pool moves first ([`Ledger::due`]): until then it counts as not yet received.
    pub fn free(&self) -> impl Iterator<Item = &Coin> {
        let height = self.end.height;
        self.notes.iter().filter(move |(coin, _)| !money::sealed(coin.pool, height) && self.unsent(&coin.nullifier))
    }

    /// The notes that hold a token or an object, each with what it is in the note's amount, if the wallet knows.
    pub fn things(&self) -> impl Iterator<Item = (&Owned, Option<Asset>)> {
        let form = |thing: &note::Thing| match self.forms.iter().find(|form| form.id() == thing.asset)? {
            Asset::Token(token, _) => Some(Asset::Token(*token, thing.amount)),
            object @ Asset::Object { .. } => Some(object.clone()),
        };
        let holding = self.notes.iter().filter(|(coin, _)| coin.note.thing.amount > 0);
        holding.map(move |(coin, _)| (coin, form(&coin.note.thing)))
    }

    /// The view as bytes, for the wallet to keep. They hold its notes: [`store`] seals them.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        // Each part wiped, and the whole made at its size: a buffer that grows leaves its old copies.
        let trees: Vec<u8> = self.trees.iter().flat_map(Tree::encode).collect();
        let branches: Vec<u8> = self.branches.iter().flat_map(|branches| chunk(&branches.encode())).collect();
        let mut parts = vec![Zeroizing::new(chunk(&trees)), Zeroizing::new(chunk(&branches))];
        let mut put =
            |bytes: &[u8]| parts.push(Zeroizing::new([&(bytes.len() as u64).to_le_bytes()[..], bytes].concat()));
        put(&self.end.encode());
        let paid = self.paid.iter().flat_map(|paid| {
            let numbers = [paid.amount, paid.fee, paid.at, paid.mined.unwrap_or(u64::MAX)].map(u64::to_le_bytes);
            [&paid.nullifier[..], &paid.owner, numbers.as_flattened(), &paid.memo].concat()
        });
        put(&Zeroizing::new(paid.collect::<Vec<_>>()));
        put(&self.maturing.iter().flat_map(|coinbase| chunk(&coinbase.encode())).collect::<Vec<_>>());
        put(self.t_addrs.as_flattened());
        put(&kept(&self.public));
        // What is kept of the relays' blocks follows once they make them.
        let ran = self.ran.as_ref().map_or_default(|ran| [self.relays.votes.encode(), ran.encode()].concat());
        put(&[self.relays.encode(), ran].concat());
        put(self.bond_addrs.as_flattened());
        put(&kept(&self.signs));
        put(self.change_addrs.as_flattened());
        put(&self.given.to_le_bytes());
        let moves = self.moves.iter().flat_map(|m| {
            let numbers = [&m.index.to_le_bytes()[..], &m.address.to_le_bytes(), &m.value.to_le_bytes()];
            [&m.tx[..], &numbers.concat(), &m.height.to_le_bytes(), &[u8::from(m.spent)]].concat()
        });
        put(&moves.collect::<Vec<_>>());
        // 1 a shielding, 2 paid in the open, 6 that and ended.
        let kind = |paid: &Paid| u8::from(paid.public) | (u8::from(paid.open) << 1) | (u8::from(paid.ended) << 2);
        let kinds = self.paid.iter().map(kind).chain(deed::kept(&self.paid));
        put(&Zeroizing::new(kinds.collect::<Vec<_>>()));
        let received = self.received.iter().flat_map(|r| {
            let numbers = [r.position, r.height, r.value].map(u64::to_le_bytes);
            [numbers.as_flattened(), &[u8::from(r.mined)], &r.memo].concat()
        });
        put(&Zeroizing::new(received.collect::<Vec<_>>()));
        let ids: Vec<Sent> = self.paid.iter().enumerate().filter_map(|(at, paid)| Sent::named(at, paid)).collect();
        put(&self.sent.iter().chain(&ids).flat_map(Sent::encode).collect::<Vec<_>>());
        let busy = self.busy.iter().map(|held| u32::try_from(*held).unwrap_or(u32::MAX).to_le_bytes());
        put(busy.collect::<Vec<_>>().as_flattened());
        let item = |coin: &Public, asset: &Asset, offer: &str| {
            chunk(&[&kept(std::slice::from_ref(coin))[..], &asset.encode(), offer.as_bytes()].concat())
        };
        let offers = self.offers.iter().flat_map(|lot| item(&lot.coin, &lot.asset, &lot.text()));
        put(&self.items.iter().flat_map(|(coin, asset)| item(coin, asset, "")).chain(offers).collect::<Vec<_>>());
        put(&trade::kept(&self.locks));
        put(self.opened.as_flattened());
        put(&told::kept(&self.history));
        put(&ruled::encode(&self.contracts));
        put(&Zeroizing::new(self.backs.iter().flat_map(|coin| coin_bytes(coin).to_vec()).collect::<Vec<_>>()));
        parts.push(Zeroizing::new(((self.returns.len() * RETURN) as u64).to_le_bytes().to_vec()));
        for (entry, index, coin) in &self.returns {
            let (note, lock) = (&coin.note, note::lock_bytes(coin.note.lock.as_ref()));
            let opening =
                [&entry[..], &[*index], &coin.address.to_le_bytes(), &coin.owner, &coin.r[..], &coin.nullifier];
            let opening = Zeroizing::new(opening.concat());
            let value = note.value.to_le_bytes();
            parts.push(Zeroizing::new([&opening[..], &value, &note.rho, &note.memo, &lock].concat()));
        }
        parts.extend(self.notes.iter().map(coin_bytes));
        let mut b = Zeroizing::new(Vec::with_capacity(parts.iter().map(|part| part.len()).sum()));
        for part in &parts {
            b.extend_from_slice(part);
        }
        b
    }

    /// This view again, by its bytes: it holds notes, which are not copied otherwise. `sought` and `shown` stay here.
    #[must_use]
    pub fn copied(&self) -> Option<Ledger> {
        let copy = Ledger::decode(self.viewer.clone(), &self.encode())?;
        let forms = self.forms.clone();
        Some(Ledger { gone: self.gone.clone(), sites: Arc::clone(&self.sites), forms, ..copy })
    }

    /// `view`, the bytes of a view about to be saved over the store, with what `stored`, the store's bytes as they are
    /// now, lists as sent and it does not ([`Ledger::sent_since`]), less the payment `gone`, taken back. Programs that
    /// read one store at once each save the view they read: without this, one saved over a payment another sent, and
    /// the wallet paid from its notes a second time.
    #[must_use]
    pub fn merged(view: &[u8], stored: &[u8], gone: Option<&Sent>) -> Option<Zeroizing<Vec<u8>>> {
        let (mut view, stored) = (Self::read(view)?, Self::read(stored)?);
        view.sent_since(&stored);
        if let Some(gone) = gone {
            view.unsend(gone);
        }
        Some(view.encode())
    }

    /// Takes `gone`, which never left, out of what was sent and out of the list of payments.
    pub fn unsend(&mut self, gone: &Sent) {
        self.sent.retain(|sent| (sent.key, sent.id) != (gone.key, gone.id));
        self.paid.retain(|paid| !paid.by(gone));
    }

    /// Whether `stored`, the store's bytes as they are now, lists a payment that `view`'s bytes do not, sent within
    /// `SETTLED` blocks of its end, that spends something `sent` spends: another program paid from the same notes
    /// after this view was read, and only one of the two can be mined.
    #[must_use]
    pub fn spent_twice(view: &[u8], stored: &[u8], sent: &Sent) -> bool {
        let (Some(view), Some(stored)) = (Self::read(view), Self::read(stored)) else { return false };
        // By the ID too: two payments made at once of the same first note have one key.
        let same = |other: &Sent, sent: &Sent| (other.key, other.id) == (sent.key, sent.id);
        let listed = |other: &Sent| view.sent.iter().any(|sent| same(other, sent));
        let late = |other: &&Sent| other.at + SETTLED as u64 >= view.end.height;
        let others = stored.sent.iter().filter(|other| !same(other, sent) && !listed(other));
        others.filter(late).any(|other| other.spends.iter().any(|mark| sent.spends.contains(mark)))
    }

    /// What the view in `stored` lists as sent, by [`Sent::key`].
    #[must_use]
    pub fn sent_keys(stored: &[u8]) -> Option<Vec<Digest>> {
        Some(Self::read(stored)?.sent.iter().map(|sent| sent.key).collect())
    }

    /// The view [`Ledger::encode`] wrote, for the notes `viewer` finds, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(viewer: Viewer, b: &[u8]) -> Option<Ledger> {
        Some(Ledger { viewer, ..Self::read(b)? })
    }

    fn read(mut b: &[u8]) -> Option<Ledger> {
        let b = &mut b;
        let (trees, frame) = chunked(b)?.as_chunks::<{ tree::ENCODED }>();
        let trees: Vec<Tree> = trees.iter().map(Tree::decode).collect();
        let kept = &mut chunked(b)?;
        let branches = trees.iter().map(|tree| Branches::decode(chunked(kept)?, tree.size()));
        let branches = branches.collect::<Option<Vec<_>>>().filter(|_| kept.is_empty())?;
        let end = End::decode(chunked(b)?)?;
        let (paid, odd) = chunked(b)?.as_chunks::<PAID>();
        let paid = paid.iter().map(Paid::decode);
        let (mut paid, mut coinbases, mut maturing) = (paid.collect::<Option<Vec<_>>>()?, chunked(b)?, VecDeque::new());
        while !coinbases.is_empty() {
            maturing.push_back(Coinbase::decode(chunked(&mut coinbases)?)?);
        }
        let (t_addrs, part) = chunked(b)?.as_chunks::<{ keys::T_ADDR }>();
        let (t_addrs, public) = (t_addrs.to_vec(), coins_in(chunked(b)?)?);
        let registry = &mut chunked(b)?;
        let (mut relays, mut ran) = (Registry::decode(registry)?, None);
        if !registry.is_empty() {
            relays.bonds.steps(true);
            relays.votes = Votes::decode(registry)?;
            ran = Some(Ran::decode(registry).filter(|_| registry.is_empty())?);
        }
        let (bond_addrs, shred) = chunked(b)?.as_chunks::<{ keys::T_ADDR }>();
        let signs = coins_in(chunked(b)?)?;
        let (change_addrs, scrap) = chunked(b)?.as_chunks::<{ keys::T_ADDR }>();
        let given = u32::from_le_bytes(chunked(b)?.try_into().ok()?);
        let (moves, worn) = moves(chunked(b)?)?;
        let received = received(&mut paid, chunked(b)?, chunked(b)?)?;
        let (ids, sent): (Vec<_>, Vec<_>) =
            Sent::decode(chunked(b)?)?.into_iter().partition(|sent| sent.ends == Some(0));
        for id in ids {
            // Where an older program took a payment out of the list, the next is not given its ID.
            if let Some(paid) = paid.get_mut(id.pool? as usize).filter(|paid| Some(paid.at) == id.aged) {
                paid.id = Some(id.key);
            }
        }
        let (busy, bent) = chunked(b)?.as_chunks::<4>();
        if busy.len() > SEEN || !bent.is_empty() {
            return None;
        }
        let (items, offers) = items(chunked(b)?)?;
        let locks = trade::read(chunked(b)?)?;
        let (opened, cut) = chunked(b)?.as_chunks::<32>();
        if !cut.is_empty() {
            return None;
        }
        let history = told::read(chunked(b)?)?;
        let contracts = ruled::decode(chunked(b)?)?;
        let (backs, bitten) = chunked(b)?.as_chunks::<COIN>();
        let backs = backs.iter().map(|b| read_coin(&mut &b[..])).collect::<Option<Vec<_>>>()?;
        let (returns, frayed) = chunked(b)?.as_chunks::<RETURN>();
        let returns = returns.iter().map(|b| read_return(&mut &b[..])).collect::<Option<_>>()?;
        let (coins, left) = b.as_chunks::<COIN>();
        let notes = coins.iter().map(|b| read_coin(&mut &b[..])).collect::<Option<_>>()?;
        let whole = odd.is_empty() && part.is_empty() && left.is_empty();
        let none = Viewer {
            addresses: vec![],
            nk: Zeroizing::new([0; 64]),
            saving: Zeroizing::new([0; 64]),
            escrow: Zeroizing::new([0; 64]),
            sales: None,
            selling: [0; 64],
        };
        let whole = whole && frame.is_empty() && bitten.is_empty() && !trees.is_empty();
        (whole && shred.is_empty() && scrap.is_empty() && frayed.is_empty() && !worn).then_some(Ledger {
            viewer: none,
            trees,
            branches,
            maturing,
            end,
            ran,
            notes,
            sent,
            paid,
            t_addrs,
            change_addrs: change_addrs.to_vec(),
            given,
            sites: Sites::default(),
            public,
            sought: vec![],
            shown: vec![],
            relays,
            returns,
            bond_addrs: bond_addrs.to_vec(),
            signs,
            moves,
            gone: vec![],
            received,
            busy: busy.iter().map(|held| u32::from_le_bytes(*held) as usize).collect(),
            items,
            forms: vec![],
            offers,
            history,
            locks,
            opened: opened.to_vec(),
            contracts,
            backs,
        })
    }

    /// Takes the chain's next block, with `now` and `work` as for `forks::Forks::add`. Returns whether its header
    /// follows the chain with the work it claims, the block is the header's, and the tree is then the one the
    /// header names; if not, this is not the chain from its first block and the view is of no use: it may be
    /// half changed, and is dropped (`Node::follow` errs, and the ledger is read again from the first block).
    pub fn add(&mut self, block: Block, now: u64, work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32]) -> bool {
        // The header's cheap rules first, so a bad header costs no RandomX.
        let fits = self.end.clone().push(&block.header, now);
        fits && chain::worked(&block.header, &self.end.key(), &work) && self.trusted(block, now)
    }

    /// [`Ledger::add`] without the work: for a block the built-in checkpoint fixes.
    pub(crate) fn trusted(&mut self, block: Block, now: u64) -> bool {
        let (header, mut end) = (&block.header, self.end.clone());
        if !end.push(header, now) || !block.rooted() {
            return false; // and the view is as it was
        }
        let Some(came) = came(&block) else { return false };
        self.end = end;
        self.held(block.txs.len());
        // The returns the last block minted go in with this one, so they are read before it changes the registry.
        let returned = self.relays.returned.clone();
        let (height, id) = (header.height, header.id());
        if self.relays.next((height, &id), &block.txs, &block.reports, &block.wrongs).is_none() {
            return false;
        }
        let due = self.maturing.len() as u64 == money::MATURITY;
        let matured = self.maturing.pop_front_if(|_| due).into_iter().collect();
        if !self.comes((&block.txs, height), &came, matured, &returned) {
            return false;
        }
        self.maturing.push_back(block.coinbase);
        let whole = self.root() == block.header.tree;
        if money::relays_make(self.end.height) {
            self.switch(block.header.time);
        }
        whole
    }

    /// Notes that the last block, or the last step of time once relays make the blocks, held `txs` transactions.
    pub(crate) fn held(&mut self, txs: usize) {
        self.busy.push_back(txs);
        self.busy.drain(..self.busy.len().saturating_sub(SEEN));
    }

    /// The root a header's `tree` must be: over every pool's tree.
    pub(crate) fn root(&self) -> Digest {
        tree::over(&self.trees.iter().map(Tree::root).collect::<Vec<_>>())
    }

    /// Takes in what comes at `height`: the rewards that `matured`, the bonds `returned` by the height before, and
    /// `txs`, whose calls ended as `came` says. Says whether the trees took it.
    pub(crate) fn comes(
        &mut self,
        (txs, height): (&[Tx], u64),
        came: &Came,
        matured: Vec<Coinbase>,
        returned: &[Return],
    ) -> bool {
        let newest = money::pool_at(height);
        if self.trees.len() <= newest as usize {
            self.trees.resize_with(newest as usize + 1, Tree::default);
            self.branches.resize_with(newest as usize + 1, Branches::default);
        }
        let roots = if self.sent.is_empty() { vec![] } else { self.trees.iter().map(Tree::root).collect() };
        let mined: Vec<_> = matured.iter().flat_map(coinbase::public).collect();
        let rewards = |of: Coinbase| of.rewards.into_iter().map(move |reward| (of.height, reward.output));
        let matured: Vec<(u64, Output)> = matured.into_iter().flat_map(rewards).collect();
        // In a node's order (`state`): the rewards that mature and the bonds the last block returned to the newest
        // pool, then each transaction's notes to its pool and its moves to the newest.
        let made = txs.iter().flat_map(|tx| {
            let moved = tx.moves.iter().map(move |made| (newest, &made.output));
            tx.outputs.iter().map(|output| (tx.pool, output)).chain(moved)
        });
        // What is the wallet's by other means than its sealed text.
        let mut known = self.sold(txs);
        known.extend(self.contracted(txs));
        let made: Vec<(u32, &Output)> = made.collect();
        let outputs: Vec<&Output> =
            matured.iter().map(|(_, output)| output).chain(made.iter().map(|(_, output)| *output)).collect();
        let (mut pointed, mut found) = (None, self.viewer.each(&outputs).into_iter());
        let mut found = || found.next().unwrap_or_default();
        let whole = matured
            .iter()
            .all(|(mined_at, output)| self.taken((newest, *mined_at), output, found(), &mut pointed, &mut vec![]))
            && returned.iter().all(|ret| self.returned(ret, height))
            && made.iter().all(|(pool, output)| self.taken((*pool, height), output, found(), &mut pointed, &mut known));
        if !whole {
            return false;
        }
        self.posted(txs);
        let spent: HashSet<&Digest> = txs.iter().flat_map(|tx| &tx.nullifiers).collect();
        self.spent(&spent);
        let unspent = |(coin, _): &Coin| !spent.contains(&coin.nullifier);
        self.notes.retain(unspent);
        self.backs.retain(unspent);
        for known in &mut self.contracts {
            known.held.retain(|(_, coin)| unspent(coin));
            known.paid_in.retain(|nullifier| !spent.contains(nullifier));
        }
        let lost = self.waited(txs, height, &roots);
        self.mined((txs, height), &lost);
        let spent = self.spending(txs, height);
        self.told(txs, came, &spent, height);
        self.public.retain(|coin| !spent.contains(&(coin.tx, coin.index)));
        self.signs.retain(|coin| !spent.contains(&(coin.tx, coin.index)));
        let signs = transparent(&self.bond_addrs, txs, came).into_iter();
        self.signs.extend(signs.map(|coin| Public { address: BONDS.start + coin.address, ..coin }));
        let mut paid = transparent(&self.t_addrs, txs, came);
        let change = transparent(&self.change_addrs, txs, came).into_iter();
        paid.extend(change.map(|coin| Public { address: CHANGE + coin.address, ..coin }));
        let sites = self.sites.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let at_sites: Vec<TAddr> = sites.iter().map(|(_, address)| *address).collect();
        let at_sites = transparent(&at_sites, txs, came).into_iter();
        paid.extend(at_sites.map(|coin| Public { address: sites[coin.address as usize].0, ..coin }));
        self.moves.extend(paid.iter().map(|coin| {
            let (tx, index, address, value) = (coin.tx, coin.index, coin.address, coin.value);
            Move { tx, index, address, value, height, spent: false }
        }));
        self.public.extend(paid);
        self.traded(txs, came, &spent);
        let locked = txs.iter().flat_map(|tx| &tx.t_inputs).filter_map(|input| input.locked.as_ref());
        self.shown.extend(locked.filter_map(|locked| locked.secret.ok()));
        // And every shielded `reveal`: a swap's claim shows its secret there, among random bytes.
        self.shown.extend(txs.iter().filter(|tx| tx.shielded()).map(|tx| tx.reveal));
        // The treasury's coins that vest here, if this is the treasury's wallet.
        let given = || (0u32..).zip(&self.t_addrs).chain(sites.iter().map(|(index, address)| (*index, address)));
        let ours = |t_addr: &TAddr| given().find(|(_, own)| *own == t_addr).map(|(index, _)| index);
        let share = coinbase::vested(height).into_iter().filter_map(|((tx, index), coin)| {
            Some(Public { tx, index, address: ours(&coin.t_addr)?, value: coin.value })
        });
        self.public.extend(share);
        // A reward in the open that matures here, if this wallet mined it (`coinbase::public`).
        for ((tx, index), coin) in mined {
            let Some(address) = ours(&coin.t_addr) else { continue };
            self.public.push(Public { tx, index, address, value: coin.value });
        }
        true
    }

    /// Puts the note of `cm` and `cm2` in the tree of `pool`, and follows it there for what the wallet holds. Its place,
    /// or `None` if the tree takes no more.
    fn grown(&mut self, pool: u32, cm: &Digest, cm2: &Digest) -> Option<u64> {
        let (tree, leaf) = (self.trees.get_mut(pool as usize)?, tree::leaf(cm, cm2));
        let position = tree.append(leaf)?;
        self.branches.get_mut(pool as usize)?.append(leaf);
        self.sought.retain(|sought| *sought != (position, *cm));
        let contracts = self.contracts.iter_mut().flat_map(|known| known.held.iter_mut().map(|(_, coin)| coin));
        let coins = self.notes.iter_mut().chain(&mut self.backs).chain(contracts);
        let coins = coins.filter(|(coin, _)| coin.pool == pool);
        tree::follow(coins.map(|(coin, path)| (coin.position, path)), tree, &leaf);
        Some(position)
    }

    /// Takes `output`, made at `height`, into the tree of `pool` and what the wallet `found` in it into its notes.
    /// `pointed` is the saved note the output before pointed to, and `known` the notes the wallet knows by other means
    /// than their sealed text. Says whether the tree took it.
    pub(crate) fn taken(
        &mut self,
        (pool, height): (u32, u64),
        output: &Output,
        found: Vec<Owned>,
        pointed: &mut Option<Saved>,
        known: &mut Vec<(Whose, Owned)>,
    ) -> bool {
        let Some(position) = self.grown(pool, &output.cm, &output.cm2) else { return false };
        // A pointer counts if the chain holds what it opens, which a saving puts next to it. A note the wallet saved
        // with itself as the backup is found as its own.
        let backed = pointed.take().filter(|saved| saved.cm == output.cm && found.is_empty());
        let backed = backed.and_then(|Saved { note, owner, r, nullifier, .. }| {
            let refund = note.swap().map(|lock| lock.refund);
            let address = self.viewer.addresses.iter().position(|(_, tag, _)| Some(*tag) == refund);
            let (address, cm2, returned) = (address?.try_into().ok()?, output.cm2, false);
            Some(Owned { pool, position, height, address, owner, note, r, cm2, nullifier, returned })
        });
        *pointed = self.viewer.saved(&found).pop();
        let found =
            found.into_iter().filter(|coin| !coin.note.empty()).map(|coin| Owned { pool, position, height, ..coin });
        let path = self.trees[pool as usize].path();
        self.notes.extend(found.chain(backed).map(|coin| (coin, path)));
        let is = |(_, coin): &mut (Whose, Owned)| {
            coin.cm2 == output.cm2 && note::commit(&coin.note, &coin.owner, &coin.r) == output.cm
        };
        for (whose, coin) in known.extract_if(.., is) {
            let coin = (Owned { pool, position, height, ..coin }, path);
            match whose {
                Whose::Own => self.notes.push(coin),
                Whose::Contract(at, state, paid_in) => {
                    let known = &mut self.contracts[at];
                    known.paid_in.extend(paid_in.then_some(coin.0.nullifier));
                    known.held.push((state, coin));
                }
                Whose::Back => self.backs.push(coin),
            }
        }
        true
    }

    /// Takes a bond's return the block before minted, as the block at `height` puts it in its pool: the wallet's is a
    /// note like any other from here, at the value the chain gave it. Says whether the tree took it.
    fn returned(&mut self, ret: &Return, height: u64) -> bool {
        let Some(position) = self.grown(ret.pool, &ret.cm, &ret.cm2) else { return false };
        if let Some(i) = self.returns.iter().position(|(entry, index, _)| (entry, *index) == (&ret.entry, ret.index)) {
            let (.., mut coin) = self.returns.swap_remove(i);
            (coin.pool, coin.position, coin.height, coin.note.value) = (ret.pool, position, height, ret.value);
            (coin.cm2, coin.returned) = (ret.cm2, true);
            let path = self.trees[ret.pool as usize].path();
            self.notes.push((coin, path));
        }
        true
    }

    /// Finds the returns to this wallet among the bonds `txs` post, and forgets those of entries now gone.
    fn posted(&mut self, txs: &[Tx]) {
        for tx in txs {
            let Some(tx::Bond::Post { returns, .. }) = &tx.bond else { continue };
            let sealed = (0u8..).zip(returns.iter());
            let found = sealed.flat_map(|(index, ret)| {
                self.viewer.scan([(0, &ret.output)]).into_iter().map(move |coin| (tx.id(), index, coin))
            });
            let found: Vec<_> = found.collect();
            self.returns.extend(found);
        }
        let (bonds, minted) = (&self.relays.bonds, &self.relays.returned);
        self.returns.retain(|(at, ..)| bonds.get(at).is_some() || minted.iter().any(|ret| ret.entry == *at));
    }
}

impl Ledger {
    /// Follows what was sent through `txs` at `height`, before which the pools' roots were `roots`: a transaction waits
    /// no more once it, or another that spends something of it, is mined, or once its anchor or its pool is too old, or
    /// its call's last block past. A node takes an anchor for `state::ANCHORS` blocks after the pool's root is another;
    /// `SETTLED` more stand for a chain that goes back a little. Once relays make the blocks that age is judged at
    /// theirs (`Ledger::aged`). Returns the keys of those whose first note another transaction spent: they are not
    /// mined, and can be no longer.
    fn waited(&mut self, txs: &[Tx], height: u64, roots: &[Digest]) -> Vec<Digest> {
        if self.sent.is_empty() {
            return vec![];
        }
        let by: HashMap<&Digest, &Tx> =
            txs.iter().flat_map(|tx| tx.nullifiers.iter().map(move |nf| (nf, tx))).collect();
        let other = |sent: &Sent| sent.id.zip(by.get(&sent.key)).is_some_and(|(id, tx)| tx.id() != id);
        let lost = self.sent.iter().filter(|sent| other(sent)).map(|sent| sent.key).collect();
        let coins = txs.iter().flat_map(|tx| &tx.t_inputs).map(|input| mark(input.tx, input.index));
        let spent: HashSet<Digest> = txs.iter().flat_map(|tx| &tx.nullifiers).copied().chain(coins).collect();
        let now: Vec<Digest> = self.trees.iter().map(Tree::root).collect();
        let other = |pool: u32| now.get(pool as usize) != roots.get(pool as usize);
        for sent in self.sent.iter_mut().filter(|sent| sent.ends.is_none() && sent.at <= height) {
            let ends = height.saturating_add((state::ANCHORS + SETTLED) as u64);
            sent.ends = sent.pool.filter(|pool| other(*pool)).map(|_| ends);
        }
        let taken = |sent: &Sent| sent.spends.iter().any(|mark| spent.contains(mark));
        let ended: HashSet<Digest> = self.sent.iter().filter(|sent| taken(sent)).map(|sent| sent.key).collect();
        // By another transaction, or by itself: then `mined` says so.
        for paid in self.paid.iter_mut().filter(|paid| paid.open && ended.contains(&paid.nullifier)) {
            paid.ended = true;
        }
        self.sent.retain(|sent| !taken(sent));
        if self.ran.is_none() {
            self.aged(height);
        }
        lost
    }

    /// Lets go of what was sent and at `height` is too old for a block. After a mined block, once relays make them, one
    /// may still come that takes it, for the roots of before are good until the relays are back (`state::State`): so
    /// then only at a relay's block, or what is paid again could be paid twice.
    pub(crate) fn aged(&mut self, height: u64) {
        let over = |sent: &Sent| {
            let aged = sent.aged.map(|aged| aged.saturating_add(SETTLED as u64));
            [sent.ends, aged].into_iter().flatten().any(|end| end <= height)
        };
        self.sent.retain(|sent| !over(sent));
    }

    /// Marks mined the payments that `txs` at `height` hold, by their transaction's ID, hashed only where it may be one
    /// of theirs. One kept with no ID goes by its first nullifier, unless another transaction spent it (`lost`) or a
    /// later payment was made of the same note.
    fn mined(&mut self, (txs, height): (&[Tx], u64), lost: &[Digest]) {
        let unmined = || self.paid.iter().filter(|paid| paid.mined.is_none());
        let open = unmined().any(|paid| paid.open);
        let keys: HashSet<&Digest> = unmined().map(|paid| &paid.nullifier).collect();
        let firsts: HashSet<&Digest> = txs.iter().filter_map(|tx| tx.nullifiers.first()).collect();
        let ours = |tx: &&Tx| open || tx.nullifiers.first().is_some_and(|first| keys.contains(first));
        let ids: HashSet<Digest> = txs.iter().filter(ours).map(Tx::id).collect();
        let found = |paid: &Paid| match paid.id {
            Some(id) => ids.contains(&id),
            None if paid.open => ids.contains(&paid.nullifier),
            None => {
                let first = firsts.contains(&paid.nullifier) && !lost.contains(&paid.nullifier);
                first && !paid.outdated(&self.paid)
            }
        };
        let held: Vec<bool> = self.paid.iter().map(|paid| paid.mined.is_none() && found(paid)).collect();
        for (paid, _) in self.paid.iter_mut().zip(held).filter(|(_, held)| *held) {
            (paid.mined, paid.ended) = (Some(height), false);
        }
    }

    /// Keeps in `received` what was paid to the wallet of the notes `spent` takes: its history once they are gone.
    fn spent(&mut self, spent: &HashSet<&Digest>) {
        let gone = self.notes.iter().filter(|(coin, _)| spent.contains(&coin.nullifier));
        let gone: Vec<Received> = gone
            .filter(|(coin, _)| self.own(coin) && !self.change(coin))
            .map(|(coin, _)| Received {
                position: coin.position,
                height: coin.height,
                value: coin.note.value,
                mined: mined(coin),
                memo: coin.note.memo,
            })
            .collect();
        self.received.extend(gone);
    }

    /// The transparent coins `txs` spend at `height`, each kept as gone and the wallet's among them as a move.
    pub(crate) fn spending(&mut self, txs: &[Tx], height: u64) -> HashSet<(Digest, u32)> {
        let by: HashMap<(Digest, u32), Digest> = (txs.iter())
            .flat_map(|tx| {
                let id = tx.id();
                tx.t_inputs.iter().map(move |input| ((input.tx, input.index), id))
            })
            .collect();
        for coin in &self.public {
            let Some(tx) = by.get(&(coin.tx, coin.index)) else { continue };
            let (index, address, value) = (coin.index, coin.address, coin.value);
            self.moves.push(Move { tx: *tx, index, address, value, height, spent: true });
        }
        self.gone.retain(|(at, _)| at + peer::ENDS > height);
        self.gone.extend(by.keys().map(|coin| (height, *coin)));
        by.into_keys().collect()
    }
}

/// Transparent coins as a saved view lists them.
pub(crate) fn kept(coins: &[Public]) -> Vec<u8> {
    let each = coins.iter().flat_map(|coin| {
        [&coin.tx[..], &coin.index.to_le_bytes(), &coin.address.to_le_bytes(), &coin.value.to_le_bytes()].concat()
    });
    each.collect()
}

/// The transparent coins [`kept`] wrote.
pub(crate) fn coins_in(b: &[u8]) -> Option<Vec<Public>> {
    let (coins, torn) = b.as_chunks::<PUBLIC>();
    let coins = coins.iter().map(|b| {
        let b = &mut &b[..];
        let (tx, index, address) = (*take(b)?, u32::from_le_bytes(*take(b)?), u32::from_le_bytes(*take(b)?));
        Some(Public { tx, index, address, value: u64::from_le_bytes(*take(b)?) })
    });
    coins.collect::<Option<_>>().filter(|_| torn.is_empty())
}

/// Tokens and objects from their bytes ([`Asset::encode`]), one after another.
#[must_use]
pub fn forms(mut b: &[u8]) -> Option<Vec<Asset>> {
    let mut forms = vec![];
    while !b.is_empty() {
        forms.push(Asset::decode(&mut b)?);
    }
    Some(forms)
}

/// A coin and what it carries.
type Carrying = (Public, Asset);

/// The tokens and objects [`Ledger::encode`] wrote, each with its coin, and those of them that are offered, after which
/// the offer's text stands.
fn items(mut b: &[u8]) -> Option<(Vec<Carrying>, Vec<Lot>)> {
    let (mut items, mut offers) = (vec![], vec![]);
    while !b.is_empty() {
        let (coin, mut rest) = chunked(&mut b)?.split_at_checked(crate::PUBLIC)?;
        let asset = Asset::decode(&mut rest)?;
        if rest.is_empty() {
            items.push((coins_in(coin)?.pop()?, asset));
        } else {
            offers.push(Lot::parse(std::str::from_utf8(rest).ok()?)?);
        }
    }
    Some((items, offers))
}

/// A bond's return as [`Ledger::encode`] wrote it.
fn read_return(b: &mut &[u8]) -> Option<(Entry, u8, Owned)> {
    let (entry, [index], address) = (*take(b)?, *take::<1>(b)?, u32::from_le_bytes(*take(b)?));
    let (owner, r, nullifier) = (*take(b)?, Zeroizing::new(*take(b)?), *take(b)?);
    let (value, rho, memo) = (u64::from_le_bytes(*take(b)?), *take(b)?, *take(b)?);
    let lock = if b.iter().all(|byte| *byte == 0) { None } else { Some(note::lock_from(b)?) };
    let note = Note { value, thing: note::Thing::NONE, rho, memo, lock };
    // Its place and its second commitment come with the block that mints it.
    let (pool, position, height, cm2, returned) = (0, 0, 0, [0; 64], true);
    Some((entry, index, Owned { pool, position, height, address, owner, note, r, cm2, nullifier, returned }))
}

/// A note of the wallet's as [`Ledger::encode`] wrote it, with its path.
pub(crate) fn read_coin(b: &mut &[u8]) -> Option<Coin> {
    let pool = u32::from_le_bytes(*take(b)?);
    let (position, height) = (u64::from_le_bytes(*take(b)?), u64::from_le_bytes(*take(b)?));
    let address = u32::from_le_bytes(*take(b)?);
    let (owner, r, cm2, nullifier) = (*take(b)?, Zeroizing::new(*take(b)?), *take(b)?, *take(b)?);
    let returned = take::<1>(b)?[0] == 1;
    let path = *take::<{ DEPTH * 64 }>(b)?.as_chunks().0.first_chunk()?;
    let (value, amount) = (u64::from_le_bytes(*take(b)?), u64::from_le_bytes(*take(b)?));
    let (thing, rho, memo) = (note::Thing { amount, asset: *take(b)? }, *take(b)?, *take(b)?);
    let lock = take::<{ note::LOCK }>(b)?;
    let lock = if lock.iter().all(|byte| *byte == 0) { None } else { Some(note::lock_from(lock)?) };
    let note = Note { value, thing, rho, memo, lock };
    Some((Owned { pool, position, height, address, owner, note, r, cm2, nullifier, returned }, path))
}

/// A note with its path as a saved view keeps it, which [`read_coin`] reads.
pub(crate) fn coin_bytes((coin, path): &Coin) -> Zeroizing<Vec<u8>> {
    let (note, lock) = (&coin.note, note::lock_bytes(coin.note.lock.as_ref()));
    let place = coin.position.to_le_bytes();
    let (value, amount) = (note.value.to_le_bytes(), note.thing.amount.to_le_bytes());
    let (pool, height, address) = (coin.pool.to_le_bytes(), coin.height.to_le_bytes(), coin.address.to_le_bytes());
    let returned = [u8::from(coin.returned)];
    let opening =
        [&pool[..], &place, &height, &address, &coin.owner, &coin.r[..], &coin.cm2, &coin.nullifier, &returned];
    let opening = Zeroizing::new(opening.concat());
    let held = [&value[..], &amount, &note.thing.asset, &note.rho, &note.memo, &lock];
    let held = Zeroizing::new(held.concat());
    Zeroizing::new([&opening[..], path.as_flattened(), &held].concat())
}

/// `bytes` as a list item: after their length.
pub(crate) fn chunk(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u64).to_le_bytes()[..], bytes].concat()
}

/// Takes the next list item from the front of `b`.
pub(crate) fn chunked<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(u64::from_le_bytes(*take(b)?)).ok()?;
    let (item, rest) = b.split_at_checked(len)?;
    *b = rest;
    Some(item)
}

/// The cipher for what the wallet keeps on its own disk: AES-256-GCM under a key from the seed.
pub(crate) fn cipher(key: &Digest) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(&key[..32]).expect("32 bytes is an AES-256 key")
}

/// The key the wallet's own files are sealed under ([`store`]): what reading them takes in place of the seed, so a
/// wallet that only reads (`wallet serve` between payments) holds no key that spends.
#[must_use]
pub fn store_key(seed: &Seed) -> Zeroizing<Digest> {
    Zeroizing::new(hash(Tag::Key, &[b"store", seed]))
}

/// What a file sealed under the store's key holds: sealed with it, so one file cannot be read as another. Its place
/// in this list is what the seal binds, so a new kind goes last and none moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// The view, the store itself.
    View,
    /// The view shown at the next unlock until the chain is read (`.last`).
    Shown,
    /// The payments sent (`.sent`).
    Sent,
    /// The relays' notices the last run fetched (`.relays`).
    Relays,
    /// The first relays the wallet keeps (`.firsts`).
    Firsts,
    /// An exchange's withdrawals (`.withdrawals`).
    Withdrawals,
    /// The sites signed in to (`.logins`).
    Logins,
    /// Each site's words for the kinds of thing it asks about (`.kinds`).
    Kinds,
    /// What the tokens and objects in the wallet's notes are (`.forms`).
    Forms,
    /// The private contracts the wallet follows (`.contracts`).
    Contracts,
    /// The relays the wallet knows, and the time of each one's latest notice ([`known`](crate::known), `.known`).
    Known,
}

/// The version of the store's files: a file of another version is not read, and the chain is read again.
const STORED: u8 = 2;

impl Kept {
    /// What its seal binds besides the bytes: the version, the kind, the network and its first block.
    fn bound(self) -> Vec<u8> {
        [&[STORED, self as u8][..], tx::NETWORK, &chain::GENESIS_ID].concat()
    }
}

/// `bytes` sealed for the wallet's own disk as `kind`, so that a file found there shows nothing without the 24 words.
/// `randomness` must be fresh each time: it is the nonce, and goes first.
///
/// # Panics
/// Never: AES-GCM refuses only plaintexts over 64 GB.
#[must_use]
pub fn store(key: &Digest, kind: Kept, bytes: &[u8], randomness: [u8; 12]) -> Vec<u8> {
    let sealed = cipher(key).encrypt(&Nonce::<Aes256Gcm>::from(randomness), Payload { msg: bytes, aad: &kind.bound() });
    [&randomness[..], &sealed.expect("a wallet's view is far below the GCM limit")].concat()
}

/// What [`store`] sealed as `kind`, or `None` if the bytes are not this wallet's, not of this kind, version and
/// network, or were changed.
#[must_use]
pub fn stored(key: &Digest, kind: Kept, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (nonce, sealed) = sealed.split_first_chunk::<12>()?;
    let payload = Payload { msg: sealed, aad: &kind.bound() };
    cipher(key).decrypt(&Nonce::<Aes256Gcm>::from(*nonce), payload).ok().map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_sealed_for_its_kind_its_network_and_its_first_block() {
        let (key, nonce, kept) = ([9; 64], [3; 12], b"kept");
        // The seal by hand, bound to the version, the kind, the network's name and a first block.
        let by_hand = |first: &Digest| {
            let bound = [&[STORED, Kept::Sent as u8][..], tx::NETWORK, first].concat();
            let payload = Payload { msg: &kept[..], aad: &bound };
            let sealed = cipher(&key).encrypt(&Nonce::<Aes256Gcm>::from(nonce), payload).unwrap();
            [&nonce[..], &sealed].concat()
        };
        let ours = by_hand(&chain::GENESIS_ID);
        assert_eq!(store(&key, Kept::Sent, kept, nonce), ours);
        assert!(stored(&key, Kept::Sent, &ours).is_some() && stored(&key, Kept::View, &ours).is_none());
        assert!(stored(&key, Kept::Sent, &by_hand(&[0; 64])).is_none(), "a chain with another first block");
    }
}
