//! A state and an undo as bytes, for a node to save and read back (spec: "Blocks").
//!
//! The bytes are the node's own, not a peer's: decoding checks that they parse and that none are left over, not
//! that the state is one a chain could reach. Every list is its length as a `u64`, then its items. The relays' registry
//! comes last, then the wrongs proved, then what only some states have, each part after all those before it, so that a
//! state without one is the bytes it was before there were any.

use super::anchors::Anchors;
use super::full::{Back, Fulls};
use super::relayed::{Relayed, Turned};
use super::{ENTRIES, Inside, Maturing, Passed, Place, State, Undo, Window};
use calls::wire::Wire;
use coinbase::bonds::{Held, Return, read, written};
use coinbase::registry::{Votes, Words};
use coinbase::{Checks, Registry};
use hash::{Digest, Tag};
use keys::TAddr;
use std::collections::HashMap;
use tree::{Set, Tree};
use turns::{Before, Course};
use tx::{Asset, Entry, Token, take};

/// A transparent output and the value and `t_addr` it holds.
type Coin = ((Digest, u32), (u64, TAddr));

impl State {
    /// The state as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = [&self.height.to_le_bytes()[..], &self.tip].concat();
        list(&mut b, self.pools.iter().copied(), number_put);
        window(&mut b, self.window);
        list(&mut b, &self.trees, tree);
        tree(&mut b, &self.blocks);
        b.extend(self.genesis.to_le_bytes());
        b.extend([self.anchor.0.to_le_bytes(), self.anchor.1.to_le_bytes()].concat());
        list(&mut b, &self.anchors.list, roots);
        list(&mut b, self.spent.places(), digest);
        list(&mut b, &self.maturing, matured);
        list(&mut b, &self.history, pair);
        list(&mut b, &self.unspent, coin);
        b.extend(self.relays.encode());
        list(&mut b, &self.wronged, wronged);
        // A state that carries nothing is the bytes it was before outputs carried anything.
        let none = self.carried.is_empty() && self.supply.is_empty() && self.seen.is_empty() && self.inside.is_empty();
        // What a header's `last` named stands after both parts before it, so a state that names none is the bytes it
        // was. So do the relays' last words after that.
        let words = self.relayed.is_some() || !self.relays.words.is_empty();
        let full = !self.full.is_empty() || self.last.is_some() || words;
        if !none || full {
            list(&mut b, &self.carried, asset);
            list(&mut b, &self.supply, supply);
            list(&mut b, &self.seen, digest);
            list(&mut b, &self.inside, inside);
        }
        if full {
            self.full.put(&mut b);
        }
        last(&mut b, self.last, words);
        if words {
            b.extend(self.relays.words.encode());
        }
        if let Some(relayed) = &self.relayed {
            b.extend([relayed.course.encode(), self.relays.votes.encode()].concat());
            b.extend(relayed.told.to_le_bytes());
        }
        b
    }

    /// The state [`State::encode`] wrote, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<State> {
        let b = &mut b;
        let mut state = State {
            height: number(b)?,
            tip: *take(b)?,
            pools: listed(b, number)?,
            window: read_window(b)?,
            trees: listed(b, read_tree)?,
            blocks: read_tree(b)?,
            genesis: number(b)?,
            anchor: (number(b)?, number(b)?),
            anchors: Some(Anchors::of(within(b, ENTRIES, read_roots)?)).filter(|roots| roots.fits(ENTRIES))?,
            spent: Set::of(Tag::SetSpent, listed::<_, Vec<_>>(b, read_digest)?.into_iter().map(|nf| (nf, []))),
            maturing: listed(b, read_matured)?,
            history: listed(b, read_pair)?,
            seen: Vec::new(),
            last: None,
            unspent: listed(b, read_coin)?,
            carried: HashMap::new(),
            supply: HashMap::new(),
            inside: HashMap::new(),
            full: Fulls::default(),
            relays: Registry::decode(b)?,
            wronged: listed(b, read_wronged)?,
            entries: Set::of(Tag::SetEntries, []),
            bonds: Set::of(Tag::SetBonds, []),
            relayed: None,
            half: false,
        };
        if !b.is_empty() {
            (state.carried, state.supply) = (listed(b, read_asset)?, listed(b, read_supply)?);
            (state.seen, state.inside) = (listed(b, read_digest)?, listed(b, read_inside)?);
        }
        if !b.is_empty() {
            state.full = Fulls::get(b)?;
        }
        state.last = read_last(b)?.pop();
        if !b.is_empty() {
            state.relays.words = Words::decode(b)?;
        }
        if !b.is_empty() {
            let course = Course::decode(b)?;
            state.relays.votes = Votes::decode(b)?;
            state.relayed = Some(Relayed { course, told: number(b)? });
            state.relays.bonds.steps(true);
        }
        state.gather();
        b.is_empty().then_some(state)
    }
}

impl Undo {
    /// The undo as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.tip.to_vec();
        list(&mut b, self.pools.iter().copied(), number_put);
        window(&mut b, self.window);
        list(&mut b, &self.trees, changed);
        tree(&mut b, &self.blocks);
        list(&mut b, &self.anchor, roots);
        list(&mut b, &self.past, pair);
        list(&mut b, &self.matured, matured);
        list(&mut b, &self.spent, digest);
        list(&mut b, self.t_spent.iter().map(|(at, holds)| (at, holds)), coin);
        list(&mut b, &self.t_made, point);
        list(&mut b, &self.bonds, bond);
        list(&mut b, &self.returned, |b, ret| b.extend(ret.encode()));
        b.extend(self.relay_pool.to_le_bytes());
        b.extend(self.bond.to_le_bytes());
        b.extend(self.checks.encode());
        list(&mut b, &self.wronged, wronged);
        let words = self.turned.is_some() || !self.words.is_empty();
        let calls = !(self.full.0.is_empty() && self.full.1.is_empty()) || self.last.is_some() || words;
        if calls || !(self.carried.is_empty() && self.supply.is_empty() && self.inside.is_empty()) {
            list(&mut b, self.carried.iter().map(|(at, asset)| (at, asset)), asset);
            list(&mut b, self.supply.iter().map(|(token, amount)| (token, amount)), supply);
            list(&mut b, self.inside.iter().map(|(at, held)| (at, held)), inside);
        }
        if calls {
            self.full.put(&mut b);
        }
        last(&mut b, self.last, words);
        if words {
            b.extend(self.words.encode());
        }
        self.turned.iter().for_each(|turned| turned.put(&mut b));
        b
    }

    /// The undo [`Undo::encode`] wrote, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Undo> {
        let b = &mut b;
        let mut undo = Undo {
            tip: *take(b)?,
            pools: listed(b, number)?,
            window: read_window(b)?,
            trees: listed(b, read_changed)?,
            blocks: read_tree(b)?,
            anchor: maybe(b, read_roots)?.pop(),
            past: maybe(b, read_pair)?.pop(),
            matured: listed(b, read_matured)?,
            spent: listed(b, read_digest)?,
            t_spent: listed(b, read_coin)?,
            t_made: listed(b, read_point)?,
            carried: Vec::new(),
            supply: Vec::new(),
            inside: Vec::new(),
            full: Back::default(),
            bonds: listed(b, read_bond)?,
            returned: listed(b, Return::decode)?,
            relay_pool: number(b)?,
            bond: number(b)?,
            checks: Checks::decode(b)?,
            words: Words::default(),
            wronged: listed(b, read_wronged)?,
            last: None,
            turned: None,
        };
        if !b.is_empty() {
            (undo.carried, undo.supply) = (listed(b, read_asset)?, listed(b, read_supply)?);
            undo.inside = listed(b, read_inside)?;
        }
        if !b.is_empty() {
            undo.full = Back::get(b)?;
        }
        undo.last = read_last(b)?.pop();
        if !b.is_empty() {
            undo.words = Words::decode(b)?;
        }
        if !b.is_empty() {
            undo.turned = Some(Turned::get(b)?);
        }
        b.is_empty().then_some(undo)
    }
}

impl Turned {
    fn put(&self, b: &mut Vec<u8>) {
        list(b, &self.passed, |b, passed| passed.put(b));
        b.extend(self.course.encode());
        b.extend([self.told, self.taken as u64, self.read as u64, self.pot].map(u64::to_le_bytes).as_flattened());
        list(b, &self.place, |b, (name, had)| {
            b.extend(name);
            list(b, had, pair);
        });
        list(b, &self.gone, roots);
    }

    fn get(b: &mut &[u8]) -> Option<Turned> {
        let (passed, course) = (listed(b, Passed::get)?, Before::decode(b)?);
        let (told, taken, read, pot) = (number(b)?, number(b)?, number(b)?, number(b)?);
        let (taken, read) = (usize::try_from(taken).ok()?, usize::try_from(read).ok()?);
        let place = maybe(b, |b| Some((*take(b)?, maybe(b, read_pair)?.pop())))?.pop();
        Some(Turned { passed, course, told, taken, read, pot, place, gone: listed(b, read_roots)? })
    }
}

impl Passed {
    fn put(&self, b: &mut Vec<u8>) {
        list(b, &self.trees, changed);
        list(b, self.pools.iter().copied(), number_put);
        window(b, self.window);
        b.extend([self.relay_pool, self.bond].map(u64::to_le_bytes).as_flattened());
        b.extend(self.checks.encode());
        list(b, &self.returned, |b, ret| b.extend(ret.encode()));
        list(b, &self.votes, |b, votes| b.extend(votes.encode()));
        list(b, &self.bonds, bond);
        list(b, &self.matured, matured);
        list(b, &self.made, point);
    }

    fn get(b: &mut &[u8]) -> Option<Passed> {
        Some(Passed {
            trees: listed(b, read_changed)?,
            pools: listed(b, number)?,
            window: read_window(b)?,
            relay_pool: number(b)?,
            bond: number(b)?,
            checks: Checks::decode(b)?,
            returned: listed(b, Return::decode)?,
            votes: maybe(b, Votes::decode)?.pop(),
            bonds: listed(b, read_bond)?,
            matured: listed(b, read_matured)?,
            made: listed(b, read_point)?,
        })
    }
}

/// The height a `last` named, if one did: the last part of all, or `u64::MAX` for none where there are `more`.
fn last(b: &mut Vec<u8>, last: Option<u64>, more: bool) {
    b.extend(last.or(more.then_some(u64::MAX)).into_iter().flat_map(u64::to_le_bytes));
}

fn read_last(b: &mut &[u8]) -> Option<Vec<u64>> {
    let last = if b.is_empty() { u64::MAX } else { number(b)? };
    Some(vec![last].into_iter().filter(|last| *last != u64::MAX).collect())
}

pub(super) fn list<T>(
    b: &mut Vec<u8>,
    items: impl IntoIterator<Item = T, IntoIter: ExactSizeIterator>,
    put: fn(&mut Vec<u8>, T),
) {
    let items = items.into_iter();
    b.extend((items.len() as u64).to_le_bytes());
    items.for_each(|item| put(b, item));
}

fn listed<T, All: FromIterator<T>>(b: &mut &[u8], read: fn(&mut &[u8]) -> Option<T>) -> Option<All> {
    (0..number(b)?).map(|_| read(b)).collect()
}

/// A list of `most` at most: one that says it is longer is refused before any of it is read.
fn within<T, All: FromIterator<T>>(b: &mut &[u8], most: usize, read: fn(&mut &[u8]) -> Option<T>) -> Option<All> {
    let long = u64::from_le_bytes(*b.first_chunk()?) > most as u64;
    if long { None } else { listed(b, read) }
}

/// An `Option` is a list of none or one.
fn maybe<T>(b: &mut &[u8], read: fn(&mut &[u8]) -> Option<T>) -> Option<Vec<T>> {
    listed(b, read).filter(|all: &Vec<T>| all.len() <= 1)
}

pub(super) fn digest(b: &mut Vec<u8>, d: &Digest) {
    b.extend(d);
}

pub(super) fn number_put(b: &mut Vec<u8>, n: u64) {
    b.extend(n.to_le_bytes());
}

pub(super) fn window(b: &mut Vec<u8>, window: Window) {
    b.extend([window.start, window.minted, window.left].map(u64::to_le_bytes).as_flattened());
}

fn read_window(b: &mut &[u8]) -> Option<Window> {
    Some(Window { start: number(b)?, minted: number(b)?, left: number(b)? })
}

pub(super) fn tree(b: &mut Vec<u8>, tree: &Tree) {
    b.extend(tree.encode());
}

fn read_tree(b: &mut &[u8]) -> Option<Tree> {
    Some(Tree::decode(take(b)?))
}

/// A pool and its root.
pub(super) fn roots(b: &mut Vec<u8>, roots: &Vec<(u32, Digest)>) {
    list(b, roots, |b, (pool, root)| b.extend([&pool.to_le_bytes()[..], root].concat()));
}

fn read_roots(b: &mut &[u8]) -> Option<Vec<(u32, Digest)>> {
    listed(b, |b| Some((u32::from_le_bytes(*take(b)?), *take(b)?)))
}

/// A pool and its tree before a block, or none for a pool the block began.
fn changed(b: &mut Vec<u8>, (pool, tree): &(u32, Option<Tree>)) {
    b.extend(pool.to_le_bytes());
    list(b, tree, self::tree);
}

fn read_changed(b: &mut &[u8]) -> Option<(u32, Option<Tree>)> {
    Some((u32::from_le_bytes(*take(b)?), maybe(b, read_tree)?.pop()))
}

fn pair(b: &mut Vec<u8>, (x, y): &(u64, u64)) {
    b.extend([x.to_le_bytes(), y.to_le_bytes()].concat());
}

pub(super) fn matured(b: &mut Vec<u8>, due: &Maturing) {
    b.extend([due.at, due.value].map(u64::to_le_bytes).as_flattened());
    list(b, &due.notes, digest);
    list(b, due.coins.iter().map(|(at, coin)| (at, coin)), coin);
}

fn point(b: &mut Vec<u8>, (tx, index): &(Digest, u32)) {
    b.extend([&tx[..], &index.to_le_bytes()].concat());
}

fn coin(b: &mut Vec<u8>, (at, (value, t_addr)): (&(Digest, u32), &(u64, TAddr))) {
    point(b, at);
    b.extend([&value.to_le_bytes()[..], t_addr].concat());
}

/// An entry and what it was before a block, or none for one the block posted.
fn bond(b: &mut Vec<u8>, (at, before): &(Entry, Option<Held>)) {
    b.extend(at);
    list(b, before.iter().map(|held| (at, held)), |b, (at, held)| b.extend(written(at, held)));
}

fn read_bond(b: &mut &[u8]) -> Option<(Entry, Option<Held>)> {
    Some((*take(b)?, maybe(b, read)?.pop().map(|(_, held)| held)))
}

fn wronged(b: &mut Vec<u8>, (name, time): &([u8; 32], u64)) {
    b.extend([&name[..], &time.to_le_bytes()].concat());
}

fn read_wronged(b: &mut &[u8]) -> Option<([u8; 32], u64)> {
    Some((*take(b)?, number(b)?))
}

fn number(b: &mut &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(*take(b)?))
}

fn read_digest(b: &mut &[u8]) -> Option<Digest> {
    take(b).copied()
}

fn read_pair(b: &mut &[u8]) -> Option<(u64, u64)> {
    Some((number(b)?, number(b)?))
}

fn read_matured(b: &mut &[u8]) -> Option<Maturing> {
    let (at, value) = (number(b)?, number(b)?);
    Some(Maturing { at, value, notes: listed(b, read_digest)?, coins: listed(b, read_coin)? })
}

fn read_point(b: &mut &[u8]) -> Option<(Digest, u32)> {
    Some((*take(b)?, u32::from_le_bytes(*take(b)?)))
}

/// A transparent output and what it carries.
fn asset(b: &mut Vec<u8>, (at, asset): (&(Digest, u32), &Asset)) {
    point(b, at);
    b.extend(asset.encode());
}

fn read_asset(b: &mut &[u8]) -> Option<((Digest, u32), Asset)> {
    Some((read_point(b)?, Asset::decode(b)?))
}

/// A token and how much of it there is.
fn supply(b: &mut Vec<u8>, (token, amount): (&Token, &u128)) {
    b.extend([&token.issuer[..], &token.name, &[token.marks, token.places], &amount.to_le_bytes()].concat());
}

fn read_supply(b: &mut &[u8]) -> Option<(Token, u128)> {
    let (issuer, name, [marks, places]) = (*take(b)?, *take(b)?, *take(b)?);
    Some((Token { issuer, name, marks, places }, u128::from_le_bytes(*take(b)?)))
}

/// A pool, how much it holds of a thing, and the thing.
fn inside(b: &mut Vec<u8>, ((pool, _), (amount, form)): (&Place, &Inside)) {
    b.extend([&pool.to_le_bytes()[..], &amount.to_le_bytes(), &form.encode()].concat());
}

fn read_inside(b: &mut &[u8]) -> Option<(Place, Inside)> {
    let (pool, amount) = (u32::from_le_bytes(*take(b)?), u128::from_le_bytes(*take(b)?));
    let form = Asset::decode(b)?;
    Some(((pool, form.id()), (amount, form)))
}

fn read_coin(b: &mut &[u8]) -> Option<Coin> {
    Some((read_point(b)?, (number(b)?, *take(b)?)))
}
