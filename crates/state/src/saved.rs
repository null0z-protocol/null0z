//! A state and an undo as bytes, for a node to save and read back (spec: "Blocks").
//!
//! The bytes are the node's own, not a peer's: decoding checks that they parse and that none are left over, not
//! that the state is one a chain could reach. Every list is its length as a `u64`, then its items. The registered
//! relays, the relays' pool and the checks come last, then the relays' pay held and the wrongs proved.

use super::{Held, Maturing, Registered, State, Undo};
use coinbase::Checks;
use hash::Digest;
use keys::TAddr;
use tree::Tree;
use tx::take;

/// A transparent output and the value and `t_addr` it holds.
type Coin = ((Digest, u32), (u64, TAddr));

impl State {
    /// The state as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = [&self.height.to_le_bytes()[..], &self.tip].concat();
        list(&mut b, self.pools.iter().copied(), number_put);
        list(&mut b, &self.trees, tree);
        b.extend(self.genesis.to_le_bytes());
        b.extend([self.anchor.0.to_le_bytes(), self.anchor.1.to_le_bytes()].concat());
        list(&mut b, &self.anchors, roots);
        list(&mut b, &self.spent, digest);
        list(&mut b, &self.maturing, matured);
        list(&mut b, &self.history, pair);
        list(&mut b, &self.unspent, coin);
        list(&mut b, &self.relays, relay);
        b.extend(self.relay_pool.to_le_bytes());
        b.extend(self.bond.to_le_bytes());
        b.extend(self.checks.encode());
        list(&mut b, &self.held, held);
        list(&mut b, &self.wronged, wronged);
        b
    }

    /// The state [`State::encode`] wrote, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<State> {
        let b = &mut b;
        let state = State {
            height: number(b)?,
            tip: *take(b)?,
            pools: listed(b, number)?,
            trees: listed(b, read_tree)?,
            genesis: number(b)?,
            anchor: (number(b)?, number(b)?),
            anchors: listed(b, read_roots)?,
            spent: listed(b, read_digest)?,
            maturing: listed(b, read_matured)?,
            history: listed(b, read_pair)?,
            unspent: listed(b, read_coin)?,
            relays: listed(b, read_relay)?,
            relay_pool: number(b)?,
            bond: number(b)?,
            checks: Checks::decode(b)?,
            held: listed(b, read_held)?,
            wronged: listed(b, read_wronged)?,
        };
        b.is_empty().then_some(state)
    }
}

impl Undo {
    /// The undo as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.tip.to_vec();
        list(&mut b, self.pools.iter().copied(), number_put);
        list(&mut b, &self.trees, changed);
        list(&mut b, &self.anchor, roots);
        list(&mut b, &self.past, pair);
        list(&mut b, &self.matured, matured);
        list(&mut b, &self.spent, digest);
        list(&mut b, self.t_spent.iter().map(|(at, holds)| (at, holds)), coin);
        list(&mut b, &self.t_made, point);
        list(&mut b, self.r_spent.iter().map(|(at, of)| (at, of)), relay);
        list(&mut b, &self.r_made, point);
        b.extend(self.relay_pool.to_le_bytes());
        b.extend(self.bond.to_le_bytes());
        b.extend(self.checks.encode());
        list(&mut b, self.h_spent.iter().map(|(at, pay)| (at, pay)), held);
        list(&mut b, &self.h_made, point);
        list(&mut b, &self.wronged, wronged);
        b
    }

    /// The undo [`Undo::encode`] wrote, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Undo> {
        let b = &mut b;
        let undo = Undo {
            tip: *take(b)?,
            pools: listed(b, number)?,
            trees: listed(b, read_changed)?,
            anchor: maybe(b, read_roots)?.pop(),
            past: maybe(b, read_pair)?.pop(),
            matured: maybe(b, read_matured)?.pop(),
            spent: listed(b, read_digest)?,
            t_spent: listed(b, read_coin)?,
            t_made: listed(b, read_point)?,
            r_spent: listed(b, read_relay)?,
            r_made: listed(b, read_point)?,
            relay_pool: number(b)?,
            bond: number(b)?,
            checks: Checks::decode(b)?,
            h_spent: listed(b, read_held)?,
            h_made: listed(b, read_point)?,
            wronged: listed(b, read_wronged)?,
        };
        b.is_empty().then_some(undo)
    }
}

fn list<T>(b: &mut Vec<u8>, items: impl IntoIterator<Item = T, IntoIter: ExactSizeIterator>, put: fn(&mut Vec<u8>, T)) {
    let items = items.into_iter();
    b.extend((items.len() as u64).to_le_bytes());
    items.for_each(|item| put(b, item));
}

fn listed<T, All: FromIterator<T>>(b: &mut &[u8], read: fn(&mut &[u8]) -> Option<T>) -> Option<All> {
    (0..number(b)?).map(|_| read(b)).collect()
}

/// An `Option` is a list of none or one.
fn maybe<T>(b: &mut &[u8], read: fn(&mut &[u8]) -> Option<T>) -> Option<Vec<T>> {
    listed(b, read).filter(|all: &Vec<T>| all.len() <= 1)
}

fn digest(b: &mut Vec<u8>, d: &Digest) {
    b.extend(d);
}

fn number_put(b: &mut Vec<u8>, n: u64) {
    b.extend(n.to_le_bytes());
}

fn tree(b: &mut Vec<u8>, tree: &Tree) {
    b.extend(tree.encode());
}

fn read_tree(b: &mut &[u8]) -> Option<Tree> {
    Some(Tree::decode(take(b)?))
}

/// A pool and its root.
fn roots(b: &mut Vec<u8>, roots: &Vec<(u32, Digest)>) {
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

fn matured(b: &mut Vec<u8>, (height, cms, coins): &Maturing) {
    b.extend(height.to_le_bytes());
    list(b, cms, digest);
    list(b, coins.iter().map(|(at, coin)| (at, coin)), coin);
}

fn point(b: &mut Vec<u8>, (tx, index): &(Digest, u32)) {
    b.extend([&tx[..], &index.to_le_bytes()].concat());
}

fn coin(b: &mut Vec<u8>, (at, (value, t_addr)): (&(Digest, u32), &(u64, TAddr))) {
    point(b, at);
    b.extend([&value.to_le_bytes()[..], t_addr].concat());
}

fn relay(b: &mut Vec<u8>, (at, (name, until, owner, term, posted)): (&(Digest, u32), &Registered)) {
    point(b, at);
    b.extend([&name[..], &until.to_le_bytes(), owner].concat());
    b.extend([term.to_le_bytes(), posted.to_le_bytes()].concat());
}

fn read_relay(b: &mut &[u8]) -> Option<((Digest, u32), Registered)> {
    Some((read_point(b)?, (*take(b)?, number(b)?, *take(b)?, number(b)?, number(b)?)))
}

fn held(b: &mut Vec<u8>, (at, (name, release)): (&(Digest, u32), &Held)) {
    point(b, at);
    b.extend([&name[..], &release.to_le_bytes()].concat());
}

fn read_held(b: &mut &[u8]) -> Option<((Digest, u32), Held)> {
    Some((read_point(b)?, (*take(b)?, number(b)?)))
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
    Some((number(b)?, listed(b, read_digest)?, listed(b, read_coin)?))
}

fn read_point(b: &mut &[u8]) -> Option<(Digest, u32)> {
    Some((*take(b)?, u32::from_le_bytes(*take(b)?)))
}

fn read_coin(b: &mut &[u8]) -> Option<Coin> {
    Some((read_point(b)?, (number(b)?, *take(b)?)))
}
