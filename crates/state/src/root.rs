//! What a header's `state` commits to (spec: "The state in every block"): the state its block is built on.
//!
//! What a wallet needs to pay and be paid, and what only a node needs, are hashed whole. What grows is in sets, and a
//! block changes in them what it changed in the state: the places are read from its `Undo`, which lists everything it
//! replaced, and what stands there from the state, after `apply` and after `undo` alike.

use super::saved::{digest, list, matured, number_put, roots, tree, window};
use super::{Passed, Place, State, Undo, Wronged};
use coinbase::bonds::{Return, written};
use hash::{Digest, Tag, hash};
use keys::TAddr;
use tree::Set;
use tx::{Asset, Entry, Token};

/// What has a place among the entries.
pub(super) enum Named {
    /// A coin in the open.
    Coin((Digest, u32)),
    /// How much of a token there is.
    Supply(Token),
    /// How much of a thing a pool holds.
    Inside(Place),
    /// A full contract, its store apart.
    Contract(TAddr),
    /// What lies under a key of a contract's store.
    Kept(TAddr, Vec<u8>),
    /// A wrong proved.
    Wrong(Wronged),
}

impl State {
    /// The hash of this state, which the header of the next block names.
    #[must_use]
    pub fn root(&self) -> Digest {
        let (wallet, node) = (hash(Tag::StateWallet, &[&self.wallet()]), hash(Tag::StateNode, &[&self.node()]));
        hash(Tag::State, &[&wallet, &node, &self.spent.root(), &self.entries.root()])
    }

    /// What a wallet needs: the trees, the root of the blocks' IDs, the leaves still to enter them, and the bonds.
    pub(super) fn wallet(&self) -> Vec<u8> {
        let mut b = Vec::new();
        list(&mut b, &self.trees, tree);
        b.extend(self.blocks.root());
        list(&mut b, &self.maturing, |b, due| {
            b.extend(due.at.to_le_bytes());
            list(b, &due.notes, digest);
        });
        list(&mut b, &self.relays.returned, |b, ret| {
            b.extend([&ret.pool.to_le_bytes()[..], &tree::leaf(&ret.cm, &ret.cm2)].concat());
        });
        b.extend(self.bonds.root());
        b
    }

    /// What only a node needs, and who reckons the relays' pay.
    pub(super) fn node(&self) -> Vec<u8> {
        let mut b = Vec::new();
        list(&mut b, self.pools.iter().copied(), number_put);
        window(&mut b, self.window);
        tree(&mut b, &self.blocks);
        list(&mut b, &self.anchors.list, roots);
        list(&mut b, &self.maturing, matured);
        b.extend([self.relays.pool, self.relays.bond].map(u64::to_le_bytes).as_flattened());
        b.extend(self.relays.checks.encode());
        list(&mut b, &self.relays.returned, |b, ret: &Return| b.extend(ret.encode()));
        if let Some(relayed) = &self.relayed {
            b.extend([relayed.course.committed(), self.relays.votes.encode()].concat());
            b.extend(relayed.told.to_le_bytes());
        }
        // A state that keeps no word is the bytes it was before any was kept.
        if !self.relays.words.is_empty() {
            b.extend(self.relays.words.encode());
        }
        b
    }

    /// Makes both sets anew from what the state holds.
    pub(super) fn gather(&mut self) {
        let coins = self.unspent.keys().map(|at| Named::Coin(*at));
        let supplies = self.supply.keys().map(|token| Named::Supply(*token));
        let inside = self.inside.keys().map(|at| Named::Inside(*at));
        let kept = |(at, key): (&TAddr, &Vec<u8>)| Named::Kept(*at, key.clone());
        let contracts = self.full.contracts().flat_map(|(at, has)| {
            [Named::Contract(*at)].into_iter().chain(has.kept.keys().map(move |key| kept((at, key))))
        });
        let wrongs = self.wronged.iter().map(|wrong| Named::Wrong(*wrong));
        let named = coins.chain(supplies).chain(inside).chain(contracts).chain(wrongs);
        let there = named.filter_map(|named| Some((place(&named), self.found(&named)?)));
        self.entries = Set::of(Tag::SetEntries, there);
        self.bonds =
            Set::of(Tag::SetBonds, self.relays.bonds.iter().map(|(at, held)| (*at, content(&[&written(at, held)]))));
    }

    /// Brings both sets to what the state holds now at these places.
    pub(super) fn renew(&mut self, (named, bonds): &(Vec<Named>, Vec<Entry>)) {
        let now: Vec<_> = named.iter().map(|named| (place(named), self.found(named))).collect();
        self.entries.change(now);
        let held = |at: &Entry| self.relays.bonds.get(at).map(|held| content(&[&written(at, held)]));
        self.bonds.change(bonds.iter().map(|at| (*at, held(at))).collect::<Vec<_>>());
        // The tests hold the sets kept to the sets made anew at each block that does more than the treasury's coin, and
        // at the first few hundred: a change the undo does not list would part a node that ran on from one that started
        // again.
        #[cfg(test)]
        if named.len() > 1 || !bonds.is_empty() || self.height < 300 {
            let mut anew = self.clone();
            anew.gather();
            assert!(
                anew.entries == self.entries && anew.bonds == self.bonds,
                "a change the block's undo does not list"
            );
        }
    }

    /// The hash of what stands at a place, if anything does.
    fn found(&self, named: &Named) -> Option<Digest> {
        Some(match named {
            Named::Coin(at) => {
                let (value, t_addr) = self.unspent.get(at)?;
                let carries = self.carried.get(at).map_or_else(Vec::new, Asset::encode);
                content(&[&value.to_le_bytes(), t_addr, &carries])
            }
            Named::Supply(token) => content(&[&self.supply.get(token)?.to_le_bytes()]),
            Named::Inside(at) => {
                let (amount, form) = self.inside.get(at)?;
                content(&[&amount.to_le_bytes(), &form.encode()])
            }
            Named::Contract(at) => {
                let has = self.contract(at)?;
                content(&[&has.program, &has.long.to_le_bytes(), &has.coins.to_le_bytes(), &has.size.to_le_bytes()])
            }
            Named::Kept(at, key) => content(&[self.contract(at)?.kept.get(key)?]),
            Named::Wrong(wrong) => self.wronged.contains(wrong).then(|| content(&[]))?,
        })
    }
}

impl Undo {
    /// What the block changed among the entries, and the bonds it changed.
    pub(super) fn changed(&self) -> (Vec<Named>, Vec<Entry>) {
        let coins = self.t_spent.iter().map(|(at, _)| at).chain(&self.t_made).map(|at| Named::Coin(*at));
        let supplies = self.supply.iter().map(|(token, _)| Named::Supply(*token));
        let inside = self.inside.iter().map(|(at, _)| Named::Inside(*at));
        let contracts = self.full.0.iter().flat_map(|(at, (_, kept))| {
            [Named::Contract(*at)].into_iter().chain(kept.iter().map(|(key, _)| Named::Kept(*at, key.clone())))
        });
        let wrongs = self.wronged.iter().map(|wrong| Named::Wrong(*wrong));
        let named = coins.chain(supplies).chain(inside).chain(contracts).chain(wrongs);
        (named.collect(), self.bonds.iter().map(|(at, _)| *at).collect())
    }
}

impl Passed {
    /// What the step changed among the entries, and the bonds it changed.
    pub(super) fn changed(&self) -> (Vec<Named>, Vec<Entry>) {
        let coins = self.made.iter().map(|at| Named::Coin(*at));
        (coins.collect(), self.bonds.iter().map(|(at, _)| *at).collect())
    }
}

/// Where something stands: a hash of its kind and its name.
#[rustfmt::skip]
fn place(named: &Named) -> Digest {
    let at = |kind: &[u8], name: &[&[u8]]| hash(Tag::Entry, &[&[kind], name].concat());
    match named {
        Named::Coin((tx, index))    => at(b"coin",     &[tx, &index.to_le_bytes()]),
        Named::Supply(token)        => at(b"supply",   &[&token.issuer, &token.name, &[token.marks, token.places]]),
        Named::Inside((pool, id))   => at(b"inside",   &[&pool.to_le_bytes(), id]),
        Named::Contract(contract)   => at(b"contract", &[contract]),
        Named::Kept(contract, key)  => at(b"kept",     &[contract, key]),
        Named::Wrong((name, time))  => at(b"wrong",    &[name, &time.to_le_bytes()]),
    }
}

fn content(parts: &[&[u8]]) -> Digest {
    hash(Tag::Content, parts)
}
