//! What became of the wallet's tokens and objects, as its activity tells it: what came, what it gave away, offered, bought
//! and sold. Read from the transactions of the chain alone, so a wallet made again from its words tells the same.

use crate::ledger::chunked;
use crate::offer::Lot;
use crate::{Came, Ledger, Public};
use calls::Done;
use hash::Digest;
use keys::TAddr;
use std::collections::{BTreeMap, HashSet};
use tx::{Asset, Tx, take};

/// What a transaction did with a token's coins or an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Did {
    /// It came, and this wallet paid nothing for it.
    Came,
    /// This wallet issued it, in a transaction of its own coins alone.
    Made,
    /// It came, and coins of this wallet went for it.
    Bought,
    /// It went to another address.
    Given,
    /// It went where whoever pays the price takes it ([`crate::offer`]).
    Offered,
    /// Someone paid the price.
    Sold,
    /// It came back from an offer.
    Back,
    /// It stayed, and says something else now.
    Changed,
    /// It is no more.
    Gone,
    /// This wallet called a full contract, which said yes, or has yet to say.
    Called,
    /// The contract said no: the call took its fee alone, and the rest came back.
    Refused,
}

/// Each with its word, in the order [`Ledger::encode`] counts them.
#[rustfmt::skip]
const WORDS: [(Did, &str); 11] = [
    (Did::Came,    "came"),
    (Did::Made,    "made"),
    (Did::Bought,  "bought"),
    (Did::Given,   "given"),
    (Did::Offered, "offered"),
    (Did::Sold,    "sold"),
    (Did::Back,    "back"),
    (Did::Changed, "changed"),
    (Did::Gone,    "gone"),
    (Did::Called,  "called"),
    (Did::Refused, "refused"),
];

impl Did {
    /// Its word.
    #[must_use]
    pub fn word(self) -> &'static str {
        WORDS.iter().find(|(did, _)| *did == self).map_or("", |(_, word)| word)
    }
}

/// What one transaction did with a token's coins or an object of the wallet's, or the call to a contract it made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    /// The transaction.
    pub tx: Digest,
    /// Its block's height.
    pub height: u64,
    /// What it did.
    pub did: Did,
    /// With what; of a token the amount that came or went. `None` for a call itself, which comes before what it did.
    pub asset: Option<Asset>,
    /// The price asked where it was offered, in smallest units, or 0.
    pub price: u64,
    /// What left the wallet's public balance in the transaction beside the fee, with the first of what it did.
    pub amount: u64,
    /// What it brought the balance, with the first too: `got` less `amount` and `fee` is what the balance changed by.
    pub got: u64,
    /// The fee this wallet paid for the transaction, with the first.
    pub fee: u64,
    /// Who has it now, or was paid for it, where that is another; of a call the contract.
    pub with: Option<TAddr>,
}

impl Ledger {
    /// What `tx`, in the block at `height`, does with the wallet's tokens and objects, by what the wallet holds before it
    /// and how its call to a full contract ended, if it has.
    #[must_use]
    pub fn tells(&self, tx: &Tx, done: Option<&Done>, height: u64) -> Vec<Told> {
        let outs = done.map_or(&[][..], |done| &done.outs);
        let spends: HashSet<(Digest, u32)> = tx.t_inputs.iter().map(|input| (input.tx, input.index)).collect();
        let spent = |coin: &Public| spends.contains(&(coin.tx, coin.index));
        let own = |address: &TAddr| self.holds(address) && !self.bond_addrs.contains(address);
        // What it gives a contract is there, and what the contract pays out is where it says.
        let given = tx.full.iter().flat_map(|full| &full.gives).filter_map(|asset| Some((tx.contract()?, asset)));
        let came = outs.iter().filter_map(|out| Some((out.to, out.carries.as_ref()?)));
        let lies =
            tx.carried.iter().filter_map(|(at, asset)| Some((tx.t_outputs.get(usize::from(*at))?.t_addr, asset)));
        let lies = lies.chain(came).chain(given);
        let elsewhere = |asset: &Asset| lies.clone().find(|(to, is)| !own(to) && alike(is, asset)).map(|(to, _)| to);
        // The wallet's plain coins before and after are its balance, whatever the transaction is for.
        let plain = || {
            let own = tx.t_outputs.iter().enumerate().filter(|(at, _)| tx.carried_by(*at).is_none());
            let outs = outs.iter().filter(|out| out.carries.is_none()).map(|out| (out.to, out.coins));
            own.map(|(_, out)| (out.t_addr, out.value)).chain(outs)
        };
        let before = self.public.iter().filter(|coin| spent(coin)).map(|coin| i128::from(coin.value));
        let mut fee = if before.clone().next().is_some() { tx.fee } else { 0 };
        if let Some(full) = &tx.full {
            // Another's coin may pay a call's: what this wallet pays of it is what its own coins hold beyond the rest.
            let held = self.public.iter().chain(self.items.iter().map(|(coin, _)| coin)).filter(|coin| spent(coin));
            let held = held.map(|coin| i128::from(coin.value)).sum::<i128>();
            let kept =
                tx.t_outputs.iter().filter(|out| own(&out.t_addr)).map(|out| i128::from(out.value)).sum::<i128>();
            let pays = held - kept - i128::from(full.coins) - i128::from(full.lays);
            fee = u64::try_from(pays).unwrap_or(0).min(fee);
        }
        let after = plain().filter(|(to, _)| own(to)).map(|(_, value)| i128::from(value));
        let more = after.sum::<i128>() + i128::from(fee) - before.sum::<i128>();
        let [mut got, mut amount] = [more, -more].map(|units| u64::try_from(units).unwrap_or(0));
        let paid = tx.contract().or_else(|| plain().map(|(to, _)| to).find(|to| !own(to))).filter(|_| amount > 0);

        let mut did = vec![];
        // Whose coin comes first makes the call.
        let first = tx.t_inputs.first().map(|input| (input.tx, input.index));
        let coins = || self.public.iter().chain(self.items.iter().map(|(coin, _)| coin));
        if tx.full.is_some() && coins().any(|coin| Some((coin.tx, coin.index)) == first) {
            did.push((
                if done.is_some_and(|done| !done.yes) { Did::Refused } else { Did::Called },
                None,
                0,
                tx.contract(),
            ));
        }
        let mut came = summed(lies.clone().filter(|(to, _)| own(to)).map(|(_, asset)| asset));
        let went = summed(self.items.iter().filter(|(coin, _)| spent(coin)).map(|(_, asset)| asset));
        // What goes into the pool is not gone, but the chain does not say whose note holds it: nothing is told of it.
        let mut went = less(&went, tx.carried_by(tx.t_outputs.len()).map_or(&[], std::slice::from_ref));
        if let Some(lot) = self.t_addrs.first().and_then(|seller| Lot::of(tx, seller, &self.viewer.selling)) {
            went = less(&went, std::slice::from_ref(&lot.asset));
            did.push((Did::Offered, Some(lot.asset), lot.offer.price, lot.offer.buyer));
        }
        for lot in self.offers.iter().filter(|lot| spent(&lot.coin)) {
            let kept = less(&came, std::slice::from_ref(&lot.asset));
            if kept == came {
                did.push((Did::Sold, Some(lot.asset.clone()), lot.offer.price, elsewhere(&lot.asset)));
            } else {
                did.push((Did::Back, Some(lot.asset.clone()), 0, None));
                came = kept;
            }
        }
        let (came, mut went) = (less(&came, &went), less(&went, &came));
        // What neither a note nor a coin of another's can have brought is made here; its own issue may as well come
        // back to this wallet.
        let used = coins().filter(|coin| spent(coin)).count();
        let leaves = tx.crosses().is_none_or(|crosses| crosses.leaves > 0);
        let alone = used > 0 && used == tx.t_inputs.len() && !leaves;
        for asset in came {
            let was = went.iter().position(|was| matches!(was, Asset::Object { .. }) && alike(was, &asset));
            let what = match was {
                Some(was) => {
                    went.remove(was);
                    Did::Changed
                }
                None if alone && self.holds(issuer(&asset)) => Did::Made,
                None if amount > 0 => Did::Bought,
                None => Did::Came,
            };
            did.push((what, Some(asset), 0, paid));
        }
        did.extend(went.into_iter().map(|asset| {
            let to = elsewhere(&asset);
            (if to.is_some() { Did::Given } else { Did::Gone }, Some(asset), 0, to)
        }));
        let id = tx.id();
        let told = did.into_iter().map(|(did, asset, price, with)| Told {
            tx: id,
            height,
            did,
            asset,
            price,
            amount: std::mem::take(&mut amount),
            got: std::mem::take(&mut got),
            fee: std::mem::take(&mut fee),
            with,
        });
        told.collect()
    }

    /// Takes what the `txs` of the block at `height` do with the wallet's tokens and objects, and the offers they make and
    /// end, before what they `spent` is dropped.
    pub(crate) fn told(&mut self, txs: &[Tx], came: &Came, spent: &HashSet<(Digest, u32)>, height: u64) {
        let gone = |coin: &Public| spent.contains(&(coin.tx, coin.index));
        let goes = self.items.iter().any(|(coin, _)| gone(coin)) || self.offers.iter().any(|lot| gone(&lot.coin));
        for tx in txs.iter().filter(|tx| goes || !tx.carried.is_empty() || tx.full.is_some()) {
            let done = if tx.full.is_some() { came.get(&tx.id()) } else { None };
            self.history.extend(self.tells(tx, done, height));
            let seller = self.t_addrs.first();
            self.offers.extend(seller.and_then(|seller| Lot::of(tx, seller, &self.viewer.selling)));
        }
        self.offers.retain(|lot| !gone(&lot.coin));
    }
}

/// Whether both are of one token, or one object, which a number of its issuer's names, whatever else it says
/// (`docs/nfts.md`).
#[must_use]
pub fn alike(one: &Asset, other: &Asset) -> bool {
    match (one, other) {
        (Asset::Token(one, _), Asset::Token(other, _)) => one == other,
        (Asset::Object { issuer, data, .. }, Asset::Object { issuer: by, data: says, .. }) => {
            issuer == by && (data == says || data.len() > 8 && data.get(1..9) == says.get(1..9))
        }
        _ => false,
    }
}

/// Whose a token or an object is: its issuer's address.
#[must_use]
pub fn issuer(asset: &Asset) -> &TAddr {
    match asset {
        Asset::Token(token, _) => &token.issuer,
        Asset::Object { issuer, .. } => issuer,
    }
}

/// `assets`, all of one token as one amount.
pub(crate) fn summed<'a>(assets: impl Iterator<Item = &'a Asset>) -> Vec<Asset> {
    let (mut sums, mut all) = (BTreeMap::<_, u64>::new(), vec![]);
    for asset in assets {
        if let Asset::Token(token, more) = asset {
            let sum = sums.entry(*token).or_default();
            *sum = sum.saturating_add(*more);
        } else {
            all.push(asset.clone());
        }
    }
    all.extend(sums.into_iter().map(|(token, sum)| Asset::Token(token, sum)));
    all
}

/// What of `all` is not among `gone`, both [`summed`]. Objects with the same words are two of one thing: each one gone
/// takes one away.
pub(crate) fn less(all: &[Asset], gone: &[Asset]) -> Vec<Asset> {
    let mut objects: Vec<&Asset> = gone.iter().filter(|asset| matches!(asset, Asset::Object { .. })).collect();
    let left = |asset: &Asset| match (asset, gone.iter().find(|other| alike(other, asset))) {
        (Asset::Token(token, amount), Some(Asset::Token(_, less))) => {
            amount.checked_sub(*less).filter(|left| *left > 0).map(|left| Asset::Token(*token, left))
        }
        _ => match objects.iter().position(|other| *other == asset) {
            Some(at) => {
                objects.swap_remove(at);
                None
            }
            None => Some(asset.clone()),
        },
    };
    all.iter().filter_map(left).collect()
}

/// As [`Ledger::encode`] keeps it.
pub(crate) fn kept(history: &[Told]) -> Vec<u8> {
    let each = history.iter().flat_map(|Told { tx, height, did, asset, price, amount, got, fee, with }| {
        let did = WORDS.iter().position(|(is, _)| is == did).and_then(|at| u8::try_from(at).ok()).unwrap_or(0);
        let numbers = [*height, *price, *amount, *got, *fee].map(u64::to_le_bytes);
        let with = with.map_or(vec![0], |with| [&[1][..], &with].concat());
        crate::ledger::chunk(
            &[&tx[..], numbers.as_flattened(), &[did], &with, &asset.as_ref().map_or(vec![], Asset::encode)].concat(),
        )
    });
    each.collect()
}

/// What [`kept`] wrote.
pub(crate) fn read(mut b: &[u8]) -> Option<Vec<Told>> {
    let mut history = vec![];
    while !b.is_empty() {
        let one = &mut chunked(&mut b)?;
        let tx = *take(one)?;
        let [height, price, amount, got, fee] = take::<40>(one)?.as_chunks().0.first_chunk()?.map(u64::from_le_bytes);
        let [did, other] = *take(one)?;
        let with = if other == 0 { None } else { Some(*take(one)?) };
        let (did, _) = *WORDS.get(usize::from(did))?;
        let asset = if one.is_empty() { None } else { Some(Asset::decode(one).filter(|_| one.is_empty())?) };
        history.push(Told { tx, height, did, asset, price, amount, got, fee, with });
    }
    Some(history)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offer::taken;
    use crate::public::open;
    use crate::{Viewer, give};
    use keys::{Seed, T_ADDR};
    use tx::{PUBLIC_ONLY, TInput, TOutput, Token};

    const SEED: Seed = [3; 32];
    const OTHER: Seed = [4; 32];
    const THEIRS: TAddr = [5; T_ADDR];
    const MAKER: TAddr = [9; T_ADDR];

    fn own(seed: &Seed) -> TAddr {
        keys::t_address(&keys::transparent(seed, 0))
    }

    #[test]
    fn two_objects_alike_are_two_and_one_gone_leaves_one() {
        let sail = Asset::Object { issuer: MAKER, marks: 0, data: b"a sail".to_vec() };
        let oars = |amount| Asset::Token(Token { issuer: MAKER, name: [0; 16], marks: 0, places: 0 }, amount);
        let all = [sail.clone(), sail.clone(), oars(5)];
        assert_eq!(less(&all, &[sail.clone(), oars(2)]), [sail.clone(), oars(3)]);
        assert_eq!(less(&all, &[sail.clone(), sail.clone()]), [oars(5)]);
        assert_eq!(less(&all, &[]), all);
    }

    /// The thing `number` of a maker, that says `says` beside it.
    fn thing(issuer: TAddr, number: u64, says: u8) -> Asset {
        let data = [&[130][..], &number.to_le_bytes(), &[says]].concat();
        Asset::Object { issuer, marks: PUBLIC_ONLY, data }
    }

    fn oars(amount: u64) -> Asset {
        Asset::Token(Token { issuer: MAKER, name: *b"Oars\0\0\0\0\0\0\0\0\0\0\0\0", places: 0, marks: 0 }, amount)
    }

    fn coin(of: u8, value: u64) -> Public {
        Public { tx: [of; 64], index: 0, address: 0, value }
    }

    /// A wallet with a plain coin, a boat, and tokens in two coins.
    fn wallet(seed: &Seed) -> Ledger {
        let mut ledger = Ledger::new(Viewer::new(seed, 1));
        ledger.t_addrs = vec![own(seed)];
        ledger.public = vec![coin(1, 100_000)];
        ledger.items = vec![
            (coin(2, 10_000), thing(MAKER, 7, 0)),
            (coin(3, 10_000), oars(30)),
            (coin(4, 10_000), oars(12)),
            (coin(5, 10_000), thing(MAKER, 8, 0)),
        ];
        ledger
    }

    /// A transaction of 500 as fee that spends the coins of those numbers.
    fn tx(spent: &[u8], made: Vec<(TAddr, u64, Option<Asset>)>) -> Tx {
        let input = |of: &u8| TInput {
            tx: [*of; 64],
            index: 0,
            key: [0; keys::T_KEY].into(),
            other: [0; T_ADDR],
            signature: [0; keys::T_SIGNATURE].into(),
            locked: None,
            fallback: None,
            multi: None,
            unsigned: None,
        };
        let outs = made.iter().map(|(t_addr, value, _)| TOutput { value: *value, t_addr: *t_addr }).collect();
        let mut tx = open(outs, None, 500, 9);
        tx.t_inputs = spent.iter().map(input).collect();
        tx.carried = (0..).zip(made).filter_map(|(at, (.., asset))| Some((at, asset?))).collect();
        tx
    }

    /// What `tx` does, the money left out.
    fn does(ledger: &Ledger, tx: &Tx) -> Vec<(Did, Asset, Option<TAddr>)> {
        let told = ledger.tells(tx, None, 9);
        assert!(told.iter().all(|told| (told.tx, told.height) == (tx.id(), 9)));
        told.into_iter().map(|told| (told.did, told.asset.unwrap(), told.with)).collect()
    }

    #[test]
    fn what_comes_and_goes_is_told_by_what_moved_and_who_paid() {
        let (ledger, home) = (wallet(&SEED), own(&SEED));
        let to = |of: TAddr, asset: Asset| (of, 10_000, Some(asset));
        let (boat, plain) = (thing(MAKER, 7, 0), (home, 40_000, None));
        for (spent, made, told) in [
            // A stranger's coins pay for what comes.
            (
                &[77][..],
                vec![to(home, thing(MAKER, 1, 0)), (THEIRS, 5, None)],
                vec![(Did::Came, thing(MAKER, 1, 0), None)],
            ),
            (&[77], vec![to(THEIRS, thing(MAKER, 1, 0)), plain.clone()], vec![]),
            (&[1], vec![to(home, thing(home, 1, 0)), plain.clone()], vec![(Did::Made, thing(home, 1, 0), None)]),
            (
                &[1, 2],
                vec![to(home, boat.clone()), to(home, thing(home, 1, 0)), plain.clone()],
                vec![(Did::Made, thing(home, 1, 0), None)],
            ),
            // What it issued comes back: given, and bought.
            (&[77], vec![to(home, thing(home, 1, 0))], vec![(Did::Came, thing(home, 1, 0), None)]),
            (&[], vec![to(home, thing(home, 1, 0))], vec![(Did::Came, thing(home, 1, 0), None)]),
            (
                &[1, 77],
                vec![to(home, thing(home, 1, 0)), (THEIRS, 700, None), plain.clone()],
                vec![(Did::Bought, thing(home, 1, 0), Some(THEIRS))],
            ),
            (
                &[1, 77],
                vec![(THEIRS, 700, None), to(home, thing(MAKER, 1, 0)), plain.clone(), (MAKER, 30, None)],
                vec![(Did::Bought, thing(MAKER, 1, 0), Some(THEIRS))],
            ),
            (&[1, 2], vec![to(THEIRS, boat.clone()), plain.clone()], vec![(Did::Given, boat.clone(), Some(THEIRS))]),
            (&[1, 2], vec![to(home, boat.clone()), plain.clone()], vec![]),
            (&[1, 2], vec![plain.clone()], vec![(Did::Gone, boat.clone(), None)]),
            (&[2], vec![to(home, thing(MAKER, 7, 1))], vec![(Did::Changed, thing(MAKER, 7, 1), None)]),
            // One changes and another comes of it: each is known by its number.
            (
                &[2, 5],
                vec![to(home, thing(MAKER, 9, 0)), to(home, thing(MAKER, 8, 1)), to(home, thing(MAKER, 7, 1))],
                vec![
                    (Did::Came, thing(MAKER, 9, 0), None),
                    (Did::Changed, thing(MAKER, 8, 1), None),
                    (Did::Changed, thing(MAKER, 7, 1), None),
                ],
            ),
            // Two gifts, each to its own.
            (
                &[1, 2, 3],
                vec![to(THEIRS, oars(30)), to(MAKER, boat.clone()), plain.clone()],
                vec![(Did::Given, boat.clone(), Some(MAKER)), (Did::Given, oars(30), Some(THEIRS))],
            ),
            // Of a token what counts is how much more or less of it there is.
            (&[1, 3, 4], vec![to(home, oars(42)), plain.clone()], vec![]),
            (&[1, 3, 4], vec![to(THEIRS, oars(35)), to(home, oars(7))], vec![(Did::Given, oars(35), Some(THEIRS))]),
            (&[3, 77], vec![to(home, oars(20)), to(home, oars(15))], vec![(Did::Came, oars(5), None)]),
            (&[1, 3], vec![to(home, oars(28))], vec![(Did::Gone, oars(2), None)]),
        ] {
            assert_eq!(does(&ledger, &tx(spent, made)), told);
        }
    }

    #[test]
    fn what_goes_into_the_pool_is_not_gone_and_what_comes_out_of_it_is_not_made() {
        let (ledger, home) = (wallet(&SEED), own(&SEED));
        let own = Asset::Token(Token { issuer: home, name: [1; 16], places: 0, marks: 0 }, 5);
        let (whole, part) = (vec![], vec![(home, 10_000, Some(oars(10)))]);
        // The wallet's coin of 30: all of it goes in, 20 with 10 back, and 20 with nothing back, which are gone.
        for (made, enters, told) in
            [(whole.clone(), 30, vec![]), (part, 20, vec![]), (whole, 20, vec![(Did::Gone, oars(10), None)])]
        {
            let mut tx = tx(&[3], made);
            tx.nullifiers = vec![[1; 64]];
            tx.carried.push((u16::try_from(tx.t_outputs.len()).unwrap(), oars(enters)));
            assert_eq!(does(&ledger, &tx), told);
        }
        // Its own issue beside its own coin is made there, unless a note held it, which pays the deposit too.
        let mut tx = tx(&[1], vec![(home, 10_000, Some(own.clone())), (home, 99_500, None)]);
        assert_eq!(does(&ledger, &tx), [(Did::Made, own.clone(), None)]);
        tx.nullifiers = vec![[1; 64]];
        assert_eq!(does(&ledger, &tx), [(Did::Came, own, None)]);
    }

    #[test]
    fn a_call_to_a_contract_is_told_with_what_came_out_of_it() {
        let (mut ledger, home, boat) = (wallet(&SEED), own(&SEED), thing(MAKER, 7, 0));
        let mut tx = tx(&[1, 2], vec![(home, 60_000, None)]);
        let names = tx::full::Names::new();
        let (to, words, gives) = (tx::To::At(THEIRS), vec![], vec![boat.clone()]);
        let least = (0, vec![]);
        let full = tx::Full { to, words, coins: 49_500, lays: 0, gives, back: home, least, until: 9, most: 0, names };
        tx.full = Some(full);
        let out = |coins, carries| calls::Out { to: home, coins, carries };
        let ends = |yes, outs| Done { yes, steps: 1, outs, made: vec![] };
        let told = |ledger: &Ledger, tx: &Tx, done: Option<&Done>| -> Vec<_> {
            let told = ledger.tells(tx, done, 9).into_iter();
            told.map(|told| (told.did, told.asset, told.with, [told.amount, told.got, told.fee])).collect()
        };
        let (at, goes) = (Some(THEIRS), (Did::Given, Some(boat.clone()), Some(THEIRS), [0; 3]));
        // On its way all it gives has left.
        assert_eq!(told(&ledger, &tx, None), [(Did::Called, None, at, [39_500, 0, 500]), goes.clone()]);
        // The boat for oars and some coins: of the wallet's 100,000 there are 67,000.
        let yes = ends(true, vec![out(10_000, Some(oars(5))), out(7_000, None)]);
        let bought = (Did::Bought, Some(oars(5)), at, [0; 3]);
        assert_eq!(told(&ledger, &tx, Some(&yes)), [(Did::Called, None, at, [32_500, 0, 500]), bought, goes.clone()]);
        // A no gives all of it back, the coins on the boat.
        let no = ends(false, vec![out(49_500, Some(boat.clone()))]);
        assert_eq!(told(&ledger, &tx, Some(&no)), [(Did::Refused, None, at, [39_500, 0, 500])]);
        // Of a fee that a site's coin pays the wallet pays nothing.
        let mut paid = self::tx(&[1, 2], vec![(home, 60_500, None), (MAKER, 9_500, None)]);
        paid.full.clone_from(&tx.full);
        paid.t_inputs.push(TInput { tx: [77; 64], ..self::tx(&[1], vec![]).t_inputs.remove(0) });
        assert_eq!(told(&ledger, &paid, None), [(Did::Called, None, at, [39_500, 0, 0]), goes]);
        // Its block's word is what the wallet keeps, and the store with it.
        let coins = tx.t_inputs.iter().map(|input| (input.tx, input.index)).collect();
        ledger.told(std::slice::from_ref(&tx), &Came::from([(tx.id(), no)]), &coins, 9);
        assert_eq!(ledger.history.iter().map(|told| told.did.word()).collect::<Vec<_>>(), ["refused"]);
        assert_eq!(ledger.copied().unwrap().history, ledger.history);
        // The call is another's whose coin comes first, though the boat is this wallet's.
        tx.t_inputs[0].tx = [77; 64];
        assert_eq!(told(&ledger, &tx, None), [(Did::Given, Some(boat), at, [0, 60_000, 0])]);
    }

    #[test]
    fn the_lines_of_a_transaction_add_up_to_what_the_balance_did() {
        let (ledger, home, boat) = (wallet(&SEED), own(&SEED), thing(MAKER, 7, 0));
        let (to, plain) = (|of, asset| (of, 10_000, Some(asset)), |of, value| (of, value, None));
        // What went, what came and the fee, with each of what was done: the wallet's one plain coin holds 100,000.
        for (spent, made, told) in [
            // Pays a contract, which changes a thing.
            (
                &[1, 2][..],
                vec![to(home, thing(MAKER, 7, 1)), plain(THEIRS, 30_000), plain(home, 69_500)],
                vec![(Did::Changed, [30_000, 0, 500])],
            ),
            // Is paid for a thing in a transaction of its own signing, and in another's.
            (&[1, 2, 77], vec![to(THEIRS, boat.clone()), plain(home, 149_500)], vec![(Did::Given, [0, 50_000, 500])]),
            (
                &[2, 77],
                vec![to(THEIRS, boat.clone()), plain(home, 5_000), plain(home, 6_000), plain(THEIRS, 70)],
                vec![(Did::Given, [0, 11_000, 0])],
            ),
            // Buys two at once: the price is paid once.
            (
                &[1, 77, 78],
                vec![
                    to(home, thing(MAKER, 1, 0)),
                    to(home, thing(MAKER, 2, 0)),
                    plain(THEIRS, 40_000),
                    plain(MAKER, 20_000),
                    plain(home, 39_500),
                ],
                vec![(Did::Bought, [60_000, 0, 500]), (Did::Bought, [0; 3])],
            ),
            // What lies under a thing leaves the balance as it is made, and comes back once it is no more.
            (&[1], vec![to(home, thing(home, 1, 0)), plain(home, 89_500)], vec![(Did::Made, [10_000, 0, 500])]),
            (&[1, 2], vec![plain(home, 109_500)], vec![(Did::Gone, [0, 10_000, 500])]),
            // One given for nothing costs the fee, which another may have paid.
            (
                &[1, 2, 3],
                vec![to(THEIRS, boat.clone()), to(THEIRS, oars(30)), plain(home, 99_500)],
                vec![(Did::Given, [0, 0, 500]), (Did::Given, [0; 3])],
            ),
            (&[77, 2], vec![to(THEIRS, boat.clone()), plain(THEIRS, 60_000)], vec![(Did::Given, [0; 3])]),
            // Paid for two at once: the money is told once.
            (
                &[2, 5, 77],
                vec![to(THEIRS, boat.clone()), to(THEIRS, thing(MAKER, 8, 0)), plain(home, 30_000)],
                vec![(Did::Given, [0, 30_000, 0]), (Did::Given, [0; 3])],
            ),
        ] {
            let lines = ledger.tells(&tx(spent, made), None, 9);
            let lines = lines.iter().map(|told| (told.did, [told.amount, told.got, told.fee]));
            assert_eq!(lines.collect::<Vec<_>>(), told);
        }
        let changed =
            tx(&[1, 2], vec![to(home, thing(MAKER, 7, 1)), plain(home, 5), plain(THEIRS, 9), plain(MAKER, 9)]);
        assert_eq!(does(&ledger, &changed), [(Did::Changed, thing(MAKER, 7, 1), Some(THEIRS))], "who was paid");
        let made = tx(&[77, 2], vec![to(home, thing(MAKER, 7, 1)), plain(THEIRS, 9)]);
        assert_eq!(does(&ledger, &made), [(Did::Changed, thing(MAKER, 7, 1), None)], "not by this wallet");
    }

    #[test]
    fn an_offer_is_told_on_both_sides_and_kept_in_the_store() {
        let (mut seller, mut buyer) = (wallet(&SEED), wallet(&OTHER));
        let (home, other, boat) = (own(&SEED), own(&OTHER), thing(MAKER, 7, 0));
        (buyer.items, buyer.public) = (vec![], vec![coin(6, 100_000)]);
        let words = |ledger: &Ledger| ledger.history.iter().map(|told| told.did.word()).collect::<Vec<_>>();
        let makes = |ledger: &Ledger, buyer| {
            let (offer, held) = (ledger.offer(70_000, buyer).unwrap(), (&ledger.items[0].0, boat.clone()));
            offer.makes(&SEED, held, &ledger.public, (home, 1_000, 9), [6; 32]).unwrap()
        };
        let block = |ledger: &mut Ledger, txs: &[&Tx], height| {
            let txs: Vec<Tx> = txs.iter().map(|tx| Tx::decode_unsigned(&tx.unsigned()).unwrap()).collect();
            let spent = txs.iter().flat_map(|tx| &tx.t_inputs).map(|input| (input.tx, input.index)).collect();
            ledger.told(&txs, &Came::new(), &spent, height);
        };
        let made = makes(&seller, Some(other));
        let lot = Lot::of(&made, &home, &seller.viewer.selling).unwrap();
        let buys = taken(&OTHER, lot.takes(other, false, 9), &buyer.public, (other, 2_000), [7; 32]).unwrap();
        // Offered and bought in one block: the seller is told both, and has no offer left.
        for ledger in [&mut seller, &mut buyer] {
            block(ledger, &[&made, &buys], 9);
        }
        assert_eq!((words(&seller), words(&buyer)), (vec!["offered", "sold"], vec!["bought"]));
        assert!(seller.offers.is_empty() && buyer.offers.is_empty());
        let told = |ledger: &Ledger| {
            ledger
                .history
                .iter()
                .map(|told| (told.price, [told.amount, told.got, told.fee], told.with))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            told(&seller),
            [(70_000, [tx::LEAST, 0, 1_000], Some(other)), (70_000, [0, 70_000, 0], Some(other))]
        );
        assert_eq!(told(&buyer), [(0, [70_000, 0, 2_000], Some(home))]);

        // Offered to anyone, and taken back in a later block.
        let mut seller = wallet(&SEED);
        let made = makes(&seller, None);
        block(&mut seller, &[&made], 9);
        assert_eq!(seller.offers.len(), 1);
        let oars_go = tx(&[3], vec![(THEIRS, 10_000, Some(oars(30)))]);
        assert_eq!(does(&seller, &oars_go), [(Did::Given, oars(30), Some(THEIRS))], "an offer that stays is not told");
        seller.items.remove(0);
        let back = taken(&SEED, seller.offers[0].takes(home, true, 9), &seller.public, (home, 2_000), [7; 32]).unwrap();
        block(&mut seller, &[&back], 12);
        assert_eq!((words(&seller), seller.offers.len()), (vec!["offered", "back"], 0));
        assert_eq!(told(&seller), [(70_000, [0, 0, 1_000], None), (0, [0, 0, 2_000], None)]);
        assert_eq!(seller.history[1].height, 12);

        let given = give(
            &SEED,
            (&coin(3, 10_000), oars(30)),
            &seller.public,
            (TOutput { value: 10_000, t_addr: THEIRS }, home),
            (900, 9),
            [8; 32],
        );
        block(&mut seller, &[&given.unwrap()], 13);
        assert_eq!((words(&seller).pop(), told(&seller).pop()), (Some("given"), Some((0, [0, 0, 900], Some(THEIRS)))));
        assert_eq!(seller.copied().unwrap().history, seller.history);
        block(&mut seller, &[&tx(&[4], vec![(home, 9_500, None)])], 14);
        assert_eq!(words(&seller).pop(), Some("gone"), "in a transaction that carries nothing");
        for (at, (did, word)) in WORDS.into_iter().enumerate() {
            let told = Told { did, ..seller.history[2].clone() };
            assert_eq!((did.word(), read(&kept(std::slice::from_ref(&told)))), (word, Some(vec![told])), "{at}");
        }
    }
}
