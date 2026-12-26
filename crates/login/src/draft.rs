//! The transaction that goes with an action, as the site drafts it, and what a wallet compares before it signs. The
//! request names the transaction by its ID, which covers all it spends and makes; the comparison is of that with what the
//! request says, so the person reads the whole of what they sign. A site's server runs the same over its own drafts.

use crate::{Action, Asks, Kind, Request, hex, unhex};
use contract::kit;
use hash::Digest;
use keys::{T_ADDR, T_KEY, TAddr};
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use tx::{Asset, TOutput, Token, Tx};

/// The first line of a draft.
const DRAFT: &str = "null0z draft 1";
/// Most characters in a draft: 64 kB of transactions, in hex.
pub const DRAFTED: usize = 1 << 17;

/// A coin in the open: its amount, and the token or thing it carries.
pub type Held = (u64, Option<Asset>);

/// The transaction of an action, unsigned, with what a wallet needs to compare it with the request.
pub struct Draft {
    /// The transaction: each coin a key signs for named with that key's address, a contract's coin bare. Its calls have
    /// all the site hands them now.
    pub tx: Tx,
    /// The transactions that made the contracts' coins it spends, best without their calls, which no ID holds. An ID names
    /// no address for such a coin, so a draft must show where it lies: the ID of the transaction that made it says so.
    pub made: Vec<Tx>,
    /// The account's ML-DSA-87 key, which the site has from the account's answers: an offer's code holds its hash.
    pub key: [u8; T_KEY],
    /// What the account's address holds beside that key.
    pub other: TAddr,
}

/// What the person is told beside the request itself.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Shown {
    /// The coins that leave, `nlz` at most: those the account can spend freely, deposits it makes among them, and those
    /// that lay under its things and tokens and do not come back.
    pub leaves: u64,
    /// The coins that come to what it can spend freely.
    pub comes: u64,
    /// The coins that go with a thing given or offered, above its deposit.
    pub beside: u64,
    /// What arrives: each thing the account did not have, and what a cancelled offer held.
    pub arrives: Vec<Asset>,
    /// Each thing the request's `what` stands for: as it was spent, or as it comes where the account did not have it.
    pub named: Vec<Asset>,
    /// The number of each thing that comes back as another kind than it was.
    pub turns: Vec<u64>,
}

/// Why a draft is not what its request says.
pub(crate) type No = &'static str;

pub(crate) fn check(good: bool, why: No) -> Result<(), No> {
    good.then_some(()).ok_or(why)
}

impl Draft {
    /// The draft in `text`, in the form [`Draft::text`] writes.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut lines = Some(text).filter(|text| text.len() <= DRAFTED)?.strip_suffix('\n')?.split('\n');
        (lines.next()? == DRAFT).then_some(())?;
        let mut field = |name: &str| lines.next()?.strip_prefix(name)?.strip_prefix(": ");
        let (key, other, drafted) =
            (unhex(field("key")?)?, unhex(field("other")?)?, transaction(field("transaction")?)?);
        let made = lines.map(|line| transaction(line.strip_prefix("made: ")?)).collect::<Option<_>>()?;
        Some(Self { tx: drafted, made, key, other })
    }

    /// The draft as the text a site gives a wallet: lines of hex, the transactions in the form a wallet reads a block in.
    #[must_use]
    pub fn text(&self) -> String {
        let (key, other, drafted) = (hex(&self.key), hex(&self.other), hex(&self.tx.unsigned()));
        let head = format!("{DRAFT}\nkey: {key}\nother: {other}\ntransaction: {drafted}\n");
        self.made.iter().fold(head, |text, made| text + &format!("made: {}\n", hex(&made.unsigned())))
    }

    /// What the draft does, if it is what `request` says and no more. `own` gives a coin at the account's address that
    /// is unspent, under no lock and in no payment that waits, by the wallet's own reading of the chain; `others` says
    /// whether an address is another of the wallet's; `height` is the next block's.
    ///
    /// # Errors
    ///
    /// Why it is not.
    pub fn does(
        &self,
        request: &Request,
        own: impl Fn(&Digest, u32) -> Option<Held>,
        others: impl Fn(&TAddr) -> bool,
        height: u64,
    ) -> Result<Shown, No> {
        let Asks::Approve(action) = &request.asks else { return Err("not an action") };
        let (tx, account) = (&self.tx, &request.address);
        check(action.transaction == Some(tx.id()), "not the transaction the request names")?;
        let plain = !tx.shielded() && tx.bond.is_none() && tx.full.is_none();
        check(plain && tx.not_before <= height, "not a public payment that can go now")?;
        check(keys::t_addr(&self.key, &self.other) == *account, "not the account's key")?;

        let (mut spent, mut lay) = (Vec::new(), None);
        for input in &tx.t_inputs {
            if input.bare() {
                check(lay.is_none(), "spends two contracts' coins")?;
                lay = Some(self.lies(&input.tx, input.index).ok_or("does not show where a contract's coin lies")?);
            } else if input.signer() == *account {
                check(input.locked.is_none(), "spends a coin under a lock")?;
                spent.push(own(&input.tx, input.index).ok_or("spends a coin the account cannot")?);
            } else {
                check(!others(&input.signer()), "spends a coin of another address of the wallet's")?;
            }
        }
        let made: Vec<Made> = tx.t_outputs.iter().enumerate().map(|(at, out)| (out, tx.carried_by(at))).collect();
        let mut does = Does { action, account, key: kit::key(&self.key), draft: self, spent, lay, made, named: None };
        let whole = does.contract()?;
        let mut shown = does.things()?;
        does.tokens()?;
        does.strangers()?;
        does.coins(whole, &mut shown)?;
        Ok(shown)
    }

    /// Where the contract's coin it spends lies, if it spends one and shows that.
    #[must_use]
    pub fn contract(&self) -> Option<TAddr> {
        let input = self.tx.t_inputs.iter().find(|input| input.bare())?;
        Some(self.lies(&input.tx, input.index)?.0)
    }

    /// Where the coin `index` of the transaction `id` lies and what it holds, by a transaction the draft brings.
    fn lies(&self, id: &Digest, index: u32) -> Option<(TAddr, Held)> {
        let made = self.made.iter().find(|made| made.id() == *id)?;
        let at = usize::try_from(index).ok()?;
        let out = made.t_outputs.get(at)?;
        Some((out.t_addr, (out.value, made.carried_by(at).cloned())))
    }
}

/// An output with what it carries.
type Made<'a> = (&'a TOutput, Option<&'a Asset>);

fn transaction(text: &str) -> Option<Tx> {
    Tx::decode_unsigned(&crate::bytes(text)?)
}

/// A thing's number: the 8 bytes after the first of its data, which is its kind.
#[must_use]
pub fn number(thing: &Asset) -> Option<u64> {
    let Asset::Object { data, .. } = thing else { return None };
    Some(u64::from_le_bytes(*data.get(1..)?.first_chunk()?))
}

/// What kind of thing `thing` is: who made it, its marks, and the first byte of its data. It has its number among those.
#[must_use]
pub fn kind(thing: &Asset) -> Option<(TAddr, u8, u8)> {
    let Asset::Object { issuer, marks, data } = thing else { return None };
    Some((*issuer, *marks, *data.first()?))
}

/// What fills the blanks of `code`, one after another, if it is the code `made` gives for some filling. `made` fills each
/// byte of a blank with the one it is given: a byte two fillings share is a byte of the code itself, and any bytes fill a
/// blank, since each is a whole number or a whole hash.
fn blanks(code: &[u8], made: impl Fn(u8) -> Vec<u8>) -> Option<Vec<u8>> {
    let (one, other) = (made(1), made(u8::MAX));
    let fits = code.len() == one.len()
        && code.iter().zip(&one).zip(&other).all(|((is, one), other)| one != other || is == one);
    let blank = code.iter().zip(one.iter().zip(&other)).filter(|(_, (one, other))| one != other);
    fits.then(|| blank.map(|(is, _)| *is).collect())
}

/// A number with `by` in each of its bytes, which is never 0.
fn number_of(by: u8) -> NonZeroU64 {
    NonZeroU64::new(u64::from_le_bytes([by; 8])).unwrap_or(NonZeroU64::MIN)
}

/// The least amount an offer of `count` tokens is sold at a time: a hundredth, rounded up.
#[must_use]
pub fn least(count: u64) -> NonZeroU64 {
    NonZeroU64::new(count.div_ceil(100)).unwrap_or(NonZeroU64::MIN)
}

/// A draft being compared.
struct Does<'a> {
    action: &'a Action,
    account: &'a TAddr,
    key: Digest,
    draft: &'a Draft,
    /// The account's coins it spends.
    spent: Vec<Held>,
    /// The contract's coin it spends, and where that lies.
    lay: Option<(TAddr, Held)>,
    /// The coins it makes.
    made: Vec<Made<'a>>,
    /// The place of the coin that carries something to another than the account, by the request's own word.
    named: Option<usize>,
}

impl Does<'_> {
    /// The contract's coin and the offer: whether all that lay in the coin is the account's to have.
    fn contract(&mut self) -> Result<bool, No> {
        let action = self.action;
        let total = action.total().ok_or("a price that is no amount")?;
        match action.action {
            Kind::Buy => {
                let (seller, account) = (action.to.as_ref().ok_or("no seller")?, *self.account);
                let (at, (value, held)) = self.lay.clone().ok_or("spends no offer")?;
                let whole = self.called(&at, |by| kit::offer_to((seller, &[by; 64]), &account, total)).is_some();
                let any = |by: u8| match action.token {
                    Some(_) => kit::offer_in_parts((seller, &[by; 64]), action.price, number_of(by)),
                    None => kit::offer((seller, &[by; 64]), total),
                };
                let blanks = self.called(&at, any);
                check(whole || blanks.is_some(), "the coin it buys is no offer of the seller's at this price")?;
                let paid = |(out, carried): &Made| out.t_addr == *seller && out.value >= total && carried.is_none();
                check(self.made.iter().any(paid), "does not pay the seller")?;
                let left = match held {
                    Some(Asset::Token(token, amount)) if Some(token) == action.token => {
                        let left = amount.checked_sub(action.count).ok_or("the offer holds less")?;
                        (left > 0).then_some(Asset::Token(token, left))
                    }
                    Some(thing) if number(&thing) == Some(action.object) => None,
                    _ => return Err("the offer holds something else"),
                };
                let there = self.made.iter().filter(|(out, _)| out.t_addr == at).count();
                match &left {
                    None => check(there == 0, "leaves a coin in the offer")?,
                    Some(left) => {
                        // The code of an offer in parts has its least amount before its seller's key.
                        let least = blanks.as_ref().and_then(|blanks| blanks.first_chunk()).copied();
                        let least = least.map(u64::from_le_bytes).ok_or("the offer is not sold in parts")?;
                        check(action.count >= least, "less than the offer sells at a time")?;
                        check(there == 1, "does not leave the rest in the offer")?;
                        self.name(&at, left, value, "does not leave the rest in the offer")?;
                    }
                }
                Ok(left.is_none())
            }
            Kind::Cancel => {
                let (at, (_, held)) = self.lay.clone().ok_or("spends no offer")?;
                let (key, account) = (self.key, *self.account);
                let own = (&account, &key);
                let price = |by: u8| number_of(by).get();
                let is = self.called(&at, |by| kit::offer(own, price(by))).is_some()
                    || self.called(&at, |by| kit::offer_in_parts(own, price(by), number_of(by))).is_some()
                    || self.called(&at, |by| kit::offer_to(own, &[by; T_ADDR], price(by))).is_some();
                check(is, "the coin it takes back is no offer of the account's")?;
                let named = match &held {
                    Some(Asset::Token(token, _)) => Some(*token) == action.token,
                    Some(thing) => number(thing) == Some(action.object),
                    None => false,
                };
                check(named, "the offer holds something else")?;
                Ok(true)
            }
            Kind::Claim => {
                let Some((at, (value, held))) = self.lay.clone() else { return Ok(false) };
                let issuer = action.token.map(|token| token.issuer);
                check(Some(at) == issuer, "spends a contract's coin that is not the token's maker's")?;
                // A maker that has issued all there is hands it out of a coin of its own.
                if let Some(Asset::Token(token, held)) = held.filter(|held| which(held).ok() == action.token) {
                    let left = held.checked_sub(action.count).ok_or("the maker's coin holds less")?;
                    if left > 0 {
                        let left = Asset::Token(token, left);
                        self.name(&at, &left, value, "does not leave the rest with the token's maker")?;
                    }
                }
                Ok(false)
            }
            _ => check(self.lay.is_none(), "spends a contract's coin").map(|()| false),
        }
    }

    /// What fills the blanks of the code it calls the contract at `at` with, if `made` gives that code ([`blanks`]).
    fn called(&self, at: &TAddr, made: impl Fn(u8) -> Vec<u8>) -> Option<Vec<u8>> {
        let mut calls = self.draft.tx.calls.iter();
        blanks(&calls.find(|call| keys::t_contract(&call.code) == *at)?.code, made)
    }

    /// Finds the one coin at `to` that carries `what` and holds `least`, and marks it as named by the request.
    fn name(&mut self, to: &TAddr, what: &Asset, least: u64, why: No) -> Result<(), No> {
        let is = |(out, carried): &Made| out.t_addr == *to && *carried == Some(what) && out.value >= least;
        self.named = Some(self.made.iter().position(is).ok_or(why)?);
        Ok(())
    }

    /// The address a new offer of the account's lies at: the wallet makes its code, so the thing comes back or its price
    /// does. No other contract is offered to, since a wallet cannot say what it does.
    fn offered(&self) -> Option<TAddr> {
        let (own, total) = ((self.account, &self.key), self.action.total()?);
        Some(keys::t_contract(&match &self.action.to {
            Some(buyer) => kit::offer_to(own, buyer, total),
            None if self.action.token.is_some() => {
                kit::offer_in_parts(own, self.action.price, least(self.action.count))
            }
            None => kit::offer(own, total),
        }))
    }

    /// The things, each by its number: the account spends the one the request is on, and in a `use` the one beside it,
    /// and no other.
    fn things(&mut self) -> Result<Shown, No> {
        let action = self.action;
        let thing = |held: &Held| held.1.clone().filter(|asset| matches!(asset, Asset::Object { .. }));
        let gone: Vec<Asset> = self.spent.iter().filter_map(thing).collect();
        let came = self.made.iter().filter(|(out, _)| out.t_addr == *self.account);
        let mut came: Vec<Asset> = came.filter_map(|(out, asset)| thing(&(out.value, asset.cloned()))).collect();
        let mut shown = Shown::default();
        let on = |thing: &Asset| action.what.is_some() && number(thing) == Some(action.object);
        let alone = gone.len() == 1 && on(&gone[0]);
        match action.action {
            Kind::Use => {
                let beside = |thing: &Asset| action.with > 0 && number(thing) == Some(action.with);
                let apart = gone.len() < 2 || gone.len() == 2 && number(&gone[0]) != number(&gone[1]);
                check(apart && gone.iter().all(|thing| on(thing) || beside(thing)), "spends a thing it does not name")?;
                for thing in &gone {
                    let same = |new: &Asset| number(new) == number(thing) && maker(new) == maker(thing);
                    let at = came.iter().position(same).ok_or("a thing does not come back")?;
                    let turned = kind(&came.remove(at)) != kind(thing);
                    shown.turns.extend(number(thing).filter(|_| turned));
                }
            }
            Kind::Give | Kind::Offer if action.what.is_some() => {
                check(alone, "spends a thing it does not name")?;
                let to = if action.action == Kind::Give { action.to } else { self.offered() };
                let value = self.spent.iter().find(|held| held.1.as_ref() == Some(&gone[0])).map_or(0, |held| held.0);
                self.name(&to.ok_or("nowhere to go")?, &gone[0], value, "the thing does not go where it says")?;
                shown.beside = value.saturating_sub(gone[0].deposit());
                check(came.is_empty(), "makes the account a thing")?;
            }
            Kind::Return | Kind::Destroy => {
                check(alone, "spends a thing it does not name")?;
                check(came.is_empty(), "makes the account a thing")?;
            }
            Kind::Buy | Kind::Cancel if action.what.is_some() => {
                let held = self.lay.as_ref().and_then(|(_, held)| held.1.clone());
                check(gone.is_empty(), "spends a thing it does not name")?;
                check(came.len() == 1 && came.first() == held.as_ref(), "what lay in the offer does not come whole")?;
            }
            Kind::Mint => {
                check(gone.is_empty(), "spends a thing it does not name")?;
                check(came.len() == 1 && on(&came[0]), "does not make the thing it names")?;
            }
            _ => check(gone.is_empty() && came.is_empty(), "moves a thing")?,
        }
        let comes = matches!(action.action, Kind::Buy | Kind::Cancel | Kind::Mint);
        shown.named = if comes { came.clone() } else { gone };
        shown.arrives = came;
        if let (Kind::Cancel, Some((_, (_, Some(Asset::Token(token, amount)))))) = (action.action, &self.lay) {
            shown.arrives.push(Asset::Token(*token, *amount));
        }
        Ok(shown)
    }

    /// The account's balance of each token: by what the request says, and no other token's by anything.
    fn tokens(&mut self) -> Result<(), No> {
        let action = self.action;
        let mut off = BTreeMap::<Token, i128>::new();
        let mut add = |asset: Option<&Asset>, sign: i128| {
            if let Some(Asset::Token(token, amount)) = asset {
                *off.entry(*token).or_default() += sign * i128::from(*amount);
            }
        };
        self.spent.iter().for_each(|(_, asset)| add(asset.as_ref(), -1));
        self.made.iter().filter(|(out, _)| out.t_addr == *self.account).for_each(|(_, asset)| add(*asset, 1));
        // What the request says the account has more of is taken off, and what it has less of put back.
        action.pays.iter().for_each(|(amount, token)| add(Some(&Asset::Token(*token, *amount)), 1));
        let on = action.token.map(|token| Asset::Token(token, action.count));
        match action.action {
            Kind::Buy | Kind::Claim => add(on.as_ref(), -1),
            Kind::Offer => add(on.as_ref(), 1),
            Kind::Cancel => add(self.lay.as_ref().and_then(|(_, held)| held.1.as_ref()), -1),
            _ => {}
        }
        check(off.values().all(|amount| *amount == 0), "moves tokens it does not name")?;
        if let (Kind::Offer, Some(on)) = (action.action, &on) {
            let at = self.offered().ok_or("nowhere to go")?;
            self.name(&at, on, 0, "the tokens do not go into the offer")?;
        }
        Ok(())
    }

    /// What carries something and is not the account's: only what the request names. A contract may issue on the word of
    /// a coin of the account's, and what it makes for a stranger changes no balance of the account's.
    fn strangers(&self) -> Result<(), No> {
        let action = self.action;
        let mut paid: Vec<(u64, Token)> = action.pays.clone();
        for (at, (out, asset)) in self.made.iter().enumerate() {
            let Some(asset) = asset else { continue };
            check(maker(asset).0 != *self.account, "makes something in the account's name")?;
            if out.t_addr == *self.account || self.named == Some(at) {
                continue;
            }
            let named = match asset {
                Asset::Token(token, amount) => paid.iter_mut().find(|(_, of)| of == token).is_some_and(|(left, _)| {
                    let rest = left.checked_sub(*amount);
                    *left = rest.unwrap_or(0);
                    rest.is_some()
                }),
                // The count a token's maker keeps of what it issued.
                Asset::Object { issuer, .. } => {
                    let issuer = Some(*issuer);
                    action.action == Kind::Claim
                        && issuer == action.token.map(|token| token.issuer)
                        && issuer == Some(out.t_addr)
                }
            };
            check(named, "sends something to an address it does not name")?;
        }
        Ok(())
    }

    /// The coins, those the account can spend freely and all of them. `whole` says that what lay in a contract's coin is
    /// the account's to have.
    fn coins(&self, whole: bool, shown: &mut Shown) -> Result<(), No> {
        let (action, tx) = (self.action, &self.draft.tx);
        check(action.fee == tx.fee || action.fee == 0, "another fee")?;
        let own = || self.made.iter().filter(|(out, _)| out.t_addr == *self.account);
        let sum = |values: &mut dyn Iterator<Item = u64>| values.map(u128::from).sum::<u128>();
        let bare_in = sum(&mut self.spent.iter().filter(|held| held.1.is_none()).map(|held| held.0));
        let bare_out = sum(&mut own().filter(|(_, asset)| asset.is_none()).map(|(out, _)| out.value));
        // What lies on a thing or a token is the account's too. It goes nowhere but with a thing that goes, and into an
        // offer of tokens as the deposit the request names. Under each no more counts than lay under the same before,
        // and that deposit: coins from under another would go with a thing given, or lie under a token whose maker may
        // take the coin, and nothing would show it.
        let had = || self.spent.iter().chain(self.lay.as_ref().filter(|_| whole).map(|(_, held)| held));
        let on = |(out, asset): &Made| {
            let Some(asset) = asset else { return out.value };
            let same = had().filter(|held| held.1.as_ref().is_some_and(|held| which(held) == which(asset)));
            let lay = same.fold(0u64, |lay, held| lay.saturating_add(held.0));
            out.value.min(lay.saturating_add(action.deposit))
        };
        let with = self.named.filter(|_| self.lay.is_none()).map_or(0, |at| {
            if action.what.is_some() { on(&self.made[at]) } else { self.made[at].0.value.min(action.deposit) }
        });
        let all_in = sum(&mut had().map(|held| held.0));
        let all_out = sum(&mut own().map(on)) + u128::from(with);
        let small = |amount: u128| u64::try_from(amount).map_err(|_| "more coins than there are");
        // A deposit is the account's still, so what else is lost cannot pass for it.
        let lost = all_in.saturating_sub(all_out) + u128::from(action.deposit);
        shown.leaves = small(bare_in.saturating_sub(bare_out).max(lost))?;
        shown.comes = small(bare_out.saturating_sub(bare_in))?;
        check(shown.leaves <= action.nlz, "more coins leave than it says")?;

        // A thousand coins of nearly nothing would cost more to spend than they hold.
        let kinds: Vec<_> = own()
            .filter_map(|(_, asset)| match asset {
                None => Some(None),
                Some(Asset::Token(token, _)) => Some(Some(*token)),
                Some(Asset::Object { .. }) => None,
            })
            .collect();
        let once = kinds.iter().enumerate().all(|(at, kind)| !kinds[..at].contains(kind));
        check(once, "breaks what comes back into several coins")
    }
}

/// What a coin carries, whatever its amount or what a thing says: a token, or a thing by its maker and its number.
fn which(asset: &Asset) -> Result<Token, ((TAddr, u8), Option<u64>)> {
    if let Asset::Token(token, _) = asset { Ok(*token) } else { Err((maker(asset), number(asset))) }
}

/// Who made something, and its marks: with others it is another.
fn maker(asset: &Asset) -> (TAddr, u8) {
    match asset {
        Asset::Token(token, _) => (token.issuer, token.marks),
        Asset::Object { issuer, marks, .. } => (*issuer, *marks),
    }
}

#[cfg(test)]
mod tests;
