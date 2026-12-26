//! Contracts ready to use, for payments in the public pool (spec: "Contracts"): an offer, whole, in parts or to one
//! buyer, an escrow with an arbiter, a payment held until a height, a payment that recurs, a signed payout with a cap,
//! a token with a most, a receipt and a pass; a draw by a block not yet mined, a recipe, a thing lent, an auction and an
//! auction by sealed bids. Each function gives a contract's code; its address is `keys::t_contract` of that code, and
//! coins sent there are spent as the code allows.
//!
//! All keep the same rules. The caller's first argument is the place of the contract's coin among those spent, and
//! what the contract is owed is read at that same place among those made, so one coin made never answers two
//! contracts. A transaction spends one coin of a contract's at a time, or two that the code checks each, as an
//! auction's end does. A person's word to a contract is their signature over [`word`], which names the contract and
//! the transaction: a signed call is the place, the signature and its key. Code that issues counts all it issues,
//! and code that issues nothing refuses anything of its own made. No fee or amount of dust is written into code:
//! whoever calls adds a coin of their own for the fee.

use crate::{BURIED, KIND, op};
use core::num::{NonZeroU8, NonZeroU64};
use hash::{Digest, Tag, hash};
use keys::{T_KEY, TAddr};
use tx::Asset;

/// A key as code knows it: its hash. Code carries this in place of the key's 2,592 bytes.
#[must_use]
pub fn key(ml_dsa: &[u8; T_KEY]) -> Digest {
    hash(Tag::Contract, &[ml_dsa])
}

/// What a person signs, with `keys::contract_sign`, to give their word to `contract` for the transaction `tx`.
#[must_use]
pub fn word(contract: &TAddr, tx: &Digest) -> Digest {
    hash(Tag::Contract, &[&[&contract[..], tx].concat()])
}

/// An escrow: a coin held between a buyer and a seller, each an address and a [`key`]. The coin goes whole, with
/// the token or object it carries if it carries one, so the same escrow holds any of the three.
///
/// Called with the place alone, from `height` on, it pays the buyer back. Called with the place, a signature and
/// its key: the buyer's word pays the seller, the seller's pays the buyer, and the arbiter's pays either of the
/// two and nobody else.
#[must_use]
pub fn escrow(buyer: (&TAddr, &Digest), seller: (&TAddr, &Digest), arbiter: &Digest, height: u64) -> Vec<u8> {
    let either = [pays(seller.0), pays(buyer.0), vec![op::EITHER]].concat();
    let judged = [
        [is(buyer.1), pays(seller.0), vec![op::BOTH]].concat(),
        [is(seller.1), pays(buyer.0), vec![op::BOTH, op::EITHER]].concat(),
        [is(arbiter), either, vec![op::BOTH, op::EITHER]].concat(),
    ];
    let late = [from(height), must(&[pays(buyer.0)])].concat();
    [vec![KIND], whole(), when(&alone(), &late), unless(&alone(), &[signed(), must(&judged)].concat())].concat()
}

/// A payment held until a height: from `height` on anyone hands the coin to `to`, whole and with what it carries,
/// called with the place alone. Until it is handed over, the payer's word, the place with a signature and its
/// [`key`], takes it back.
#[must_use]
pub fn held(to: &TAddr, payer: &Digest, height: u64) -> Vec<u8> {
    let due = [whole(), from(height), must(&[pays(to)])].concat();
    [vec![KIND], when(&alone(), &due), unless(&alone(), &[must(&[is(payer)]), signed(), none_made()].concat())].concat()
}

/// A payment that recurs: the receiver takes `amount` each `period` blocks from coins the payer set aside.
///
/// The coin lies at the contract's address and carries an object of the contract's whose 8 bytes are the height
/// the next payment is due from. The receiver's word takes `amount` from it once that height has come, leaving the
/// rest there with the height one period on. The payer's word does anything with it: opens it, adds to it, ends it.
/// Both are called with the place, a signature and its [`key`].
#[must_use]
pub fn recurring(payer: &Digest, receiver: &Digest, amount: u64, period: u64) -> Vec<u8> {
    let due = |list| [record(at(op::CARRIES, list)), number_at(52)].concat();
    let takes = [
        one_spent(),
        must(&[at(op::ADDRESS, 1), vec![op::CONTRACT, op::SAME]]),
        must(&[vec![op::OURS, 1], number(1), vec![op::SAME]]),
        [due(0), must(&[vec![op::COPY, 0, op::FIRST, op::SWAP, op::LESS, op::NOT]])].concat(),
        [number(period), vec![op::ADD]].concat(),
        must(&[due(1), vec![op::SAME]]),
        must(&[at(op::COINS, 1), number(amount), vec![op::ADD], at(op::COINS, 0), vec![op::LESS, op::NOT]]),
    ];
    let known = [is(payer), is(receiver), vec![op::EITHER]].concat();
    [vec![KIND], signed(), must(&[known]), when(&is(receiver), &takes.concat())].concat()
}

/// An offer: the coin at the contract's address, with what it carries, is whoever's pays `seller` the price.
///
/// Called with the place alone, it lets the coin go anywhere where the coin made at its place is the seller's, holds
/// `price` at least and carries nothing. The seller's word, the place with a signature and its [`key`], takes the
/// offer back.
#[must_use]
pub fn offer(seller: (&TAddr, &Digest), price: u64) -> Vec<u8> {
    sells(seller.1, &[one_spent(), none_made(), paid(seller.0, number(price))].concat())
}

/// The most coins a purchase from an [`offer_in_parts`] makes where it leaves a part.
pub const COINS: u64 = 16;

/// An offer of a token sold in parts, at `price` for each whole unit: `least` at a time or more, or all that is left.
///
/// Each part bought makes the offer's coin again, so for that block it keeps out every other buyer and the seller:
/// without a least amount, one unit bought in every block would hold the offer shut for the fee alone. And whoever
/// spends the coin next may have to be shown the transaction that made it, so one that leaves a part makes [`COINS`]
/// coins at most, and with the offer's coin its last spends fewer.
///
/// Called with the place alone. The coin made at the place is the seller's, holds `price` for each unit bought and
/// carries nothing. What is left of the token is made again after it, at the contract's address, with the coins the
/// offer held; the offer is then the last coin spent. Where nothing is made at the contract's address, all that the
/// offer holds is bought. The seller's word takes it back, as an [`offer`].
#[must_use]
pub fn offer_in_parts(seller: (&TAddr, &Digest), price: u64, least: NonZeroU64) -> Vec<u8> {
    // A token on the wire: 0, its issuer, name, marks and places, 67 bytes in all, then the amount.
    let token = |carried: Vec<u8>| [carried, number(0), number(67), vec![op::PART]].concat();
    let amount = |carried: Vec<u8>| [carried, number_at(67)].concat();
    let costs = |bought: Vec<u8>| paid(seller.0, [bought, number(price), vec![op::MUL]].concat());
    let (held, left) = (|| at(op::CARRIES, 0), || next(op::CARRIES, 1));
    let bought = || [amount(held()), amount(left()), vec![op::SUB]].concat();
    let part = [
        last(),
        must(&[vec![op::COUNT, 1], number(COINS + 1), vec![op::LESS]]),
        here(next(op::ADDRESS, 1)),
        same(token(left()), token(held())),
        no_less(bought(), number(least.get())),
        no_less(next(op::COINS, 1), at(op::COINS, 0)),
        costs(bought()),
    ];
    let is_token = same([held(), number(0), number(1), vec![op::PART]].concat(), bytes(&[0]));
    let all = same_as(&[op::HELD, 1], 0);
    let buy = [one_spent(), none_made(), is_token, when(&all, &costs(amount(held()))), unless(&all, &part.concat())];
    sells(seller.1, &buy.concat())
}

/// An offer to one buyer: as an [`offer`], and what the coin carries goes whole to `buyer`, whoever pays.
///
/// Called with the place alone, as the last coin spent: the coin made at the place is the price, the one after it
/// the buyer's, with all that the offer held.
#[must_use]
pub fn offer_to(seller: (&TAddr, &Digest), buyer: &TAddr, price: u64) -> Vec<u8> {
    let goes = [
        last(),
        same(next(op::ADDRESS, 1), bytes(buyer)),
        same(next(op::CARRIES, 1), at(op::CARRIES, 0)),
        no_less(next(op::COINS, 1), at(op::COINS, 0)),
    ];
    sells(seller.1, &[one_spent(), none_made(), paid(seller.0, number(price)), goes.concat()].concat())
}

/// A signed payout with a cap: `payer`'s word issues the contract's token `name`, with its marks and places, to as
/// many coins as the transaction makes, and `most` at most in one transaction. Nothing else of the contract's is
/// made with it.
///
/// Called with a place, which it does not read, a signature and its [`key`]. The cap is a transaction's: a
/// [`token`] bounds all that is ever issued.
#[must_use]
pub fn payout(payer: &Digest, name: &[u8; 16], (marks, places): (u8, u8), most: u64) -> Vec<u8> {
    let named = bytes(&[&name[..], &[marks, places]].concat());
    let within = [named.clone(), vec![op::TOTAL, 1], number(most), vec![op::SWAP, op::LESS, op::NOT]].concat();
    let only = [named, vec![op::OF, 1, op::OURS, 1, op::SAME]].concat();
    [vec![KIND], signed(), must(&[is(payer)]), must(&[within]), must(&[only])].concat()
}

/// A token with a most: `issuer`'s word issues the contract's token `name`, with its marks and places, and never
/// more than `most` in all.
///
/// What was issued is counted in an object at the contract's address, 8 bytes. The count is made once, at 0, by
/// the transaction that spends the coin `born_of` (a transaction's ID and a place in it), called with the place of
/// that coin alone; the count is made at the same place. Every issue, called with the count's place, a signature
/// and its [`key`], spends the count and makes it again there, higher by all the issue made.
#[must_use]
pub fn token(
    issuer: &Digest,
    name: &[u8; 16],
    (marks, places): (u8, u8),
    most: u64,
    born_of: (&Digest, u32),
) -> Vec<u8> {
    let named = bytes(&[&name[..], &[marks, places]].concat());
    let count = |list| [record(at(op::CARRIES, list)), number_at(52)].concat();
    let kept = must(&[at(op::ADDRESS, 1), vec![op::CONTRACT, op::SAME]]);
    let birth = [
        must(&[
            arg(0),
            vec![op::AS_NUMBER, op::FROM],
            bytes(&[&born_of.0[..], &born_of.1.to_le_bytes()].concat()),
            vec![op::SAME],
        ]),
        kept.clone(),
        must(&[count(1), number(0), vec![op::SAME]]),
        must(&[vec![op::OURS, 1], number(1), vec![op::SAME]]),
    ];
    let issue = [
        signed(),
        must(&[is(issuer)]),
        one_spent(),
        kept,
        [count(0), named.clone(), vec![op::TOTAL, 1, op::ADD]].concat(),
        must(&[vec![op::COPY, 0], number(most), vec![op::SWAP, op::LESS, op::NOT]]),
        must(&[count(1), vec![op::SAME]]),
        must(&[named, vec![op::OF, 1], number(1), vec![op::ADD, op::OURS, 1, op::SAME]]),
    ];
    [vec![KIND], when(&alone(), &birth.concat()), unless(&alone(), &issue.concat())].concat()
}

/// A receipt: whoever pays into the contract takes an object of the contract's that says how much, in the same
/// transaction, and so holds proof of the payment that anyone can check.
///
/// Called with the place alone: the coin made at the place is the payment, at the contract's address, and the coin
/// made after it carries the receipt, 8 bytes, the payment's amount. The seller's word, the place with a signature
/// and its [`key`], takes the payments out.
#[must_use]
pub fn receipt(seller: &Digest) -> Vec<u8> {
    sold(seller, &at(op::COINS, 1), &[])
}

/// A pass good until a height: whoever pays `price` into the contract takes an object of the contract's whose 8
/// bytes are the height it is good until, `term` blocks after the height the transaction is valid from. A
/// transaction is mined at that height or later, so no pass is good for longer than its term.
///
/// Called as a [`receipt`] is. Whoever holds the pass shows it by signing in with the address it lies at.
#[must_use]
pub fn pass(seller: &Digest, price: u64, term: u64) -> Vec<u8> {
    let until = [vec![op::FIRST], number(term), vec![op::ADD]].concat();
    sold(seller, &until, &must(&[at_least(at(op::COINS, 1), price)]))
}

/// A draw by a block not yet mined: one of `choices` numbers is drawn for a holder by the chance of a block nobody
/// knew when the draw was made, `wait` blocks above the height the draw names.
///
/// A draw is an object of the contract's at the contract's address: the height it names, its holder's address,
/// then the numbers, 8 bytes each. The maker's word, the place with a signature and its [`key`], makes one at the
/// place, naming no height below its block's, so the block that settles it is not yet mined. Anyone settles it,
/// with the place alone, once that block lies deep enough to be read: the coin goes whole to the holder, carrying
/// an object whose 8 bytes are the number drawn. Its holder cannot leave a draw unsettled, and the chain shows
/// that block for good, so a draw never runs out. An object's 1,024 bytes hold 121 numbers at most.
#[must_use]
pub fn draw(maker: &Digest, choices: NonZeroU8, wait: u64) -> Vec<u8> {
    let long = 56 + 8 * u16::from(choices.get());
    let make = [
        signed(),
        must(&[is(maker)]),
        must(&[vec![op::HELD, 0], number(0), vec![op::SAME]]),
        must(&[vec![op::OURS, 1], number(1), vec![op::SAME]]),
        must(&[at(op::ADDRESS, 1), vec![op::CONTRACT, op::SAME]]),
        must(&[ours(at(op::CARRIES, 1), long), number_at(52), vec![op::HEIGHT, op::LESS, op::NOT]]),
    ];
    let drawn = [
        [vec![op::COPY, 0], number_at(52), number(wait), vec![op::ADD, op::BLOCK, op::COPY, 1, op::JOIN, op::HASH]]
            .concat(),
        [
            number_at(0),
            number(u64::from(choices.get())),
            vec![op::REM],
            number(8),
            vec![op::MUL],
            number(108),
            vec![op::ADD],
        ]
        .concat(),
        [vec![op::COPY, 1, op::SWAP], number(8), vec![op::PART, op::AS_NUMBER]].concat(),
    ];
    let settle = [
        one_spent(),
        must(&[vec![op::OURS, 1], number(1), vec![op::SAME]]),
        must(&[at(op::COINS, 1), at(op::COINS, 0), vec![op::LESS, op::NOT]]),
        ours(at(op::CARRIES, 0), long),
        must(&[vec![op::COPY, 0], number(60), number(48), vec![op::PART], at(op::ADDRESS, 1), vec![op::SAME]]),
        [record(at(op::CARRIES, 1)), vec![op::DROP]].concat(),
        // The block is read last: a no after it blames nobody, so all a caller could get wrong but the number drawn
        // is checked before.
        drawn.concat(),
        must(&[record(at(op::CARRIES, 1)), number_at(52), vec![op::SAME]]),
        vec![op::DROP],
    ];
    [vec![KIND], when(&alone(), &settle.concat()), unless(&alone(), &make.concat())].concat()
}

/// A recipe: whoever holds the contract's token `used` turns it into its token `made`, `cost` of the one for
/// `gain` of the other, once or many times over in a transaction, and makes nothing else of the contract's. A turn
/// spends no coin at the contract's address, so what lies there, a reserve the maker keeps, is the maker's.
///
/// A cost of 0 would make the one token from nothing, so it is none. Called with a place alone, which it does not
/// read. The maker's word, a place with a signature and its [`key`],
/// issues either token: what there is to use up comes from it.
#[must_use]
pub fn recipe(maker: &Digest, used: &[u8; 18], made: &[u8; 18], cost: NonZeroU64, gain: u64) -> Vec<u8> {
    let sum = |token: &[u8; 18], list| [bytes(token), vec![op::TOTAL, list]].concat();
    let gone = [sum(used, 0), sum(used, 1), vec![op::SUB]].concat();
    let come = [sum(made, 1), sum(made, 0), vec![op::SUB]].concat();
    let both = [bytes(used), vec![op::OF, 1], bytes(made), vec![op::OF, 1, op::ADD]].concat();
    let turn = [
        must(&[vec![op::HELD, 0], number(0), vec![op::SAME]]),
        must(&[number(0), come.clone(), vec![op::LESS]]),
        must(&[gone, number(gain), vec![op::MUL], come, number(cost.get()), vec![op::MUL, op::SAME]]),
        must(&[both, vec![op::OURS, 1, op::SAME]]),
    ];
    [vec![KIND], when(&alone(), &turn.concat()), unless(&alone(), &[must(&[is(maker)]), signed()].concat())].concat()
}

/// A thing lent: a coin, with the token or object it carries, lies at the contract's address until `until`, and
/// from then on anyone hands it back to `owner`, whole, with the place alone. Nothing moves it before.
///
/// The code names the borrower and does nothing with the name: the address is of this owner, this borrower and
/// this height and no other, so whoever knows the three finds the thing there and knows for whom it is held.
#[must_use]
pub fn lent(owner: &TAddr, borrower: &TAddr, until: u64) -> Vec<u8> {
    [vec![KIND], bytes(borrower), vec![op::DROP], whole(), from(until), must(&[pays(owner)])].concat()
}

/// An auction: `item`, a token or an object, goes to whoever bids most for it before the height `end`, the bid
/// goes to `seller`, and each bidder outbid has their coins again in the transaction that outbids them.
///
/// The standing bid is one coin at the contract's address, carrying an object of the contract's whose 48 bytes are
/// its bidder's address. Every call names a place, and which call it is follows from how many coins of the
/// contract's the transaction spends:
///
/// - None: the auction opens, once, in the transaction that spends the coin `born_of` at the place. It makes the
///   first standing bid at the place and the coin that carries `item` after it, both at the contract's address. The
///   first bid is the opener's own, so it is the least the thing goes for, and it names who has the thing again if
///   nobody bids.
/// - One, the standing bid, at the place, in a block below `end`: a bid. The coin made at the place gives the
///   bidder outbid all of theirs back; the new standing bid is made after it and holds `step` more at least.
/// - Two, the thing at the place and the standing bid after it, from `end` on: the end, by anyone. The thing goes
///   whole to the last bidder, at the place, and the bid to `seller`, after it.
#[must_use]
pub fn auction(seller: &TAddr, item: &Asset, born_of: (&Digest, u32), end: u64, step: NonZeroU64) -> Vec<u8> {
    let bidder = |carried: Vec<u8>| [ours(carried, 48), number(52), number(48), vec![op::PART]].concat();
    let stands = |carried: Vec<u8>| [bidder(carried), vec![op::DROP]].concat();
    let is_item = |carried: Vec<u8>| must(&[carried, bytes(&item.encode()), vec![op::SAME]]);
    let one = must(&[vec![op::OURS, 1], number(1), vec![op::SAME]]);
    let born = bytes(&[&born_of.0[..], &born_of.1.to_le_bytes()].concat());
    let opens = [
        must(&[arg(0), vec![op::AS_NUMBER, op::FROM], born, vec![op::SAME]]),
        here(at(op::ADDRESS, 1)),
        stands(at(op::CARRIES, 1)),
        here(next(op::ADDRESS, 1)),
        is_item(next(op::CARRIES, 1)),
        one.clone(),
    ];
    let raised = [at(op::COINS, 0), number(step.get()), vec![op::ADD]].concat();
    // The height last: a no before it blames its sender, and only a bid the tip has passed is another tip's yes.
    let outbids = [
        here(at(op::ADDRESS, 0)),
        must(&[bidder(at(op::CARRIES, 0)), at(op::ADDRESS, 1), vec![op::SAME]]),
        no_less(at(op::COINS, 1), at(op::COINS, 0)),
        bare(at(op::CARRIES, 1)),
        here(next(op::ADDRESS, 1)),
        stands(next(op::CARRIES, 1)),
        no_less(next(op::COINS, 1), raised),
        one,
        must(&[vec![op::HEIGHT], number(end), vec![op::LESS]]),
    ];
    let closes = [
        from(end),
        here(at(op::ADDRESS, 0)),
        here(next(op::ADDRESS, 0)),
        is_item(at(op::CARRIES, 0)),
        is_item(at(op::CARRIES, 1)),
        no_less(at(op::COINS, 1), at(op::COINS, 0)),
        must(&[bidder(next(op::CARRIES, 0)), at(op::ADDRESS, 1), vec![op::SAME]]),
        must(&[next(op::ADDRESS, 1), bytes(seller), vec![op::SAME]]),
        no_less(next(op::COINS, 1), next(op::COINS, 0)),
        bare(next(op::CARRIES, 1)),
        none_made(),
    ];
    [
        vec![KIND],
        must(&[vec![op::HELD, 0], number(3), vec![op::LESS]]),
        when(&spends(0), &opens.concat()),
        when(&spends(1), &outbids.concat()),
        when(&spends(2), &closes.concat()),
    ]
    .concat()
}

/// The terms of an auction by sealed bids ([`sealed`]).
#[derive(Clone, Copy)]
pub struct Sealed {
    /// The height from which no bid is made. Bids are opened from `BURIED` blocks after it, when the last bids are
    /// too deep to be mined again by who has seen an amount.
    pub close: u64,
    /// How many heights the openings take, [`REVEAL`] at least.
    pub reveal: u64,
    /// How many heights more there are to put up the best bid opened, before the auction ends: [`SPARE`] at least
    /// beside one for every amount a bid can be. A height is a step of time, and one that passes with no block takes
    /// no bid.
    pub settle: u64,
    /// What every bid holds, the most any bid can be.
    pub deposit: u64,
    /// What each bid is a whole multiple of; a hundredth of the deposit where the seller has no reason for another.
    pub tick: u64,
    /// What a bid never opened leaves the seller, of its deposit.
    pub kept: u64,
}

/// The fewest heights the openings of an auction by sealed bids take: in fewer a bidder may find no room for theirs.
pub const REVEAL: u64 = 100;
/// The heights an auction by sealed bids has to put up its best bid beside those that lower ones can take.
pub const SPARE: u64 = 20;
/// The most heights an auction by sealed bids takes from its first opening to its end, 30 days of the main network's:
/// an opened bid that never stood has its coins again only then.
pub const LONGEST: u64 = 8_640;

impl Sealed {
    /// The heights the openings begin and end at and the one the auction ends at, or `None` if the terms are a trap:
    /// a bid that no call can move, a tick no bid can be, openings too short to reach, fewer heights to settle than
    /// lower bids can hold the best one off for, or deposits held longer than [`LONGEST`], as a tick of one unit
    /// would. The one place that says which terms are good, for [`sealed`] and for who bids.
    #[must_use]
    pub fn heights(&self) -> Option<[u64; 3]> {
        let rises = self.deposit.checked_div(self.tick)?;
        let fair = rises >= 1
            && (1..=self.deposit).contains(&self.kept)
            && self.reveal >= REVEAL
            && self.settle >= rises.checked_add(SPARE)?
            && self.reveal.checked_add(self.settle)? <= LONGEST;
        let opens = self.close.checked_add(BURIED)?;
        let shown = opens.checked_add(self.reveal)?;
        fair.then_some([opens, shown, shown.checked_add(self.settle)?])
    }
}

/// Bytes of a sealed bid's data: its hash, then its bidder's address.
const HIDDEN: u16 = 112;
/// Of an opened bid's: its amount, then its bidder's address.
const OPENED: u16 = 56;
/// Of the standing bid's: the same, and a last byte nothing reads.
const STANDING: u16 = 57;

/// An auction by sealed bids: `item`, a token or an object, goes to whoever bid most, the amount to `seller`, and
/// no bid's amount is seen before the close. Each bid is a deposit of the same size at the contract's address with a
/// hash of its amount, a secret and the bidder's address, opened after the close. `None` if the terms are a trap.
///
/// An opening spends its own bid and no other coin of the contract's, so any number are mined in one block and no
/// bidder waits on another: only a bid nobody opened loses `kept`. What the bids are compared in, the standing bid,
/// is one coin, spent once a block at most; only the best bid must come to it, by anyone's call, the seller's too.
/// Lower ones put up before it only rise, a `tick` at least each, so they run out before `settle` does.
///
/// The contract's objects are told apart by their length. A sealed bid, 112 bytes: `HASH(contract ‖ amount ‖ secret ‖
/// bidder)` with the amount as 8 bytes, then the bidder's address. An opened bid, 56: its amount, then its bidder's
/// address. The standing bid, 57: the same and a last byte nothing reads. Every call names a place, and which call it
/// is follows from the contract's coins it spends:
///
/// - None, the standing bid made at the place, in a block below `close`: the start, once, since it spends the coin
///   `born_of` at the place. The bidder is `seller` and the amount what the thing goes for more than, held in that
///   coin, and the coin that carries `item` is made after it, both at the contract's address.
/// - None, otherwise, in a block below `close`: a bid. The coin made at the place holds `deposit` exactly and carries
///   the sealed bid.
/// - One, a sealed bid, with the amount and the secret as the call's second and third arguments, while bids are
///   opened: an opening. The hash holds, the amount is a multiple of `tick` within the deposit, and the opened bid
///   is made at the place with the same coins.
/// - One, a sealed bid, with the place alone, once the openings end, by anyone: never opened. It is the last coin
///   spent. Its bidder has its deposit again but `kept`, at the place, and `seller` has `kept`, after it.
/// - One, an opened bid, from the end on, by anyone: its bidder has all its coins again, at the place.
/// - Two, an opened bid at the place and the standing bid after it, by anyone: the opened one is more, so it is the
///   standing bid at the place with its coins, and the one it beats has its coins again after it.
/// - Two, the standing bid at the place and the thing after it, from the end on, by anyone. The thing goes to the
///   bidder at the place, with all that the two held but the amount, which goes to `seller` after it.
#[must_use]
pub fn sealed(seller: &TAddr, item: &Asset, born_of: (&Digest, u32), terms: Sealed) -> Option<Vec<u8>> {
    let [opens, shown, end] = terms.heights()?;
    let one = must(&[vec![op::OURS, 1], number(1), vec![op::SAME]]);
    // The height last, here and in an opening: a no before it blames its sender.
    let below = |height| must(&[vec![op::HEIGHT], number(height), vec![op::LESS]]);
    let born = bytes(&[&born_of.0[..], &born_of.1.to_le_bytes()].concat());
    let starts = [
        must(&[arg(0), vec![op::AS_NUMBER, op::FROM], born, vec![op::SAME]]),
        here(at(op::ADDRESS, 1)),
        same(bidder(at(op::CARRIES, 1), STANDING), bytes(seller)),
        no_less(at(op::COINS, 1), amount(at(op::CARRIES, 1), STANDING)),
        here(next(op::ADDRESS, 1)),
        same(next(op::CARRIES, 1), bytes(&item.encode())),
        one.clone(),
        below(terms.close),
    ];
    let bids = [
        here(at(op::ADDRESS, 1)),
        [part(at(op::CARRIES, 1), HIDDEN, 0, 64), vec![op::DROP]].concat(),
        same(at(op::COINS, 1), number(terms.deposit)),
        one.clone(),
        below(terms.close),
    ];
    let hidden_bidder = part(at(op::CARRIES, 0), HIDDEN, 64, 48);
    let opening = [
        from(opens),
        here(at(op::ADDRESS, 0)),
        same(
            [&[op::CONTRACT][..], &arg(1), &[op::JOIN], &arg(2), &[op::JOIN], &hidden_bidder, &[op::JOIN, op::HASH]]
                .concat(),
            part(at(op::CARRIES, 0), HIDDEN, 0, 64),
        ),
        no_less(at(op::COINS, 0), [arg(1), vec![op::AS_NUMBER]].concat()),
        same([arg(1), vec![op::AS_NUMBER], number(terms.tick), vec![op::REM]].concat(), number(0)),
        here(at(op::ADDRESS, 1)),
        same(part(at(op::CARRIES, 1), OPENED, 0, 56), [arg(1), hidden_bidder.clone(), vec![op::JOIN]].concat()),
        no_less(at(op::COINS, 1), at(op::COINS, 0)),
        one.clone(),
        below(shown),
    ];
    let forfeits = [
        from(shown),
        here(at(op::ADDRESS, 0)),
        last(),
        same(at(op::ADDRESS, 1), hidden_bidder),
        no_less(at(op::COINS, 1), [at(op::COINS, 0), number(terms.kept), vec![op::SUB]].concat()),
        bare(at(op::CARRIES, 1)),
        same(next(op::ADDRESS, 1), bytes(seller)),
        no_less(next(op::COINS, 1), number(terms.kept)),
        bare(next(op::CARRIES, 1)),
        none_made(),
    ];
    let returns = [
        from(end),
        here(at(op::ADDRESS, 0)),
        same(at(op::ADDRESS, 1), bidder(at(op::CARRIES, 0), OPENED)),
        no_less(at(op::COINS, 1), at(op::COINS, 0)),
        bare(at(op::CARRIES, 1)),
        none_made(),
    ];

    let both = |a: &[u8], b: &[u8]| [a, b, &[op::BOTH]].concat();
    let not = |truth: &[u8]| [truth, &[op::NOT]].concat();
    let is_opened = same_as(&[at(op::CARRIES, 0), vec![op::LENGTH]].concat(), 52 + u64::from(OPENED));
    let three = same_as(&[op::ARGS], 3);
    let one_of_ours = [
        when(&three, &opening.concat()),
        when(&both(&is_opened, &not(&three)), &returns.concat()),
        when(&both(&not(&is_opened), &not(&three)), &forfeits.concat()),
    ];
    // Told by what is made: a bid may be made at a place no coin is spent at.
    let is_standing = same_as(&[at(op::CARRIES, 1), vec![op::LENGTH]].concat(), 52 + u64::from(STANDING));
    let none_of_ours = [when(&is_standing, &starts.concat()), unless(&is_standing, &bids.concat())];
    let two_of_ours = [when(&is_opened, &put_up(&one)), unless(&is_opened, &sold_at(seller, item, end))];
    let code = [
        vec![KIND],
        must(&[vec![op::HELD, 0], number(3), vec![op::LESS]]),
        when(&spends(0), &none_of_ours.concat()),
        when(&spends(1), &one_of_ours.concat()),
        when(&spends(2), &two_of_ours.concat()),
    ];
    Some(code.concat())
}

/// An opened bid, at the place, becomes the standing bid in place of the one spent after it, which is less.
fn put_up(one: &[u8]) -> Vec<u8> {
    [
        here(at(op::ADDRESS, 0)),
        here(next(op::ADDRESS, 0)),
        must(&[amount(next(op::CARRIES, 0), STANDING), amount(at(op::CARRIES, 0), OPENED), vec![op::LESS]]),
        here(at(op::ADDRESS, 1)),
        same(part(at(op::CARRIES, 1), STANDING, 0, 56), part(at(op::CARRIES, 0), OPENED, 0, 56)),
        no_less(at(op::COINS, 1), at(op::COINS, 0)),
        same(next(op::ADDRESS, 1), bidder(next(op::CARRIES, 0), STANDING)),
        no_less(next(op::COINS, 1), next(op::COINS, 0)),
        bare(next(op::CARRIES, 1)),
        one.to_vec(),
    ]
    .concat()
}

/// The end of an auction by sealed bids: the standing bid, at the place, and the thing after it are settled.
fn sold_at(seller: &TAddr, item: &Asset, end: u64) -> Vec<u8> {
    let item = bytes(&item.encode());
    [
        from(end),
        here(at(op::ADDRESS, 0)),
        here(next(op::ADDRESS, 0)),
        same(next(op::CARRIES, 0), item.clone()),
        same(at(op::ADDRESS, 1), bidder(at(op::CARRIES, 0), STANDING)),
        same(at(op::CARRIES, 1), item),
        // The bidder has what the two held but the amount: added on its side, so nothing is taken below 0.
        no_less(
            [at(op::COINS, 1), amount(at(op::CARRIES, 0), STANDING), vec![op::ADD]].concat(),
            [at(op::COINS, 0), next(op::COINS, 0), vec![op::ADD]].concat(),
        ),
        same(next(op::ADDRESS, 1), bytes(seller)),
        no_less(next(op::COINS, 1), amount(at(op::CARRIES, 0), STANDING)),
        bare(next(op::CARRIES, 1)),
        none_made(),
    ]
    .concat()
}

/// The `of` bytes at `from` in the data of what `carried` leaves, an object of this contract's of `long` bytes.
fn part(carried: Vec<u8>, long: u16, from: u64, of: u64) -> Vec<u8> {
    [ours(carried, long), number(52 + from), number(of), vec![op::PART]].concat()
}

/// The amount of an opened or a standing bid.
fn amount(carried: Vec<u8>, long: u16) -> Vec<u8> {
    [part(carried, long, 0, 8), vec![op::AS_NUMBER]].concat()
}

/// The bidder of an opened or a standing bid.
fn bidder(carried: Vec<u8>, long: u16) -> Vec<u8> {
    part(carried, long, 8, 48)
}

/// Reads one thing of the coin after the place the caller names, among those spent (0) or made (1).
fn next(read: u8, list: u8) -> Vec<u8> {
    [arg(0), vec![op::AS_NUMBER], number(1), vec![op::ADD, read, list]].concat()
}

/// Whether the transaction spends `n` coins of the contract's.
fn spends(n: u64) -> Vec<u8> {
    same_as(&[op::HELD, 0], n)
}

/// Whether what `read` leaves is the number `n`.
fn same_as(read: &[u8], n: u64) -> Vec<u8> {
    [read, &number(n), &[op::SAME]].concat()
}

/// Refuses unless `address` leaves the contract's own.
fn here(address: Vec<u8>) -> Vec<u8> {
    must(&[address, vec![op::CONTRACT, op::SAME]])
}

/// Refuses unless `one` and `other` leave the same.
fn same(one: Vec<u8>, other: Vec<u8>) -> Vec<u8> {
    must(&[one, other, vec![op::SAME]])
}

/// Refuses if `more` leaves less than `than` does.
fn no_less(more: Vec<u8>, than: Vec<u8>) -> Vec<u8> {
    must(&[more, than, vec![op::LESS, op::NOT]])
}

fn number(n: u64) -> Vec<u8> {
    [&[op::NUMBER][..], &n.to_le_bytes()].concat()
}

fn bytes(b: &[u8]) -> Vec<u8> {
    let long = u16::try_from(b.len()).unwrap_or(u16::MAX);
    [&[op::BYTES][..], &long.to_le_bytes(), b].concat()
}

fn must(truth: &[Vec<u8>]) -> Vec<u8> {
    [truth.concat(), vec![op::MUST]].concat()
}

/// `body`, run only where `truth` leaves 1.
fn when(truth: &[u8], body: &[u8]) -> Vec<u8> {
    unless(&[truth, &[op::NOT]].concat(), body)
}

/// `body`, passed over where `truth` leaves 1.
fn unless(truth: &[u8], body: &[u8]) -> Vec<u8> {
    let far = u16::try_from(body.len()).unwrap_or(u16::MAX);
    [truth, &[op::SKIP_IF], &far.to_le_bytes(), body].concat()
}

fn arg(n: u64) -> Vec<u8> {
    [number(n), vec![op::ARG]].concat()
}

/// Whether the call has the place and nothing else.
fn alone() -> Vec<u8> {
    [vec![op::ARGS], number(1), vec![op::SAME]].concat()
}

/// Reads one thing of the coin at the place the caller names, among those spent (0) or made (1).
fn at(read: u8, list: u8) -> Vec<u8> {
    [arg(0), vec![op::AS_NUMBER, read, list]].concat()
}

/// Whether the coin made at the place is `to`'s.
fn pays(to: &TAddr) -> Vec<u8> {
    [at(op::ADDRESS, 1), bytes(to), vec![op::SAME]].concat()
}

/// Refuses unless the coin made at the place is `to`'s, holds what `price` leaves at least, and carries nothing.
fn paid(to: &TAddr, price: Vec<u8>) -> Vec<u8> {
    [must(&[pays(to)]), no_less(at(op::COINS, 1), price), bare(at(op::CARRIES, 1))].concat()
}

/// Refuses unless `carried` is nothing: asked of each coin somebody is paid by a transaction they do not sign. Only its
/// issuer can take a thing off a coin; until then the coin goes into no note, and a freezable token puts it in that
/// issuer's hands.
fn bare(carried: Vec<u8>) -> Vec<u8> {
    same(carried, bytes(&[]))
}

/// Refuses unless the coin at the place is the last one spent. For a call owed two coins for one: a coin spent after it
/// could be another contract's, content with the second coin made.
fn last() -> Vec<u8> {
    same([arg(0), vec![op::AS_NUMBER], number(1), vec![op::ADD]].concat(), vec![op::COUNT, 0])
}

/// Whether the key the caller brings is `who`.
fn is(who: &Digest) -> Vec<u8> {
    [arg(2), vec![op::HASH], bytes(who), vec![op::SAME]].concat()
}

/// Refuses unless the caller's signature is the word of the key they bring.
fn signed() -> Vec<u8> {
    must(&[arg(2), vec![op::CONTRACT, op::TX, op::JOIN, op::HASH], arg(1), vec![op::SIGNED]])
}

/// Refuses unless the transaction is valid from `height` on, so that no block below it takes it.
fn from(height: u64) -> Vec<u8> {
    must(&[vec![op::FIRST], number(height), vec![op::LESS, op::NOT]])
}

/// Whether what `read` leaves, a number, is `least` at least.
fn at_least(read: Vec<u8>, least: u64) -> Vec<u8> {
    [read, number(least), vec![op::LESS, op::NOT]].concat()
}

/// Refuses anything of the contract's own issue made: a yes to the call is no leave to make tokens under its name.
fn none_made() -> Vec<u8> {
    must(&[vec![op::OURS, 1], number(0), vec![op::SAME]])
}

/// Refuses unless one coin of the contract's is spent, the one at the place.
fn one_spent() -> Vec<u8> {
    [must(&[vec![op::HELD, 0], number(1), vec![op::SAME]]), must(&[at(op::ADDRESS, 0), vec![op::CONTRACT, op::SAME]])]
        .concat()
}

/// Refuses unless that one coin's amount, all of it, and what it carries are in the coin made at its place, and
/// nothing of the contract's own issue is made: a yes to the call is no leave to make tokens under its name.
fn whole() -> Vec<u8> {
    [
        one_spent(),
        none_made(),
        must(&[at(op::COINS, 1), at(op::COINS, 0), vec![op::LESS, op::NOT]]),
        must(&[at(op::CARRIES, 1), at(op::CARRIES, 0), vec![op::SAME]]),
    ]
    .concat()
}

/// Refuses unless what `read` leaves is an object of this contract's with 8 bytes of data; leaves the object's
/// bytes, whose data begins at 52.
fn record(read: Vec<u8>) -> Vec<u8> {
    ours(read, 8)
}

/// Refuses unless what `read` leaves is an object of this contract's with `long` bytes of data; leaves its bytes.
fn ours(read: Vec<u8>, long: u16) -> Vec<u8> {
    let after = [&[0][..], &long.to_le_bytes()].concat();
    let made = [bytes(&[1]), vec![op::CONTRACT, op::JOIN], bytes(&after), vec![op::JOIN, op::SAME]];
    let front = [vec![op::COPY, 0], number(0), number(52), vec![op::PART]];
    let whole = [vec![op::COPY, 0, op::LENGTH], number(52 + u64::from(long)), vec![op::SAME]];
    [read, must(&whole), must(&[front.concat(), made.concat()])].concat()
}

/// The 8 bytes at `from` of the byte string on top, as a number.
fn number_at(from: u64) -> Vec<u8> {
    [number(from), number(8), vec![op::PART, op::AS_NUMBER]].concat()
}

/// What is sold for a payment into the contract: called with the place alone, the coin made at the place is the
/// contract's and carries nothing, the coin made after it carries the one thing of the contract's the transaction makes, an object
/// whose 8 bytes are the number `says` leaves, and no coin of the contract's is spent. The seller's word, the
/// place with a signature and its key, takes the payments out and makes nothing.
fn sold(seller: &Digest, says: &[u8], and: &[u8]) -> Vec<u8> {
    let after = [arg(0), vec![op::AS_NUMBER], number(1), vec![op::ADD, op::CARRIES, 1]].concat();
    let buy = [
        must(&[vec![op::HELD, 0], number(0), vec![op::SAME]]),
        must(&[at(op::ADDRESS, 1), vec![op::CONTRACT, op::SAME]]),
        bare(at(op::CARRIES, 1)),
        must(&[vec![op::OURS, 1], number(1), vec![op::SAME]]),
        must(&[record(after), number_at(52), says.to_vec(), vec![op::SAME]]),
        and.to_vec(),
    ];
    sells(seller, &buy.concat())
}

/// `buy`, called with the place alone; or the seller's word, the place with a signature and its key, for anything that
/// makes nothing of the contract's own issue.
fn sells(seller: &Digest, buy: &[u8]) -> Vec<u8> {
    let take = [must(&[is(seller)]), signed(), none_made()].concat();
    [vec![KIND], when(&alone(), buy), unless(&alone(), &take)].concat()
}
