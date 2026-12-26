//! A token or an object offered in the open to whoever pays its price (spec: "Contracts"; `contract::kit::offer`), with no
//! site between: the transaction that offers it, by which the seller's words find the offer again on the chain; the offer
//! as text, for whoever may buy; and the transactions that buy it and take it back.

use crate::public::open;
use crate::spending::{funded, total};
use crate::{Ledger, Public, crumbs, t_parse, t_text};
use contract::kit;
use hash::Digest;
use keys::{Seed, T_KEY, T_SIGNATURE, TAddr};
use tx::{Asset, Called, TInput, TOutput, Tx};

/// The first line of an offer's text.
const OFFER: &str = "null0z offer 1";
/// What `reveal` begins with in a transaction that offers, which uses it for nothing else: the price follows, the lowest
/// byte first.
const MARK: &[u8; 8] = b"offer 1\0";

/// What an offer asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// The seller's address, which the price is paid to.
    pub seller: TAddr,
    /// The seller's key as contracts know it ([`kit::key`]): it alone takes the offer back.
    pub key: Digest,
    /// The price of all that is offered, in smallest units.
    pub price: u64,
    /// The one address what is offered goes to, if it is offered to one buyer alone.
    pub buyer: Option<TAddr>,
}

/// An offer the chain holds and what lies in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lot {
    /// What it asks.
    pub offer: Offer,
    /// The coin at the offer's address, its `address` that of the seller.
    pub coin: Public,
    /// What the coin carries.
    pub asset: Asset,
    /// The transaction that offered it, without its keys and signatures.
    made: Vec<u8>,
}

impl Offer {
    /// The offer's contract.
    #[must_use]
    pub fn code(&self) -> Vec<u8> {
        let seller = (&self.seller, &self.key);
        self.buyer.map_or_else(|| kit::offer(seller, self.price), |buyer| kit::offer_to(seller, &buyer, self.price))
    }

    /// The address an item lies at while it is offered.
    #[must_use]
    pub fn at(&self) -> TAddr {
        keys::t_contract(&self.code())
    }

    /// The signed transaction that offers what `held` carries, the `fee` paid from the wallet's plain `coins` and what is
    /// left of them sent to `change`; or `None` if they do not cover it. The price stands in its `reveal`, and one buyer
    /// is paid [`tx::LEAST`] by it: so the seller finds the offer again by its words alone ([`Lot::of`]).
    #[must_use]
    pub fn makes(
        &self,
        seed: &Seed,
        (held, asset): (&Public, Asset),
        coins: &[Public],
        (change, fee, height): (TAddr, u64, u64),
        randomness: [u8; 32],
    ) -> Option<Tx> {
        let told = self.buyer.map(|t_addr| TOutput { value: tx::LEAST, t_addr });
        let left = total(coins)?.checked_sub(fee)?.checked_sub(told.as_ref().map_or(0, |told| told.value))?;
        let back = (left > crumbs(left)).then_some(TOutput { value: left, t_addr: change });
        let to = [TOutput { value: held.value, t_addr: self.at() }].into_iter().chain(told).chain(back).collect();
        let mut tx = open(to, None, fee + crumbs(left), height);
        tx.reveal[..8].copy_from_slice(MARK);
        tx.reveal[8..16].copy_from_slice(&self.price.to_le_bytes());
        tx.carried = vec![(0, asset)];
        Some(funded(seed, (&[std::slice::from_ref(held), coins].concat(), 0), tx, None, randomness))
    }
}

impl Lot {
    /// What `made` offers for the seller of this address and `key`, if it does: the contract at its first output is an offer
    /// of the price in `reveal`, to anyone or to the address its second output pays.
    #[must_use]
    pub fn of(made: &Tx, seller: &TAddr, key: &Digest) -> Option<Self> {
        let (price, rest) = made.reveal.strip_prefix(MARK)?.split_first_chunk()?;
        let price = u64::from_le_bytes(*price);
        (price >= tx::LEAST && rest.iter().all(|byte| *byte == 0)).then_some(())?;
        let ([(0, asset)], [first, others @ ..]) = (&made.carried[..], &made.t_outputs[..]) else { return None };
        let buyers = [None, others.first().map(|told| told.t_addr)].into_iter();
        let offers = buyers.map(|buyer| Offer { seller: *seller, key: *key, price, buyer });
        let offer = offers.into_iter().find(|offer| offer.at() == first.t_addr)?;
        let coin = Public { tx: made.id(), index: 0, address: 0, value: first.value };
        Some(Self { offer, coin, asset: asset.clone(), made: made.unsigned() })
    }

    /// The offer as text.
    #[must_use]
    pub fn text(&self) -> String {
        let (seller, key) = (t_text(&self.offer.seller), login::hex(&self.offer.key));
        format!("{OFFER}\nseller: {seller}\nkey: {key}\nmade: {}\n", login::hex(&self.made))
    }

    /// The offer in `text`, worked out from the transaction the text brings. Whether that is on the chain, and what it
    /// offered still there, is for the chain to say.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let [OFFER, seller, key, made] = text.trim().lines().collect::<Vec<_>>()[..] else { return None };
        let seller = t_parse(seller.strip_prefix("seller: ")?)?;
        let key = login::bytes(key.strip_prefix("key: ")?)?.try_into().ok()?;
        Self::of(&Tx::decode_unsigned(&login::bytes(made.strip_prefix("made: ")?)?)?, &seller, &key)
    }

    /// The transaction that brings what is offered to `home`, for the price or, where `back`, for the seller who takes it
    /// back, in the block at `height`: as yet with none of the wallet's coins, no change, no fee and no word of the seller's.
    #[must_use]
    pub fn takes(&self, home: TAddr, back: bool, height: u64) -> Tx {
        let price = (!back).then_some(TOutput { value: self.offer.price, t_addr: self.offer.seller });
        let to = price.into_iter().chain([TOutput { value: self.coin.value, t_addr: home }]).collect();
        let mut tx = open(to, None, 0, height);
        tx.t_inputs = vec![TInput {
            tx: self.coin.tx,
            index: self.coin.index,
            key: [0; T_KEY].into(),
            other: [0; keys::T_ADDR],
            signature: [0; T_SIGNATURE].into(),
            locked: None,
            fallback: None,
            multi: None,
            unsigned: None,
        }];
        tx.carried = vec![(u16::from(!back), self.asset.clone())];
        // The place of the price, or of what comes back.
        let word = if back { vec![vec![0; T_SIGNATURE], vec![0; T_KEY]] } else { vec![] };
        let args = [vec![0u64.to_le_bytes().to_vec()], word].concat();
        tx.calls = vec![Called { code: self.offer.code(), args }];
        tx
    }
}

/// The transaction `tx` of [`Lot::takes`], the price and the `fee` paid from the wallet's `coins` and what is left of them
/// sent to `change`, signed; where it takes an offer back, with the word of the wallet's address 0 to the contract. `None` if
/// the coins do not cover it.
///
/// A contract reads its own coin and the price at one place, and one that sells to one buyer wants its coin the last spent. So
/// in a purchase what is left comes back before the price, in as many outputs as there are `coins`, each of [`tx::LEAST`] at
/// least.
#[must_use]
pub fn taken(
    seed: &Seed,
    mut tx: Tx,
    coins: &[Public],
    (change, fee): (TAddr, u64),
    randomness: [u8; 32],
) -> Option<Tx> {
    // What carries the item holds the offer's own coins.
    let plain = tx.t_outputs.iter().enumerate().filter(|(at, _)| tx.carried_by(*at).is_none());
    let price = plain.map(|(_, out)| out.value).sum();
    let left = total(coins)?.checked_sub(fee)?.checked_sub(price)?;
    let buys = tx.calls.iter_mut().find(|call| call.args.len() == 1);
    if let Some(call) = buys {
        let place = coins.len() as u64;
        let each = left.checked_div(place).filter(|each| *each >= tx::LEAST)?;
        let back = (0..place).map(|n| if n == 0 { each + left % place } else { each });
        tx.t_outputs = back.map(|value| TOutput { value, t_addr: change }).chain(tx.t_outputs).collect();
        call.args = vec![place.to_le_bytes().to_vec()];
        tx.carried[0].0 += u16::try_from(place).ok()?;
        tx.fee = fee;
    } else {
        tx.fee = fee + crumbs(left);
        tx.t_outputs.extend((left > crumbs(left)).then_some(TOutput { value: left, t_addr: change }));
    }
    let mut tx = funded(seed, (coins, 0), tx, None, randomness);
    let id = tx.id();
    for call in tx.calls.iter_mut().filter(|call| call.args.len() > 1) {
        let (keys, at) = (keys::transparent(seed, 0), keys::t_contract(&call.code));
        call.args[1] = keys::contract_sign(&keys, &kit::word(&at, &id), randomness).to_vec();
        call.args[2] = keys::public(&keys).0.to_vec();
    }
    Some(tx)
}

impl Ledger {
    /// The offer of something of this wallet's for `price`, to anyone or to `buyer` alone: its address 0 sells.
    #[must_use]
    pub fn offer(&self, price: u64, buyer: Option<TAddr>) -> Option<Offer> {
        Some(Offer { seller: *self.t_addrs.first()?, key: self.viewer.selling, price, buyer })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Came, Viewer};
    use contract::{Call, Coin};
    use std::collections::HashSet;

    const SEED: Seed = [3; 32];
    const OTHER: Seed = [4; 32];
    const HEIGHT: u64 = 50;

    fn own(seed: &Seed) -> TAddr {
        keys::t_address(&keys::transparent(seed, 0))
    }

    fn boat() -> Asset {
        Asset::Object { issuer: [9; keys::T_ADDR], marks: 0, data: vec![128, 1, 2] }
    }

    fn coin(value: u64) -> Public {
        Public { tx: [8; 64], index: 1, address: 0, value }
    }

    fn wallet(seed: &Seed) -> Ledger {
        let mut ledger = Ledger::new(Viewer::new(seed, 1));
        ledger.t_addrs = vec![own(seed)];
        ledger
    }

    /// The seller's boat for 70,000, to anyone or to one buyer alone, and the transaction that offers it.
    fn offered(buyer: Option<TAddr>) -> (Lot, Tx) {
        let (ledger, held) = (wallet(&SEED), Public { index: 0, ..coin(10_000) });
        let offer = ledger.offer(70_000, buyer).unwrap();
        assert_eq!(offer.key, kit::key(&keys::public(&keys::transparent(&SEED, 0)).0));
        let made = offer.makes(&SEED, (&held, boat()), &[coin(50_000)], ([5; keys::T_ADDR], 1_000, 40), [5; 32]);
        let made = made.unwrap();
        (Lot::of(&made, &offer.seller, &offer.key).unwrap(), made)
    }

    fn outs(tx: &Tx) -> Vec<(TAddr, u64)> {
        tx.t_outputs.iter().map(|out| (out.t_addr, out.value)).collect()
    }

    /// Whether the offer's code allows `tx`, which spends the lot last and coins of `value` before it.
    fn allowed(tx: &Tx, lot: &Lot, value: u64) -> bool {
        let own = |_| Coin { t_addr: [1; keys::T_ADDR], value, carries: None, from: Some(([8; 64], 1)) };
        let (from, carries) = (Some((lot.coin.tx, lot.coin.index)), Some(lot.asset.clone()));
        let lay = Coin { t_addr: lot.offer.at(), value: lot.coin.value, carries, from };
        let spent: Vec<_> = (1..tx.t_inputs.len()).map(own).chain([lay]).collect();
        let made = tx.t_outputs.iter().enumerate();
        let made: Vec<_> = made
            .map(|(at, out)| Coin {
                t_addr: out.t_addr,
                value: out.value,
                carries: tx.carried_by(at).cloned(),
                from: None,
            })
            .collect();
        let [call] = &tx.calls[..] else { panic!("one call") };
        let (contract, args, id) = (&keys::t_contract(&call.code), &call.args[..], &tx.id());
        let (first, spent, made) = (tx.not_before, &spent[..], &made[..]);
        let call_ = Call { contract, args, tx: id, first, height: HEIGHT, spent, made, block: &|_| None };
        contract::allows(&call.code, &call_)
    }

    #[test]
    fn an_offer_is_found_by_its_sellers_words_and_read_from_its_text() {
        for buyer in [None, Some(own(&OTHER))] {
            let (lot, made) = offered(buyer);
            assert_eq!((lot.offer.price, lot.offer.buyer), (70_000, buyer));
            assert_eq!((lot.coin.tx, lot.coin.value, &lot.asset), (made.id(), 10_000, &boat()));
            let told = buyer.map(|buyer| (buyer, tx::LEAST));
            let left = 49_000 - told.map_or(0, |(_, value)| value);
            let paid = [(lot.offer.at(), 10_000)].into_iter().chain(told).chain([([5; keys::T_ADDR], left)]);
            assert_eq!((outs(&made), made.fee), (paid.collect(), 1_000));

            // The wallet reads a block's transactions without their keys.
            let read = Tx::decode_unsigned(&made.unsigned()).unwrap();
            let (mut ledger, mut other) = (wallet(&SEED), wallet(&OTHER));
            ledger.told(std::slice::from_ref(&read), &Came::new(), &HashSet::new(), 5);
            other.told(std::slice::from_ref(&read), &Came::new(), &HashSet::new(), 5);
            assert_eq!((&ledger.offers[..], other.offers.len()), (&[lot.clone()][..], 0));
            ledger.items.push((coin(1), boat()));
            let again = ledger.copied().unwrap();
            assert_eq!((again.offers, again.items), (ledger.offers.clone(), ledger.items.clone()), "kept in the store");
            ledger.told(&[], &Came::new(), &[(made.id(), 1)].into(), 6);
            assert_eq!(ledger.offers.len(), 1);
            ledger.told(&[], &Came::new(), &[(made.id(), 0)].into(), 6);
            assert_eq!(ledger.offers.len(), 0, "sold, or taken back");

            let text = lot.text();
            assert_eq!(Lot::parse(&text), Some(lot.clone()));
            assert_eq!(Lot::parse(&format!(" {}\r\n\r\n", text.trim_end().replace('\n', "\r\n"))), Some(lot.clone()));
            for other in [
                text.replace("offer 1", "offer 2"),
                text.replace("\nmade", "\nnote: a boat\nmade"),
                format!("{text}made: 00\n"),
                text.replace(&t_text(&lot.offer.seller), &t_text(&own(&OTHER))),
                text.replace(&login::hex(&lot.offer.key), &login::hex(&[7; 64])),
                String::new(),
            ] {
                assert_ne!(other, text);
                assert_eq!(Lot::parse(&other), None, "{other}");
            }
        }
    }

    #[test]
    fn a_transaction_that_does_not_say_what_its_contract_asks_offers_nothing() {
        let (lot, made) = offered(None);
        let of = |change: &dyn Fn(&mut Tx)| {
            let mut tx = Tx::decode_unsigned(&made.unsigned()).unwrap();
            change(&mut tx);
            Lot::of(&tx, &lot.offer.seller, &lot.offer.key).is_some()
        };
        assert!(of(&|_| {}));
        assert!(!of(&|tx| tx.reveal[8] ^= 1), "another price");
        assert!(!of(&|tx| tx.reveal[0] ^= 1), "no mark");
        assert!(!of(&|tx| tx.reveal[16] = 1), "more than a price");
        assert!(!of(&|tx| tx.t_outputs[0].t_addr = [7; keys::T_ADDR]), "elsewhere");
        assert!(!of(&|tx| tx.carried.clear()), "of nothing");
        assert!(!of(&|tx| tx.carried.push((1, boat()))), "of two things");
        assert!(!of(&|tx| tx.t_outputs.clear()), "to no one");
        let least = |price| {
            let offer = Offer { price, ..lot.offer.clone() };
            of(&|tx| {
                tx.reveal[8..16].copy_from_slice(&price.to_le_bytes());
                tx.t_outputs[0].t_addr = offer.at();
            })
        };
        assert!(least(tx::LEAST) && !least(tx::LEAST - 1), "a price no coin holds");
    }

    #[test]
    fn an_offer_is_bought_for_its_price_and_taken_back_by_its_seller_alone() {
        for buyer in [None, Some(own(&OTHER))] {
            let (lot, _) = offered(buyer);
            let change = [6; keys::T_ADDR];
            let buys =
                |home, coins: &[Public]| taken(&OTHER, lot.takes(home, false, HEIGHT), coins, (change, 2_000), [7; 32]);
            let bought = buys(own(&OTHER), &[coin(100_000)]).unwrap();
            assert!(allowed(&bought, &lot, 100_000));
            let paid = [(lot.offer.seller, 70_000), (own(&OTHER), 10_000)];
            assert_eq!(outs(&bought), [&[(change, 28_000)][..], &paid].concat());
            assert_eq!((bought.fee, &bought.carried[..]), (2_000, &[(2, boat())][..]));
            assert!(bought.t_inputs[1].bare() && (bought.t_inputs[1].tx, bought.t_inputs[1].index) == (lot.coin.tx, 0));
            assert!(bought.t_inputs[0].authorized(&own(&OTHER), &bought.id(), HEIGHT, HEIGHT));
            // Three coins pay, and as many come back before the price.
            let three = buys(own(&OTHER), &[coin(26_000), coin(26_000), coin(26_000)]).unwrap();
            assert!(allowed(&three, &lot, 26_000));
            assert_eq!(outs(&three), [&[(change, 2_000); 3][..], &paid].concat());
            assert_eq!((three.fee, three.carried[0].0), (2_000, 4));
            let uneven = buys(own(&OTHER), &[coin(40_000), coin(39_001)]).unwrap();
            assert_eq!(outs(&uneven)[..2], [(change, 3_501), (change, 3_500)]);
            // Coins that do not cover the price, or leave an output less than it holds, buy nothing.
            let least = 72_000 + tx::LEAST;
            assert!(allowed(&buys(own(&OTHER), &[coin(least)]).unwrap(), &lot, least));
            let few: [&[Public]; 4] = [&[coin(least - 1)], &[coin(71_999)], &[coin(40_000), coin(least - 39_999)], &[]];
            assert!(few.iter().all(|coins| buys(own(&OTHER), coins).is_none()));
            assert_eq!(allowed(&buys(own(&SEED), &[coin(100_000)]).unwrap(), &lot, 100_000), buyer.is_none());

            let back = |seed: &Seed| {
                let tx = lot.takes(own(&SEED), true, HEIGHT);
                taken(seed, tx, &[coin(5_000)], ([6; keys::T_ADDR], 2_000), [7; 32]).unwrap()
            };
            assert!(allowed(&back(&SEED), &lot, 5_000));
            assert!(!allowed(&back(&OTHER), &lot, 5_000), "another's word");
            assert_eq!(outs(&back(&SEED)), [(own(&SEED), 10_000), ([6; keys::T_ADDR], 3_000)]);
            // Less than an output holds goes to the fee.
            let left = |left: u64| {
                let coins = [coin(2_000 + left)];
                taken(&SEED, lot.takes(own(&SEED), true, HEIGHT), &coins, (change, 2_000), [7; 32]).unwrap()
            };
            let (some, least) = (left(tx::LEAST - 1), left(tx::LEAST));
            assert_eq!((some.fee, outs(&some)), (1_999 + tx::LEAST, vec![(own(&SEED), 10_000)]));
            assert_eq!((least.fee, outs(&least).len()), (2_000, 2));
        }
    }
}
