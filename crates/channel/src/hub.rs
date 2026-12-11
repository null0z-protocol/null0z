//! A hub between transparent channels (`docs/channels.md`, "Through a hub"): what the payer, the hub and the one
//! paid say to each other, and the hub's rules for passing a payment on.
//!
//! The payer holds coins for the hub under a lock; the hub holds as many less its fee for the one paid, to a
//! height `MARGIN` blocks sooner; the secret comes back the same way and each payer then signs the plain total.
//! A hold ends at its height: the chain gives held coins to the one with the secret only below it, and to the
//! payer from it on. So a hold that was not answered keeps its channel from passing anything more only until
//! then, after which the hub forgets it ([`Hub::expire`]).
//!
//! What the hub owes the chain is [`Hub::due`]: to close and claim when a payer shown the secret does not pay
//! before its hold runs short, or when the chain itself showed the secret, and to take back a hold of its own
//! that was put on the chain and not claimed.

use crate::public::{CHANNEL, Channel, Held, lock};
use hash::Digest;
use keys::{Spend, T_SIGNATURE, TAddr};
use std::collections::HashMap;
use tx::take;

/// Blocks a payer's hold lasts from the height it is made at. Provisional.
pub const HOLD: u64 = 144;
/// Blocks between the end of the hub's hold and the end of the payer's: the hub's time to claim once the chain
/// shows the secret. Provisional.
pub const MARGIN: u64 = 48;
/// Fewest blocks a hold must still last when it is taken: the time to close and claim. Provisional.
pub const LEAST: u64 = 24;
/// Blocks a payer shown the secret has to pay before the hub closes its channel. A claim is good only below
/// the hold's height, so the hub leaves itself the rest of the hold for it, not the last `LEAST` blocks.
/// Provisional.
pub const GRACE: u64 = 6;

/// A channel by the output it is: the transaction and the index.
pub type Id = (Digest, u32);

/// A payer's word in a channel: the total, coins held beside it if any, and the signature.
#[derive(Clone)]
pub struct Payment {
    /// What the receiver has been paid so far.
    pub total: u64,
    /// Coins on their way beside that.
    pub held: Option<Held>,
    /// The payer's, over the close this makes.
    pub signature: Box<[u8; T_SIGNATURE]>,
}

/// What is said over the link to a hub.
pub enum Message {
    /// A payer's channel to the hub, for the hub to find on the chain.
    Open(Box<Channel>),
    /// Asks the hub's fee for passing a payment on.
    Terms,
    /// The fee, in smallest units.
    Fee(u64),
    /// The one paid, naming its channel from the hub: payments for it come over this link.
    Listen(Id),
    /// A payer's hold in the channel `from`, to be passed on in the channel `to`.
    Pay(Id, Id, Payment),
    /// The hub's hold, to the one paid.
    Held(Payment),
    /// The secret: from the one paid to the hub, and from the hub to the payer.
    Secret([u8; 32]),
    /// The plain total a hold becomes once its secret is shown: the hub's to the one paid, the payer's to the hub.
    Paid(Id, Payment),
    /// Taken.
    Done,
    /// Not taken, and why.
    Refused(Refused),
}

/// Why a hub takes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The hub does not know the channel, or the chain does not hold it.
    Unknown = 0,
    /// A hold in the channel waits for its secret.
    Busy = 1,
    /// Not the payer's word for the total the channel stands at.
    Payment = 2,
    /// The hold is too small to pass on, or more than the next channel has.
    Amount = 3,
    /// The hold ends too soon, or after its channel.
    Height = 4,
    /// The one to be paid is not listening.
    Absent = 5,
}

impl Message {
    /// The message as bytes: its kind, then its parts.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let id = |(tx, index): &Id| [&tx[..], &index.to_le_bytes()].concat();
        match self {
            Message::Open(channel) => [vec![0], channel.encode()].concat(),
            Message::Terms => vec![1],
            Message::Fee(fee) => [&[2][..], &fee.to_le_bytes()].concat(),
            Message::Listen(to) => [vec![3], id(to)].concat(),
            Message::Pay(from, to, payment) => [vec![4], id(from), id(to), payment.encode()].concat(),
            Message::Held(payment) => [vec![5], payment.encode()].concat(),
            Message::Secret(secret) => [&[6][..], secret].concat(),
            Message::Paid(of, payment) => [vec![7], id(of), payment.encode()].concat(),
            Message::Done => vec![8],
            Message::Refused(why) => vec![9, *why as u8],
        }
    }

    /// The message [`Message::encode`] wrote, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Message> {
        let (kind, mut b) = bytes.split_first()?;
        let b = &mut b;
        let id = |b: &mut &[u8]| Some((*take(b)?, u32::from_le_bytes(*take(b)?)));
        let message = match kind {
            0 => Message::Open(Box::new(Channel::decode(std::mem::take(b).get(..CHANNEL)?)?)),
            1 => Message::Terms,
            2 => Message::Fee(u64::from_le_bytes(*take(b)?)),
            3 => Message::Listen(id(b)?),
            4 => Message::Pay(id(b)?, id(b)?, Payment::decode(b)?),
            5 => Message::Held(Payment::decode(b)?),
            6 => Message::Secret(*take(b)?),
            7 => Message::Paid(id(b)?, Payment::decode(b)?),
            8 => Message::Done,
            9 => Message::Refused(match take::<1>(b)?[0] {
                0 => Refused::Unknown,
                1 => Refused::Busy,
                2 => Refused::Payment,
                3 => Refused::Amount,
                4 => Refused::Height,
                5 => Refused::Absent,
                _ => return None,
            }),
            _ => return None,
        };
        (b.is_empty() && message.encode() == bytes).then_some(message)
    }
}

impl Payment {
    fn encode(&self) -> Vec<u8> {
        let held = self.held.map_or(vec![0], |held| {
            [&[1][..], &held.amount.to_le_bytes(), &held.lock, &held.height.to_le_bytes()].concat()
        });
        [&self.total.to_le_bytes()[..], &held, &self.signature[..]].concat()
    }

    fn decode(b: &mut &[u8]) -> Option<Payment> {
        let total = u64::from_le_bytes(*take(b)?);
        let held = match take::<1>(b)?[0] {
            0 => None,
            1 => {
                let (amount, lock, height) = (*take(b)?, *take(b)?, *take(b)?);
                Some(Held { amount: u64::from_le_bytes(amount), lock, height: u64::from_le_bytes(height) })
            }
            _ => return None,
        };
        Some(Payment { total, held, signature: Box::new(*take(b)?) })
    }

    /// Whether this is the payer's word in `channel`.
    #[must_use]
    pub fn good(&self, channel: &Channel) -> bool {
        channel.paid(self.total, self.held.as_ref(), &self.signature)
    }
}

/// A transaction the hub owes the chain.
#[derive(Debug, PartialEq, Eq)]
pub enum Act {
    /// Close this paying channel with its hold.
    Close(Id),
    /// Claim the hold of this paying channel, closed, with its secret.
    Claim(Id),
    /// Take back this hold of the hub's own in this channel, closed by the one paid and not claimed in time.
    Back(Id, Held),
}

/// One channel as the hub keeps it.
pub struct Side {
    /// The channel.
    pub channel: Channel,
    /// The last plain payment in it: what the channel stands at.
    pub last: Option<Payment>,
    /// A hold that waits for its secret, or for the plain payment its secret earned.
    pub waits: Option<Payment>,
    /// The secret of `waits`, once shown: with it the hub can close and claim.
    pub secret: Option<[u8; 32]>,
    /// Holds that ran out. A close may still put one on the chain, where it is the payer's.
    pub stale: Vec<Payment>,
}

impl Side {
    /// A channel with nothing paid in it yet.
    #[must_use]
    pub fn new(channel: Channel) -> Side {
        Side { channel, last: None, waits: None, secret: None, stale: vec![] }
    }

    /// What the channel stands at.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.last.as_ref().map_or(0, |last| last.total)
    }
}

/// A hub's channels and the payments on their way through it.
#[derive(Default)]
pub struct Hub {
    /// What the hub keeps of each payment passed on, in smallest units.
    pub fee: u64,
    /// Channels that pay the hub.
    pub ins: HashMap<Id, Side>,
    /// Channels the hub pays in.
    pub outs: HashMap<Id, Side>,
    /// For each paying channel with a hold on its way, the channel it was passed on in.
    pub passing: HashMap<Id, Id>,
    /// The height from which each paying channel that is owed is closed: `GRACE` blocks after the secret came
    /// over the link, at once if the chain showed it. Not kept over a restart, after which a channel is closed
    /// `LEAST` blocks before its hold ends.
    pub urgent: HashMap<Id, u64>,
}

impl Hub {
    /// Takes a payer's hold in the channel `from` and gives the hub's own in the channel `to`, signed with
    /// `keys`, the hub's for that channel: the same lock, the amount less the fee, a height `MARGIN` sooner.
    /// `height` is the chain's. `randomness` must be fresh.
    ///
    /// # Errors
    /// If the hold is not to be passed on; nothing is then changed.
    pub fn pass(
        &mut self,
        (from, to): (Id, Id),
        payment: Payment,
        height: u64,
        keys: &Spend,
        randomness: [u8; 32],
    ) -> Result<Payment, Refused> {
        let (Some(paying), Some(paid)) = (self.ins.get(&from), self.outs.get(&to)) else {
            return Err(Refused::Unknown);
        };
        if paying.waits.is_some() || paid.waits.is_some() {
            return Err(Refused::Busy);
        }
        let Some(held) = payment.held.filter(|_| payment.total == paying.total() && payment.good(&paying.channel))
        else {
            return Err(Refused::Payment);
        };
        let ends = held.height.checked_sub(MARGIN).filter(|ends| *ends >= height.saturating_add(LEAST));
        let Some(ends) = ends.filter(|ends| held.height < paying.channel.height && *ends < paid.channel.height) else {
            return Err(Refused::Height);
        };
        let on = Held { amount: held.amount.saturating_sub(self.fee), height: ends, ..held };
        let Some(signature) = paid.channel.pay(keys, paid.total(), Some(&on), randomness) else {
            return Err(Refused::Amount);
        };
        let on = Payment { total: paid.total(), held: Some(on), signature: Box::new(signature) };
        self.ins.get_mut(&from).ok_or(Refused::Unknown)?.waits = Some(payment);
        self.outs.get_mut(&to).ok_or(Refused::Unknown)?.waits = Some(on.clone());
        self.passing.insert(from, to);
        Ok(on)
    }

    /// Forgets the holds that ran out by `height`: the chain no longer gives them to anyone but their payers.
    /// Those the hub made are kept as stale, for [`Hub::due`] to take back if a close puts one on the chain.
    /// Returns the channels changed, each with whether it pays the hub.
    pub fn expire(&mut self, height: u64) -> Vec<(bool, Id)> {
        let over =
            |side: &Side| side.waits.as_ref().and_then(|waits| waits.held).is_some_and(|held| held.height <= height);
        let mut changed = vec![];
        for (id, side) in self.ins.iter_mut().filter(|(_, side)| over(side)) {
            (side.waits, side.secret) = (None, None);
            self.passing.remove(id);
            self.urgent.remove(id);
            changed.push((true, *id));
        }
        for (id, side) in self.outs.iter_mut().filter(|(_, side)| over(side)) {
            side.stale.extend(side.waits.take());
            changed.push((false, *id));
        }
        changed
    }

    /// Takes the secret of the hold in the channel `to` and gives the plain payment it earned, signed with
    /// `keys`, and the paying channel whose payer the secret is now owed to. `None` if it is not that hold's
    /// secret, or the hold has run out at `height`.
    pub fn settle(
        &mut self,
        to: Id,
        secret: [u8; 32],
        height: u64,
        keys: &Spend,
        randomness: [u8; 32],
    ) -> Option<(Payment, Id)> {
        let from = *self.passing.iter().find(|(_, passed)| **passed == to)?.0;
        let paid = self.outs.get_mut(&to)?;
        let held = paid.waits.as_ref()?.held.filter(|held| lock(&secret) == held.lock && height < held.height)?;
        let total = paid.total().checked_add(held.amount)?;
        let plain =
            Payment { total, held: None, signature: Box::new(paid.channel.pay(keys, total, None, randomness)?) };
        (paid.last, paid.waits) = (Some(plain.clone()), None);
        self.ins.get_mut(&from)?.secret = Some(secret);
        self.urgent.insert(from, height.saturating_add(GRACE));
        Some((plain, from))
    }

    /// Takes a secret the chain showed: the one paid closed its channel and claimed there, so the hub is owed in
    /// the paying channel and that channel is to be closed at once. Returns the channel the hub paid in, now
    /// closed and forgotten, if the secret was a waiting hold's.
    pub fn learn(&mut self, secret: [u8; 32]) -> Option<Id> {
        let waits = |side: &Side| {
            side.waits.as_ref().and_then(|waits| waits.held).is_some_and(|held| held.lock == lock(&secret))
        };
        let (from, to) =
            self.passing.iter().map(|(from, to)| (*from, *to)).find(|(_, to)| self.outs.get(to).is_some_and(waits))?;
        self.ins.get_mut(&from)?.secret = Some(secret);
        self.urgent.insert(from, 0);
        self.outs.remove(&to);
        Some(to)
    }

    /// What the hub owes the chain at `height`. `there` says whether the chain holds an unspent output at an
    /// address: a hold that a close put there.
    #[must_use]
    pub fn due(&self, height: u64, there: impl Fn(&TAddr) -> bool) -> Vec<Act> {
        let holds = |side: &Side| side.waits.as_ref().and_then(|waits| waits.held);
        let owed = self.ins.iter().filter_map(|(id, side)| {
            let held = holds(side).filter(|_| side.secret.is_some())?;
            let due = self.urgent.get(id).is_some_and(|from| height >= *from);
            let short = due || height.saturating_add(LEAST) >= held.height;
            // A close and then its claim are two blocks, and the claim must be in one below the hold's height.
            if there(&side.channel.holding(&held)) {
                (height < held.height).then_some(Act::Claim(*id))
            } else {
                (short && height + 1 < held.height).then_some(Act::Close(*id))
            }
        });
        let stale = self
            .outs
            .iter()
            .flat_map(|(id, side)| side.stale.iter().filter_map(move |stale| Some((*id, side, stale.held?))));
        let back =
            stale.filter(|(_, side, held)| there(&side.channel.holding(held))).map(|(id, _, held)| Act::Back(id, held));
        owed.chain(back).collect()
    }

    /// Forgets the paying channel `from`, closed and its hold claimed.
    pub fn retire(&mut self, from: Id) {
        self.ins.remove(&from);
        self.passing.remove(&from);
        self.urgent.remove(&from);
    }

    /// Takes the payer's plain payment for the hold in the channel `from` whose secret it was shown. Until it
    /// comes the hub keeps the hold and the secret, and closes with them before the hold's height if it must.
    pub fn paid(&mut self, from: Id, payment: Payment) -> bool {
        let Some(paying) = self.ins.get_mut(&from) else { return false };
        let owed = paying.waits.as_ref().and_then(|waits| waits.held).filter(|_| paying.secret.is_some());
        let owed = owed.and_then(|held| paying.total().checked_add(held.amount));
        if payment.held.is_some() || owed != Some(payment.total) || !payment.good(&paying.channel) {
            return false;
        }
        (paying.last, paying.waits, paying.secret) = (Some(payment), None, None);
        self.passing.remove(&from);
        self.urgent.remove(&from);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEIGHT: u64 = 1_000;

    /// A hub with a channel from Alice and one to Carol, and the three wallets' keys.
    fn hub() -> (Hub, [Spend; 3], [Id; 2]) {
        let keys = [1, 2, 3].map(|seed| keys::transparent(&[seed; 32], 0));
        let channel = |payer: &Spend, receiver: &Spend, tx: u8| Channel {
            tx: [tx; 64],
            index: 0,
            value: 1_000_000,
            key: *payer.ml_dsa.verification_key.as_ref(),
            other: keys::t_other(payer),
            receiver: keys::t_address(receiver),
            height: HEIGHT + 2_000,
        };
        let (ids, mut hub) = ([([5; 64], 0), ([6; 64], 0)], Hub { fee: 1_000, ..Hub::default() });
        hub.ins.insert(ids[0], Side::new(channel(&keys[0], &keys[1], 5)));
        hub.outs.insert(ids[1], Side::new(channel(&keys[1], &keys[2], 6)));
        (hub, keys, ids)
    }

    /// Alice's hold of `amount` at `total`, to a height `ends`.
    fn hold(hub: &Hub, alice: &Spend, from: Id, total: u64, amount: u64, ends: u64, secret: [u8; 32]) -> Payment {
        let held = Held { amount, lock: lock(&secret), height: ends };
        let signature = hub.ins[&from].channel.pay(alice, total, Some(&held), [1; 32]).unwrap();
        Payment { total, held: Some(held), signature: Box::new(signature) }
    }

    #[test]
    fn a_hold_is_passed_on_and_the_secret_pays_each_in_turn() {
        let (mut hub, [alice, own, _], [from, to]) = hub();
        let held = hold(&hub, &alice, from, 0, 51_000, HEIGHT + HOLD, [7; 32]);
        let on = hub.pass((from, to), held.clone(), HEIGHT, &own, [2; 32]).unwrap();
        let passed = on.held.unwrap();
        assert!(on.good(&hub.outs[&to].channel) && passed.amount == 50_000 && passed.height == HEIGHT + HOLD - MARGIN);
        assert_eq!(hub.pass((from, to), held, HEIGHT, &own, [2; 32]).err(), Some(Refused::Busy));
        assert!(hub.settle(to, [8; 32], HEIGHT, &own, [3; 32]).is_none(), "another secret settles nothing");
        let (plain, owes) = hub.settle(to, [7; 32], HEIGHT, &own, [3; 32]).unwrap();
        assert!(owes == from && plain.total == 50_000 && plain.good(&hub.outs[&to].channel));
        assert!(hub.ins[&from].secret == Some([7; 32]) && hub.ins[&from].waits.is_some(), "kept until paid");
        let pay = |total| {
            let signature = hub.ins[&from].channel.pay(&alice, total, None, [4; 32]).unwrap();
            Payment { total, held: None, signature: Box::new(signature) }
        };
        let (short, whole) = (pay(50_000), pay(51_000));
        assert!(!hub.paid(from, short) && hub.paid(from, whole), "the whole hold, the fee with it");
        assert!(hub.ins[&from].total() == 51_000 && hub.ins[&from].waits.is_none() && hub.passing.is_empty());
        // The next hold stands on the new totals.
        let next = hold(&hub, &alice, from, 51_000, 21_000, HEIGHT + HOLD, [9; 32]);
        assert_eq!(hub.pass((from, to), next, HEIGHT, &own, [2; 32]).unwrap().total, 50_000);
    }

    #[test]
    fn the_hub_closes_and_claims_when_it_must_and_not_before() {
        let (mut hub, [alice, own, _], [from, to]) = hub();
        let ends = HEIGHT + HOLD;
        let held = hold(&hub, &alice, from, 0, 51_000, ends, [7; 32]);
        let on = hub.pass((from, to), held.clone(), HEIGHT, &own, [2; 32]).unwrap();
        let (holding, passed) = (hub.ins[&from].channel.holding(&held.held.unwrap()), on.held.unwrap());
        let passed_at = hub.outs[&to].channel.holding(&passed);
        assert_eq!(hub.due(ends - 1, |_| false), [], "no secret, nothing to claim with");
        // The one paid closed with the hold and did not claim: the hub's coins come back from the hold's height.
        assert_eq!(hub.due(passed.height, |at| *at == passed_at), [], "not while the secret could still come");
        assert!(hub.settle(to, [7; 32], passed.height, &own, [3; 32]).is_none(), "a secret too late pays nothing");
        // Shown the secret over the link, the payer has until the hold runs short.
        hub.settle(to, [7; 32], HEIGHT, &own, [3; 32]).unwrap();
        assert_eq!(hub.due(HEIGHT + GRACE - 1, |_| false), [], "time for the payer to pay");
        assert_eq!(hub.due(HEIGHT + GRACE, |_| false), [Act::Close(from)], "and the rest of the hold to claim in");
        hub.urgent.clear(); // as after a restart
        assert_eq!(hub.due(ends - LEAST - 1, |_| false), []);
        assert_eq!(hub.due(ends - LEAST, |_| false), [Act::Close(from)]);
        assert_eq!(hub.due(ends - LEAST, |at| *at == holding), [Act::Claim(from)], "once the close is mined");
        assert_eq!(hub.due(ends - 1, |_| false), [], "too late to close: the claim would not be in time");
        assert_eq!(hub.due(ends, |at| *at == holding), [], "nor to claim");
        hub.retire(from);
        assert!(hub.ins.is_empty() && hub.passing.is_empty());
        assert_eq!(hub.due(ends - 1, |_| true), []);
    }

    #[test]
    fn a_hold_that_ran_out_is_forgotten_and_the_channels_pass_again() {
        let (mut hub, [alice, own, _], [from, to]) = hub();
        let held = hold(&hub, &alice, from, 0, 51_000, HEIGHT + HOLD, [7; 32]);
        let passed = hub.pass((from, to), held, HEIGHT, &own, [2; 32]).unwrap().held.unwrap();
        let passed_at = hub.outs[&to].channel.holding(&passed);
        assert!(hub.expire(passed.height - 1).is_empty(), "not a block early");
        assert_eq!(hub.expire(passed.height), [(false, to)], "the hub's own first");
        assert_eq!(hub.expire(HEIGHT + HOLD), [(true, from)]);
        assert!(hub.ins[&from].waits.is_none() && hub.outs[&to].waits.is_none() && hub.passing.is_empty());
        // The one paid may still close with the hold that ran out: what it puts on the chain is the hub's again.
        assert_eq!(hub.due(HEIGHT + HOLD, |_| false), []);
        assert_eq!(hub.due(HEIGHT + HOLD, |at| *at == passed_at), [Act::Back(to, passed)]);
        let next = hold(&hub, &alice, from, 0, 21_000, HEIGHT + 2 * HOLD, [9; 32]);
        assert!(hub.pass((from, to), next, HEIGHT + HOLD, &own, [2; 32]).is_ok(), "at the totals as they stood");
    }

    #[test]
    fn a_secret_the_chain_shows_closes_the_paying_channel_at_once() {
        let (mut hub, [alice, own, _], [from, to]) = hub();
        let held = hold(&hub, &alice, from, 0, 51_000, HEIGHT + HOLD, [7; 32]);
        hub.pass((from, to), held, HEIGHT, &own, [2; 32]).unwrap();
        assert!(hub.learn([8; 32]).is_none(), "another's secret");
        assert_eq!(hub.due(HEIGHT, |_| false), []);
        assert_eq!(hub.learn([7; 32]), Some(to));
        assert!(hub.outs.is_empty(), "the channel the hub paid in is closed");
        assert_eq!(hub.due(HEIGHT, |_| false), [Act::Close(from)], "long before the hold runs short");
        assert!(hub.learn([7; 32]).is_none(), "once");
    }

    #[test]
    fn a_hold_that_could_cost_the_hub_is_refused() {
        let (mut hub, [alice, own, carol], [from, to]) = hub();
        let refused = |hub: &mut Hub, payment| hub.pass((from, to), payment, HEIGHT, &own, [2; 32]).err();
        let good = |hub: &Hub| hold(hub, &alice, from, 0, 51_000, HEIGHT + HOLD, [7; 32]);
        assert_eq!(hub.pass((to, to), good(&hub), HEIGHT, &own, [2; 32]).err(), Some(Refused::Unknown));
        let stale = hold(&hub, &alice, from, 5, 51_000, HEIGHT + HOLD, [7; 32]);
        assert_eq!(refused(&mut hub, stale), Some(Refused::Payment), "not at the total the channel stands at");
        let forged = Payment { signature: good(&hub).signature, ..hold(&hub, &carol, from, 0, 60_000, 0, [7; 32]) };
        assert_eq!(refused(&mut hub, forged), Some(Refused::Payment));
        let plain = Payment { held: None, ..good(&hub) };
        assert_eq!(refused(&mut hub, plain), Some(Refused::Payment));
        let soon = hold(&hub, &alice, from, 0, 51_000, HEIGHT + MARGIN + LEAST - 1, [7; 32]);
        assert_eq!(refused(&mut hub, soon), Some(Refused::Height), "no time for the one paid to claim");
        let late = hold(&hub, &alice, from, 0, 51_000, HEIGHT + 2_000, [7; 32]);
        assert_eq!(refused(&mut hub, late), Some(Refused::Height), "past the channel's own end");
        let small = hold(&hub, &alice, from, 0, 11_000, HEIGHT + HOLD, [7; 32]);
        assert_eq!(refused(&mut hub, small), Some(Refused::Amount), "what is passed on must pay its own claim");
        assert!(hub.passing.is_empty() && hub.ins[&from].waits.is_none() && hub.outs[&to].waits.is_none());
        let good = good(&hub);
        assert!(refused(&mut hub, good).is_none());
    }

    #[test]
    fn messages_round_trip_and_bent_ones_are_refused() {
        let (hub, [alice, ..], [from, to]) = hub();
        let held = hold(&hub, &alice, from, 3, 51_000, 9, [7; 32]);
        let plain = Payment { held: None, ..held.clone() };
        let channel = Channel::decode(&hub.ins[&from].channel.encode()).unwrap();
        let all = [
            Message::Open(Box::new(channel)),
            Message::Terms,
            Message::Fee(7),
            Message::Listen(to),
            Message::Pay(from, to, held.clone()),
            Message::Held(held),
            Message::Secret([4; 32]),
            Message::Paid(from, plain),
            Message::Done,
            Message::Refused(Refused::Absent),
        ];
        for message in all {
            let bytes = message.encode();
            assert!(Message::decode(&bytes).is_some_and(|back| back.encode() == bytes));
            assert!(
                Message::decode(&bytes[..bytes.len() - 1]).is_none()
                    && Message::decode(&[&bytes[..], &[0]].concat()).is_none()
            );
        }
        assert!(
            Message::decode(&[]).is_none() && Message::decode(&[10]).is_none() && Message::decode(&[9, 6]).is_none()
        );
    }
}
