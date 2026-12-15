//! A hub between transparent channels (`docs/channels.md`, "Through a hub"): what the payer, the hub and the one
//! paid say to each other, and the hub's rules for passing a payment on.
//!
//! The payer holds coins for the hub under a lock; the hub holds as many less its fee for the one paid, to a
//! height `MARGIN` blocks sooner; the secret comes back the same way and each payer then signs the plain total.
//! A hold ends at its height: the chain gives held coins to the one with the secret only below it, and to the
//! payer from it on. A channel carries up to `public::MOST` holds at once, each payer's word naming all that are
//! on their way, so a hold that is not answered takes one place of them until its height and no more.
//!
//! What the hub owes the chain is [`Hub::due`]: to close and claim when a payer shown the secret does not pay
//! before its hold runs short, or when the chain itself showed the secret, and to take back a hold of its own
//! that was put on the chain and not claimed.

use crate::public::{CHANNEL, Channel, Held, MOST, lock};
use hash::Digest;
use keys::{Spend, T_KEY, T_SIGNATURE, TAddr};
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

/// A payer's word in a channel: the total, the coins held beside it, and the signature.
#[derive(Clone)]
pub struct Payment {
    /// What the receiver has been paid so far.
    pub total: u64,
    /// Coins on their way beside that, each under its lock.
    pub held: Vec<Held>,
    /// The payer's, over the close this makes.
    pub signature: Box<[u8; T_SIGNATURE]>,
}

/// Proof of who is at one end of a link: the keys of a transparent address and their signature over the link's
/// name (`link::Seal::name`). One in the middle has another name on each side and can pass none on.
pub struct Proof {
    /// The address's ML-DSA-87 key.
    pub key: [u8; T_KEY],
    /// What the address holds beside the key (`keys::t_other`).
    pub other: TAddr,
    /// The key's, over the link's name.
    pub signature: Box<[u8; T_SIGNATURE]>,
}

impl Proof {
    /// The proof that `keys` are at this end of the link named `name`. `randomness` must be fresh.
    #[must_use]
    pub fn new(keys: &Spend, name: &Digest, randomness: [u8; 32]) -> Proof {
        let signature = Box::new(keys::link_sign(keys, name, randomness));
        Proof { key: *keys.ml_dsa.verification_key.as_ref(), other: keys::t_other(keys), signature }
    }

    /// Whether this shows the holder of `t_addr` at the other end of the link named `name`.
    #[must_use]
    pub fn holds(&self, t_addr: &TAddr, name: &Digest) -> bool {
        keys::t_addr(&self.key, &self.other) == *t_addr && keys::link_verify(&self.key, name, &self.signature)
    }

    fn encode(&self) -> Vec<u8> {
        [&self.key[..], &self.other, &self.signature[..]].concat()
    }

    fn decode(b: &mut &[u8]) -> Option<Proof> {
        Some(Proof { key: *take(b)?, other: *take(b)?, signature: Box::new(*take(b)?) })
    }
}

/// What is said over the link to a hub.
pub enum Message {
    /// A payer's channel to the hub, for the hub to find on the chain.
    Open(Box<Channel>),
    /// Asks the hub's fee for passing a payment on.
    Terms,
    /// The fee, in smallest units.
    Fee(u64),
    /// The one paid, naming its channel from the hub and showing it holds the address the channel pays:
    /// payments for it come over this link.
    Listen(Id, Box<Proof>),
    /// A payer's word in the channel `from` with one hold more, to be passed on in the channel `to`.
    Pay(Id, Id, Payment),
    /// The hub's word with the hold passed on, to the one paid.
    Held(Payment),
    /// The secret: from the one paid to the hub, and from the hub to the payer.
    Secret([u8; 32]),
    /// The word a hold becomes once its secret is shown, its amount in the total: the hub's to the one paid, the
    /// payer's to the hub.
    Paid(Id, Payment),
    /// Taken.
    Done,
    /// Not taken, and why.
    Refused(Refused),
    /// Asks the hub to show it holds this address: the one a channel pays, or the one that pays in it.
    Prove(TAddr),
    /// The hub's proof.
    Am(Box<Proof>),
    /// The one to be paid asks the hub for a channel of this many coins to its address. The hub answers with
    /// `Charge`, or `Refused`.
    Want(TAddr, u64),
    /// What opening the channel costs and where to pay it first: the bond's own address, so the one who wants
    /// the channel pays its fee and the bond pays none.
    Charge(TAddr, u64),
    /// The want again, with the transaction that paid the charge. The hub answers with `Open` once it has sent the
    /// channel to the chain, out of its relay's bond, or `Refused(Unknown)` while it does not see the payment.
    Charged(TAddr, u64, Digest),
}

/// Why a hub takes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The hub does not know the channel, or the chain does not hold it.
    Unknown = 0,
    /// A channel holds as many payments as it may, or one under this lock is on its way already.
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
            Message::Listen(to, proof) => [vec![3], id(to), proof.encode()].concat(),
            Message::Pay(from, to, payment) => [vec![4], id(from), id(to), payment.encode()].concat(),
            Message::Held(payment) => [vec![5], payment.encode()].concat(),
            Message::Secret(secret) => [&[6][..], secret].concat(),
            Message::Paid(of, payment) => [vec![7], id(of), payment.encode()].concat(),
            Message::Done => vec![8],
            Message::Refused(why) => vec![9, *why as u8],
            Message::Prove(t_addr) => [&[10][..], t_addr].concat(),
            Message::Am(proof) => [vec![11], proof.encode()].concat(),
            Message::Want(t_addr, value) => [&[12][..], t_addr, &value.to_le_bytes()].concat(),
            Message::Charge(t_addr, value) => [&[13][..], t_addr, &value.to_le_bytes()].concat(),
            Message::Charged(t_addr, value, tx) => [&[14][..], t_addr, &value.to_le_bytes(), tx].concat(),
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
            3 => Message::Listen(id(b)?, Box::new(Proof::decode(b)?)),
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
            10 => Message::Prove(*take(b)?),
            11 => Message::Am(Box::new(Proof::decode(b)?)),
            12 => Message::Want(*take(b)?, u64::from_le_bytes(*take(b)?)),
            13 => Message::Charge(*take(b)?, u64::from_le_bytes(*take(b)?)),
            14 => Message::Charged(*take(b)?, u64::from_le_bytes(*take(b)?), *take(b)?),
            _ => return None,
        };
        (b.is_empty() && message.encode() == bytes).then_some(message)
    }
}

impl Payment {
    fn encode(&self) -> Vec<u8> {
        let held = |held: &Held| [&held.amount.to_le_bytes()[..], &held.lock, &held.height.to_le_bytes()].concat();
        let count = u8::try_from(self.held.len()).unwrap_or(u8::MAX);
        [&self.total.to_le_bytes()[..], &[count], &self.held.iter().flat_map(held).collect::<Vec<_>>()]
            .concat()
            .into_iter()
            .chain(self.signature.iter().copied())
            .collect()
    }

    fn decode(b: &mut &[u8]) -> Option<Payment> {
        let total = u64::from_le_bytes(*take(b)?);
        let count = usize::from(take::<1>(b)?[0]);
        let held = |b: &mut &[u8]| {
            let (amount, lock, height) = (*take(b)?, *take(b)?, *take(b)?);
            Some(Held { amount: u64::from_le_bytes(amount), lock, height: u64::from_le_bytes(height) })
        };
        let held = (0..count.min(MOST + 1)).map(|_| held(b)).collect::<Option<Vec<_>>>()?;
        (count <= MOST).then_some(Payment { total, held, signature: Box::new(*take(b)?) })
    }

    /// Whether this is the payer's word in `channel`.
    #[must_use]
    pub fn good(&self, channel: &Channel) -> bool {
        channel.paid(self.total, &self.held, &self.signature)
    }
}

/// A transaction the hub owes the chain.
#[derive(Debug, PartialEq, Eq)]
pub enum Act {
    /// Close this paying channel with its holds.
    Close(Id),
    /// Claim this hold of this paying channel, closed, with its secret.
    Claim(Id, Held),
    /// Take back this hold of the hub's own in this channel, closed by the one paid and not claimed in time.
    Back(Id, Held),
}

/// One channel as the hub keeps it.
pub struct Side {
    /// The channel.
    pub channel: Channel,
    /// The payer's last word: what the channel stands at and the holds on their way in it.
    pub last: Option<Payment>,
    /// The secrets shown for holds of `last`: with one the hub can close and claim.
    pub secrets: Vec<[u8; 32]>,
    /// Holds of earlier words that ran out. A close may still put one on the chain, where it is the payer's.
    pub stale: Vec<Held>,
    /// Whether the chain was seen to hold one of the channel's holds: the channel is closed.
    pub closed: bool,
}

impl Side {
    /// A channel with nothing paid in it yet.
    #[must_use]
    pub fn new(channel: Channel) -> Side {
        Side { channel, last: None, secrets: vec![], stale: vec![], closed: false }
    }

    /// What the channel stands at.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.last.as_ref().map_or(0, |last| last.total)
    }

    /// The holds of the payer's last word.
    #[must_use]
    pub fn held(&self) -> &[Held] {
        self.last.as_ref().map_or(&[], |last| &last.held)
    }

    /// The secret shown for `held`, if one was.
    #[must_use]
    pub fn secret(&self, held: &Held) -> Option<[u8; 32]> {
        self.secrets.iter().copied().find(|secret| lock(secret) == held.lock)
    }

    /// The holds that `next` adds to the last word, if it is a word the receiver loses nothing by taking in its
    /// place at `height`: the payer's, leaving out only holds that ran out or whose secret was shown, the
    /// amounts of the latter in its total.
    fn step(&self, next: &Payment, height: u64) -> Option<Vec<Held>> {
        let mut total = self.total();
        for gone in self.held().iter().filter(|held| !next.held.contains(held) && held.height > height) {
            total = total.checked_add(self.secret(gone).map(|_| gone.amount)?)?;
        }
        let new = next.held.iter().filter(|held| !self.held().contains(held)).copied().collect();
        (next.total == total && next.good(&self.channel)).then_some(new)
    }

    /// The holds of the last word still running at `height`, and those that ran out.
    fn running(&self, height: u64) -> (Vec<Held>, Vec<Held>) {
        self.held().iter().partition(|held| held.height > height)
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
    /// For the lock of each hold on its way, the paying channel and the channel it was passed on in.
    pub passing: HashMap<[u8; 32], (Id, Id)>,
    /// The height from which each paying channel that is owed is closed: `GRACE` blocks after a secret came
    /// over the link, at once if the chain showed it. Not kept over a restart, after which a channel is closed
    /// `LEAST` blocks before the hold ends.
    pub urgent: HashMap<Id, u64>,
    /// The height at which each paying channel near its end was last to be closed. Not kept over a restart.
    pub closing: HashMap<Id, u64>,
}

impl Hub {
    /// Takes a payer's word with one hold more in the channel `from` and gives the hub's own in the channel
    /// `to`, signed with `keys`, the hub's for that channel: the same lock, the amount less the fee, a height
    /// `MARGIN` sooner. `height` is the chain's. `randomness` must be fresh.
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
        let open = |side: &&Side| !side.closed;
        let (Some(paying), Some(paid)) = (self.ins.get(&from).filter(open), self.outs.get(&to).filter(open)) else {
            return Err(Refused::Unknown);
        };
        let Some(&[held]) = paying.step(&payment, height).as_deref() else { return Err(Refused::Payment) };
        let (mut running, over) = paid.running(height);
        // One paying channel holds at most half the places of a channel the hub pays in (audit #13): one payer
        // cannot fill a receiver's places with holds it never means to settle.
        let from_it = self.passing.values().filter(|&&passed| passed == (from, to)).count();
        if self.passing.contains_key(&held.lock) || running.len() >= MOST || from_it >= MOST / 2 {
            return Err(Refused::Busy);
        }
        // One lock, one hold in a word: with an older hold under the same lock beside it, one that ran out, the
        // hub took the new one for run out too, forgot it and was not paid for what it passed on (audit #184).
        if payment.held.iter().filter(|other| other.lock == held.lock).count() > 1 {
            return Err(Refused::Payment);
        }
        let ends = held.height.checked_sub(MARGIN).filter(|ends| *ends >= height.saturating_add(LEAST));
        let Some(ends) = ends.filter(|ends| held.height < paying.channel.height && *ends < paid.channel.height) else {
            return Err(Refused::Height);
        };
        running.push(Held { amount: held.amount.saturating_sub(self.fee), height: ends, ..held });
        let Some(signature) = paid.channel.pay(keys, paid.total(), &running, randomness) else {
            return Err(Refused::Amount);
        };
        let on = Payment { total: paid.total(), held: running, signature: Box::new(signature) };
        let paid = self.outs.get_mut(&to).ok_or(Refused::Unknown)?;
        paid.stale.extend(over);
        paid.last = Some(on.clone());
        self.took(from, payment);
        self.passing.insert(held.lock, (from, to));
        Ok(on)
    }

    /// Makes `payment` the last word of the paying channel `from`, keeping the secrets its holds still need.
    fn took(&mut self, from: Id, payment: Payment) {
        let Some(paying) = self.ins.get_mut(&from) else { return };
        paying.secrets.retain(|secret| payment.held.iter().any(|held| held.lock == lock(secret)));
        if paying.secrets.is_empty() {
            self.urgent.remove(&from);
        }
        paying.last = Some(payment);
    }

    /// Forgets the holds on their way that ran out by `height`: the chain no longer gives them to anyone but
    /// their payers. Returns the channels of each, the paying one first.
    pub fn expire(&mut self, height: u64) -> Vec<(Id, Id)> {
        let runs = |from: &Id, key: &[u8; 32]| {
            let held = self.ins.get(from).map_or(&[][..], Side::held);
            held.iter().any(|held| held.lock == *key && held.height > height)
        };
        let over: Vec<[u8; 32]> =
            self.passing.iter().filter(|(key, (from, _))| !runs(from, key)).map(|(key, _)| *key).collect();
        over.iter().filter_map(|key| self.passing.remove(key)).collect()
    }

    /// Takes the secret of a hold in the channel `to` and gives the word it earned, the hold's amount in the
    /// total, signed with `keys`, and the paying channel whose payer the secret is now owed to. `None` if it is
    /// no such hold's secret, or the hold has run out at `height`.
    pub fn settle(
        &mut self,
        to: Id,
        secret: [u8; 32],
        height: u64,
        keys: &Spend,
        randomness: [u8; 32],
    ) -> Option<(Payment, Id)> {
        let from = self.passing.get(&lock(&secret)).filter(|(_, passed)| *passed == to)?.0;
        let paid = self.outs.get_mut(&to).filter(|paid| !paid.closed)?;
        let (mut running, over) = paid.running(height);
        let held = running.iter().position(|held| held.lock == lock(&secret)).map(|at| running.remove(at))?;
        let total = paid.total().checked_add(held.amount)?;
        let signature = Box::new(paid.channel.pay(keys, total, &running, randomness)?);
        let word = Payment { total, held: running, signature };
        paid.stale.extend(over);
        paid.last = Some(word.clone());
        self.passing.remove(&lock(&secret));
        self.ins.get_mut(&from)?.secrets.push(secret);
        let due = self.urgent.entry(from).or_insert(u64::MAX);
        *due = (*due).min(height.saturating_add(GRACE));
        Some((word, from))
    }

    /// Takes a secret the chain showed: the one paid closed its channel and claimed there, so the hub is owed in
    /// the paying channel and that channel is to be closed at once. Returns the channel the hub paid in, now
    /// closed, if the secret was that of a hold on its way.
    pub fn learn(&mut self, secret: [u8; 32]) -> Option<Id> {
        let (from, to) = self.passing.remove(&lock(&secret))?;
        self.ins.get_mut(&from)?.secrets.push(secret);
        self.urgent.insert(from, 0);
        if let Some(paid) = self.outs.get_mut(&to) {
            paid.closed = true;
        }
        Some(to)
    }

    /// What the hub owes the chain at `height`. `there` says whether the chain holds an unspent output at an
    /// address: a hold that a close put there, which marks its channel closed.
    pub fn due(&mut self, height: u64, there: impl Fn(&TAddr) -> bool) -> Vec<Act> {
        let mut acts = vec![];
        for (id, side) in &mut self.ins {
            let on_chain = |held: &&Held| there(&side.channel.holding(held));
            side.closed |= side.held().iter().any(|held| on_chain(&held));
            // A close and then its claim are two blocks, and the claim must be in one below the hold's height.
            let owed = side.held().iter().filter(|held| side.secret(held).is_some() && height < held.height);
            if side.closed {
                acts.extend(owed.filter(on_chain).map(|held| Act::Claim(*id, *held)));
            } else {
                let due = self.urgent.get(id).is_some_and(|from| height >= *from);
                let short = |held: &&Held| due || height.saturating_add(LEAST) >= held.height;
                let close = owed.filter(|held| height + 1 < held.height).any(|held| short(&held));
                // What the hub was paid is the payer's again from the channel's height: it is closed while there
                // is time, and asked again every `GRACE` blocks, since a close with no hold does not show here.
                let near = height < side.channel.height && height.saturating_add(LEAST) >= side.channel.height;
                let ending = side.last.is_some() && near;
                let asked = self.closing.get(id).is_some_and(|asked| height < asked.saturating_add(GRACE));
                if ending && !close && !asked {
                    self.closing.insert(*id, height);
                }
                acts.extend((close || ending && !asked).then_some(Act::Close(*id)));
            }
            // From that height the channel is over, whoever closed it.
            side.closed |= height >= side.channel.height;
        }
        for (id, side) in &mut self.outs {
            let on_chain: Vec<Held> = side
                .held()
                .iter()
                .chain(&side.stale)
                .filter(|held| there(&side.channel.holding(held)))
                .copied()
                .collect();
            side.closed |= !on_chain.is_empty();
            acts.extend(on_chain.into_iter().filter(|held| height >= held.height).map(|held| Act::Back(*id, held)));
        }
        acts
    }

    /// The closed channels the chain holds nothing more of for the hub at `height`, each with whether it pays
    /// the hub: to be forgotten.
    #[must_use]
    pub fn done(&self, height: u64, there: impl Fn(&TAddr) -> bool) -> Vec<(bool, Id)> {
        let left = |side: &Side, running: bool| {
            let mut held = side.held().iter().chain(&side.stale);
            held.any(|held| (!running || held.height > height) && there(&side.channel.holding(held)))
        };
        let over = |sides: &HashMap<Id, Side>, paying: bool| {
            let closed = sides.iter().filter(move |(_, side)| side.closed && !left(side, paying));
            closed.map(move |(id, _)| (paying, *id)).collect::<Vec<_>>()
        };
        [over(&self.ins, true), over(&self.outs, false)].concat()
    }

    /// Forgets a closed channel: `paying` says whether it pays the hub.
    pub fn retire(&mut self, paying: bool, id: Id) {
        if paying {
            self.ins.remove(&id);
            self.urgent.remove(&id);
            self.closing.remove(&id);
        } else {
            self.outs.remove(&id);
        }
        self.passing.retain(|_, (from, to)| (paying, id) != (true, *from) && (paying, id) != (false, *to));
    }

    /// Takes the payer's word in the channel `from` that leaves out holds whose secrets it was shown, their
    /// amounts in its total. Until it comes the hub keeps the holds and the secrets, and closes with them if it
    /// must.
    pub fn paid(&mut self, from: Id, payment: Payment, height: u64) -> bool {
        let Some(paying) = self.ins.get(&from) else { return false };
        let fewer = payment.held.len() < paying.held().len();
        if !fewer || paying.step(&payment, height).is_none_or(|new| !new.is_empty()) {
            return false;
        }
        self.took(from, payment);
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
            home: keys::t_address(payer),
        };
        let (ids, mut hub) = ([([5; 64], 0), ([6; 64], 0)], Hub { fee: 1_000, ..Hub::default() });
        hub.ins.insert(ids[0], Side::new(channel(&keys[0], &keys[1], 5)));
        hub.outs.insert(ids[1], Side::new(channel(&keys[1], &keys[2], 6)));
        (hub, keys, ids)
    }

    /// Alice's word at `total` with `held` beside it.
    fn word(hub: &Hub, alice: &Spend, from: Id, total: u64, held: &[Held]) -> Payment {
        let signature = hub.ins[&from].channel.pay(alice, total, held, [1; 32]).unwrap();
        Payment { total, held: held.to_vec(), signature: Box::new(signature) }
    }

    fn held(amount: u64, ends: u64, secret: u8) -> Held {
        Held { amount, lock: lock(&[secret; 32]), height: ends }
    }

    /// Alice's word at `total` with one hold of `amount` beside it, to a height `ends`.
    fn hold(hub: &Hub, alice: &Spend, from: Id, total: u64, amount: u64, ends: u64, secret: u8) -> Payment {
        word(hub, alice, from, total, &[held(amount, ends, secret)])
    }

    #[test]
    fn a_hold_is_passed_on_and_the_secret_pays_each_in_turn() {
        let (mut hub, [alice, own, _], [from, to]) = hub();
        let first = hold(&hub, &alice, from, 0, 51_000, HEIGHT + HOLD, 7);
        let on = hub.pass((from, to), first.clone(), HEIGHT, &own, [2; 32]).unwrap();
        let passed = on.held[0];
        assert!(on.good(&hub.outs[&to].channel) && passed.amount == 50_000 && passed.height == HEIGHT + HOLD - MARGIN);
        assert_eq!(hub.pass((from, to), first, HEIGHT, &own, [2; 32]).err(), Some(Refused::Payment), "twice");
        assert!(hub.settle(to, [8; 32], HEIGHT, &own, [3; 32]).is_none(), "another secret settles nothing");
        let (plain, owes) = hub.settle(to, [7; 32], HEIGHT, &own, [3; 32]).unwrap();
        assert!(owes == from && plain.total == 50_000 && plain.held.is_empty() && plain.good(&hub.outs[&to].channel));
        assert!(hub.ins[&from].secrets == [[7; 32]] && hub.ins[&from].held().len() == 1, "kept until paid");
        let (short, whole) = (word(&hub, &alice, from, 50_000, &[]), word(&hub, &alice, from, 51_000, &[]));
        assert!(!hub.paid(from, short, HEIGHT) && hub.paid(from, whole, HEIGHT), "the whole hold, the fee with it");
        let paying = &hub.ins[&from];
        assert!(paying.total() == 51_000 && paying.held().is_empty() && paying.secrets.is_empty());
        assert!(hub.passing.is_empty() && hub.urgent.is_empty());
        // The next hold stands on the new totals.
        let next = hold(&hub, &alice, from, 51_000, 21_000, HEIGHT + HOLD, 9);
        assert_eq!(hub.pass((from, to), next, HEIGHT, &own, [2; 32]).unwrap().total, 50_000);
    }

    #[test]
    fn a_hold_not_answered_leaves_room_for_the_next() {
        let (mut hub, [alice, own, _], [from, to]) = hub();
        let ends = HEIGHT + HOLD;
        let (a, b) = (held(51_000, ends, 7), held(31_000, ends + 5, 8));
        hub.pass((from, to), word(&hub, &alice, from, 0, &[a]), HEIGHT, &own, [2; 32]).unwrap();
        // The first is not answered. The second goes beside it, and is paid.
        let both = word(&hub, &alice, from, 0, &[a, b]);
        let on = hub.pass((from, to), both, HEIGHT + 5, &own, [2; 32]).unwrap();
        assert!(on.held.len() == 2 && on.total == 0 && on.good(&hub.outs[&to].channel));
        let again = word(&hub, &alice, from, 0, &[a, b, held(31_000, ends, 8)]);
        assert_eq!(hub.pass((from, to), again, HEIGHT, &own, [2; 32]).err(), Some(Refused::Busy), "a lock once");
        let dropped = word(&hub, &alice, from, 0, &[b, held(31_000, ends, 9)]);
        assert_eq!(hub.pass((from, to), dropped, HEIGHT, &own, [2; 32]).err(), Some(Refused::Payment), "a is kept");
        let (paid, _) = hub.settle(to, [8; 32], HEIGHT + 5, &own, [3; 32]).unwrap();
        assert!(paid.total == 30_000 && paid.held == [on.held[0]] && paid.good(&hub.outs[&to].channel));
        assert!(!hub.paid(from, word(&hub, &alice, from, 31_000, &[]), HEIGHT + 5), "a still runs");
        assert!(hub.paid(from, word(&hub, &alice, from, 31_000, &[a]), HEIGHT + 5));
        // When the first runs out its place is free: the words that follow leave it out.
        assert_eq!(hub.expire(ends - 1), []);
        assert_eq!(hub.expire(ends), [(from, to)]);
        let next = word(&hub, &alice, from, 31_000, &[held(21_000, ends + HOLD, 9)]);
        let on = hub.pass((from, to), next, ends, &own, [2; 32]).unwrap();
        assert!(on.held.len() == 1 && hub.outs[&to].stale.len() == 1, "the hub's own is kept as stale");
        // No more than half the places of the channel paid in from one paying channel (audit #13), and no more
        // than a close can carry.
        let (mut hub, [alice, own, _], [from, to]) = self::hub();
        let all: Vec<Held> = (20..).take(MOST + 1).map(|secret| held(21_000, ends, secret)).collect();
        for count in 1..=MOST / 2 {
            assert!(hub.pass((from, to), word(&hub, &alice, from, 0, &all[..count]), HEIGHT, &own, [2; 32]).is_ok());
        }
        let more = word(&hub, &alice, from, 0, &all[..=MOST / 2]);
        assert_eq!(hub.pass((from, to), more, HEIGHT, &own, [2; 32]).err(), Some(Refused::Busy));
        assert!(hub.ins[&from].channel.pay(&alice, 0, &all, [1; 32]).is_none());
    }

    #[test]
    fn the_hub_closes_and_claims_when_it_must_and_not_before() {
        let (mut hub, [alice, own, _], [from, to]) = hub();
        let ends = HEIGHT + HOLD;
        let first = hold(&hub, &alice, from, 0, 51_000, ends, 7);
        let on = hub.pass((from, to), first.clone(), HEIGHT, &own, [2; 32]).unwrap();
        let (holding, passed) = (hub.ins[&from].channel.holding(&first.held[0]), on.held[0]);
        let passed_at = hub.outs[&to].channel.holding(&passed);
        assert_eq!(hub.due(ends - 1, |_| false), [], "no secret, nothing to claim with");
        assert!(hub.settle(to, [7; 32], passed.height, &own, [3; 32]).is_none(), "a secret too late pays nothing");
        // Shown the secret over the link, the payer has a few blocks to pay.
        hub.settle(to, [7; 32], HEIGHT, &own, [3; 32]).unwrap();
        assert_eq!(hub.due(HEIGHT + GRACE - 1, |_| false), [], "time for the payer to pay");
        assert_eq!(hub.due(HEIGHT + GRACE, |_| false), [Act::Close(from)], "and the rest of the hold to claim in");
        hub.urgent.clear(); // as after a restart
        assert_eq!(hub.due(ends - LEAST - 1, |_| false), []);
        assert_eq!(hub.due(ends - LEAST, |_| false), [Act::Close(from)]);
        assert_eq!(hub.due(ends - 1, |_| false), [], "too late to close: the claim would not be in time");
        assert_eq!(hub.done(ends, |_| false), [], "not closed");
        assert_eq!(hub.due(ends - LEAST, |at| *at == holding), [Act::Claim(from, first.held[0])], "the close is mined");
        assert_eq!(hub.due(ends, |at| *at == holding), [], "too late to claim");
        assert_eq!(hub.done(ends - 1, |at| *at == holding), [], "the claim is not mined");
        assert_eq!(hub.done(ends - 1, |_| false), [(true, from)]);
        hub.retire(true, from);
        assert!(hub.ins.is_empty() && hub.urgent.is_empty());
        // The one paid closed with a hold that ran out: the hub's coins come back.
        assert_eq!(hub.due(HEIGHT, |_| false), []);
        hub.outs.get_mut(&to).unwrap().last = Some(on);
        assert_eq!(hub.due(passed.height - 1, |at| *at == passed_at), [], "not while the secret could still come");
        assert_eq!(hub.due(passed.height, |at| *at == passed_at), [Act::Back(to, passed)]);
        assert_eq!(hub.done(passed.height, |at| *at == passed_at), []);
        assert_eq!(hub.done(passed.height, |_| false), [(false, to)]);
    }

    #[test]
    fn a_channel_that_paid_is_closed_before_its_payer_can_take_it_back() {
        let (mut hub, [alice, ..], [from, _]) = hub();
        let ends = hub.ins[&from].channel.height;
        assert_eq!(hub.due(ends - LEAST, |_| false), [], "nothing was paid in it");
        hub.ins.get_mut(&from).unwrap().last = Some(word(&hub, &alice, from, 70_000, &[]));
        assert_eq!(hub.due(ends - LEAST - 1, |_| false), []);
        assert_eq!(hub.due(ends - LEAST, |_| false), [Act::Close(from)]);
        assert_eq!(hub.due(ends - LEAST + 1, |_| false), [], "asked a little while ago");
        assert_eq!(hub.due(ends - LEAST + GRACE, |_| false), [Act::Close(from)], "again, should it not be mined");
        assert_eq!(hub.done(ends - 1, |_| false), []);
        assert_eq!(hub.due(ends, |_| false), [], "over: the payer may have taken the coins back");
        assert_eq!(hub.done(ends, |_| false), [(true, from)]);
    }

    #[test]
    fn a_secret_the_chain_shows_closes_the_paying_channel_at_once() {
        let (mut hub, [alice, own, _], [from, to]) = hub();
        let first = hold(&hub, &alice, from, 0, 51_000, HEIGHT + HOLD, 7);
        hub.pass((from, to), first, HEIGHT, &own, [2; 32]).unwrap();
        assert!(hub.learn([8; 32]).is_none(), "another's secret");
        assert_eq!(hub.due(HEIGHT, |_| false), []);
        assert_eq!(hub.learn([7; 32]), Some(to));
        assert!(hub.outs[&to].closed, "the channel the hub paid in is closed");
        let next = hold(&hub, &alice, from, 0, 21_000, HEIGHT + HOLD, 9);
        assert_eq!(hub.pass((from, to), next, HEIGHT, &own, [2; 32]).err(), Some(Refused::Unknown));
        assert_eq!(hub.due(HEIGHT, |_| false), [Act::Close(from)], "long before the hold runs short");
        assert!(hub.learn([7; 32]).is_none(), "once");
    }

    #[test]
    fn a_hold_that_could_cost_the_hub_is_refused() {
        let (mut hub, [alice, own, carol], [from, to]) = hub();
        let refused = |hub: &mut Hub, payment| hub.pass((from, to), payment, HEIGHT, &own, [2; 32]).err();
        let good = |hub: &Hub| hold(hub, &alice, from, 0, 51_000, HEIGHT + HOLD, 7);
        assert_eq!(hub.pass((to, to), good(&hub), HEIGHT, &own, [2; 32]).err(), Some(Refused::Unknown));
        let stale = hold(&hub, &alice, from, 5, 51_000, HEIGHT + HOLD, 7);
        assert_eq!(refused(&mut hub, stale), Some(Refused::Payment), "not at the total the channel stands at");
        let forged = Payment { signature: good(&hub).signature, ..hold(&hub, &carol, from, 0, 60_000, 0, 7) };
        assert_eq!(refused(&mut hub, forged), Some(Refused::Payment));
        let plain = Payment { held: vec![], ..good(&hub) };
        assert_eq!(refused(&mut hub, plain), Some(Refused::Payment));
        let two = word(&hub, &alice, from, 0, &[held(51_000, HEIGHT + HOLD, 7), held(51_000, HEIGHT + HOLD, 8)]);
        assert_eq!(refused(&mut hub, two), Some(Refused::Payment), "one hold at a time");
        let soon = hold(&hub, &alice, from, 0, 51_000, HEIGHT + MARGIN + LEAST - 1, 7);
        assert_eq!(refused(&mut hub, soon), Some(Refused::Height), "no time for the one paid to claim");
        let late = hold(&hub, &alice, from, 0, 51_000, HEIGHT + 2_000, 7);
        assert_eq!(refused(&mut hub, late), Some(Refused::Height), "past the channel's own end");
        let small = hold(&hub, &alice, from, 0, 1_500, HEIGHT + HOLD, 7);
        assert_eq!(refused(&mut hub, small), Some(Refused::Amount), "what is passed on must pay its own claim");
        assert!(hub.passing.is_empty() && hub.ins[&from].last.is_none() && hub.outs[&to].last.is_none());
        let good = good(&hub);
        assert!(refused(&mut hub, good).is_none());
    }

    #[test]
    fn audit_184_a_second_hold_under_a_lock_that_ran_out_is_not_passed_on() {
        let (mut hub, [alice, own, _], [from, to]) = hub();
        let first = held(51_000, HEIGHT + HOLD, 7);
        hub.pass((from, to), word(&hub, &alice, from, 0, &[first]), HEIGHT, &own, [2; 32]).unwrap();
        let later = HEIGHT + HOLD;
        assert_eq!(hub.expire(later), vec![(from, to)], "nobody showed the secret");
        let both = word(&hub, &alice, from, 0, &[first, held(400_000, later + HOLD, 7)]);
        assert_eq!(hub.pass((from, to), both, later, &own, [2; 32]).err(), Some(Refused::Payment));
        assert!(hub.passing.is_empty());
    }

    #[test]
    fn a_proof_holds_for_its_address_on_its_link_only() {
        let [alice, own, _] = hub().1;
        let proof = Proof::new(&alice, &[9; 64], [1; 32]);
        assert!(proof.holds(&keys::t_address(&alice), &[9; 64]));
        assert!(!proof.holds(&keys::t_address(&alice), &[8; 64]), "passed on by one in the middle");
        assert!(!proof.holds(&keys::t_address(&own), &[9; 64]), "another's address");
        let forged = Proof { signature: Proof::new(&own, &[9; 64], [1; 32]).signature, ..proof };
        assert!(!forged.holds(&keys::t_address(&alice), &[9; 64]), "another's signature");
        // A payment's signature is no proof, nor a proof a payment: the two are signed apart.
        let as_payment = keys::t_sign(&alice, &[9; 64], [1; 32]);
        assert!(!keys::link_verify(alice.ml_dsa.verification_key.as_ref(), &[9; 64], &as_payment));
    }

    #[test]
    fn messages_round_trip_and_bent_ones_are_refused() {
        let (hub, [alice, ..], [from, to]) = hub();
        let two = word(&hub, &alice, from, 3, &[held(51_000, 9, 7), held(41_000, 8, 6)]);
        let plain = Payment { held: vec![], ..two.clone() };
        let channel = Channel::decode(&hub.ins[&from].channel.encode()).unwrap();
        let all = [
            Message::Open(Box::new(channel)),
            Message::Terms,
            Message::Fee(7),
            Message::Listen(to, Box::new(Proof::new(&alice, &[9; 64], [1; 32]))),
            Message::Prove([8; keys::T_ADDR]),
            Message::Am(Box::new(Proof::new(&alice, &[9; 64], [1; 32]))),
            Message::Want([8; keys::T_ADDR], 7),
            Message::Charge([8; keys::T_ADDR], 7),
            Message::Charged([8; keys::T_ADDR], 7, [6; 64]),
            Message::Pay(from, to, two.clone()),
            Message::Held(two),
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
            Message::decode(&[]).is_none() && Message::decode(&[12]).is_none() && Message::decode(&[9, 6]).is_none()
        );
    }
}
