//! Channels in the transparent pool (`docs/channels.md`, "In the transparent pool").
//!
//! The channel is an output at a shared address: the payer and the receiver sign together to spend it, or the
//! payer alone from a height on. A payment is the payer's signature over the transaction that closes the channel
//! at a new split. It names no anchor, so it never runs out; the receiver adds its own signature to close.
//!
//! A payment through a hub (`docs/channels.md`, "Through a hub") is a split with a third output, held under a
//! hash lock: the receiver's with the secret, the payer's again from a height. The one paid at the end knows the
//! secret; each channel on the way holds the coins under its hash, each with a later height than the next, so
//! whoever pays on is paid back by the same secret and a hub can take nothing.

use hash::Digest;
use keys::{Spend, T_KEY, T_SIGNATURE, TAddr};
use note::LockHash;
use tx::{Locked, Shared, TInput, TOutput, Tx, take};

/// Bytes of a channel as [`Channel::encode`] writes it.
pub const CHANNEL: usize = 64 + 4 + 8 + T_KEY + 128 + 128 + 8;

/// Coins of a channel held on their way through a hub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// In smallest units, the fee of taking them included.
    pub amount: u64,
    /// The SHA-256 of the secret the receiver takes them with.
    pub lock: [u8; 32],
    /// The height from which the payer takes them back.
    pub height: u64,
}

/// The part of held coins that a close with them, and their claim, each pay as fee beyond the floor. A claim
/// is good only below its lock's height, and a pool takes the best paying first; one who wanted it late would
/// fill the blocks' transparent room with transactions paying more for their size. A 128th of the hold makes
/// one block of that cost more than the hold (tested), and is paid only when a channel is closed with coins
/// held, never when a payment goes as it should. Provisional.
pub const DEAR: u64 = 128;

impl Held {
    /// The fee of the close that puts these coins on the chain, and of their claim.
    #[must_use]
    pub fn fee(&self) -> u64 {
        tx::fee_floor(0) + self.amount / DEAR
    }
}

/// The lock that `secret` opens.
#[must_use]
pub fn lock(secret: &[u8; 32]) -> [u8; 32] {
    note::locked_by(LockHash::Sha256, secret)
}

/// What both ends know of an open channel.
pub struct Channel {
    /// The transaction that made the channel's output.
    pub tx: Digest,
    /// Which of its transparent outputs.
    pub index: u32,
    /// The coins in it.
    pub value: u64,
    /// The payer's ML-DSA-87 key, made for this channel.
    pub key: [u8; T_KEY],
    /// What the payer's address holds beside the key (`keys::t_other`).
    pub other: TAddr,
    /// The receiver's transparent address, made for this channel.
    pub receiver: TAddr,
    /// The height from which the payer takes the coins back alone.
    pub height: u64,
}

impl Channel {
    /// The channel as bytes, for the payer to hand the receiver. Nothing in it is secret.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (index, value, height) = (self.index.to_le_bytes(), self.value.to_le_bytes(), self.height.to_le_bytes());
        [&self.tx[..], &index, &value, &self.key, &self.other, &self.receiver, &height].concat()
    }

    /// The channel [`Channel::encode`] wrote, or `None` if the bytes are not one.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Channel> {
        let b = &mut b;
        let (tx, index, value) = (*take(b)?, u32::from_le_bytes(*take(b)?), u64::from_le_bytes(*take(b)?));
        let (key, other, receiver, height) = (*take(b)?, *take(b)?, *take(b)?, u64::from_le_bytes(*take(b)?));
        b.is_empty().then_some(Channel { tx, index, value, key, other, receiver, height })
    }

    /// The payer's own address, which the change of a close and a refund go to.
    #[must_use]
    pub fn payer(&self) -> TAddr {
        keys::t_addr(&self.key, &self.other)
    }

    /// The address the channel's output must be at. That it is there, with `value`, deep enough in the chain and
    /// far enough from `height`, is the receiver's to check before taking a payment.
    #[must_use]
    pub fn address(&self) -> TAddr {
        keys::t_shared(&self.payer(), &self.receiver, self.height)
    }

    /// The transaction that spends the channel's output into `values`, unsigned.
    fn spend(&self, not_before: u64, values: &[(u64, TAddr)], fee: u64) -> Tx {
        let shared = Shared { height: self.height, receiver: self.receiver, second: None };
        let (key, other, signature) = (self.key, self.other, [0; T_SIGNATURE]);
        Tx {
            version: tx::VERSION,
            anchor: [0; 64],
            not_before,
            reveal: [0; 32],
            nullifiers: vec![],
            outputs: vec![],
            t_inputs: vec![TInput {
                tx: self.tx,
                index: self.index,
                key,
                other,
                signature,
                shared: Some(shared),
                locked: None,
            }],
            t_outputs: values.iter().map(|&(value, t_addr)| TOutput { value, t_addr }).collect(),
            fee,
            proof: vec![],
        }
    }

    /// The address coins are held at on their way: the receiver's with the secret, the payer's from the height.
    #[must_use]
    pub fn holding(&self, held: &Held) -> TAddr {
        keys::t_locked(&self.receiver, &self.payer(), held.height, &held.lock)
    }

    /// The close that pays the receiver `total`, with coins held if any as its second output; `None` if the
    /// channel does not hold that much with the fee, or what is held could not pay the fee of taking it.
    fn close(&self, total: u64, held: Option<&Held>) -> Option<Tx> {
        let amount = held.map_or(Some(0), |held| (held.amount > held.fee()).then_some(held.amount))?;
        let fee = held.map_or(tx::fee_floor(0), Held::fee);
        let rest = self.value.checked_sub(total)?.checked_sub(amount)?.checked_sub(fee)?;
        let held = held.map(|held| (held.amount, self.holding(held)));
        let values: Vec<_> = [(total, self.receiver)].into_iter().chain(held).chain([(rest, self.payer())]).collect();
        Some(self.spend(0, &values, fee))
    }

    /// A payment: the payer's signature that brings what the receiver has been paid to `total`, with `held` on
    /// its way beside that if any. `randomness` must be fresh.
    #[must_use]
    pub fn pay(
        &self,
        keys: &Spend,
        total: u64,
        held: Option<&Held>,
        randomness: [u8; 32],
    ) -> Option<[u8; T_SIGNATURE]> {
        Some(keys::t_sign(keys, &self.close(total, held)?.id(), randomness))
    }

    /// Whether `signature` is a payment to `total` with `held` beside it. The receiver keeps the one that gives
    /// it most; what the lock's height must leave it time for is its own to judge.
    #[must_use]
    pub fn paid(&self, total: u64, held: Option<&Held>, signature: &[u8; T_SIGNATURE]) -> bool {
        self.close(total, held).is_some_and(|tx| keys::t_verify(&self.key, &tx.id(), signature))
    }

    /// The close at `total` with `held` beside it, signed by the payer's payment and by the receiver's `keys`:
    /// ready for the chain, which takes it before `height` or after.
    #[must_use]
    pub fn closed(
        &self,
        total: u64,
        held: Option<&Held>,
        signature: [u8; T_SIGNATURE],
        keys: &Spend,
        randomness: [u8; 32],
    ) -> Option<Tx> {
        let mut tx = self.close(total, held)?;
        let second =
            (*keys.ml_dsa.verification_key.as_ref(), keys::t_other(keys), keys::t_sign(keys, &tx.id(), randomness));
        let input = &mut tx.t_inputs[0];
        (input.signature, input.shared.as_mut()?.second) = (signature, Some(Box::new(second)));
        Some(tx)
    }

    /// The held coins of the close at `total` taken by the receiver's `keys` with `secret`, which the chain then
    /// shows: whoever held coins under the same lock for this receiver's payer reads it there.
    #[must_use]
    pub fn claim(&self, total: u64, held: &Held, secret: [u8; 32], keys: &Spend, randomness: [u8; 32]) -> Option<Tx> {
        let locked = Locked { height: held.height, other: self.payer(), secret: Ok(secret) };
        self.taken(total, held, (0, held.fee()), self.receiver, locked, keys, randomness)
    }

    /// The held coins of the close at `total` taken back by the payer's `keys`, from the lock's height on.
    #[must_use]
    pub fn back(&self, total: u64, held: &Held, keys: &Spend, randomness: [u8; 32]) -> Option<Tx> {
        let locked = Locked { height: held.height, other: self.receiver, secret: Err(held.lock) };
        self.taken(total, held, (held.height, tx::fee_floor(0)), self.payer(), locked, keys, randomness)
    }

    /// The transaction that spends the held output of the close at `total` to `to`, signed by `keys`. A close's
    /// ID does not cover its signatures, so either end knows it before the close is on the chain.
    #[allow(clippy::too_many_arguments)]
    fn taken(
        &self,
        total: u64,
        held: &Held,
        (not_before, fee): (u64, u64),
        to: TAddr,
        locked: Locked,
        keys: &Spend,
        randomness: [u8; 32],
    ) -> Option<Tx> {
        let (key, other) = (*keys.ml_dsa.verification_key.as_ref(), keys::t_other(keys));
        let input = TInput {
            tx: self.close(total, Some(held))?.id(),
            index: 1,
            key,
            other,
            signature: [0; T_SIGNATURE],
            shared: None,
            locked: Some(locked),
        };
        let outputs = vec![TOutput { value: held.amount.checked_sub(fee)?, t_addr: to }];
        let mut tx = Tx { t_inputs: vec![input], t_outputs: outputs, ..self.spend(not_before, &[], fee) };
        tx.t_inputs[0].signature = keys::t_sign(keys, &tx.id(), randomness);
        Some(tx)
    }

    /// The payer taking everything back with `keys`, in a transaction the chain takes from `height` on.
    #[must_use]
    pub fn refund(&self, keys: &Spend, randomness: [u8; 32]) -> Option<Tx> {
        let fee = tx::fee_floor(0);
        let mut tx = self.spend(self.height, &[(self.value.checked_sub(fee)?, self.payer())], fee);
        tx.t_inputs[0].signature = keys::t_sign(keys, &tx.id(), randomness);
        Some(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: u64 = 1_000_000;
    const HEIGHT: u64 = 5_000;

    /// A channel between the transparent keys of two wallets, and those keys.
    fn open() -> (Channel, Spend, Spend) {
        let (payer, receiver) = (keys::transparent(&[1; 32], 3), keys::transparent(&[2; 32], 4));
        let key = *payer.ml_dsa.verification_key.as_ref();
        let (other, to) = (keys::t_other(&payer), keys::t_address(&receiver));
        (Channel { tx: [5; 64], index: 1, value: VALUE, key, other, receiver: to, height: HEIGHT }, payer, receiver)
    }

    /// Whether the chain would let `tx` spend the channel's output: over the wire, and at its own `not_before`.
    fn spends(channel: &Channel, tx: &Tx) -> bool {
        let tx = Tx::decode(&tx.encode()).expect("a transaction");
        tx.t_inputs[0].authorized(&channel.address(), &tx.id(), tx.not_before, tx.not_before)
            && tx.t_out() + tx.fee == channel.value
    }

    #[test]
    fn a_payment_is_a_close_both_have_signed() {
        let (channel, payer, receiver) = open();
        let payment = channel.pay(&payer, 700, None, [6; 32]).unwrap();
        assert!(channel.paid(700, None, &payment) && !channel.paid(701, None, &payment), "for that total and no other");
        let bytes = channel.encode();
        assert!(bytes.len() == CHANNEL && Channel::decode(&bytes).unwrap().address() == channel.address());
        assert!(Channel::decode(&bytes[1..]).is_none());
        let tx = channel.closed(700, None, payment, &receiver, [7; 32]).unwrap();
        assert!(spends(&channel, &tx) && tx.t_outputs[0].value == 700 && tx.t_outputs[0].t_addr == channel.receiver);
        assert!(channel.pay(&payer, VALUE, None, [6; 32]).is_none(), "no more than the channel holds less the fee");
        assert!(channel.pay(&payer, VALUE - tx::fee_floor(0), None, [6; 32]).is_some());
    }

    /// Whether the chain would let `tx` spend the held output of the close `closed`.
    fn takes(closed: &Tx, tx: &Tx) -> bool {
        let (tx, held) = (Tx::decode(&tx.encode()).expect("a transaction"), &closed.t_outputs[1]);
        let spends = tx.t_inputs[0].tx == closed.id() && tx.t_inputs[0].index == 1;
        spends
            && tx.t_inputs[0].authorized(&held.t_addr, &tx.id(), tx.not_before, tx.not_before)
            && tx.t_out() + tx.fee == held.value
    }

    #[test]
    fn a_payment_passes_through_a_hub_that_can_take_nothing() {
        // Alice pays Carol 5,000 through a hub that keeps 10,000: a channel from Alice to the hub, one from the hub
        // to Carol, and Carol's secret.
        let [alice, hub, carol] = [1, 2, 3].map(|seed| keys::transparent(&[seed; 32], 0));
        let channel = |payer: &Spend, receiver: &Spend, tx: u8| Channel {
            tx: [tx; 64],
            index: 0,
            value: VALUE,
            key: *payer.ml_dsa.verification_key.as_ref(),
            other: keys::t_other(payer),
            receiver: keys::t_address(receiver),
            height: HEIGHT,
        };
        let (first, second, secret) = (channel(&alice, &hub, 5), channel(&hub, &carol, 6), [7; 32]);
        // The hub's hold ends sooner than Alice's, so a secret shown at the last block still pays the hub.
        let from_alice = Held { amount: 400_000 + 10_000, lock: lock(&secret), height: 3_000 };
        let to_carol = Held { amount: 400_000, lock: lock(&secret), height: 2_900 };
        let held = first.pay(&alice, 0, Some(&from_alice), [1; 32]).unwrap();
        assert!(first.paid(0, Some(&from_alice), &held) && !first.paid(0, None, &held));
        let passed = second.pay(&hub, 0, Some(&to_carol), [2; 32]).unwrap();
        assert!(second.paid(0, Some(&to_carol), &passed));

        // As it should go: Carol shows the hub the secret and the hub Alice, and each signs the plain total.
        assert!(lock(&secret) == to_carol.lock && lock(&secret) == from_alice.lock);
        assert!(second.paid(400_000, None, &second.pay(&hub, 400_000, None, [3; 32]).unwrap()));
        assert!(first.paid(410_000, None, &first.pay(&alice, 410_000, None, [4; 32]).unwrap()));

        // The hub refuses Carol: she closes with what is held and takes it on the chain, which shows the secret.
        let closed = second.closed(0, Some(&to_carol), passed, &carol, [5; 32]).unwrap();
        assert!(spends(&second, &closed) && closed.t_outputs[1].value == 400_000);
        let claim = second.claim(0, &to_carol, secret, &carol, [6; 32]).unwrap();
        assert!(takes(&closed, &claim) && claim.t_outputs[0].t_addr == second.receiver);
        let shown = Tx::decode(&claim.encode()).unwrap().t_inputs[0].locked.as_ref().unwrap().secret.unwrap();
        // Alice refuses the hub: it closes and takes its coins with the secret it read there.
        let owed = first.closed(0, Some(&from_alice), held, &hub, [7; 32]).unwrap();
        assert!(takes(&owed, &first.claim(0, &from_alice, shown, &hub, [8; 32]).unwrap()));

        // Invariants: no secret, no coins; the payer has them back from the lock's height and not before; and
        // neither end takes the other's way.
        assert!(!takes(&closed, &second.claim(0, &to_carol, [8; 32], &carol, [6; 32]).unwrap()), "another secret");
        assert!(!takes(&closed, &second.claim(0, &to_carol, secret, &hub, [6; 32]).unwrap()), "the payer's claim");
        let mut back = second.back(0, &to_carol, &hub, [9; 32]).unwrap();
        assert!(takes(&closed, &back) && back.not_before == 2_900 && back.t_outputs[0].t_addr == second.payer());
        assert!(!takes(&closed, &second.back(0, &to_carol, &carol, [9; 32]).unwrap()), "the receiver's refund");
        back.not_before -= 1;
        back.t_inputs[0].signature = keys::t_sign(&hub, &back.id(), [9; 32]);
        assert!(!takes(&closed, &back), "a block early");
        let late = Tx::decode(&claim.encode()).unwrap();
        let held_at = &closed.t_outputs[1].t_addr;
        assert!(late.t_inputs[0].authorized(held_at, &late.id(), 0, 2_899), "the last block for the secret");
        assert!(
            !late.t_inputs[0].authorized(held_at, &late.id(), 0, 2_900),
            "from the lock's height it is the payer's"
        );
        // Keeping a close or a claim out of one block costs more than what is held: its fee for its size, over a
        // block's whole transparent room.
        for tx in [&closed, &claim] {
            let room = (tx::TRANSPARENT / tx.encode().len()) as u64;
            assert!(tx.fee == to_carol.fee() && tx.fee * room >= to_carol.amount, "{room}");
        }
        assert!(back.fee == tx::fee_floor(0), "the payer's way back waits for no one");
        let dust = Held { amount: tx::fee_floor(0), ..to_carol };
        assert!(second.pay(&hub, 0, Some(&dust), [2; 32]).is_none(), "what could not pay to be taken is not held");
        let all = Held { amount: VALUE, ..to_carol };
        assert!(second.pay(&hub, 0, Some(&all), [2; 32]).is_none(), "nor more than the channel has");
    }

    #[test]
    fn neither_end_spends_alone_before_the_height() {
        let (channel, payer, receiver) = open();
        let payment = channel.pay(&payer, 700, None, [6; 32]).unwrap();
        let mut alone = channel.closed(700, None, payment, &receiver, [7; 32]).unwrap();
        alone.t_inputs[0].shared.as_mut().unwrap().second = None;
        assert!(!spends(&channel, &alone), "the payer's signature without the receiver's");
        let forged = channel.pay(&receiver, 900, None, [6; 32]).unwrap();
        assert!(!channel.paid(900, None, &forged), "the receiver cannot sign for the payer");
        assert!(!spends(&channel, &channel.closed(900, None, forged, &receiver, [7; 32]).unwrap()));
        assert!(
            !spends(&channel, &channel.closed(700, None, payment, &payer, [7; 32]).unwrap()),
            "nor the payer for both"
        );
        let mut refund = channel.refund(&payer, [8; 32]).unwrap();
        assert!(spends(&channel, &refund), "the payer takes it back from the height on");
        refund.not_before = HEIGHT - 1;
        refund.t_inputs[0].signature = keys::t_sign(&payer, &refund.id(), [8; 32]);
        assert!(!spends(&channel, &refund), "and not a block before");
        let other = Channel { height: HEIGHT - 1, ..open().0 };
        assert!(!spends(&channel, &other.refund(&payer, [8; 32]).unwrap()), "whatever height the input claims");
    }
}
