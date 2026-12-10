//! Channels in the transparent pool (`docs/channels.md`, "In the transparent pool").
//!
//! The channel is an output at a shared address: the payer and the receiver sign together to spend it, or the
//! payer alone from a height on. A payment is the payer's signature over the transaction that closes the channel
//! at a new split. It names no anchor, so it never runs out; the receiver adds its own signature to close.

use hash::Digest;
use keys::{Spend, T_KEY, T_SIGNATURE, TAddr};
use tx::{Shared, TInput, TOutput, Tx, take};

/// Bytes of a channel as [`Channel::encode`] writes it.
pub const CHANNEL: usize = 64 + 4 + 8 + T_KEY + 128 + 128 + 8;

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
    fn spend(&self, not_before: u64, values: &[(u64, TAddr)]) -> Tx {
        let shared = Shared { height: self.height, receiver: self.receiver, second: None };
        let (key, other, signature) = (self.key, self.other, [0; T_SIGNATURE]);
        Tx {
            version: tx::VERSION,
            anchor: [0; 64],
            not_before,
            reveal: [0; 32],
            nullifiers: vec![],
            outputs: vec![],
            t_inputs: vec![TInput { tx: self.tx, index: self.index, key, other, signature, shared: Some(shared) }],
            t_outputs: values.iter().map(|&(value, t_addr)| TOutput { value, t_addr }).collect(),
            fee: tx::fee_floor(0),
            proof: vec![],
        }
    }

    /// The close that pays the receiver `total`, or `None` if the channel does not hold that much with the fee.
    fn close(&self, total: u64) -> Option<Tx> {
        let rest = self.value.checked_sub(total)?.checked_sub(tx::fee_floor(0))?;
        Some(self.spend(0, &[(total, self.receiver), (rest, self.payer())]))
    }

    /// A payment: the payer's signature that brings what the receiver has been paid to `total`. `randomness` must
    /// be fresh.
    #[must_use]
    pub fn pay(&self, keys: &Spend, total: u64, randomness: [u8; 32]) -> Option<[u8; T_SIGNATURE]> {
        Some(keys::t_sign(keys, &self.close(total)?.id(), randomness))
    }

    /// Whether `signature` is a payment to `total`. The receiver keeps the one with the highest.
    #[must_use]
    pub fn paid(&self, total: u64, signature: &[u8; T_SIGNATURE]) -> bool {
        self.close(total).is_some_and(|tx| keys::t_verify(&self.key, &tx.id(), signature))
    }

    /// The close at `total`, signed by the payer's payment and by the receiver's `keys`: ready for the chain, which
    /// takes it before `height` or after.
    #[must_use]
    pub fn closed(&self, total: u64, signature: [u8; T_SIGNATURE], keys: &Spend, randomness: [u8; 32]) -> Option<Tx> {
        let mut tx = self.close(total)?;
        let second =
            (*keys.ml_dsa.verification_key.as_ref(), keys::t_other(keys), keys::t_sign(keys, &tx.id(), randomness));
        let input = &mut tx.t_inputs[0];
        (input.signature, input.shared.as_mut()?.second) = (signature, Some(Box::new(second)));
        Some(tx)
    }

    /// The payer taking everything back with `keys`, in a transaction the chain takes from `height` on.
    #[must_use]
    pub fn refund(&self, keys: &Spend, randomness: [u8; 32]) -> Option<Tx> {
        let mut tx = self.spend(self.height, &[(self.value.checked_sub(tx::fee_floor(0))?, self.payer())]);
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
        tx.t_inputs[0].authorized(&channel.address(), &tx.id(), tx.not_before) && tx.t_out() + tx.fee == channel.value
    }

    #[test]
    fn a_payment_is_a_close_both_have_signed() {
        let (channel, payer, receiver) = open();
        let payment = channel.pay(&payer, 700, [6; 32]).unwrap();
        assert!(channel.paid(700, &payment) && !channel.paid(701, &payment), "for that total and no other");
        let bytes = channel.encode();
        assert!(bytes.len() == CHANNEL && Channel::decode(&bytes).unwrap().address() == channel.address());
        assert!(Channel::decode(&bytes[1..]).is_none());
        let tx = channel.closed(700, payment, &receiver, [7; 32]).unwrap();
        assert!(spends(&channel, &tx) && tx.t_outputs[0].value == 700 && tx.t_outputs[0].t_addr == channel.receiver);
        assert!(channel.pay(&payer, VALUE, [6; 32]).is_none(), "no more than the channel holds less the fee");
        assert!(channel.pay(&payer, VALUE - tx::fee_floor(0), [6; 32]).is_some());
    }

    #[test]
    fn neither_end_spends_alone_before_the_height() {
        let (channel, payer, receiver) = open();
        let payment = channel.pay(&payer, 700, [6; 32]).unwrap();
        let mut alone = channel.closed(700, payment, &receiver, [7; 32]).unwrap();
        alone.t_inputs[0].shared.as_mut().unwrap().second = None;
        assert!(!spends(&channel, &alone), "the payer's signature without the receiver's");
        let forged = channel.pay(&receiver, 900, [6; 32]).unwrap();
        assert!(!channel.paid(900, &forged), "the receiver cannot sign for the payer");
        assert!(!spends(&channel, &channel.closed(900, forged, &receiver, [7; 32]).unwrap()));
        assert!(!spends(&channel, &channel.closed(700, payment, &payer, [7; 32]).unwrap()), "nor the payer for both");
        let mut refund = channel.refund(&payer, [8; 32]).unwrap();
        assert!(spends(&channel, &refund), "the payer takes it back from the height on");
        refund.not_before = HEIGHT - 1;
        refund.t_inputs[0].signature = keys::t_sign(&payer, &refund.id(), [8; 32]);
        assert!(!spends(&channel, &refund), "and not a block before");
        let other = Channel { height: HEIGHT - 1, ..open().0 };
        assert!(!spends(&channel, &other.refund(&payer, [8; 32]).unwrap()), "whatever height the input claims");
    }
}
