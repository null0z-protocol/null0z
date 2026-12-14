//! Payment channels: many payments off chain, settled by one transaction (`docs/channels.md`).
//!
//! A channel is a locked note whose owner tag holds the payer's spend keys and the receiver's `nk`, so neither
//! spends it alone before the lock's height; after it the payer takes it back. A payment is the payer's signature
//! over the transaction that closes the channel at a new split. The receiver keeps the newest and proves it to
//! close. Nothing here touches the network or the chain: these are the checks and the transactions.
//!
//! This file is the channel in the shielded pool, checked here against `spend::holds` and not yet run against
//! the proof. `public` is the channel in the transparent pool, the one the wallet uses.

pub mod hub;
pub mod public;

use hash::Digest;
use keys::{Address, Spend, T_KEY, T_SIGNATURE};
use note::{Lock, LockHash, MEMO, Note, Output};
use tree::DEPTH;
use tx::Tx;
use zeroize::Zeroizing;

/// Blocks from a channel's opening to the height its payer may take the note back at.
pub const LIFE: u64 = 2_016;
/// Blocks after which the payer signs the newest split again, at a new anchor.
pub const REFRESH: u64 = 50;
/// Blocks without a new signature after which the receiver closes: half of what an anchor lasts.
pub const CLOSE_AFTER: u64 = 100;
/// The secret of every channel's hash lock. The lock needs one and it guards nothing: the two keys do.
pub const SECRET: [u8; 32] = [0; 32];

/// What both ends know of an open channel.
pub struct Channel {
    /// The payer's ML-DSA-87 key, made for this channel.
    pub ml_dsa: [u8; T_KEY],
    /// The payer's SLH-DSA key, made for this channel.
    pub slh_dsa: [u8; 64],
    /// What the payer's owner tags hold of the enroll secret and the move key (`keys::owner_tag_of`).
    pub beside: [Digest; 2],
    /// `nk_cm` of the receiver's `nk`, made for this channel.
    pub nk_cm: Digest,
    /// The note's second owner tag ([`owner2`]).
    pub owner2: Digest,
    /// The second nullifier of the close, [`dummy`] of the receiver's `nk`: the payer cannot work it out.
    pub dummy: Digest,
    /// The note the channel's coins are in, under the lock.
    pub note: Note,
    /// Its randomness.
    pub r: Zeroizing<Digest>,
}

/// A payment: the close at a new split, signed.
pub struct Payment {
    /// The anchor the signature is good for, while it is one of the chain's last.
    pub anchor: Digest,
    /// The note that pays the receiver everything so far, and the payer's change.
    pub outputs: [Output; 2],
    /// The `inner` of the change, with which the receiver can prove the close.
    pub change: Digest,
    /// The `inner2` of the change.
    pub change2: Digest,
    /// The payer's, over the ID of the close.
    pub signature: [u8; T_SIGNATURE],
}

/// The owner tag of a channel's note: the payer's keys with the receiver's `nk_cm`.
#[must_use]
pub fn owner(ml_dsa: &[u8], slh_dsa: &[u8], nk_cm: &Digest, beside: &[Digest; 2]) -> Digest {
    keys::owner_tag_of(ml_dsa, slh_dsa, nk_cm, beside, 0)
}

/// The second owner tag of a channel's note: the payer's keys, `keys::enroll2` and the move key's second with the
/// receiver's `keys::nk2`.
#[must_use]
pub fn owner2(ml_dsa: &[u8; T_KEY], slh_dsa: &[u8; 64], nk2: Digest, [enroll2, move2]: [Digest; 2]) -> Digest {
    keys::owner2(ml_dsa, slh_dsa, &[nk2, enroll2, move2], 0)
}

/// The lock of a channel's note that goes back to `refund` at `height`.
#[must_use]
pub fn lock(height: u64, refund: Digest) -> Lock {
    Lock { hash: note::locked_by(LockHash::Sha256, &SECRET), height, refund, with: LockHash::Sha256 }
}

/// The note of no value a close of the channel whose note is `of` spends beside it, to have the shape of any
/// payment. Its `rho` comes from the channel's note (audit #49): with one for every channel, a second channel to
/// the same `nk` could not close, its filler's nullifier spent already, and the receiver's closes were linked.
fn filler(of: &Note) -> Note {
    Note { value: 0, rho: note::rho(&of.rho, 0), memo: [0; MEMO], lock: None }
}

/// The nullifier of that note under the receiver's `nk`.
#[must_use]
pub fn dummy(nk: &Digest, of: &Note) -> Digest {
    note::nullifier(&filler(of), nk, &[0; 64])
}

impl Channel {
    /// The channel `output` opens, read with the receiver's `view` key: `None` unless it pays this channel's tags,
    /// `held` being the payer's `keys::enroll_cm` and move key's first, then their seconds, a note under a channel's
    /// lock. Its value, its
    /// height and its depth in the chain are the caller's to judge.
    #[must_use]
    pub fn opened(
        output: &Output,
        view: &keys::View,
        ml_dsa: [u8; T_KEY],
        slh_dsa: [u8; 64],
        [beside, seconds]: [[Digest; 2]; 2],
        nk: &Digest,
    ) -> Option<Channel> {
        let (nk_cm, owner2) = (keys::nk_cm(nk), owner2(&ml_dsa, &slh_dsa, keys::nk2(nk), seconds));
        let (note, r) = note::receive(output, view, &owner(&ml_dsa, &slh_dsa, &nk_cm, &beside), &owner2)?;
        let locked = note.lock.as_ref().is_some_and(|held| *held == lock(held.height, held.refund));
        let channel = Channel { ml_dsa, slh_dsa, beside, nk_cm, owner2, dummy: dummy(nk, &note), note, r };
        (locked && channel.note.value > 0).then_some(channel)
    }

    /// The close that pays `outputs` at `anchor`, without its proof.
    fn close(&self, anchor: Digest, outputs: [Output; 2]) -> Tx {
        Tx {
            version: tx::VERSION,
            anchor,
            not_before: 0,
            reveal: SECRET,
            pool: 0,
            moves: vec![],
            nullifiers: vec![note::nullifier(&self.note, &[0; 64], &self.r), self.dummy],
            outputs: outputs.into(),
            t_inputs: vec![],
            t_outputs: vec![],
            fee: tx::fee_floor(2),
            proof: vec![],
            relay: None,
        }
    }

    /// What is left for the payer when `total` has been paid, or `None` if the channel does not hold that much.
    fn rest(&self, total: u64) -> Option<u64> {
        self.note.value.checked_sub(total)?.checked_sub(tx::fee_floor(2))
    }

    /// The payer's payment that brings what `to` has been paid to `total`, the rest going to `change`: an address
    /// of the payer's made for this channel, since the receiver sees its note. `randomness` must be fresh.
    #[must_use]
    pub fn pay(
        &self,
        keys: &Spend,
        anchor: Digest,
        total: u64,
        to: &Address,
        change: &Address,
        randomness: [[u8; 32]; 3],
    ) -> Option<Payment> {
        let first = note::nullifier(&self.note, &[0; 64], &self.r);
        let coin = |value, index| Note { value, rho: note::rho(&first, index), memo: [0; MEMO], lock: None };
        let paid = note::send(&coin(total, 0), to, randomness[0]);
        let (rest, change, change2) = note::seal(&coin(self.rest(total)?, 1), change, randomness[1]);
        let tx = self.close(anchor, [paid, rest]);
        let signature = keys::sign(keys, &tx.id(), randomness[2]);
        let [paid, rest]: [Output; 2] = tx.outputs.try_into().ok()?;
        Some(Payment { anchor, outputs: [paid, rest], change, change2, signature })
    }

    /// What `payment` brings the receiver's total to, the close it signs and the witness that proves it: `None` unless
    /// the payer signed a close that pays the address `to`, whose view key is `view`, that total and no more than the
    /// rest in change. The receiver takes it only if the total is above the last and the anchor is a recent one.
    /// `position` and `path` are the channel note's under that anchor.
    #[must_use]
    pub fn paid(
        &self,
        payment: Payment,
        view: &keys::View,
        to: &Address,
        nk: &Zeroizing<Digest>,
        position: u64,
        path: [Digest; DEPTH],
    ) -> Option<(u64, Tx, spend::Witness)> {
        let (note, r) = note::receive(&payment.outputs[0], view, &to.owner, &to.owner2)?;
        let (inner, inner2) = (note::inner(&to.owner, &r, None), note::inner2(&to.owner2, &r, None));
        let (total, tag) = (note.value, owner(&self.ml_dsa, &self.slh_dsa, &self.nk_cm, &self.beside));
        let tx = self.close(payment.anchor, payment.outputs);
        let input = |note: &Note, r: &Digest, position, path| spend::Input {
            note: note.clone(),
            owner: tag,
            r: Zeroizing::new(*r),
            position,
            path,
            index: 0,
        };
        let witness = spend::Witness {
            ml_dsa: self.ml_dsa,
            slh_dsa: self.slh_dsa,
            beside: self.beside,
            nk: nk.clone(),
            signature: payment.signature,
            inputs: vec![
                input(&self.note, &self.r, position, path),
                input(&filler(&self.note), &[0; 64], 0, [[0; 64]; DEPTH]),
            ],
            outputs: vec![
                spend::Output { value: total, inner, inner2 },
                spend::Output { value: self.rest(total)?, inner: payment.change, inner2: payment.change2 },
            ],
        };
        (note.lock.is_none() && spend::holds(&tx, 0, &witness)).then_some((total, tx, witness))
    }
}

impl Payment {
    /// The wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.anchor.to_vec();
        for out in &self.outputs {
            b.extend([&out.cm[..], &out.cm2, out.kem.as_slice(), &out.sealed].concat());
        }
        b.extend([self.change, self.change2].as_flattened());
        b.extend(self.signature);
        b
    }

    /// A payment from wire bytes, or `None` unless every byte is used.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Payment> {
        let anchor = *tx::take(&mut b)?;
        let outputs = [tx::output(&mut b)?, tx::output(&mut b)?];
        let (change, change2) = (*tx::take(&mut b)?, *tx::take(&mut b)?);
        let payment = Payment { anchor, outputs, change, change2, signature: *tx::take(&mut b)? };
        b.is_empty().then_some(payment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keys::Seed;
    use tree::Tree;

    const PAYER: Seed = [1; 32];
    const CHANNEL: Seed = [2; 32];
    const RECEIVER: Seed = [3; 32];
    const VALUE: u64 = 1_000_000;

    /// A channel of `VALUE` opened in a fresh tree: as the receiver reads it, with its anchor and path.
    fn open() -> (Channel, Digest, [Digest; DEPTH]) {
        let keys = keys::spend(&CHANNEL);
        let ((ml_dsa, slh_dsa), [move_cm, move2]) = (keys::public(&keys), keys::moving(&CHANNEL));
        let enroll = [[keys::enroll_cm(&keys), move_cm], [keys::enroll2(&keys), move2]];
        let nk = keys::nk(&RECEIVER);
        let to = Address {
            kem: keys::view(&RECEIVER, 7).public_key().clone(),
            owner: owner(&ml_dsa, &slh_dsa, &keys::nk_cm(&nk), &enroll[0]),
            owner2: owner2(&ml_dsa, &slh_dsa, keys::nk2(&nk), enroll[1]),
        };
        let lock = lock(LIFE, keys::address(&PAYER, 0).owner);
        let output = note::send(&Note { value: VALUE, rho: [9; 64], memo: [0; MEMO], lock: Some(lock) }, &to, [4; 32]);
        let mut tree = Tree::default();
        assert!(tree.append([5; 64]).is_some() && tree.append(output.cm).is_some());
        let channel =
            Channel::opened(&output, &keys::view(&RECEIVER, 7), ml_dsa, slh_dsa, enroll, &nk).expect("a channel");
        (channel, tree.root(), tree.path())
    }

    /// The payer's payment to `total`, over the wire.
    fn pay(channel: &Channel, anchor: Digest, total: u64) -> Option<Payment> {
        let (to, change) = (keys::address(&RECEIVER, 1), keys::address(&CHANNEL, 1));
        let payment = channel.pay(&keys::spend(&CHANNEL), anchor, total, &to, &change, [[6; 32], [7; 32], [8; 32]])?;
        Payment::decode(&payment.encode())
    }

    /// What the receiver makes of `payment`, with `nk`.
    fn paid(channel: &Channel, payment: Payment, nk: &Seed, path: &[Digest; DEPTH]) -> Option<u64> {
        let (view, to) = (keys::view(&RECEIVER, 1), keys::address(&RECEIVER, 1));
        channel.paid(payment, &view, &to, &keys::nk(nk), 1, *path).map(|(total, ..)| total)
    }

    #[test]
    fn two_channels_to_one_nk_spend_fillers_of_their_own() {
        // Audit #49: one filler for every channel made a second channel to the same `nk` unclosable.
        let (nk, (channel, ..)) = (keys::nk(&RECEIVER), open());
        let mut other = channel.note.clone();
        other.rho = [10; 64];
        assert_ne!(dummy(&nk, &channel.note), dummy(&nk, &other));
        assert_eq!(channel.dummy, dummy(&nk, &channel.note));
    }

    #[test]
    fn payments_are_closes_the_receiver_can_prove() {
        let (channel, anchor, path) = open();
        for total in [1, 500, VALUE - tx::fee_floor(2)] {
            assert_eq!(paid(&channel, pay(&channel, anchor, total).unwrap(), &RECEIVER, &path), Some(total));
        }
        assert!(pay(&channel, anchor, VALUE).is_none(), "no more than the channel holds less the fee");
    }

    #[test]
    fn a_payment_that_is_not_the_payers_is_refused() {
        let (channel, anchor, path) = open();
        let bent = |change: fn(&mut Payment)| {
            let mut payment = pay(&channel, anchor, 500).unwrap();
            change(&mut payment);
            paid(&channel, payment, &RECEIVER, &path)
        };
        assert_eq!(bent(|payment| payment.signature[9] ^= 1), None, "another signature");
        assert_eq!(bent(|payment| payment.anchor[0] ^= 1), None, "another anchor than the signed one");
        assert_eq!(bent(|payment| payment.change[0] ^= 1), None, "a change that is not the rest");
        assert_eq!(bent(|payment| payment.change2[0] ^= 1), None, "nor under the second hash");
        assert_eq!(bent(|payment| payment.outputs.swap(0, 1)), None, "the outputs in another order");
        let other = channel.pay(
            &keys::spend(&PAYER),
            anchor,
            500,
            &keys::address(&RECEIVER, 1),
            &keys::address(&CHANNEL, 1),
            [[6; 32]; 3],
        );
        assert_eq!(paid(&channel, other.unwrap(), &RECEIVER, &path), None, "signed by another key");
        let bytes = pay(&channel, anchor, 500).unwrap().encode();
        assert!(Payment::decode(&bytes[1..]).is_none() && Payment::decode(&[&bytes[..], &[0]].concat()).is_none());
    }

    #[test]
    fn neither_end_closes_alone_and_the_payer_is_refunded() {
        let (channel, anchor, path) = open();
        let payment = pay(&channel, anchor, 500).unwrap();
        assert_eq!(paid(&channel, payment, &PAYER, &path), None, "the payer's own nk is not the channel's");
        // The refund: the payer's wallet spends the note as its lock's refund owner, from the lock's height on.
        let (keys, nk, me) = (keys::spend(&PAYER), keys::nk(&PAYER), keys::address(&PAYER, 0));
        let (ml_dsa, slh_dsa) = keys::public(&keys);
        let first = note::nullifier(&channel.note, &nk, &channel.r);
        let coin = |value, index| Note { value, rho: note::rho(&first, index), memo: [0; MEMO], lock: None };
        let (back, inner, inner2) = note::seal(&coin(VALUE - tx::fee_floor(2), 0), &me, [6; 32]);
        let (nothing, none, none2) = note::seal(&coin(0, 1), &me, [7; 32]);
        let mut tx = channel.close(anchor, [back, nothing]);
        tx.nullifiers[1] = dummy(&nk, &channel.note);
        for (not_before, holds) in [(LIFE - 1, false), (LIFE, true)] {
            tx.not_before = not_before;
            let input = |note: &Note, owner: Digest, r: &Digest, position| spend::Input {
                note: note.clone(),
                owner,
                r: Zeroizing::new(*r),
                position,
                path,
                index: 0,
            };
            let tag = owner(&channel.ml_dsa, &channel.slh_dsa, &channel.nk_cm, &channel.beside);
            let witness = spend::Witness {
                ml_dsa,
                slh_dsa,
                beside: [keys::enroll_cm(&keys), keys::moving(&PAYER)[0]],
                nk: nk.clone(),
                signature: keys::sign(&keys, &tx.id(), [8; 32]),
                inputs: vec![
                    input(&channel.note, tag, &channel.r, 1),
                    input(&filler(&channel.note), me.owner, &[0; 64], 0),
                ],
                outputs: vec![
                    spend::Output { value: VALUE - tx::fee_floor(2), inner, inner2 },
                    spend::Output { value: 0, inner: none, inner2: none2 },
                ],
            };
            assert_eq!(spend::holds(&tx, 0, &witness), holds, "at {not_before}");
        }
    }
}
