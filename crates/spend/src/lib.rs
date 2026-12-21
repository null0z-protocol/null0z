//! What a transaction's proof shows (spec: "Transaction and spend circuit", "Swaps").
//!
//! `holds` is the statement itself, run on the secrets in the open. The circuit must accept exactly the witnesses
//! this accepts and is tested against it, and a wallet runs it before spending seconds on a proof.

use hash::Digest;
use keys::{T_KEY, T_SIGNATURE};
use note::Note;
use tree::DEPTH;
use tx::Tx;
use zeroize::Zeroizing;

/// The secrets behind one nullifier.
pub struct Input {
    /// The note being spent. One of value 0 need not be in the tree, so wallets can pad to a standard shape.
    pub note: Note,
    /// The owner tag the note was paid to.
    pub owner: Digest,
    /// The note's randomness.
    pub r: Zeroizing<Digest>,
    /// Where the note's commitment sits in the tree.
    pub position: u64,
    /// The siblings from that leaf up to the anchor.
    pub path: [Digest; DEPTH],
    /// Which of the spender's addresses.
    pub index: u32,
}

/// The secrets behind one output commitment. Its `rho` is not among them: the transaction fixes it.
pub struct Output {
    /// Amount in smallest units.
    pub value: u64,
    /// The hidden half of the commitment: owner tag, `r` and lock.
    pub inner: Digest,
    /// The hidden half of the second commitment, which the proof takes as given: the receiver checks it.
    pub inner2: Digest,
}

/// Everything the prover knows and the chain never sees. One wallet spends every input, so its keys and its
/// signature are here once: a signature check is most of the proof's work, and one per input would multiply it.
pub struct Witness {
    /// The spender's ML-DSA-87 public key.
    pub ml_dsa: [u8; T_KEY],
    /// The spender's SLH-DSA public key.
    pub slh_dsa: [u8; 64],
    /// What the spender's owner tags hold of the enroll secret and the move key (`keys::owner_tag`).
    pub beside: [Digest; 2],
    /// The spender's nullifier key.
    pub nk: Zeroizing<Digest>,
    /// By `ml_dsa`, over the transaction ID.
    pub signature: [u8; T_SIGNATURE],
    /// One per nullifier, in order.
    pub inputs: Vec<Input>,
    /// One per output, in order.
    pub outputs: Vec<Output>,
}

/// Whether `witness` makes `tx` a valid spend, where `t_in` is the total of its transparent inputs.
///
/// The shape (2 and 2, 4 and 4, 16 and 16) is `tx`'s rule; here the witness only has to match it.
#[must_use]
pub fn holds(tx: &Tx, t_in: u64, witness: &Witness) -> bool {
    let Some(first) = tx.nullifiers.first() else { return false };
    let inputs = tx.nullifiers.len() == witness.inputs.len()
        && tx.nullifiers.iter().zip(&witness.inputs).all(|(nf, input)| input.spends(tx, witness, nf));
    let outputs = tx.outputs.len() == witness.outputs.len()
        && (0..).zip(&tx.outputs).zip(&witness.outputs).all(|((i, on_chain), output)| {
            let rho = note::rho(first, i);
            // One value and one `rho` under both hashes: no coin exists under one that does not under the other.
            on_chain.cm == note::commitment(output.value, &rho, &output.inner)
                && on_chain.cm2 == note::commitment2(output.value, &rho, &output.inner2)
        });
    // Sums of at most 16 values of 64 bits each: in 128 bits nothing wraps, which the circuit shows with carries.
    let total = |values: &mut dyn Iterator<Item = u64>| values.map(u128::from).sum::<u128>();
    let spent = total(&mut witness.inputs.iter().map(|input| input.note.value).chain([t_in]));
    let made = total(&mut witness.outputs.iter().map(|output| output.value).chain([tx.t_out(), tx.fee]));
    inputs && outputs && spent == made && keys::verify(&witness.ml_dsa, &tx.id(), &witness.signature)
}

impl Input {
    /// Whether this input gives `nf` and the keys in `witness` may spend it in `tx`.
    fn spends(&self, tx: &Tx, witness: &Witness, nf: &Digest) -> bool {
        let spender = keys::owner_tag(&witness.ml_dsa, &witness.slh_dsa, &witness.nk, &witness.beside, self.index);
        let allowed = match &self.note.lock {
            None => spender == self.owner,
            Some(lock) => {
                spender == self.owner && note::unlocks(lock, &tx.reveal)
                    || spender == lock.refund && note::refundable(lock, tx.not_before)
            }
        };
        let cm = note::commit(&self.note, &self.owner, &self.r);
        let in_tree = self.note.value == 0 || tree::holds(&tx.anchor, &cm, self.position, &self.path);
        allowed && in_tree && self.position >> DEPTH == 0 && *nf == note::nullifier(&self.note, &witness.nk, &self.r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hash::{Tag, pair};
    use keys::{Address, Seed, Spend};
    use note::{Lock, LockHash, MEMO};
    use sha2::{Digest as _, Sha256};
    use tree::Tree;
    use tx::TOutput;

    const ME: Seed = [1; 32];
    const OTHER: Seed = [2; 32];
    const SECRET: [u8; 32] = [7; 32];

    /// The spend keys of `seed`'s wallet, its `nk` and its main address.
    fn wallet(seed: &Seed) -> (Spend, Zeroizing<Digest>, Address) {
        let (keys, nk) = (keys::spend(seed), keys::nk(seed));
        let (ml_dsa, slh_dsa) = keys::public(&keys);
        let [move_cm, move2] = keys::moving(seed);
        let beside = [keys::enroll_cm(&keys), move_cm];
        let owner = keys::owner_tag(&ml_dsa, &slh_dsa, &nk, &beside, 0);
        let owner2 = keys::owner2(&ml_dsa, &slh_dsa, &[keys::nk2(&nk), keys::enroll2(&keys), move2], 0);
        (keys, nk, Address { kem: keys::view(seed, 0).public_key().clone(), owner, owner2 })
    }

    fn coin(value: u64, rho: u8, lock: Option<Lock>) -> Note {
        Note { value, rho: [rho; 64], memo: [0; MEMO], lock }
    }

    /// The path of `position`, worked out from every leaf.
    fn path(leaves: &[Digest], position: usize) -> [Digest; DEPTH] {
        let (mut level, mut i, mut empty) = (leaves.to_vec(), position, [0; 64]);
        std::array::from_fn(|_| {
            let sibling = level.get(i ^ 1).copied().unwrap_or(empty);
            level = level.chunks(2).map(|c| pair(Tag::Node, &c[0], c.get(1).unwrap_or(&empty))).collect();
            empty = pair(Tag::Node, &empty, &empty);
            i /= 2;
            sibling
        })
    }

    /// `seed`'s wallet spending `coins`, each with the owner tag it was paid to, into notes of `values` to itself.
    /// Coins of value go into a fresh tree; `change` sets the transaction's other fields before it is signed.
    fn spend(seed: &Seed, coins: &[(Note, Digest)], values: &[u64], change: impl FnOnce(&mut Tx)) -> (Tx, Witness) {
        let (keys, nk, to) = wallet(seed);
        let beside = [keys::enroll_cm(&keys), keys::moving(seed)[0]];
        let (ml_dsa, slh_dsa) = keys::public(&keys);
        let r = |i: usize| Zeroizing::new([20 + u8::try_from(i).unwrap(); 64]);
        let position = |i: usize| coins[..i].iter().filter(|(note, _)| note.value > 0).count();
        let commit = |(i, (note, owner)): (usize, &(Note, Digest))| note::commit(note, owner, &r(i));
        let leaves: Vec<Digest> =
            coins.iter().enumerate().filter(|(_, (note, _))| note.value > 0).map(commit).collect();
        let mut tree = Tree::default();
        for cm in &leaves {
            assert!(tree.append(*cm).is_some());
        }
        let nullifiers: Vec<Digest> =
            coins.iter().enumerate().map(|(i, (note, _))| note::nullifier(note, &nk, &r(i))).collect();
        let seal = |(&value, i): (&u64, u32)| {
            let note = Note { value, rho: note::rho(&nullifiers[0], i), memo: [0; MEMO], lock: None };
            note::seal(&note, &to, [3; 32])
        };
        let (outputs, inners, seconds): (Vec<_>, Vec<_>, Vec<_>) = values.iter().zip(0..).map(seal).collect();
        let mut tx = Tx {
            version: tx::VERSION,
            anchor: tree.root(),
            not_before: 0,
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers,
            outputs,
            t_inputs: vec![],
            t_outputs: vec![],
            fee: 0,
            proof: vec![],
            bond: None,
            carried: vec![],
            calls: vec![],
        };
        change(&mut tx);
        let signature = keys::sign(&keys, &tx.id(), [5; 32]);
        let input = |(i, (note, owner)): (usize, &(Note, Digest))| Input {
            note: note.clone(),
            owner: *owner,
            r: r(i),
            position: position(i) as u64,
            path: path(&leaves, position(i)),
            index: 0,
        };
        let inputs = coins.iter().enumerate().map(input).collect();
        let made = |((&value, inner), inner2)| Output { value, inner, inner2 };
        let outputs = values.iter().zip(inners).zip(seconds).map(made).collect();
        (tx, Witness { ml_dsa, slh_dsa, beside, nk, signature, inputs, outputs })
    }

    #[test]
    fn a_spend_holds_with_a_dummy_and_transparent_coins() {
        let me = wallet(&ME).2.owner;
        let coins = [(coin(70, 1, None), me), (coin(0, 2, None), me)];
        let (tx, witness) = spend(&ME, &coins, &[60, 25], |tx| {
            tx.fee = 5;
            tx.t_outputs = vec![TOutput { value: 10, t_addr: [9; keys::T_ADDR] }];
        });
        assert!(holds(&tx, 30, &witness), "70 + 0 + 30 in, 60 + 25 + 10 + 5 out");
        assert!(!holds(&tx, 29, &witness) && !holds(&tx, 31, &witness), "the balance is exact");
    }

    #[test]
    fn coins_cannot_be_made() {
        let me = wallet(&ME).2.owner;
        let nothing = [(coin(0, 1, None), me), (coin(0, 2, None), me)];
        let (tx, witness) = spend(&ME, &nothing, &[u64::MAX, 1], |_| ());
        assert!(!holds(&tx, 0, &witness), "a sum past 2^64 does not wrap to nothing");
        let (tx, mut witness) = spend(&ME, &nothing, &[9, 0], |_| ());
        assert!(!holds(&tx, 0, &witness), "nothing in, 9 out");
        witness.inputs[0].note.value = 9;
        assert!(!holds(&tx, 0, &witness), "a dummy given a value must be in the tree");
        let (tx, mut witness) = spend(&ME, &nothing, &[0, 0], |_| ());
        witness.inputs[0].path[3] = [1; 64];
        assert!(holds(&tx, 0, &witness), "a dummy's path is not looked at");
        witness.outputs[0].value = 9;
        assert!(!holds(&tx, 0, &witness), "an output's value is the committed one");
    }

    #[test]
    fn the_second_commitment_is_to_the_same_note() {
        let me = wallet(&ME).2.owner;
        let coins = [(coin(70, 1, None), me), (coin(30, 2, None), me)];
        let (mut tx, mut witness) = spend(&ME, &coins, &[60, 40], |_| ());
        assert!(holds(&tx, 0, &witness));
        witness.outputs[0].inner2[0] ^= 1;
        assert!(!holds(&tx, 0, &witness), "another `inner2` than the one committed to");
        // A second commitment to another value, signed for: the first still opens, the statement does not hold.
        tx.outputs[0].cm2 = note::commitment2(61, &note::rho(&tx.nullifiers[0], 0), &witness.outputs[0].inner2);
        witness.signature = keys::sign(&wallet(&ME).0, &tx.id(), [5; 32]);
        assert!(!holds(&tx, 0, &witness), "60 under one hash and 61 under the other");
    }

    #[test]
    fn only_the_owner_spends_and_only_what_is_in_the_tree() {
        let me = wallet(&ME).2.owner;
        let coins = [(coin(70, 1, None), me), (coin(30, 2, None), me)];
        let (tx, witness) = spend(&OTHER, &coins, &[100, 0], |_| ());
        assert!(!holds(&tx, 0, &witness), "another wallet's keys");
        let (mut tx, mut witness) = spend(&ME, &coins, &[100, 0], |_| ());
        assert!(holds(&tx, 0, &witness));
        witness.inputs[1].position = 0;
        assert!(!holds(&tx, 0, &witness), "not where the path leads");
        witness.inputs[1].position = 1 | 1 << DEPTH;
        assert!(!holds(&tx, 0, &witness), "a position past the tree");
        witness.inputs[1].position = 1;
        let nk = std::mem::replace(&mut witness.nk, Zeroizing::new([0; 64]));
        assert!(!holds(&tx, 0, &witness), "another nullifier key");
        witness.nk = nk;
        tx.not_before = 5;
        assert!(!holds(&tx, 0, &witness), "the signatures are for another transaction");
        let (tx, mut witness) = spend(&ME, &coins, &[100, 0], |_| ());
        witness.inputs[0].path[3] = [1; 64];
        assert!(!holds(&tx, 0, &witness), "a path that does not reach the anchor");
    }

    #[test]
    fn a_locked_note_goes_to_the_secret_or_back_after_the_height() {
        let (me, other) = (wallet(&ME).2.owner, wallet(&OTHER).2.owner);
        let lock = Lock { hash: Sha256::digest(SECRET).into(), height: 100, refund: other, with: LockHash::Sha256 };
        let locked = |dummy_of| [(coin(50, 1, Some(lock.clone())), me), (coin(0, 2, None), dummy_of)];
        let (claim, witness) = spend(&ME, &locked(me), &[50, 0], |tx| tx.reveal = SECRET);
        assert!(holds(&claim, 0, &witness));
        let (tx, witness) = spend(&ME, &locked(me), &[50, 0], |_| ());
        assert!(!holds(&tx, 0, &witness), "no secret, no claim");
        let (tx, witness) = spend(&OTHER, &locked(other), &[50, 0], |tx| tx.reveal = SECRET);
        assert!(!holds(&tx, 0, &witness), "the secret alone is not the owner's key");
        let (refund, witness) = spend(&OTHER, &locked(other), &[50, 0], |tx| tx.not_before = 100);
        assert!(holds(&refund, 0, &witness));
        let (tx, witness) = spend(&OTHER, &locked(other), &[50, 0], |tx| tx.not_before = 99);
        assert!(!holds(&tx, 0, &witness), "no refund before the height");
        assert_eq!(claim.nullifiers[0], refund.nullifiers[0], "claim and refund cannot both be spent");
        // The note's `r` and `rho`, which both parties know, as the `nk` and `rho` of a made-up note of no value.
        let burn = note::nullifier(&coin(0, 1, None), &[20; 64], &[20; 64]);
        assert_ne!(burn, claim.nullifiers[0], "a dummy cannot take a real note's nullifier");
    }
}
