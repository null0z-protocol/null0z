//! What a transaction's proof shows (spec: "Transaction and spend circuit", "Swaps", "Private sales", "Private
//! contracts").
//!
//! `holds` is the statement itself, run on the secrets in the open. The circuit must accept exactly the witnesses
//! this accepts and is tested against it, and a wallet runs it before spending seconds on a proof.

use hash::Digest;
use keys::{T_KEY, T_SIGNATURE};
use note::{Note, Terms, Thing};
use rule::{Call, PLACES, SEEN, Seen};
use tree::DEPTH;
use tx::{Crosses, Tx};
use zeroize::Zeroizing;

const _: () = assert!(tx::SEALS == PLACES * rule::SEALED);

/// The secrets behind one nullifier.
pub struct Input {
    /// The note being spent. One that holds nothing need not be in the tree, so wallets can pad to a standard shape.
    pub note: Note,
    /// The owner tag the note was paid to.
    pub owner: Digest,
    /// The note's randomness.
    pub r: Zeroizing<Digest>,
    /// The note's second commitment, beside the first in the leaf.
    pub cm2: Digest,
    /// Where the leaf sits in the tree.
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
    /// What it holds beside its coins.
    pub thing: Thing,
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
    /// The private contract called, if any: a transaction of more than two notes can.
    pub call: Option<Call>,
}

/// Whether `witness` makes `tx` a valid spend, where `t_in` is the total of its transparent inputs.
///
/// The shape (2 and 2, 4 and 4, 16 and 16) is `tx`'s rule; here the witness only has to match it.
#[must_use]
pub fn holds(tx: &Tx, t_in: u64, witness: &Witness) -> bool {
    let (Some(first), Some(crosses)) = (tx.nullifiers.first(), tx.crosses()) else { return false };
    let taken =
        |i: usize| witness.call.as_ref().and_then(|call| call.taken.get(i)?.as_ref().map(|state| (call, state)));
    let inputs = tx.nullifiers.len() == witness.inputs.len()
        && (0..).zip(tx.nullifiers.iter().zip(&witness.inputs)).all(|(i, (nf, input))| match taken(i) {
            Some((call, state)) => input.taken(tx, call, state, nf),
            None => input.spends(tx, witness, nf),
        });
    let outputs = tx.outputs.len() == witness.outputs.len()
        && (0..).zip(&tx.outputs).zip(&witness.outputs).all(|((i, on_chain), output)| {
            let rho = note::rho(first, i);
            // One note under both hashes: nothing exists under one that does not under the other.
            on_chain.cm == note::commitment(output.value, &output.thing, &rho, &output.inner)
                && on_chain.cm2 == note::commitment2(output.value, &output.thing, &rho, &output.inner2)
        });
    // Sums of at most 16 values of 64 bits each: in 128 bits nothing wraps, which the circuit shows with carries.
    let total = |values: &mut dyn Iterator<Item = u64>| values.map(u128::from).sum::<u128>();
    let spent = total(&mut witness.inputs.iter().map(|input| input.note.value).chain([t_in]));
    let made = total(&mut witness.outputs.iter().map(|output| output.value).chain([tx.t_out(), tx.fee]));
    let things = one_thing(&crosses, witness);
    let called = witness.call.as_ref().is_none_or(|call| calls(tx, &crosses, witness, call));
    inputs
        && outputs
        && spent == made
        && things
        && called
        && keys::verify(&witness.ml_dsa, &tx.id(), &witness.signature)
}

/// Whether `call` is one its contract's program says yes to, and what the contract goes on in is as the call says: the
/// contract's own notes, each with the way back of the note taken at its place, or else of the one taken at the other,
/// if one is, and sealed to who may open them.
fn calls(tx: &Tx, crosses: &Crosses, witness: &Witness, call: &Call) -> bool {
    let (inputs, outputs) = (&witness.inputs, &witness.outputs);
    if inputs.len() < SEEN || outputs.len() < SEEN || tx.seals.len() != tx::seals(outputs.len()) {
        return false;
    }
    let taken: [Option<&Note>; PLACES] =
        std::array::from_fn(|place| call.taken[place].is_some().then_some(&inputs[place].note));
    let (beside, things) = (&inputs[PLACES], outputs.iter().map(|output| &output.thing));
    let mut things = inputs.iter().map(|input| &input.note.thing).chain(things);
    let known = !beside.note.empty() && beside.note.lock.is_none() && beside.spender(witness) == beside.owner;
    let seen = Seen {
        taken,
        made: std::array::from_fn(|at| (outputs[at].value, &outputs[at].thing, &outputs[at].inner)),
        asset: things.find(|thing| thing.amount > 0).map_or(&crosses.asset, |thing| &thing.asset),
        caller: known.then_some(&beside.owner),
        not_before: tx.not_before,
    };
    let next = call.next.iter().zip(taken).zip(outputs.iter().zip(&tx.outputs)).zip(tx.seals.chunks(rule::SEALED));
    let on = next.filter_map(|(((next, taken), made), seals)| Some((next.as_ref()?, taken, made, seals)));
    let first = taken.into_iter().flatten().next();
    // A contract that is only paid into is not asked: whoever pays in says its state.
    (taken.iter().all(Option::is_none) || call.contract.program.allows(&call.list(&seen)))
        && on.into_iter().all(|(next, taken, (output, on_chain), seals)| {
            let back = Terms::Rule(next.back.clone());
            taken.or(first).is_none_or(|note| note.lock.as_ref() == Some(&back))
                && [output.inner, output.inner2] == next.inners(&call.contract)
                && next.seals(&call.contract, output.value, &output.thing, &on_chain.cm) == *seals
        })
}

/// Whether the notes hold one thing at most beside their coins, the one that crosses if any does, with as much of it
/// going in, from the notes spent and the open, as coming out.
fn one_thing(crosses: &Crosses, witness: &Witness) -> bool {
    let spent = || witness.inputs.iter().map(|input| &input.note.thing);
    let made = || witness.outputs.iter().map(|output| &output.thing);
    let crossing = (crosses.enters > 0 || crosses.leaves > 0).then_some(&crosses.asset);
    let named: Vec<_> =
        spent().chain(made()).filter(|thing| thing.amount > 0).map(|thing| &thing.asset).chain(crossing).collect();
    let total = |things: &mut dyn Iterator<Item = &Thing>| things.map(|thing| u128::from(thing.amount)).sum::<u128>();
    spent().chain(made()).all(Thing::stated)
        && named.windows(2).all(|pair| pair[0] == pair[1])
        && total(&mut spent()) + u128::from(crosses.enters) == total(&mut made()) + u128::from(crosses.leaves)
}

impl Input {
    /// Whether this input gives `nf` and the keys in `witness` may spend it in `tx`.
    fn spends(&self, tx: &Tx, witness: &Witness, nf: &Digest) -> bool {
        let spender = self.spender(witness);
        let allowed = match &self.note.lock {
            None => spender == self.owner,
            Some(Terms::Swap(lock)) => {
                spender == self.owner && note::unlocks(lock, &tx.reveal)
                    || spender == lock.refund && note::refundable(lock, tx.not_before)
            }
            Some(Terms::Sale(sold_for)) => {
                let first = witness.outputs.first();
                let made = first.map(|note| note::sold_for(note.value, &note.thing, &note.inner, &note.inner2));
                spender == self.owner || made == Some(*sold_for)
            }
            Some(Terms::Rule(back)) => spender == back.person && tx.not_before >= back.height,
        };
        // The path is worked out for an empty note too, so the time does not tell how many there are.
        let in_tree = self.in_tree(tx) || self.note.empty() && self.position >> DEPTH == 0;
        allowed && in_tree && *nf == note::nullifier(&self.note, &witness.nk, &self.r)
    }

    /// Whether this input is a note `call`'s contract owns with `state` before it, and gives `nf`. What its program says
    /// is looked at once for the whole call.
    fn taken(&self, tx: &Tx, call: &Call, state: &rule::State, nf: &Digest) -> bool {
        matches!(self.note.lock, Some(Terms::Rule(_)))
            && self.owner == call.contract.owners(state)[0]
            && self.in_tree(tx)
            && *nf == note::taken(&self.note, &self.r)
    }

    /// The spender's owner tag at this input's address.
    fn spender(&self, witness: &Witness) -> Digest {
        keys::owner_tag(&witness.ml_dsa, &witness.slh_dsa, &witness.nk, &witness.beside, self.index)
    }

    /// Whether the note is a leaf under the transaction's anchor.
    fn in_tree(&self, tx: &Tx) -> bool {
        let leaf = tree::leaf(&note::commit(&self.note, &self.owner, &self.r), &self.cm2);
        self.position >> DEPTH == 0 && tree::holds(&tx.anchor, &leaf, self.position, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hash::{Tag, pair};
    use keys::{Address, Seed, Spend};
    use note::{Back, Lock, LockHash, MEMO};
    use rule::{Contract, Next, Program};
    use sha2::{Digest as _, Sha256};
    use tree::Tree;
    use tx::{Asset, TOutput, Token};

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
        Note { value, thing: Thing::NONE, rho: [rho; 64], memo: [0; MEMO], lock: lock.map(Terms::Swap) }
    }

    /// `amount` of the token whose name is `name` over and over.
    fn token(name: u8, amount: u64) -> Asset {
        Asset::Token(Token { issuer: [4; keys::T_ADDR], name: [name; 16], marks: 0, places: 0 }, amount)
    }

    /// The same as a note holds it.
    fn thing(name: u8, amount: u64) -> Thing {
        Thing { amount, asset: token(name, 1).id() }
    }

    fn holding(value: u64, thing: Thing, rho: u8, lock: Option<Lock>) -> Note {
        let mut note = coin(value, rho, lock);
        note.thing = thing;
        note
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
    fn spend(seed: &Seed, coins: &[(Note, Digest)], values: &[u64], change: impl FnOnce(&mut Tx)) -> (Tx, Witness) {
        let made: Vec<_> = values.iter().map(|&value| (value, Thing::NONE)).collect();
        spend_things(seed, coins, &made, change)
    }

    /// The same into notes that hold what `made` says. Notes that hold something go into a fresh tree; `change` sets
    /// the transaction's other fields before it is signed.
    fn spend_things(
        seed: &Seed,
        coins: &[(Note, Digest)],
        made: &[(u64, Thing)],
        change: impl FnOnce(&mut Tx),
    ) -> (Tx, Witness) {
        let (keys, nk, to) = wallet(seed);
        let beside = [keys::enroll_cm(&keys), keys::moving(seed)[0]];
        let (ml_dsa, slh_dsa) = keys::public(&keys);
        let r = |i: usize| Zeroizing::new([20 + u8::try_from(i).unwrap(); 64]);
        let position = |i: usize| coins[..i].iter().filter(|(note, _)| !note.empty()).count();
        let cm2 = |i: usize| [40 + u8::try_from(i).unwrap(); 64];
        let commit =
            |(i, (note, owner)): (usize, &(Note, Digest))| tree::leaf(&note::commit(note, owner, &r(i)), &cm2(i));
        let leaves: Vec<Digest> = coins.iter().enumerate().filter(|(_, (note, _))| !note.empty()).map(commit).collect();
        let mut tree = Tree::default();
        for leaf in &leaves {
            assert!(tree.append(*leaf).is_some());
        }
        let nullifiers: Vec<Digest> =
            coins.iter().enumerate().map(|(i, (note, _))| note::nullifier(note, &nk, &r(i))).collect();
        let seal = |((value, thing), i): (&(u64, Thing), u32)| {
            let (value, thing, rho) = (*value, thing.clone(), note::rho(&nullifiers[0], i));
            let note = Note { value, thing, rho, memo: [0; MEMO], lock: None };
            note::seal(&note, &to, [3; 32])
        };
        let (outputs, inners, seconds): (Vec<_>, Vec<_>, Vec<_>) = made.iter().zip(0..).map(seal).collect();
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
            full: None,
            seals: vec![],
        };
        change(&mut tx);
        let signature = keys::sign(&keys, &tx.id(), [5; 32]);
        let input = |(i, (note, owner)): (usize, &(Note, Digest))| Input {
            note: note.clone(),
            owner: *owner,
            r: r(i),
            cm2: cm2(i),
            position: position(i) as u64,
            path: path(&leaves, position(i)),
            index: 0,
        };
        let inputs = coins.iter().enumerate().map(input).collect();
        let open = |(((value, thing), inner), inner2): ((&(u64, Thing), _), _)| {
            let (value, thing) = (*value, thing.clone());
            Output { value, thing, inner, inner2 }
        };
        let outputs = made.iter().zip(inners).zip(seconds).map(open).collect();
        (tx, Witness { ml_dsa, slh_dsa, beside, nk, signature, inputs, outputs, call: None })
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
        (witness.inputs[0].path[3], witness.inputs[0].cm2) = ([1; 64], [1; 64]);
        assert!(holds(&tx, 0, &witness), "a dummy's path and second commitment are not looked at");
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
        let (rho, inner2) = (note::rho(&tx.nullifiers[0], 0), witness.outputs[0].inner2);
        tx.outputs[0].cm2 = note::commitment2(61, &Thing::NONE, &rho, &inner2);
        witness.signature = keys::sign(&wallet(&ME).0, &tx.id(), [5; 32]);
        assert!(!holds(&tx, 0, &witness), "60 under one hash and 61 under the other");
        for other in [thing(1, 3), thing(2, 2)] {
            let coins = [(coin(70, 1, None), me), (holding(0, thing(1, 2), 2, None), me)];
            let made = [(60, thing(1, 2)), (10, Thing::NONE)];
            let (mut tx, mut witness) = spend_things(&ME, &coins, &made, |_| ());
            assert!(holds(&tx, 0, &witness));
            let (rho, inner2) = (note::rho(&tx.nullifiers[0], 0), witness.outputs[0].inner2);
            tx.outputs[0].cm2 = note::commitment2(60, &other, &rho, &inner2);
            witness.signature = keys::sign(&wallet(&ME).0, &tx.id(), [5; 32]);
            assert!(!holds(&tx, 0, &witness), "another amount or another thing under the second hash");
        }
    }

    #[test]
    fn a_token_moves_between_notes_beside_coins_and_no_amount_of_it_is_made() {
        let me = wallet(&ME).2.owner;
        // Five and no coins, beside a note of coins alone, which pays the fee.
        let coins = || [(holding(0, thing(1, 5), 1, None), me), (coin(10, 2, None), me)];
        let spends = |made: [(u64, Thing); 2]| {
            let (tx, witness) = spend_things(&ME, &coins(), &made, |tx| tx.fee = 1);
            holds(&tx, 0, &witness)
        };
        assert!(spends([(4, thing(1, 3)), (5, thing(1, 2))]), "three and two");
        assert!(spends([(4, thing(1, 5)), (5, Thing::NONE)]), "all of it to one");
        assert!(!spends([(4, thing(1, 3)), (5, thing(1, 3))]), "five in, six out");
        assert!(!spends([(4, thing(1, 3)), (5, Thing::NONE)]), "two gone");
        assert!(!spends([(4, thing(1, 3)), (5, thing(2, 2))]), "two of another token");
        assert!(!spends([(4, thing(2, 5)), (5, Thing::NONE)]), "all of it as another token");
        assert!(!spends([(4, thing(1, 5)), (5, thing(2, 0))]), "nothing of a token is written as nothing");
        assert!(!spends([(4, thing(1, u64::MAX)), (5, thing(1, 6))]), "a sum past 2^64 does not wrap to five");
        // Two tokens in one payment, each with its sum right.
        let two = [(holding(9, thing(1, 5), 1, None), me), (holding(0, thing(2, 5), 2, None), me)];
        let (tx, witness) = spend_things(&ME, &two, &[(4, thing(1, 5)), (5, thing(2, 5))], |_| ());
        assert!(!holds(&tx, 0, &witness), "one thing a payment");
    }

    #[test]
    fn a_note_of_tokens_without_coins_is_no_empty_one() {
        let me = wallet(&ME).2.owner;
        let coins = [(holding(0, thing(1, 5), 1, None), me), (coin(0, 2, None), me)];
        let (tx, mut witness) = spend_things(&ME, &coins, &[(0, thing(1, 5)), (0, Thing::NONE)], |_| ());
        assert!(holds(&tx, 0, &witness));
        witness.inputs[0].path[3] = [1; 64];
        assert!(!holds(&tx, 0, &witness), "it must be in the tree");
        // Never in the tree, spent under an empty note's nullifier.
        let empty = [(coin(0, 1, None), me), (coin(0, 2, None), me)];
        let (tx, mut witness) = spend_things(&ME, &empty, &[(0, thing(1, 5)), (0, Thing::NONE)], |_| ());
        assert!(!holds(&tx, 0, &witness), "nothing in, five out");
        witness.inputs[0].note.thing = thing(1, 5);
        assert!(!holds(&tx, 0, &witness), "an empty note given five must be in the tree");
        // Locked, its claim and its refund have one nullifier.
        let other = wallet(&OTHER).2.owner;
        let lock = Lock { hash: Sha256::digest(SECRET).into(), height: 100, refund: other, with: LockHash::Sha256 };
        let locked = |who| [(holding(0, thing(1, 5), 1, Some(lock.clone())), me), (coin(0, 2, None), who)];
        let made = [(0, thing(1, 5)), (0, Thing::NONE)];
        let (claim, witness) = spend_things(&ME, &locked(me), &made, |tx| tx.reveal = SECRET);
        assert!(holds(&claim, 0, &witness));
        let (refund, witness) = spend_things(&OTHER, &locked(other), &made, |tx| tx.not_before = 100);
        assert!(holds(&refund, 0, &witness));
        assert_eq!(claim.nullifiers[0], refund.nullifiers[0], "claim and refund cannot both be spent");
    }

    #[test]
    fn what_goes_in_or_comes_out_in_the_open_is_the_one_thing_the_notes_hold() {
        let me = wallet(&ME).2.owner;
        let empty = [(coin(0, 1, None), me), (coin(0, 2, None), me)];
        let enters = |asset: Asset, made: Thing| {
            let change = |tx: &mut Tx| tx.carried = vec![(0, asset)];
            let (tx, witness) = spend_things(&ME, &empty, &[(7, made), (0, Thing::NONE)], change);
            holds(&tx, 7, &witness)
        };
        assert!(enters(token(1, 5), thing(1, 5)));
        assert!(!enters(token(1, 5), thing(1, 6)) && !enters(token(1, 5), thing(1, 4)), "as much as entered");
        assert!(!enters(token(1, 5), thing(2, 5)), "another token than entered");
        assert!(!enters(token(1, 5), Thing::NONE), "what enters is held by a note");
        let object = |marks| Asset::Object { issuer: [4; keys::T_ADDR], marks, data: vec![9; 40] };
        assert!(enters(object(0), Thing { amount: 1, asset: object(0).id() }));
        assert!(!enters(object(1), Thing { amount: 1, asset: object(1).id() }), "public only");
        let held = [(holding(20, thing(1, 5), 1, None), me), (coin(0, 2, None), me)];
        let leaves = |carried: Vec<(u16, Asset)>, rest: Thing| {
            let (tx, witness) = spend_things(&ME, &held, &[(0, rest), (0, Thing::NONE)], |tx| {
                tx.t_outputs = [9, 8].map(|to| TOutput { value: 10, t_addr: [to; keys::T_ADDR] }).into();
                tx.carried = carried;
            });
            holds(&tx, 0, &witness)
        };
        assert!(leaves(vec![(0, token(1, 5))], Thing::NONE) && leaves(vec![(1, token(1, 2))], thing(1, 3)));
        assert!(leaves(vec![(0, token(1, 1)), (1, token(1, 2))], thing(1, 2)), "to two outputs");
        assert!(!leaves(vec![(0, token(1, 6))], Thing::NONE), "five in, six out");
        assert!(!leaves(vec![(0, token(2, 5))], Thing::NONE), "another token than the note's");
        assert!(!leaves(vec![(0, token(1, 2)), (1, token(2, 3))], Thing::NONE), "two things");
        assert!(!leaves(vec![(0, token(1, u64::MAX)), (1, token(1, 6))], Thing::NONE), "more than a note can hold");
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
        let sibling = std::mem::replace(&mut witness.inputs[0].path[3], [1; 64]);
        assert!(!holds(&tx, 0, &witness), "a path that does not reach the anchor");
        witness.inputs[0].path[3] = sibling;
        assert!(holds(&tx, 0, &witness));
        witness.inputs[0].cm2[0] ^= 1;
        assert!(!holds(&tx, 0, &witness), "another second commitment than the one in the leaf");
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

    #[test]
    fn a_note_for_sale_goes_to_whoever_makes_the_note_it_is_sold_for() {
        let (me, seller) = (wallet(&ME).2.owner, wallet(&OTHER).2);
        let place = [note::inner(&seller.owner, &[6; 64], None), note::inner2(&seller.owner2, &[6; 64], None)];
        let price = |value, thing| Terms::Sale(note::sold_for(value, &thing, &place[0], &place[1]));
        let item = |terms| {
            let mut note = holding(0, thing(1, 5), 1, None);
            note.lock = Some(terms);
            note
        };
        // A payment of `seed`'s into notes of `made`, that at `paid` to the seller's place, and what is left of `coins`.
        let pays = |seed, coins: &[(Note, Digest)], made: &[(u64, Thing)], paid: usize, place: &[Digest; 2]| {
            let (mut tx, mut witness) = spend_things(seed, coins, made, |tx| tx.fee = 1);
            let (note, on_chain) = (&mut witness.outputs[paid], &mut tx.outputs[paid]);
            [note.inner, note.inner2] = *place;
            let rho = note::rho(&tx.nullifiers[0], u32::try_from(paid).unwrap());
            on_chain.cm = note::commitment(note.value, &note.thing, &rho, &note.inner);
            on_chain.cm2 = note::commitment2(note.value, &note.thing, &rho, &note.inner2);
            witness.signature = keys::sign(&wallet(seed).0, &tx.id(), [5; 32]);
            (holds(&tx, 0, &witness), tx.nullifiers[0])
        };
        let coins = |lock| [(item(lock), seller.owner), (coin(10, 2, None), me)];
        let bought = [(7, Thing::NONE), (2, thing(1, 5))];
        let (holds, sold) = pays(&ME, &coins(price(7, Thing::NONE)), &bought, 0, &place);
        assert!(holds, "seven for the five tokens");
        let buys =
            |lock, made: &[(u64, Thing)], paid, place: &[Digest; 2]| pays(&ME, &coins(lock), made, paid, place).0;
        assert!(!buys(price(7, Thing::NONE), &[(6, Thing::NONE), (3, thing(1, 5))], 0, &place), "less than the price");
        assert!(!buys(price(7, Thing::NONE), &[(8, Thing::NONE), (1, thing(1, 5))], 0, &place), "more: another note");
        assert!(
            !buys(price(7, Thing::NONE), &[(2, thing(1, 5)), (7, Thing::NONE)], 1, &place),
            "not the first note made"
        );
        assert!(!buys(price(7, Thing::NONE), &[(7, thing(1, 1)), (2, thing(1, 4))], 0, &place), "with a token in it");
        for half in [0, 1] {
            let mut other = place;
            other[half][0] ^= 1;
            assert!(!buys(price(7, Thing::NONE), &bought, 0, &other), "to another place under hash {half}");
        }
        let Terms::Sale(refund) = price(7, Thing::NONE) else { unreachable!() };
        let lock = Lock { hash: [0; 32], height: 0, refund, with: LockHash::Sha256 };
        assert!(!buys(Terms::Swap(lock), &bought, 0, &place), "a swap's lock is not a sale's");
        // Its owner takes it back whenever they like, and only one of the two can happen.
        let back = [(item(price(7, Thing::NONE)), seller.owner), (coin(1, 2, None), seller.owner)];
        let (holds, taken) = pays(&OTHER, &back, &[(0, thing(1, 5)), (0, Thing::NONE)], 0, &place);
        assert!(holds && taken == sold, "a sale and its taking back have one nullifier");
        // Coins for a token: the note it is sold for may hold anything.
        let mut offer = coin(9, 1, None);
        offer.lock = Some(price(0, thing(1, 5)));
        let coins = [(offer, seller.owner), (holding(0, thing(1, 5), 2, None), me)];
        assert!(pays(&ME, &coins, &[(0, thing(1, 5)), (8, Thing::NONE)], 0, &place).0);
    }

    /// A contract whose rule is that what its caller says first is the first word of the caller's owner tag.
    fn named() -> Contract {
        // The caller's tag is the list's words from 138, what they say those from 147: the one kept, the other
        // compared with it, which makes 2 of two equal words, and that halved.
        let mut orders = vec![0; 149];
        (orders[138], orders[147], orders[148]) = (7 | 1 << 11 | 1 << 16, 6 | 1 << 3 | 1 << 16, 5 | 1 << 15 | 1 << 16);
        Contract { program: Program::new(orders).unwrap(), key: [77; 32] }
    }

    /// The first word of an owner tag, as a rule is told it.
    fn word(owner: &Digest) -> u64 {
        u64::from_le_bytes(std::array::from_fn(|at| owner[at]))
    }

    /// The notes a call spends, each with the owner tag it was paid to.
    type Coins = [(Note, Digest); 4];

    /// `ME` calling `named` in a payment of four notes: 50 of its own taken, 55 left in it, the caller's 10 beside.
    /// `change` is what is otherwise in the notes spent and in the call.
    fn call(change: impl FnOnce(&mut Coins, &mut Call)) -> (Tx, Witness) {
        let (me, contract) = (wallet(&ME).2.owner, named());
        let back = Back { secret: [5; 32], height: 100, person: [6; 64] };
        let (before, mut told) = ([3; rule::STATE], [0; rule::STATE]);
        told[0] = word(&me);
        let mut its = coin(50, 1, None);
        its.lock = Some(Terms::Rule(back.clone()));
        let mut coins = [
            (its, contract.owners(&before)[0]),
            (coin(0, 2, None), me),
            (coin(10, 3, None), me),
            (coin(0, 4, None), me),
        ];
        let next = Next { state: [4; rule::STATE], r: Zeroizing::new([8; 64]), back };
        let mut call = Call { contract, taken: [Some(before), None], next: [Some(next), None], told };
        change(&mut coins, &mut call);
        let (mut tx, mut witness) = spend(&ME, &coins, &[55, 0, 5, 0], |_| ());
        tx.nullifiers[0] = note::taken(&witness.inputs[0].note, &witness.inputs[0].r);
        for (next, output) in call.next.iter().zip(&mut witness.outputs) {
            if let Some(next) = next {
                [output.inner, output.inner2] = next.inners(&call.contract);
            }
        }
        for (at, (made, on_chain)) in (0..).zip(witness.outputs.iter().zip(&mut tx.outputs)) {
            let rho = note::rho(&tx.nullifiers[0], at);
            on_chain.cm = note::commitment(made.value, &made.thing, &rho, &made.inner);
            on_chain.cm2 = note::commitment2(made.value, &made.thing, &rho, &made.inner2);
        }
        tx.seals = vec![0; tx::SEALS];
        for (at, next) in call.next.iter().enumerate() {
            if let Some(next) = next {
                let seals = next.seals(&call.contract, witness.outputs[at].value, &Thing::NONE, &tx.outputs[at].cm);
                tx.seals[at * rule::SEALED..][..rule::SEALED].copy_from_slice(&seals);
            }
        }
        witness.signature = keys::sign(&wallet(&ME).0, &tx.id(), [5; 32]);
        witness.call = Some(call);
        (tx, witness)
    }

    #[test]
    fn a_private_contract_is_called_as_its_rule_says() {
        let called = |change: &dyn Fn(&mut Coins, &mut Call)| {
            let (tx, witness) = call(change);
            holds(&tx, 0, &witness)
        };
        assert!(called(&|_, _| ()));
        assert!(!called(&|_, call| call.told[0] ^= 1), "its rule says no");
        assert!(called(&|_, call| call.next[0] = None), "what it holds is paid out");
        let unlocked = |coins: &mut Coins, call: &mut Call| {
            (coins[0].0.lock, call.next[0]) = (None, None);
        };
        assert!(!called(&unlocked), "a note with no way back is none of a contract's");
        assert!(!called(&|coins, _| coins[0].1[0] ^= 1), "a note of another owner");
        assert!(!called(&|_, call| call.taken[0] = Some([9; rule::STATE])), "a note of another state");
        assert!(!called(&|_, call| call.next[0].as_mut().unwrap().back.height += 1), "the way back stays as it is");
        // Taken at the first place, it goes on at the second.
        let across = |height: u64| {
            called(&move |_: &mut Coins, call: &mut Call| {
                call.next.swap(0, 1);
                call.next[1].as_mut().unwrap().back.height += height;
            })
        };
        assert!(across(0) && !across(1), "nor does a note at the other place change it");
        let (tx, mut witness) = call(|_, _| ());
        witness.inputs[0].path[3] = [1; 64];
        assert!(!holds(&tx, 0, &witness), "it must be in the tree");
        let (mut tx, mut witness) = call(|_, _| ());
        tx.seals[0] ^= 1;
        witness.signature = keys::sign(&wallet(&ME).0, &tx.id(), [5; 32]);
        assert!(!holds(&tx, 0, &witness), "sealed so that its contract cannot open it");
        let (mut tx, mut witness) = call(|_, _| ());
        let its = witness.call.as_mut().unwrap();
        let next = its.next[0].as_mut().unwrap();
        next.state = [9; rule::STATE];
        let seals = next.seals(&its.contract, 55, &Thing::NONE, &tx.outputs[0].cm);
        tx.seals[..rule::SEALED].copy_from_slice(&seals);
        witness.signature = keys::sign(&wallet(&ME).0, &tx.id(), [5; 32]);
        assert!(!holds(&tx, 0, &witness), "the note made is of another state");
    }

    #[test]
    fn a_contract_is_told_its_caller_by_an_open_note_that_holds_something() {
        let empty = |coins: &mut Coins| coins.swap(1, 2);
        // For sale, and taken back by its owner.
        let locked = |coins: &mut Coins| coins[2].0.lock = Some(Terms::Sale([1; 64]));
        for beside in [&empty as &dyn Fn(&mut Coins), &locked] {
            let (tx, witness) = call(|coins, _| beside(coins));
            assert!(!holds(&tx, 0, &witness), "it names nobody");
            let (tx, witness) = call(|coins, call| {
                beside(coins);
                call.told[0] = 0;
            });
            assert!(holds(&tx, 0, &witness), "the rule is told of nobody");
        }
    }

    #[test]
    fn a_contracts_note_goes_back_to_its_person_from_its_height() {
        let (me, other) = (wallet(&ME).2.owner, wallet(&OTHER).2.owner);
        let mut its = coin(50, 1, None);
        its.lock = Some(Terms::Rule(Back { secret: [5; 32], height: 100, person: me }));
        let owner = named().owners(&[3; rule::STATE])[0];
        let back = |seed, dummy_of, height| {
            let coins = [(its.clone(), owner), (coin(0, 2, None), dummy_of)];
            let (tx, witness) = spend(seed, &coins, &[50, 0], |tx| tx.not_before = height);
            holds(&tx, 0, &witness)
        };
        assert!(back(&ME, me, 100));
        assert!(!back(&ME, me, 99), "not before its height");
        assert!(!back(&OTHER, other, 100), "to nobody else");
    }
}
