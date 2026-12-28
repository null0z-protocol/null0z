//! A payment's proof by the binary-field prover (spec: "Transaction and spend circuit", "Scalability"): the whole
//! spend statement, the ML-DSA signature over the transaction's id included, over `GF(2)` with the coin's fork of
//! Plonky3's Flock (`vendor/plonky3`), hidden by a mask. Each output's second commitment is in the statement:
//! the circuit works it out under BLAKE2b-512 from what the first holds and its `rho`.

use hash::{Second, Tag, hash_start, pair_start, second_start};
use p3_flock::gadgets::blind::{self, Blind};
use p3_flock::gadgets::payment::{self, Input, Output, Payment, Starts};
use p3_flock::gadgets::rule::{self as rules, Call};
use p3_flock::{Batch, Circuit, FlockChallenger, FlockConfig, Link, PublicPorts, Wiring, hidden};
use p3_keccak::Shake256Hash;
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use tx::{Crosses, Proved, Tx};
use zeroize::{Zeroize, Zeroizing};

pub mod merge;

// A test feature of the prover's fork, which feature unification could turn on in a node's build unseen: it lets
// SHAKE256 answer from a counter and lowers the parameter checks, so no proof built or checked under it means anything.
const _: () = assert!(!p3_keccak::BLINDED, "the prover's test feature `blind` is on");

/// Bits the commitment's opening is proven to (protocol 14; 192 before): a soundness error of at most 2^-256
/// classically, in the Johnson-bound regime; O(t^2 * 2^-256) for t quantum queries in the quantum random-oracle
/// model (Chiesa, Manohar, Spooner 2019, Theorem 8.6).
const BITS: usize = 256;
/// The code's rate, as the log of its inverse: a sixteenth. A payment's proof with its opening hidden is 644 to 669 kB
/// at 256 bits, 9 to 17 s to make and 0.3 to 0.45 s to check from 2 notes to 16, and it is the rate at which the whole
/// verifier of one fits a merge's circuit (`docs/recursion.md`).
const RATE: usize = 4;
/// Variables the commitment folds first: at 5 a hidden payment's parts keep their size (`payment::HIDDEN`).
const FOLD: usize = 5;
/// What a pair's 128 bytes are padded with inside the rate: cSHAKE's `04` after them and `80` in the last byte.
const PAD: u64 = 0x8000_0000_0000_0004;

/// A digest as the circuit's words: eight lanes, little-endian.
fn lanes<const N: usize>(bytes: &[u8]) -> [u64; N] {
    std::array::from_fn(|lane| u64::from_le_bytes(std::array::from_fn(|byte| bytes[8 * lane + byte])))
}

/// The states the circuit's hashes start from: the coin's own, each under its tag.
fn starts() -> Starts {
    let pair = |tag| {
        let mut state = pair_start(tag);
        state[16] ^= PAD;
        state
    };
    Starts {
        node: pair(Tag::Node),
        leaf: pair(Tag::Leaf),
        nf: pair(Tag::Nf),
        dummy: pair(Tag::Dummy),
        hashes: [Tag::NkCm, Tag::Owner, Tag::Inner, Tag::Cm, Tag::Rho].map(hash_start),
        sale: hash_start(Tag::Sale),
        moved: [0; 25], // a move's alone, which is not a payment's circuit
        shadow: second_start(Second::Cm),
        inner2: second_start(Second::Inner),
        rule: rules::Starts {
            hashes: [Tag::Rule, Tag::RuleState, Tag::RuleOwner].map(hash_start),
            told: hash_start(Tag::RuleTold),
            pads: [Tag::RuleKey, Tag::RuleBack].map(hash_start),
            owner2: second_start(Second::Rule),
        },
    }
}

/// The settings of a payment's proof, and the bits each of its circuit's parts is widened to.
fn hiding() -> (FlockConfig, usize) {
    let mut config = FlockConfig::default();
    (config.pcs.first_folding, config.pcs.security_bits, config.pcs.log_inv_rate) = (FOLD, BITS, RATE);
    config.random_gates = blind::LOG_COPIES;
    (config, hidden::kind_log_bits(&config))
}

fn sponge() -> FlockChallenger {
    FlockChallenger::from_hasher(Vec::new(), Shake256Hash)
}

/// The links of every payment of `N` notes, then a pin of zero for each word a transaction makes public, in the
/// order of [`stated`]: a transaction's values pin them (`Wiring::pinned`), so who checks a block of merged
/// payments weighs the links once for them all (`docs/recursion.md`, "The settlings").
fn shape<const N: usize>(circuit: &Circuit, log_bits: usize) -> (Wiring, usize) {
    let at = payment::statement::<N>(circuit);
    let digests = [at.root].into_iter().chain(at.nullifiers).chain(at.commitments).chain(at.shadows).chain(at.id);
    let words = digests.flatten().chain(at.amounts).chain(at.crossing).chain(at.locks);
    let words: Vec<usize> = words.chain(at.seals.into_iter().flatten()).collect();
    let (mut links, pins) = (payment::links::<N>(circuit, 0, &starts()), words.len());
    links.extend(words.into_iter().map(|word| Link::fixed((0, word), 0)));
    (Wiring::new(0, links).padded(circuit, log_bits), pins)
}

/// What `tx` makes public of a payment: the anchor, the nullifiers, the commitments, the second commitments, the
/// id, the transparent values and the fee, what crosses beside coins, the two hashes of `reveal`, `not_before` and the
/// seals of a private contract's notes.
fn stated(tx: &Tx, t_in: u64) -> Vec<u64> {
    let reveal = [note::LockHash::Sha256, note::LockHash::Keccak256].map(|with| note::locked_by(with, &tx.reveal));
    let digests = [tx.anchor].into_iter().chain(tx.nullifiers.iter().copied());
    let outputs = || tx.outputs.iter();
    let digests = digests.chain(outputs().map(|output| output.cm)).chain(outputs().map(|output| output.cm2));
    let digests = digests.chain([tx.id()]);
    let Crosses { asset, enters, leaves } = tx.crosses().unwrap_or(Crosses::NONE); // `Tx::decode` checked it
    let amounts = [t_in, tx.t_out(), tx.fee, enters, leaves];
    let locks = reveal.iter().flat_map(|hash| lanes::<4>(hash)).chain([tx.not_before]);
    let words = digests.flat_map(|digest| lanes::<8>(&digest)).chain(amounts).chain(lanes::<8>(&asset)).chain(locks);
    words.chain(tx.seals.as_chunks().0.iter().map(|word| u64::from_le_bytes(*word))).collect()
}

/// The links of the payment `tx` states.
fn wiring<const N: usize>(circuit: &Circuit, log_bits: usize, tx: &Tx, t_in: u64) -> Wiring {
    shape::<N>(circuit, log_bits).0.pinned(&stated(tx, t_in))
}

/// The payment of `witness` in `tx`, as the circuit takes it.
fn payment<const N: usize>(tx: &Tx, t_in: u64, witness: &spend::Witness) -> Option<Payment<N>> {
    let input = |input: &spend::Input| {
        Input {
            ml_dsa: witness.ml_dsa.to_vec(),
            slh_dsa: witness.slh_dsa.to_vec(),
            index: input.index,
            enroll_cm: witness.beside[0],
            move_cm: witness.beside[1],
            nk: *witness.nk,
            r: *input.r,
            value: input.note.value,
            amount: input.note.thing.amount,
            asset: input.note.thing.asset,
            rho: input.note.rho,
            owner: Some(input.owner), // given also where it is the spender's, so that nothing turns on which
            lock: note::lock_bytes(input.note.lock.as_ref()).as_slice().try_into().expect("a lock's bytes"),
            cm2: lanes(&input.cm2),
            owner2: [0; 64], // read by a move alone
            position: input.position,
            siblings: input.path.iter().map(|sibling| lanes(sibling)).collect(),
        }
    };
    let output = |output: &spend::Output| Output {
        inner: output.inner,
        inner2: output.inner2,
        value: output.value,
        amount: output.thing.amount,
        asset: output.thing.asset,
    };
    let Crosses { asset, enters, leaves } = tx.crosses()?;
    let reveal =
        [note::LockHash::Sha256, note::LockHash::Keccak256].map(|with| lanes(&note::locked_by(with, &tx.reveal)));
    if witness.inputs.len() != N || witness.outputs.len() != N {
        return None;
    }
    // Made in place: a vector of them would be freed unwiped.
    Some(Payment {
        inputs: std::array::from_fn(|i| input(&witness.inputs[i])),
        anchor: lanes(&tx.anchor),
        outputs: std::array::from_fn(|i| output(&witness.outputs[i])),
        t_in,
        t_out: tx.t_out(),
        fee: tx.fee,
        crosses: [enters, leaves],
        crossing: asset,
        reveal,
        not_before: tx.not_before,
        call: witness.call.as_ref().map(called),
        seals: std::array::from_fn(|place| tx.seals.chunks(rule::SEALED).nth(place).map_or([0; _], lanes)),
    })
}

/// A call of a private contract, as the circuit takes it.
fn called(call: &rule::Call) -> Call {
    let next = |place: usize| call.next[place].as_ref();
    let places = |from: &dyn Fn(usize) -> rule::State| std::array::from_fn(from);
    let which = |place: usize| u64::from(call.taken[place].is_some()) | u64::from(next(place).is_some()) << 1;
    let back = |next: &rule::Next| note::lock_bytes(Some(&note::Terms::Rule(next.back.clone())));
    Call {
        program: call.contract.program.orders().to_vec(),
        key: call.contract.key,
        states: [
            places(&|place| call.taken[place].unwrap_or_default()),
            places(&|place| next(place).map_or_default(|next| next.state)),
        ],
        which: std::array::from_fn(which),
        r: std::array::from_fn(|place| next(place).map_or([0; 64], |next| *next.r)),
        locks: std::array::from_fn(|place| {
            next(place).map_or([0; note::LOCK], |next| back(next).as_slice().try_into().expect("a lock's bytes"))
        }),
        told: call.told,
    }
}

/// [`prove`] for a transaction of `N` notes in and out.
fn proven<const N: usize>(tx: &Tx, t_in: u64, witness: &spend::Witness) -> Option<Vec<u8>> {
    // The notes, the masks and the witness are wiped when this returns, by any path; the prover wipes its own
    // copies (`hidden::prove`).
    let paid = Zeroizing::new(payment::<N>(tx, t_in, witness)?);
    let (circuit, (config, log_bits)) = (payment::signed::<N>(), hiding());
    let failed = Cell::new(false);
    let mut random = random(&failed);
    let blinds: Zeroizing<Vec<Blind>> = Zeroizing::new(
        (0..1 << blind::LOG_COPIES)
            .map(|_| Blind {
                left: std::array::from_fn(|_| random()),
                right: std::array::from_fn(|_| random()),
                pad: std::array::from_fn(|_| random()),
            })
            .collect(),
    );
    let made =
        Zeroizing::new(payment::signed_witness(&circuit, &paid, &blinds, &starts(), &tx.id(), &witness.signature));
    let (padded, wiring) = (circuit.padded(log_bits), wiring::<N>(&circuit, log_bits, tx, t_in));
    let batch = Batch::new(&padded, 0).ok()?;
    let mut made = made.padded(&circuit, log_bits, &mut random);
    if failed.get() {
        made.zeroize(); // the witness, padded, is the payment's secrets in the clear
        return None;
    }
    // The hiding tree's salts come from the operating system and panic if it gives none (their generator cannot
    // fail by its type): no proof then, as for the masks.
    let committed = catch_unwind(AssertUnwindSafe(|| {
        hidden::prove(&config, &batch, &PublicPorts::default(), &wiring, made, &mut sponge(), random)
    }));
    let proof = committed.ok()?.ok()?;
    // The low block's words were drawn after the check above.
    if failed.get() {
        return None;
    }
    postcard::to_allocvec(&proof).ok()
}

/// Words from the operating system, read 64 kB at a time, each block wiped once used: the masks and the pad
/// (protocol 14; a SHAKE256 stream from one seed before), so no word of them is a function of another. If the
/// operating system gives none, `failed` is set and the words are zero: the proof is then not made.
fn random(failed: &Cell<bool>) -> impl FnMut() -> u64 + '_ {
    let (mut block, mut at) = (Zeroizing::new(vec![0u8; 1 << 16]), 1 << 16);
    move || {
        if at == block.len() {
            if getrandom::fill(&mut block).is_err() {
                block.fill(0);
                failed.set(true);
            }
            at = 0;
        }
        at += 8;
        let word = u64::from_le_bytes(std::array::from_fn(|i| block[at - 8 + i]));
        block[at - 8..at].fill(0);
        word
    }
}

/// [`checks`] for a transaction of `N` notes in and out.
fn checked<const N: usize>(tx: &Tx, t_in: u64) -> bool {
    let Ok(proof) = postcard::from_bytes::<hidden::HiddenProof>(&tx.proof) else { return false };
    if postcard::to_allocvec(&proof).ok().as_deref() != Some(&tx.proof[..]) {
        return false;
    }
    let (circuit, (config, log_bits)) = (payment::signed::<N>(), hiding());
    let (padded, wiring) = (circuit.padded(log_bits), wiring::<N>(&circuit, log_bits, tx, t_in));
    let Ok(batch) = Batch::new(&padded, 0) else { return false };
    hidden::verify(&config, &batch, &PublicPorts::default(), &wiring, &proof, &mut sponge()).is_ok()
}

/// The proof that `tx`, whose transparent inputs bring `t_in`, is a spend by one who knows `witness`
/// (`spend::holds`), as wire bytes; or `None` if it is not one, or has not 2, 4 or 16 notes in and as many out.
/// The proof shows nothing else of the witness, hidden with randomness the operating system gives.
///
/// # Panics
/// If the operating system gives no randomness.
#[must_use]
pub fn prove(tx: &Tx, t_in: u64, witness: &spend::Witness) -> Option<Vec<u8>> {
    if !spend::holds(tx, t_in, witness) || tx.outputs.len() != tx.nullifiers.len() {
        return None;
    }
    match tx.nullifiers.len() {
        2 => proven::<2>(tx, t_in, witness),
        4 => proven::<4>(tx, t_in, witness),
        16 => proven::<16>(tx, t_in, witness),
        _ => None,
    }
}

/// Whether `tx`, whose transparent inputs bring `t_in`, carries a proof of its shielded part. The proof comes from
/// strangers and the verifier has been tried on spoiled proofs only by the hundred, so if it panics on a proof
/// whose parts have a shape it did not expect, that is a proof of nothing.
#[must_use]
pub fn checks(tx: &Tx, t_in: u64) -> bool {
    let checked = || match (tx.nullifiers.len(), tx.outputs.len()) {
        (2, 2) => checked::<2>(tx, t_in),
        (4, 4) => checked::<4>(tx, t_in),
        (16, 16) => checked::<16>(tx, t_in),
        _ => false,
    };
    catch_unwind(AssertUnwindSafe(checked)).unwrap_or(false)
}

/// What a node asks of the proofs: a transaction's ([`checks`]), or a block's merge ([`merge::checks`]).
#[must_use]
pub fn proves(asked: Proved<'_>) -> bool {
    match asked {
        Proved::Tx(tx, t_in) => checks(tx, t_in),
        Proved::Merge(paid, merge) => merge::checks(paid, merge),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hash::{Digest, pair};
    use note::{Back, MEMO, Note, Terms, Thing};
    use rule::{Contract, Next, Program};
    use std::time::Instant;
    use tree::{DEPTH, Tree};
    use tx::{Asset, Token};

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

    /// A wallet spending `notes` notes it was paid, of 70 and then 30 each, all in a fresh tree, into as many to
    /// itself, the first 5 less for the fee: the transaction signed, and its witness.
    fn spent(notes: usize) -> (Tx, spend::Witness) {
        spent_from(notes, 0)
    }

    /// The same spend, good from the height `not_before`: each height's is another transaction.
    fn spent_from(notes: usize, not_before: u64) -> (Tx, spend::Witness) {
        let nothing = vec![Thing::NONE; notes];
        spent_with([&nothing, &nothing], |tx| tx.not_before = not_before)
    }

    /// The same spend of notes that hold `held` beside their coins, into notes that hold `made`, `change` made to the
    /// transaction before it is signed.
    fn spent_with(things: [&[Thing]; 2], change: impl FnOnce(&mut Tx)) -> (Tx, spend::Witness) {
        spent_for(things, None, change)
    }

    /// The same, the first note another's (its owner tag) and for `sale`, and the first note made at that one's place:
    /// its `inner` and `inner2`.
    fn spent_for(
        [held, made]: [&[Thing]; 2],
        sale: Option<&(Terms, Digest, [Digest; 2])>,
        change: impl FnOnce(&mut Tx),
    ) -> (Tx, spend::Witness) {
        let notes = held.len();
        let seed = [1; 32];
        let (keys, nk) = (keys::spend(&seed), keys::nk(&seed));
        let (ml_dsa, slh_dsa) = keys::public(&keys);
        let [move_cm, move2] = keys::moving(&seed);
        let beside = [keys::enroll_cm(&keys), move_cm];
        let owner = keys::owner_tag(&ml_dsa, &slh_dsa, &nk, &beside, 0);
        let owner2 = keys::owner2(&ml_dsa, &slh_dsa, &[keys::nk2(&nk), keys::enroll2(&keys), move2], 0);
        let to = keys::Address { kem: keys::view(&seed, 0).public_key().clone(), owner, owner2 };
        let byte = |i: usize| u8::try_from(i).unwrap();
        let value = |i: usize| if i == 0 { 70 } else { 30 };
        let coin = |i: usize| Note {
            value: value(i),
            thing: held[i].clone(),
            rho: [100 + byte(i); 64],
            memo: [0; MEMO],
            lock: sale.filter(|_| i == 0).map(|(terms, ..)| terms.clone()),
        };
        let owner_of = |i: usize| sale.filter(|_| i == 0).map_or(owner, |(_, seller, _)| *seller);
        let r = |i: usize| Zeroizing::new([20 + byte(i); 64]);
        let cm2 = |i: usize| [40 + byte(i); 64];
        let leaves: Vec<Digest> =
            (0..notes).map(|i| tree::leaf(&note::commit(&coin(i), &owner_of(i), &r(i)), &cm2(i))).collect();
        let mut tree = Tree::default();
        for leaf in &leaves {
            assert!(tree.append(*leaf).is_some());
        }
        let nullifiers: Vec<Digest> = (0..notes).map(|i| note::nullifier(&coin(i), &nk, &r(i))).collect();
        let kept = |i: usize| value(i) - if i == 0 { 5 } else { 0 };
        let seal = |i: usize| {
            let rho = note::rho(&nullifiers[0], u32::from(byte(i)));
            let note = Note { value: kept(i), thing: made[i].clone(), rho, memo: [0; MEMO], lock: None };
            let (mut output, mut inner, mut inner2) = note::seal(&note, &to, [3; 32]);
            if let Some((.., place)) = sale.filter(|_| i == 0) {
                [inner, inner2] = *place;
                output.cm = note::commitment(note.value, &note.thing, &rho, &inner);
                output.cm2 = note::commitment2(note.value, &note.thing, &rho, &inner2);
            }
            (output, inner, inner2)
        };
        let (outputs, inners, seconds): (Vec<_>, Vec<_>, Vec<_>) = (0..notes).map(seal).collect();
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
            fee: 5,
            proof: vec![],
            bond: None,
            carried: vec![],
            calls: vec![],
            full: None,
            seals: vec![0xa5; tx::seals(notes)],
        };
        change(&mut tx);
        let signature = keys::sign(&keys, &tx.id(), [5; 32]);
        let input = |i: usize| spend::Input {
            note: coin(i),
            owner: owner_of(i),
            r: r(i),
            cm2: cm2(i),
            position: i as u64,
            path: path(&leaves, i),
            index: 0,
        };
        let inputs = (0..notes).map(input).collect();
        let output = |(i, (inner, inner2))| spend::Output { value: kept(i), thing: made[i].clone(), inner, inner2 };
        let outputs = inners.into_iter().zip(seconds).enumerate().map(output).collect();
        (tx, spend::Witness { ml_dsa, slh_dsa, beside, nk, signature, inputs, outputs, call: None })
    }

    /// A contract that counts: whoever calls it adds one to its state's first word and pays 5 out of it, the fee; its
    /// second word is what the caller tells it.
    fn counter() -> Contract {
        // Its bits: what, the two numbers, the result, whether the last 48 bits or the word at hand is the second.
        let read = |thing: u64, a: u64, to: u64| thing | a << 3 | to << 11 | 1 << 16;
        let own = |thing: u64, a: u64, own: u64, to: u64| thing | a << 3 | to << 11 | 1 << 15 | own << 16;
        let two = |thing: u64, a: u64, b: u64, to: u64| thing | a << 3 | b << 7 | to << 11;
        let (and, xor, add, sub, down, compare, copy) = (0, 1, 2, 3, 5, 6, 7);
        let mut orders = vec![0; 1_024];
        // The states before and after are the list's words from 0 and 16, the value taken word 65, the first output's
        // word 90, what the caller tells it from word 147.
        (orders[0], orders[1], orders[16]) = (read(copy, 0, 1), own(add, 1, 1, 1), read(xor, 1, 1));
        (orders[17], orders[147]) = (read(copy, 0, 2), read(xor, 2, 2));
        (orders[65], orders[90], orders[91]) = (read(copy, 0, 3), read(sub, 3, 3), own(xor, 3, 5, 3));
        for (at, number) in [(200, 2), (203, 3)] {
            orders[at] = two(and, 1, number, 4);
            (orders[at + 1], orders[at + 2]) = (two(xor, 1, number, 1), two(xor, 1, 4, 1));
        }
        (orders[300], orders[301]) = (own(compare, 1, 0, 0), own(down, 0, 1, 0));
        Contract { program: Program::new(orders).unwrap(), key: [77; 32] }
    }

    /// A call of [`counter`] in a transaction of `notes` notes, its count going from 6 to `count`, by one who tells it
    /// 9: the first note is the contract's before and after.
    fn called(notes: usize, count: u64) -> (Tx, spend::Witness) {
        let nothing = vec![Thing::NONE; notes];
        let (mut tx, mut witness) = spent_with([&nothing, &nothing], |_| ());
        let (contract, back) = (counter(), Back { secret: [5; 32], height: 9_000, person: [6; 64] });
        let state = |words: [u64; 2]| std::array::from_fn(|at| words.get(at).copied().unwrap_or(0));
        let (before, mut told) = (state([6, 1]), [0; rule::STATE]);
        told[0] = 9;
        let next = Next { state: state([count, 9]), r: Zeroizing::new([8; 64]), back: back.clone() };
        let taken = &mut witness.inputs[0];
        (taken.owner, taken.note.lock) = (contract.owners(&before)[0], Some(Terms::Rule(back)));
        tx.nullifiers[0] = note::taken(&taken.note, &taken.r);
        let leaf = |input: &spend::Input| tree::leaf(&note::commit(&input.note, &input.owner, &input.r), &input.cm2);
        let leaves: Vec<Digest> = witness.inputs.iter().map(leaf).collect();
        for (at, input) in witness.inputs.iter_mut().enumerate() {
            input.path = path(&leaves, at);
        }
        let mut tree = Tree::default();
        for leaf in &leaves {
            assert!(tree.append(*leaf).is_some());
        }
        tx.anchor = tree.root();
        [witness.outputs[0].inner, witness.outputs[0].inner2] = next.inners(&contract);
        for (at, (made, output)) in (0..).zip(witness.outputs.iter().zip(&mut tx.outputs)) {
            let rho = note::rho(&tx.nullifiers[0], at);
            output.cm = note::commitment(made.value, &made.thing, &rho, &made.inner);
            output.cm2 = note::commitment2(made.value, &made.thing, &rho, &made.inner2);
        }
        let seals = next.seals(&contract, witness.outputs[0].value, &Thing::NONE, &tx.outputs[0].cm);
        tx.seals[..rule::SEALED].copy_from_slice(&seals);
        witness.call = Some(rule::Call { contract, taken: [Some(before), None], next: [Some(next), None], told });
        witness.signature = keys::sign(&keys::spend(&[1; 32]), &tx.id(), [5; 32]);
        (tx, witness)
    }

    /// The transactions as a merger takes them, the second's transparent inputs bringing `t_in`.
    fn paid(txs: &[Tx], t_in: u64) -> Vec<tx::Paid<'_>> {
        txs.iter().enumerate().map(|(at, tx)| (tx, if at == 1 { t_in } else { 0 })).collect()
    }

    /// Checks the merge of `count` payments that an earlier run wrote in `file` under `MERGE_FILE`, as a node that
    /// merges nothing does: to measure what checking alone takes. False if there is no such file yet.
    fn checked_alone(file: &str, count: usize) -> bool {
        let Ok(bytes) = std::fs::read(file) else { return false };
        let mut rest = &bytes[..];
        let mut part = || {
            let (len, after) = rest.split_first_chunk::<4>().unwrap();
            let (part, after) = after.split_at(u32::from_le_bytes(*len) as usize);
            rest = after;
            part
        };
        let txs: Vec<Tx> = (0..count).map(|_| Tx::decode(part()).unwrap()).collect();
        let (tree, time) = (part(), Instant::now());
        assert!(merge::checks(&paid(&txs, 0), tree));
        eprintln!("CHECK alone of {count} payments in {:?}", time.elapsed());
        true
    }

    /// Payments proved, merged into one proof as a block carries it, and checked as a node checks a block: from
    /// the transactions without their proofs. Two, and with `MERGE_PAYMENTS` set, that many.
    #[test]
    #[ignore = "merging is off"]
    fn payments_are_merged_and_the_merge_is_checked() {
        let count: usize = std::env::var("MERGE_PAYMENTS").map_or(2, |count| count.parse().expect("a count"));
        let kept = std::env::var("MERGE_FILE").ok();
        if kept.as_ref().is_some_and(|file| checked_alone(file, count)) {
            return;
        }
        // `MERGE_NOTES` is the payments' shape: `2`, `4`, `16`, or a list such as `2,4` they take in turn.
        let shapes = std::env::var("MERGE_NOTES").unwrap_or("2".into());
        let shapes: Vec<usize> = shapes.split(',').map(|notes| notes.parse().expect("a count")).collect();
        let notes = |at: u64| shapes[usize::try_from(at).unwrap() % shapes.len()];
        let (mut txs, time): (Vec<Tx>, _) =
            ((0..count as u64).map(|at| spent_from(notes(at), at).0).collect(), Instant::now());
        for tx in &mut txs {
            tx.proof = prove(tx, 0, &spent_from(notes(tx.not_before), tx.not_before).1).expect("the spend holds");
        }
        let proved = time.elapsed();
        let time = Instant::now();
        assert!(merge::merged(&paid(&txs[..1], 0)).is_none(), "one payment keeps its proof");
        let made = time.elapsed();
        let time = Instant::now();
        // With `MERGE_BY` set the merge is cut into jobs as for many machines: done here one at a time, or by
        // the `merger` programs at the addresses it lists, a job each at a time.
        let mergers = std::env::var("MERGE_BY").unwrap_or_default();
        let free = std::sync::Mutex::new(mergers.split(',').filter(|at| at.contains(':')).collect::<Vec<_>>());
        let jobs = std::sync::Mutex::new(0);
        // Each job's time when it has the whole machine, in the order of the rounds: what a machine of its
        // own would take, so the time many machines need is worked out from one.
        let alone = std::sync::Mutex::new(Vec::new());
        let sent = |at: &str, job: &[u8]| {
            use std::io::{Read, Write};
            let (mut link, mut len) = (std::net::TcpStream::connect(at).ok()?, [0; 4]);
            link.write_all(&[&u32::try_from(job.len()).ok()?.to_le_bytes()[..], job].concat()).ok()?;
            link.read_exact(&mut len).ok()?;
            let mut part = vec![0; u32::from_le_bytes(len) as usize];
            link.read_exact(&mut part).ok().map(|()| part)
        };
        let work = |job: &[u8]| {
            if mergers.is_empty() || !mergers.contains(':') {
                let mut jobs = jobs.lock().unwrap();
                *jobs += 1;
                let (time, part) = (Instant::now(), merge::work(job));
                alone.lock().unwrap().push(time.elapsed().as_secs_f32());
                return part;
            }
            *jobs.lock().unwrap() += 1;
            let at = loop {
                match free.lock().unwrap().pop() {
                    Some(at) => break at,
                    None => std::thread::sleep(std::time::Duration::from_millis(100)),
                }
            };
            let part = sent(at, job);
            free.lock().unwrap().push(at);
            part
        };
        let by = std::env::var("MERGE_BY").is_ok();
        let tree = if by { merge::merged_by(&paid(&txs, 0), &work) } else { merge::merged(&paid(&txs, 0)) };
        let tree = tree.expect("payments to merge");
        eprintln!("jobs: {}, each alone: {:.1?} s", jobs.lock().unwrap(), alone.lock().unwrap());
        let merging = time.elapsed();
        if let Some(file) = kept {
            let sized = |part: Vec<u8>| [&u32::try_from(part.len()).unwrap().to_le_bytes()[..], &part].concat();
            std::fs::write(file, txs.iter().map(Tx::light).chain([tree.clone()]).flat_map(sized).collect::<Vec<u8>>())
                .unwrap();
        }
        // Who checks holds the transactions without their proofs.
        let bytes: usize = txs.iter().map(|tx| tx.proof.len()).sum();
        for tx in &mut txs {
            tx.proof.clear();
        }
        let time = Instant::now();
        assert!(proves(Proved::Merge(&paid(&txs, 0), &tree)));
        eprintln!(
            "MERGE of {count} payments of {shapes:?} notes ({bytes} bytes of proofs, proved in {proved:?}): merger made in {made:?}, merged in {merging:?}, checked in {:?}, {} bytes in a block",
            time.elapsed(),
            tree.len()
        );
        // Invariant: the merge is of these transactions alone, in this order: another fee, another value brought
        // in, fewer of them, or a changed byte is refused.
        // A merge spoiled in any way is refused, and the check comes back: as for a payment's proof, `FUZZ` of
        // each kind, 8 unless set.
        let (rounds, time) = (std::env::var("FUZZ").ok().and_then(|n| n.parse().ok()).unwrap_or(8_u64), Instant::now());
        for round in 0..rounds {
            let drawn = hash::hash(hash::Tag::Stamp, &[&round.to_le_bytes()]);
            let lot =
                |i: usize, of: usize| usize::from(u16::from_le_bytes([drawn[2 * i], drawn[2 * i + 1]])) * of / 65_536;
            let spoiled: [Vec<u8>; 4] = [
                {
                    let mut p = tree.clone();
                    p[lot(0, tree.len())] ^= drawn[40] | 1;
                    p
                },
                {
                    let mut p = tree.clone();
                    let at = lot(1, 512);
                    p[at..=at + lot(2, 8)].fill(0xff);
                    p
                },
                tree[..lot(3, tree.len())].to_vec(),
                [&tree[..], &drawn[..=lot(4, 63)]].concat(),
            ];
            for (kind, merge) in spoiled.into_iter().enumerate() {
                assert!(!merge::checks(&paid(&txs, 0), &merge), "round {round}, kind {kind}");
            }
        }
        eprintln!("FUZZ {} spoiled merges refused in {:?}", 4 * rounds, time.elapsed());
        lengths_not_the_shapes_are_refused(&txs, &tree, count);
        txs[0].fee += 1;
        assert!(!merge::checks(&paid(&txs, 0), &tree));
    }

    /// The merge is of these transactions alone: another value brought in, fewer of them, or a byte short is
    /// refused. A carried settling or a fold of lengths not its shape's is refused before any arithmetic:
    /// coordinates 40 long once asked for tables of 2^39 entries and aborted every node. The lengths made up here
    /// fall where the unchecked code aborted (about 35 to 63), not past 64, where it panics and is caught.
    fn lengths_not_the_shapes_are_refused(txs: &[Tx], tree: &[u8], count: usize) {
        assert!(!merge::checks(&paid(txs, 1), tree));
        assert!(!merge::checks(&paid(&txs[..count - 1], 0), tree));
        assert!(!merge::checks(&paid(txs, 0), &tree[..tree.len() - 1]));
        let (wire, []) = postcard::take_from_bytes::<Vec<merge::Wire>>(tree).unwrap() else { panic!("one merge") };
        let spoil = |change: &dyn Fn(&mut Vec<merge::Wire>)| {
            let mut spoiled = wire.clone();
            change(&mut spoiled);
            let (bytes, time) = (postcard::to_allocvec(&spoiled).unwrap(), Instant::now());
            assert!(!merge::checks(&paid(txs, 0), &bytes) && time.elapsed().as_secs() < 5);
        };
        if wire[0].1.is_empty() {
            eprintln!("nothing carried under the top of {count}: MERGE_PAYMENTS=4 tries the settlings");
        } else {
            spoil(&|w| w[0].1[0].settling.ports = vec![w[0].1[0].settling.alpha; 40]);
            spoil(&|w| {
                let alpha = w[0].1[0].settling.alpha;
                w[0].1[0].settling.wires.extend([alpha; 20]);
            });
            spoil(&|w| _ = w[0].1[0].settling.wires.pop());
            spoil(&|w| {
                let alpha = w[0].1[0].settling.alpha;
                w[0].1[0].settling.point.extend([alpha; 20]);
            });
            spoil(&|w| _ = w[0].1[0].settling.point.pop());
            spoil(&|w| {
                let alpha = w[0].1[0].settling.alpha;
                w[0].1[0].settling.slices.push(alpha);
            });
            spoil(&|w| {
                let fold = w[0].2.iter_mut().flatten().next().unwrap();
                fold[0].rounds = vec![fold[0].rounds[0]; 100_000];
            });
        }
    }

    /// Makes the mergers as a node does at its start and waits, for the memory held to be read from outside.
    #[test]
    #[ignore = "merging is off"]
    fn the_mergers_are_made() {
        let time = Instant::now();
        merge::ready();
        eprintln!("MERGERS made in {:?}", time.elapsed());
        std::thread::sleep(std::time::Duration::from_secs(8));
    }

    #[test]
    fn a_job_that_is_not_one_is_no_work() {
        assert!(merge::work(&[]).is_none() && merge::work(&[9; 40]).is_none());
        assert!(merge::merged_by(&[], &|_| unreachable!("nothing to merge")).is_none());
    }

    /// The other shapes a transaction may have. Minutes of work, so run when asked for.
    #[test]
    #[ignore = "minutes of work"]
    fn spends_of_four_and_of_sixteen_notes_are_proven_and_checked() {
        for notes in [4, 16] {
            let (mut tx, witness) = spent(notes);
            let time = Instant::now();
            tx.proof = prove(&tx, 0, &witness).expect("the spend holds");
            let proved = time.elapsed();
            let time = Instant::now();
            assert!(checks(&tx, 0));
            eprintln!(
                "PAYMENT of {notes}: proved in {proved:?}, checked in {:?}, {} bytes, {} with the transaction",
                time.elapsed(),
                tx.proof.len(),
                tx.encode().len()
            );
            tx.fee += 1;
            assert!(!checks(&tx, 0));
        }
    }

    #[test]
    fn a_signed_spend_of_the_coins_is_proven_and_checked() {
        let (mut tx, witness) = spent(2);
        assert!(spend::holds(&tx, 0, &witness));
        let time = Instant::now();
        tx.proof = prove(&tx, 0, &witness).expect("the spend holds");
        let proved = time.elapsed();
        let time = Instant::now();
        assert!(checks(&tx, 0));
        eprintln!(
            "PAYMENT proved in {proved:?}, checked in {:?}, {} bytes, {} with the transaction",
            time.elapsed(),
            tx.proof.len(),
            tx.encode().len()
        );
        // Invariant: the proof is of this transaction alone. Another value brought in, another nullifier, another
        // commitment or a changed proof is refused.
        assert!(!checks(&tx, 1));
        tx.nullifiers[1][0] ^= 1;
        assert!(!checks(&tx, 0));
        tx.nullifiers[1][0] ^= 1;
        tx.outputs[0].cm[9] ^= 1;
        assert!(!checks(&tx, 0));
        tx.outputs[0].cm[9] ^= 1;
        tx.outputs[1].cm2[9] ^= 1;
        assert!(!checks(&tx, 0));
        tx.outputs[1].cm2[9] ^= 1;
        tx.fee += 1;
        assert!(!checks(&tx, 0));
        tx.fee -= 1;
        // The rest of what it pins: the anchor, the swap's secret, the height lock, coins paid in the open (here a
        // unit of the fee moved to them, so the sums still balance) and the id, here changed through a sealed note.
        tx.anchor[0] ^= 1;
        assert!(!checks(&tx, 0));
        tx.anchor[0] ^= 1;
        tx.reveal[0] ^= 1;
        assert!(!checks(&tx, 0));
        tx.reveal[0] ^= 1;
        tx.not_before += 1;
        assert!(!checks(&tx, 0));
        tx.not_before -= 1;
        (tx.fee, tx.t_outputs) = (tx.fee - 1, vec![tx::TOutput { value: 1, t_addr: [7; keys::T_ADDR] }]);
        assert!(!checks(&tx, 0));
        (tx.fee, tx.t_outputs) = (tx.fee + 1, vec![]);
        tx.outputs[0].sealed[0] ^= 1;
        assert!(!checks(&tx, 0));
        tx.outputs[0].sealed[0] ^= 1;
        assert!(checks(&tx, 0));
        let middle = tx.proof.len() / 2;
        tx.proof[middle] ^= 1;
        assert!(!checks(&tx, 0));
        tx.proof[middle] ^= 1;
        // Nor does its own hash stand for it where a node takes a new transaction.
        let hash = tx.proof_hash().to_vec();
        let proof = std::mem::replace(&mut tx.proof, hash);
        assert!(tx.pruned() && !checks(&tx, 0));
        tx.proof = proof;

        // The verifier takes bytes from strangers: a proof spoiled in any way is refused, and the check comes
        // back. Bytes changed anywhere, the first bytes (where lengths are) set high, the proof cut short or
        // run long: `FUZZ` of each, 8 unless set, drawn the same way each run.
        let (good, rounds) =
            (tx.proof.clone(), std::env::var("FUZZ").ok().and_then(|n| n.parse().ok()).unwrap_or(8_u64));
        let time = Instant::now();
        for round in 0..rounds {
            let drawn = hash::hash(hash::Tag::Stamp, &[&round.to_le_bytes()]);
            let lot =
                |i: usize, of: usize| usize::from(u16::from_le_bytes([drawn[2 * i], drawn[2 * i + 1]])) * of / 65_536;
            let spoiled: [Vec<u8>; 4] = [
                {
                    let mut p = good.clone();
                    p[lot(0, good.len())] ^= drawn[40] | 1;
                    p
                },
                {
                    let mut p = good.clone();
                    let at = lot(1, 512);
                    p[at..at + 1 + lot(2, 8)].fill(0xff);
                    p
                },
                good[..lot(3, good.len())].to_vec(),
                [&good[..], &drawn[..=lot(4, 63)]].concat(),
            ];
            for (kind, proof) in spoiled.into_iter().enumerate() {
                tx.proof = proof;
                assert!(!checks(&tx, 0), "round {round}, kind {kind}");
            }
        }
        eprintln!("FUZZ {} spoiled proofs refused in {:?}", 4 * rounds, time.elapsed());
        tx.proof = good;
        assert!(checks(&tx, 0));
    }

    /// `amount` of the token `name`, as a transaction carries it and as a note holds it.
    fn token(name: u8, amount: u64) -> (Asset, Thing) {
        let token = Token { issuer: [4; keys::T_ADDR], name: [name; 16], marks: 0, places: 0 };
        let asset = Asset::Token(token, amount);
        let thing = Thing { amount, asset: asset.id() };
        (asset, thing)
    }

    /// Whether `tx` has a proof though the prover is handed `witness` unjudged.
    fn proof_of(mut tx: Tx, witness: &spend::Witness) -> bool {
        tx.proof = proven::<2>(&tx, 0, witness).unwrap_or_default();
        checks(&tx, 0)
    }

    /// The circuit holds the second commitment to what the first is of by itself: a transaction that states another
    /// value, amount or thing there, signed for and all, has no proof.
    #[test]
    fn a_second_commitment_to_another_note_has_no_proof() {
        for (value, thing) in [(66, Thing::NONE), (65, token(1, 1).1)] {
            let (mut tx, mut witness) = spent(2);
            let (rho, inner2) = (note::rho(&tx.nullifiers[0], 0), witness.outputs[0].inner2);
            tx.outputs[0].cm2 = note::commitment2(value, &thing, &rho, &inner2);
            witness.signature = keys::sign(&keys::spend(&[1; 32]), &tx.id(), [5; 32]);
            assert!(!spend::holds(&tx, 0, &witness) && !proof_of(tx, &witness));
        }
    }

    /// 5 of a token in, and 9 from the open: 14 to two notes. The proof is of what crosses, as the transaction says it.
    #[test]
    fn a_token_that_crosses_into_the_pool_is_proven_and_checked() {
        let (enters, nothing) = (|tx: &mut Tx| tx.carried = vec![(0, token(1, 9).0)], Thing::NONE);
        let held = [token(1, 5).1, nothing.clone()];
        let (mut tx, witness) = spent_with([&held, &[token(1, 12).1, token(1, 2).1]], enters);
        tx.proof = prove(&tx, 0, &witness).expect("the spend holds");
        assert!(checks(&tx, 0));
        for (carried, why) in [
            (vec![(0, token(1, 8).0)], "less than its notes have"),
            (vec![(0, token(2, 9).0)], "another token"),
            (vec![], "none at all"),
        ] {
            tx.carried = carried;
            assert!(!checks(&tx, 0), "{why}");
        }
        // Signed for and all, each has no proof either, though the prover is handed the witness unjudged.
        for (held, made) in [
            ([token(1, 5).1, nothing.clone()], [token(1, 12).1, token(1, 3).1]),
            ([token(2, 5).1, nothing.clone()], [token(1, 14).1, nothing.clone()]),
            ([token(1, 5).1, nothing.clone()], [token(2, 14).1, nothing.clone()]),
            ([nothing.clone(), nothing.clone()], [token(1, 9).1, token(2, 0).1]),
        ] {
            let (tx, witness) = spent_with([&held, &made], enters);
            assert!(!spend::holds(&tx, 0, &witness) && !proof_of(tx, &witness));
        }
        // Out of the pool, the rest to a note.
        let leaves = |tx: &mut Tx| {
            tx.t_outputs = vec![tx::TOutput { value: 1, t_addr: [7; keys::T_ADDR] }];
            (tx.fee, tx.carried) = (4, vec![(0, token(1, 5).0)]);
        };
        let held = [token(1, 3).1, token(1, 4).1];
        let (mut tx, witness) = spent_with([&held, &[nothing.clone(), token(1, 2).1]], leaves);
        tx.proof = prove(&tx, 0, &witness).expect("the spend holds");
        assert!(checks(&tx, 0));
        let (tx, witness) = spent_with([&held, &[nothing.clone(), token(1, 3).1]], leaves);
        assert!(!spend::holds(&tx, 0, &witness) && !proof_of(tx, &witness));
    }

    /// Five tokens another holds, bought for the 65 coins it sells them for, in one payment.
    #[test]
    fn a_note_for_sale_is_bought_in_one_proof() {
        let (tokens, nothing) = (token(1, 5).1, Thing::NONE);
        let place = [note::inner(&[7; 64], &[8; 64], None), note::inner2(&[9; 64], &[8; 64], None)];
        let sale = |price| (Terms::Sale(note::sold_for(price, &Thing::NONE, &place[0], &place[1])), [7; 64], place);
        let things = [[tokens.clone(), nothing.clone()], [nothing, tokens]];
        let (tx, witness) = spent_for([&things[0], &things[1]], Some(&sale(65)), |_| ());
        assert!(spend::holds(&tx, 0, &witness));
        let bought = proof_of(tx, &witness);
        assert!(bought);
        let (tx, witness) = spent_for([&things[0], &things[1]], Some(&sale(66)), |_| ());
        assert!(!spend::holds(&tx, 0, &witness) && prove(&tx, 0, &witness).is_none(), "for less than its price");
    }

    /// A private contract called in a transaction of 4 and in one of 16, which one who has the contract's key opens again.
    #[test]
    fn a_private_contract_is_called_in_one_proof() {
        for notes in [4, 16] {
            let (tx, witness) = called(notes, 7);
            assert!(spend::holds(&tx, 0, &witness));
            let (cms, rho) = ([&tx.outputs[0].cm, &tx.outputs[0].cm2], note::rho(&tx.nullifiers[0], 0));
            let seals = tx.seals[..rule::SEALED].try_into().unwrap();
            let opened = counter().open(seals, cms, &rho).expect("the contract's note");
            assert_eq!((opened.state.unwrap()[..2].to_vec(), opened.note.value), (vec![7, 9], 65));
            // A word of the seals changed on the way is another transaction's.
            let mut changed = Tx::decode(&{
                let mut tx = tx;
                tx.proof = prove(&tx, 0, &witness).expect("the call holds");
                assert!(checks(&tx, 0));
                tx.encode()
            })
            .unwrap();
            *changed.seals.last_mut().unwrap() ^= 1;
            assert!(!checks(&changed, 0));
        }
        let (tx, witness) = called(4, 8);
        assert!(!spend::holds(&tx, 0, &witness) && prove(&tx, 0, &witness).is_none(), "the count is not its rule's");
    }

    #[test]
    fn no_proof_is_made_of_a_spend_that_does_not_hold() {
        let (tx, mut witness) = spent(2);
        witness.outputs[0].value += 1;
        assert!(prove(&tx, 0, &witness).is_none());
    }

    /// The prover's limits are on in the coin's build: a circuit too small for its random words to cover is
    /// refused, and the verifier refuses by the same rule. The prover's rank test switches the limits off
    /// (`p3-flock`'s feature `blind`); a build that took that feature in fails here.
    #[test]
    fn a_shape_under_the_provers_limits_is_refused() {
        use p3_flock::{Builder, ProvingError, Witness};

        let mut c = Builder::new(&[64, 64], &[64]);
        let (x, y) = (c.input(0).to_vec(), c.input(1).to_vec());
        for (bit, wire) in c.and_word(&x, &y).iter().copied().enumerate() {
            c.output(0, bit, wire);
        }
        let kind = c.finish();
        let rows = vec![vec![3u64, 5]; 1 << 11];
        let witness = Witness::generate(&kind, 11, &rows, &rows[0], |row, words| words.copy_from_slice(row)).padded(
            &kind,
            0,
            || 7,
        );
        let small = kind.padded(0);
        let refused = hidden::prove(
            &FlockConfig::default(),
            &Batch::new(&small, 11).unwrap(),
            &PublicPorts::default(),
            &Wiring::default(),
            witness,
            &mut FlockChallenger::from_hasher(Vec::new(), Shake256Hash),
            || 7,
        );
        assert!(matches!(refused, Err(ProvingError::TooSmall { .. })));
    }
}
