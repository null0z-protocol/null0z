//! A payment's proof by the binary-field prover (spec: "Transaction and spend circuit", "Scalability"): the whole
//! spend statement, the ML-DSA signature over the transaction's id included, over `GF(2)` with the coin's fork of
//! Plonky3's Flock (`vendor/plonky3`), hidden by a mask. Each output's second commitment is in the statement:
//! the circuit works it out under BLAKE2b-512 from the value and `rho` of the first.

use hash::{Second, Tag, hash_start, pair_start, second_start};
use p3_flock::gadgets::blind::{self, Blind};
use p3_flock::gadgets::payment::{self, Input, Output, Payment, Starts};
use p3_flock::{Batch, Circuit, FlockChallenger, FlockConfig, Link, PublicPorts, Wiring, hidden};
use p3_keccak::Shake256Hash;
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use tx::{Proved, Tx};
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
        nf: pair(Tag::Nf),
        dummy: pair(Tag::Dummy),
        hashes: [Tag::NkCm, Tag::Owner, Tag::Inner, Tag::Cm, Tag::Rho].map(hash_start),
        moved: [0; 25], // a move's alone, which is not a payment's circuit
        shadow: second_start(Second::Cm),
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
    let words: Vec<usize> = digests.flatten().chain(at.amounts).chain(at.locks).collect();
    let (mut links, pins) = (payment::links::<N>(circuit, 0, &starts()), words.len());
    links.extend(words.into_iter().map(|word| Link::fixed((0, word), 0)));
    (Wiring::new(0, links).padded(circuit, log_bits), pins)
}

/// What `tx` makes public of a payment: the anchor, the nullifiers, the commitments, the second commitments, the
/// id, the transparent values and the fee, the two hashes of `reveal` and `not_before`.
fn stated(tx: &Tx, t_in: u64) -> Vec<u64> {
    let reveal = [note::LockHash::Sha256, note::LockHash::Keccak256].map(|with| note::locked_by(with, &tx.reveal));
    let digests = [tx.anchor].into_iter().chain(tx.nullifiers.iter().copied());
    let outputs = || tx.outputs.iter();
    let digests = digests.chain(outputs().map(|output| output.cm)).chain(outputs().map(|output| output.cm2));
    let digests = digests.chain([tx.id()]);
    let amounts = [t_in, tx.t_out(), tx.fee];
    let locks = reveal.iter().flat_map(|hash| lanes::<4>(hash)).chain([tx.not_before]);
    digests.flat_map(|digest| lanes::<8>(&digest)).chain(amounts).chain(locks).collect()
}

/// The links of the payment `tx` states.
fn wiring<const N: usize>(circuit: &Circuit, log_bits: usize, tx: &Tx, t_in: u64) -> Wiring {
    shape::<N>(circuit, log_bits).0.pinned(&stated(tx, t_in))
}

/// The payment of `witness` in `tx`, as the circuit takes it.
fn payment<const N: usize>(tx: &Tx, t_in: u64, witness: &spend::Witness) -> Option<Payment<N>> {
    let input = |input: &spend::Input| {
        let spender = keys::owner_tag(&witness.ml_dsa, &witness.slh_dsa, &witness.nk, &witness.beside, input.index);
        Input {
            ml_dsa: witness.ml_dsa.to_vec(),
            slh_dsa: witness.slh_dsa.to_vec(),
            index: input.index,
            enroll_cm: witness.beside[0],
            move_cm: witness.beside[1],
            nk: *witness.nk,
            r: *input.r,
            value: input.note.value,
            rho: input.note.rho,
            owner: (spender != input.owner).then_some(input.owner),
            lock: note::lock_bytes(input.note.lock.as_ref()).as_slice().try_into().expect("a lock's bytes"),
            position: input.position,
            siblings: input.path.iter().map(|sibling| lanes(sibling)).collect(),
        }
    };
    let output = |output: &spend::Output| Output { inner: output.inner, inner2: output.inner2, value: output.value };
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
        reveal,
        not_before: tx.not_before,
    })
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
    use note::{MEMO, Note};
    use std::time::Instant;
    use tree::{DEPTH, Tree};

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
        let coin = |i: usize| Note { value: value(i), rho: [100 + byte(i); 64], memo: [0; MEMO], lock: None };
        let r = |i: usize| Zeroizing::new([20 + byte(i); 64]);
        let leaves: Vec<Digest> = (0..notes).map(|i| note::commit(&coin(i), &owner, &r(i))).collect();
        let mut tree = Tree::default();
        for cm in &leaves {
            assert!(tree.append(*cm).is_some());
        }
        let nullifiers: Vec<Digest> = (0..notes).map(|i| note::nullifier(&coin(i), &nk, &r(i))).collect();
        let made = |i: usize| value(i) - if i == 0 { 5 } else { 0 };
        let seal = |i: usize| {
            let rho = note::rho(&nullifiers[0], u32::from(byte(i)));
            note::seal(&Note { value: made(i), rho, memo: [0; MEMO], lock: None }, &to, [3; 32])
        };
        let (outputs, inners, seconds): (Vec<_>, Vec<_>, Vec<_>) = (0..notes).map(seal).collect();
        let tx = Tx {
            version: tx::VERSION,
            anchor: tree.root(),
            not_before,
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
        };
        let signature = keys::sign(&keys, &tx.id(), [5; 32]);
        let input = |i: usize| spend::Input {
            note: coin(i),
            owner,
            r: r(i),
            position: i as u64,
            path: path(&leaves, i),
            index: 0,
        };
        let inputs = (0..notes).map(input).collect();
        let output = |(i, (inner, inner2))| spend::Output { value: made(i), inner, inner2 };
        let outputs = inners.into_iter().zip(seconds).enumerate().map(output).collect();
        (tx, spend::Witness { ml_dsa, slh_dsa, beside, nk, signature, inputs, outputs })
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
    #[ignore = "minutes of work and gigabytes"]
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
    #[ignore = "a minute and gigabytes"]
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

    /// The circuit holds the second commitment to the first's value and `rho` by itself: a transaction that
    /// states another, signed for and all, has no proof, though the prover is handed the witness unjudged.
    #[test]
    fn a_second_commitment_to_another_value_has_no_proof() {
        let (mut tx, mut witness) = spent(2);
        let rho = note::rho(&tx.nullifiers[0], 0);
        tx.outputs[0].cm2 = note::commitment2(66, &rho, &witness.outputs[0].inner2);
        witness.signature = keys::sign(&keys::spend(&[1; 32]), &tx.id(), [5; 32]);
        assert!(!spend::holds(&tx, 0, &witness));
        tx.proof = proven::<2>(&tx, 0, &witness).unwrap_or_default();
        assert!(!checks(&tx, 0));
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
