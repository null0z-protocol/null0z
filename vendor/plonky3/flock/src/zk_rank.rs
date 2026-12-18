//! What a proof shows of its witness, measured: the rank of the proof's linear part on the random bits.
//!
//! With the transcript's challenges fixed (`p3_keccak::BLIND`), every message but the hashes and the zerocheck's
//! rounds is an affine function of the witness over GF(2). If that function has the same image on the bits the
//! prover draws at random as on the whole witness, those messages are uniform in the image whatever the rest is.
//!
//! Run alone: `cargo test --release -p p3-flock --features blind zk_rank -- --nocapture --test-threads 1`.
//! Env: `PAD` (words of unread random bits an instance), `GATES` (words of random gates of each kind an instance),
//! `LOGN` (instances, as a power of two), `SEC` (the commitment's level), `FOLD` (variables a round folds), `FIRST` (those the first round folds, if not the same),
//! `ONLY` (the view's sections to keep, a bit each in the order of `view`), `MASKS` (1: one mask for all statements),
//! `WIDE` (the bits a padded instance is widened to with free words, as a power of two), `OTHERS` (1: with
//! `GATESEED`, other witnesses are checked against the span too).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering::Relaxed;
use std::println;

use p3_keccak::{BLIND, Shake256Hash};
use p3_whir::pcs::proof::QueryOpenings;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use serde::Serialize;

use crate::hidden::{self, HiddenProof};
use crate::{Batch, Builder, Circuit, FlockChallenger, FlockConfig, PublicPorts, Witness};

fn env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Input words of an instance: 2 the statement's, then `pad` unread, then `gates` for each of the three kinds
/// of random gate (`s` of `s·0`, `s` of `0·s`, and the zeros).
struct Shape {
    pad: usize,
    gates: usize,
}

impl Shape {
    const fn words(&self) -> usize {
        2 + self.pad + 3 * self.gates
    }

    fn circuit(&self) -> Circuit {
        let mut c = Builder::new(&vec![64; self.words()], &[64]);
        let (x, y) = (c.input(0).to_vec(), c.input(1).to_vec());
        let mut acc = c.and_word(&x, &y);
        for _ in 0..4 {
            let mixed = c.xor_word(&acc, &x);
            acc = c.and_word(&mixed, &y);
        }
        for (bit, &wire) in acc.iter().enumerate() {
            c.output(0, bit, wire);
        }
        for g in 0..self.gates {
            let port = |k: usize| 2 + self.pad + k * self.gates + g;
            let (s, t, zero) = (
                c.input(port(0)).to_vec(),
                c.input(port(1)).to_vec(),
                c.input(port(2)).to_vec(),
            );
            for bit in 0..64 {
                c.and(s[bit], zero[bit]);
                c.and(zero[bit], t[bit]);
            }
        }
        c.finish()
    }

    /// An instance's input words: the statement's part from `real`, the unread words from `random`, the
    /// gates' random words from `gates`.
    fn row(&self, real: &mut SmallRng, random: &mut SmallRng, gates: &mut SmallRng) -> Vec<u64> {
        let mut row = vec![0; self.words()];
        row[..2].fill_with(|| real.next_u64());
        row[2..2 + self.pad].fill_with(|| random.next_u64());
        row[2 + self.pad..2 + self.pad + 2 * self.gates].fill_with(|| gates.next_u64());
        row
    }
}

/// The linear part of a proof, a section at a time: every number in it as 64 bits.
fn view(proof: &HiddenProof) -> Vec<(&'static str, Vec<u64>)> {
    fn bits<T: Serialize>(part: &T) -> Vec<u64> {
        let text: String = serde_json::to_string(part).unwrap();
        text.split(|c: char| !c.is_ascii_digit())
            .filter(|t| !t.is_empty())
            .map(|t| t.parse().unwrap())
            .collect()
    }
    fn rows<F: Serialize, EF: Serialize, P>(openings: &QueryOpenings<F, EF, P>) -> Vec<u64> {
        match openings {
            QueryOpenings::Base(opening) => bits(&opening.rows),
            QueryOpenings::Extension(opening) => bits(&opening.rows),
        }
    }
    let whir = &proof.opening.opening;
    // The last round's value at zero and the region's value follow from the rest and the zerocheck's remainder,
    // which the verifier has: they are left out. So is the second half's sum under the cover's weights, which
    // follows from the cover's sum and the words the opening shows for the cover's claim.
    let (last, rounds) = proof.mask_rounds.split_last().unwrap();
    let mask = (&proof.cover_sum, &proof.mask_first, rounds, &last[1]);
    let mut parts = vec![
        ("zerocheck ends", bits(&proof.zerocheck.evals)),
        ("lincheck rounds", bits(&proof.lincheck.rounds)),
        ("lincheck slices", bits(&proof.lincheck.slices)),
        ("ring switch", bits(&proof.opening.reduction)),
        ("whir outside", bits(&whir.initial_ood_answers)),
        (
            "whir sumcheck",
            bits(&whir.initial_sumcheck.polynomial_evaluations),
        ),
        // In a hidden opening the last word is sent under its mask, with the mask's sum.
        (
            "whir last word",
            bits(&(&whir.final_poly, &whir.final_mask)),
        ),
        ("last cells", rows(&whir.final_openings)),
        ("mask sumcheck", bits(&mask)),
        ("zerocheck rounds", bits(&proof.zerocheck.rounds)),
        // Each hidden sumcheck's mask's sum.
        ("whir mask sums", bits(&whir.initial_sumcheck.mask_sum)),
        // The skip round's values on Lambda, each under a mask value of its own.
        ("zerocheck round 1", bits(&proof.zerocheck.round1)),
    ];
    if let Some(sumcheck) = &whir.final_sumcheck {
        parts[5].1.extend(bits(&sumcheck.polynomial_evaluations));
        parts[10].1.extend(bits(&sumcheck.mask_sum));
    }
    for (at, round) in whir.rounds.iter().enumerate() {
        parts[4].1.extend(bits(&round.ood_answers));
        parts[5]
            .1
            .extend(bits(&round.sumcheck.polynomial_evaluations));
        parts[10].1.extend(bits(&round.sumcheck.mask_sum));
        parts.push((
            [
                "cells of round 0",
                "cells of round 1",
                "cells of round 2",
                "cells of round 3",
                "cells of a later round",
            ][at.min(4)],
            rows(&round.openings),
        ));
    }
    parts
}

/// Vectors over GF(2) in echelon form, each kept under its lowest set bit.
#[derive(Default)]
struct Span(Vec<Option<Vec<u64>>>);

impl Span {
    /// What is left of `v` outside the span.
    fn reduce(&self, v: &mut [u64]) {
        for word in 0..v.len() {
            while v[word] != 0 {
                let at = 64 * word + v[word].trailing_zeros() as usize;
                let Some(Some(row)) = self.0.get(at) else {
                    break;
                };
                v[word..]
                    .iter_mut()
                    .zip(&row[word..])
                    .for_each(|(a, b)| *a ^= b);
            }
            // A bit with no row stays; clear it from the search by moving past it.
            let mut rest = v[word];
            while rest != 0 {
                let at = 64 * word + rest.trailing_zeros() as usize;
                match self.0.get(at) {
                    Some(Some(row)) => {
                        v[word..]
                            .iter_mut()
                            .zip(&row[word..])
                            .for_each(|(a, b)| *a ^= b);
                        rest = v[word] & !((1u64 << (at % 64)) - 1) & !(1u64 << (at % 64));
                    }
                    _ => rest &= rest - 1,
                }
            }
        }
    }

    /// Adds `v`; whether it was outside the span.
    fn add(&mut self, mut v: Vec<u64>) -> bool {
        self.reduce(&mut v);
        let Some(word) = v.iter().position(|&w| w != 0) else {
            return false;
        };
        let at = 64 * word + v[word].trailing_zeros() as usize;
        if self.0.len() <= at {
            self.0.resize(at + 1, None);
        }
        self.0[at] = Some(v);
        true
    }
}

#[test]
fn zk_rank() {
    let shape = Shape {
        pad: env("PAD", 4),
        gates: env("GATES", 2),
    };
    // Three quarters of the table are the statement's copies: the last quarter is the low block's room.
    let (log_n, kind) = (env("LOGN", 6), shape.circuit());
    let circuit = Circuit::composite(vec![(kind.clone(), log_n), (kind.clone(), log_n - 1)]);
    let wide = env("WIDE", 0);
    let padded = circuit.padded(wide);
    let batch = Batch::new(&padded, 0).unwrap();
    let mut config = FlockConfig::default();
    (config.pcs.security_bits, config.pcs.query_grinding) = (env("SEC", 8), 0);
    (config.pcs.first_folding, config.pcs.folding) =
        (env("FIRST", env("FOLD", 6)), env("FOLD", 4).min(4));
    config.pcs.first_reduction = config.pcs.first_reduction.min(config.pcs.first_folding);
    // The mask's words, in the block the prover draws, are the statement's side; every other drawn word is
    // random.
    let mask: alloc::collections::BTreeSet<usize> = hidden::mask_words(&config, &batch)
        .unwrap()
        .into_iter()
        .collect();
    // GATESEED: the random gates' words drawn once from this seed and kept for every proof, so that every
    // message, the zerocheck's rounds too, is affine in the other random bits. RANDMASK=1: the mask's words are
    // random bits as well.
    let gate_seed = std::env::var("GATESEED")
        .ok()
        .and_then(|v| v.parse::<u64>().ok());
    let random_mask = env("RANDMASK", 0) == 1;
    let prove = |real: u64, random: u64| {
        let (mut real, mut random) = (
            SmallRng::seed_from_u64(real),
            SmallRng::seed_from_u64(random),
        );
        let gates = gate_seed.map_or_else(|| random.next_u64(), |seed| seed ^ 0x5eed);
        let mut gates = SmallRng::seed_from_u64(gates);
        let mut copies = |log: usize| {
            let rows: Vec<Vec<u64>> = (0..1 << log)
                .map(|_| shape.row(&mut real, &mut random, &mut gates))
                .collect();
            Witness::generate(&kind, log, &rows, &rows[0], |row, words| {
                words.copy_from_slice(row);
            })
        };
        let witness = Witness::composite(&circuit, &[copies(log_n), copies(log_n - 1)]);
        // MASKS=1: every statement has the same mask, so the zerocheck's remainder, which the verifier
        // has and the mask's sumcheck with the region's opened value gives back, is the same too.
        let mut fixed = SmallRng::seed_from_u64(7);
        let same = env("MASKS", 0) == 1;
        let witness = witness.padded(&circuit, wide, || random.next_u64());
        // The block is drawn a committed word at a time, in order.
        let mut drawn = 0;
        let mut block = || {
            let word = drawn;
            drawn += 1;
            if !mask.contains(&word) || random_mask {
                random.next_u64()
            } else if same {
                fixed.next_u64()
            } else {
                real.next_u64()
            }
        };
        BLIND.store(1, Relaxed);
        let mut challenger = FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        let proof = hidden::prove(
            &config,
            &batch,
            &PublicPorts::default(),
            &crate::Wiring::default(),
            witness,
            &mut challenger,
            &mut block,
        )
        .unwrap();
        BLIND.store(0, Relaxed);
        let only: usize = env("ONLY", usize::MAX);
        view(&proof)
            .into_iter()
            .enumerate()
            .filter(|(i, _)| only >> i & 1 == 1)
            .map(|(_, part)| part)
            .collect::<Vec<_>>()
    };
    let base = prove(0, 0);
    let names: Vec<(&str, usize)> = base
        .iter()
        .map(|(name, bits)| (*name, bits.len()))
        .collect();
    let flat = |parts: Vec<(&str, Vec<u64>)>| -> Vec<u64> {
        let all = parts.into_iter().flat_map(|(_, bits)| bits);
        all.zip(base.iter().flat_map(|(_, bits)| bits))
            .map(|(a, b)| a ^ b)
            .collect()
    };
    let width: usize = names.iter().map(|(_, words)| 64 * words).sum();
    println!(
        "witness 2^{} bits; view {width} bits: {names:?}",
        batch.log_n()
    );

    // The random bits alone, until 64 draws in a row add nothing.
    let (mut span, mut rank, mut idle, mut seed) = (Span::default(), 0, 0, 1);
    while idle < 64 {
        if span.add(flat(prove(0, seed))) {
            (rank, idle) = (rank + 1, 0);
        } else {
            idle += 1;
        }
        seed += 1;
        if seed % 2000 == 0 {
            println!("{seed} proofs, rank {rank}");
        }
    }
    println!("rank on the random bits: {rank} (after {seed} proofs)");
    if gate_seed.is_some() {
        // The gates fixed, two values of the challenge field stay fixed with them: Bz and Az + Cz at the
        // zerocheck's point. The rest of what stays fixed is what the verifier's checks tie together.
        // Each section's own rank, the span projected on it: what a section lacks alone, apart from what ties it
        // to another. And the last rows the queries opened, told apart: a repeated row is no relation of its own.
        let mut from = 0;
        for (name, words) in &names {
            let mut part = Span::default();
            let rank = span
                .0
                .iter()
                .flatten()
                .filter(|row| part.add(row[from..from + words].to_vec()))
                .count();
            println!("section {name}: {} bits, rank {rank}", 64 * words);
            from += words;
        }
        if let Some((_, cells)) = base.iter().find(|(name, _)| *name == "last cells") {
            let rows: alloc::collections::BTreeSet<&[u64]> = cells.chunks(17 * 5).collect();
            println!(
                "last rows: {} opened, {} distinct",
                cells.len() / (17 * 5),
                rows.len()
            );
        }
        // Bz and Az + Cz at the zerocheck's point, when the ends are kept.
        let ends = if env("ONLY", usize::MAX) & 1 == 1 {
            2 * 320
        } else {
            0
        };
        let full = width - ends;
        println!(
            "gates fixed: rank {rank} of {full} ({} short)",
            full as isize - rank as isize
        );
        // OTHERS=1: other witnesses under the same gates are checked against the span as well, so a shortfall is
        // told apart: a combination fixed for every witness is a public relation, one that moves with it is not.
        if env("OTHERS", 0) == 0 {
            return;
        }
    }

    // Other statements, with other random bits: what they show outside that span, by section.
    let mut outside = vec![0usize; names.len()];
    for other in 1..=32 {
        let mut v = flat(prove(other, seed + other));
        span.reduce(&mut v);
        let mut from = 0;
        for (section, (_, words)) in names.iter().enumerate() {
            outside[section] += usize::from(v[from..from + words].iter().any(|&w| w != 0));
            from += words;
        }
    }
    let shown: Vec<(&str, usize)> = names
        .iter()
        .zip(&outside)
        .map(|((name, _), &n)| (*name, n))
        .collect();
    println!("of 32 other statements, those that show outside the span, by section: {shown:?}");
    assert!(
        outside.iter().all(|&n| n == 0),
        "the proof shows more than the random bits cover"
    );
}
