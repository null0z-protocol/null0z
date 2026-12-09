# Zero knowledge for the binary prover: the design (2026-12-08, not built, not reviewed)

The owner needs hundreds of payments in a block. A block of 20 MB holds hundreds only if a payment costs under
about 100 KB, and no proof of this statement at 192 bits is that small. So the payments of a block share one
proof: each wallet proves its payment, and a merger proves that it checked those proofs (`recursion.md`). A
payment then costs its 4.9 KB and a block holds a few thousand. The merged proof is made in the binary prover
(Flock over GF(2^320), `bench/plonky3`), and checking a proof inside it is only fast if that proof is the binary
prover's too. That prover has no zero knowledge. This is the design that gives it some. It is the first of four
pieces; the others are the payment circuit in this prover, the circuit that checks a proof, and the block rule.

Only the wallet's proof must hide. The merged proof is made from payment proofs, which already show nothing, so
it needs no hiding.

## What the verifier sees

| Part | What it is | In the witness `z` |
|---|---|---|
| Commitment | A tree over the code word of `z`, packed 64 bits to an element | Hashes |
| Zerocheck | Round messages of `Σ eq(τ,x)·(Az(x)·Bz(x) - Cz(x)) = 0`, then `Az(r)`, `Bz(r)`, `Cz(r)` | Degree 2, then linear |
| Lincheck | Round messages that take those three values, the public words and the wires to one claim `z(s)` | Linear |
| Ring switch | The claim `z(s)` split into its coordinates | Linear |
| Opening (WHIR) | Round messages of `Σ z·w`, values outside the domain, queried cells of each folded word, the last word | Linear |
| Tree paths | Hashes of cells not opened | Hashes |

Everything but the hashes and the zerocheck's rounds is a linear function of `z` over GF(2), once the challenges
are fixed. That is what makes this cheaper than it was in the prime field.

## The design

1. **Pad.** The committed witness gets a region of `P` bits the prover draws at random and no gate reads. If the
   linear part of the view is `V` bits and its map has rank `V` on the pad, then that part of the view is
   uniform, whatever the payment is. `P` is set to twice `V` at the largest shape.
2. **Random rows.** The three values the zerocheck ends in pass through the gates, which the pad does not. So
   the circuit gets `3·K` gates of its own, `K = 384` (320 and a margin): `K` of the form `(s, 0, 0)`, `K` of
   `(0, s, 0)` and `K` of `(1, t, t)`, with `s`, `t` fresh random bits. Each holds as `a·b = c`. They move
   `Az(r)`, `Bz(r)` and `Cz(r)` by three sums that are uniform and independent when the weights `eq(r, ·)` of
   each `K` rows span GF(2^320) over GF(2).
3. **Masked zerocheck.** As in `zero-knowledge.md`: one random polynomial of the round's degree a round, held
   in the pad as 320-bit coefficients, their sum sent before a challenge `ρ`, and the sumcheck run on
   `f + ρ·g`. The value of each mask at its round's challenge is a linear claim on the commitment, and joins
   the claims the lincheck already batches. The first round is the prover's univariate skip, of higher degree;
   its mask is of that degree.
4. **Salts.** Each leaf of each tree is hashed with 256 random bits of its own, sent when the leaf is opened.

The simulator: draw the linear part of the view uniform among those that pass the verifier's checks, the
zerocheck's rounds as in the masked sumcheck's lemma, and the hashes as hashes of random cells and salts.

## What is argued and what is not

- **Not proven: the rank.** Point 1 needs the view's map to have full rank on the pad for all but a small set of
  challenges. For cells of one Reed-Solomon word it is the usual count (any `q` cells of a word with `q` free
  coefficients are uniform); for cells of the folded words, which are sums of cells of the first, and for a pad
  that sits in the multilinear basis and not at the top coefficients, it has not been worked out. This is the
  first thing to prove or to test numerically on a small instance, and the first thing for a reviewer.
- **Not proven: the random rows' weights span the field.** True for a random `r` with a failure chance near
  `2^-(K-320)`; `K` is chosen for that.
- **Taken from elsewhere:** the masked sumcheck's lemma (Libra, restated in `zero-knowledge.md`).
- **Hashes:** hiding is in the random-oracle model, as in the prime-field proof.

## What it should cost (estimated, not measured)

| | Bits | Note |
|---|---|---|
| Witness of a payment's hashing | about 2^24 | 128 permutations at 2^17 bits each |
| A whole proof | about 2^22 | 498 KiB; the linear view `V` is part of it |
| Pad `P` | 2^23 | Twice the proof, so twice `V` at least |
| Random rows and masks | under 2^16 | |

The pad fits beside the witness in one more variable at most. One more variable was measured: 128 to 256
permutations took the proof from 498 to 538 KiB. Salts add 32 bytes an opened leaf. So the estimate is 0.55 to
0.65 MB for the hashing of a payment, against 0.50 MB without hiding and 1.87 MB today, and no more time than
the doubling took (52 to 86 ms). In the prime field hiding took 1.34 MB to 2.3 MB; here it should not, because
the pad shares the commitment and the opening's messages are linear. The payment's arithmetic (amounts, the
balance) is not in these figures.

## Order of building

1. A test of the rank on a small instance: the view's map on the pad, by elimination over GF(2).
2. Pad and salts in the commitment; the measured size.
3. Random rows and the masked zerocheck.
4. The payment circuit: tree paths and hashes are built (`gadgets/merkle.rs`, `gadgets/keccak.rs`); the note,
   the nullifier, the lock and the balance are not.
