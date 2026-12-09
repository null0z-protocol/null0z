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

1. **Pad.** Every instance gets input words the prover draws at random and no gate reads, spread through the
   instance and not kept in one region (the test below shows why). If the linear part of the view is the same
   set of values with the payment fixed as with it free, that part of the view tells nothing of the payment.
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

- **Not proven: the rank.** Point 1 needs the view's map to reach as far on the pad as on the whole witness, for
  all but a small set of challenges. It is tested on a small instance below, and the test found a layout where
  it fails; it is not proven, and it is the first thing for a reviewer.
- **Not proven: the random rows' weights span the field.** True for a random `r` with a failure chance near
  `2^-(K-320)`; `K` is chosen for that.
- **Taken from elsewhere:** the masked sumcheck's lemma (Libra, restated in `zero-knowledge.md`).
- **Hashes:** hiding is in the random-oracle model, as in the prime-field proof.

## What the small test shows (measured 2026-12-08)

`bench/plonky3/binary256/zk_rank.rs` proves a small circuit many times with the challenges held fixed (feature
`blind`: the transcript's hash answers from a counter), changing the random bits only, and keeps the span over
GF(2) of what the proof shows. Then it proves 32 other statements and checks that what each shows lies in that
span. Inside the span means the random bits can produce that view for any statement; outside means the proof
tells statements apart. It covers the linear part of the view. The zerocheck's rounds are not linear and are
left to the mask; the hashes are left to the salts.

128 instances, security 4, two variables folded a round:

| Random words an instance | Result |
|---|---|
| 16 unread words, no random gates | Two of the zerocheck's three last values show outside the span, every time |
| 12 unread words and 2 words of random gates, all in the first half of the instance | Everything inside, but for the cells opened in the last round: outside, every time |
| 20 unread words and 1 word of random gates, in both halves | Everything inside |

Three things follow.

- The first row is point 2 above, seen: the pad does not reach `Az(r)` and `Bz(r)`. The random gates do.
- The lincheck's rounds, its 64 slices, the ring switch, the opening's sumchecks and its last word are covered
  by the pad alone.
- **Where the pad sits matters.** A cell of a folded word at a point is `sum_b X_b(x) sum_l e_l h_(l,b)`, with
  `l` the index bits already folded, `b` the bits the opened row spans, `e_l` products of the folding
  challenges and `h_(l,b)` a value in GF(2^64) made from the words at index `(.., b, l)` only. The random words
  cover the row when, for every `b`, they sit at five or more values of `l` (the field is five words wide). A
  pad in one half of the index leaves the other half's rows bare, which is the second row of the table. A pad
  that is a region beside the witness, as first written here, would leave the last word's coefficients for
  the witness's half bare as well. So the rule is: random words at every instance, at every residue the rows
  span, at each round's fold. For a first fold of six variables that is a random word at every residue
  modulo 64, so 64 words or more an instance, and five or more in each block of 64 words for the next fold.
  A Keccak instance is 1,024 words. The rule is checked by this test on the real shape before any proof is
  trusted, not taken from this paragraph.

What the test does not show: that the same holds at the real size and for all challenges (it runs one set), and
anything about the zerocheck's rounds.

Salted leaves are built (`--features salt`: the hiding tree with 256 random bits a leaf). Measured at level
192, 16 threads:

| Proof | Plain | Salted |
|---|---|---|
| 128 permutations | 498 KiB, 52 ms | 520 KiB, 75 ms |
| 256 permutations | 538 KiB, 86 ms | 565 KiB, 99 ms |
| Two tree paths of 64 levels | 567 KiB, 2.4 s | 591 KiB, 2.5 s |

## What it should cost (estimated, not measured)

| | Bits | Note |
|---|---|---|
| Witness of a payment's hashing | about 2^24 | 128 permutations at 2^17 bits each |
| A whole proof | about 2^22 | 498 KiB; the linear view `V` is part of it |
| Pad `P` | 2^23 | Twice the proof, so twice `V` at least |
| Random rows and masks | under 2^16 | |

The pad was first costed as one more variable (128 to 256 permutations: 498 to 538 KiB). Spread through the
instances it may cost less: a Keccak instance uses about 40,000 of its 65,536 bits. Salts were measured at 22 to
27 KiB. So the estimate is 0.55 to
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
