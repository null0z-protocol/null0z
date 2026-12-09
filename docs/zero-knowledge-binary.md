# Zero knowledge for the binary prover: the design (2026-12-08, partly built, not reviewed)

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

1. **Pad.** Every word of the witness gets a random word beside it that no gate reads: the commitment is twice
   the witness, the circuit's words at the even places and random words at the odd (built, `hidden.rs`). The
   test below shows why the pad cannot be kept in one region. A pad inside the instances would be smaller, but
   the gadgets fill an instance's words in order and their fast witness code would have to change. If the linear part of the view is the same
   set of values with the payment fixed as with it free, that part of the view tells nothing of the payment.
2. **Random rows.** The three values the zerocheck ends in pass through the gates, which the pad does not. So
   the circuit gets `3·K` gates of its own, `K = 384` (320 and a margin): `K` of the form `(s, 0, 0)`, `K` of
   `(0, s, 0)` and `K` of `(1, t, t)`, with `s`, `t` fresh random bits. Each holds as `a·b = c`. They move
   `Az(r)`, `Bz(r)` and `Cz(r)` by three sums that are uniform and independent when the weights `eq(r, ·)` of
   each `K` rows span GF(2^320) over GF(2).
3. **Masked zerocheck** (built: `bench/plonky3/binary256/hidden.rs`). The first 1,024 of the pad's words are
   the mask's region. Its even words are the mask: one 320-bit value for each value the
   zerocheck sends (64 for the first round, the prover's univariate skip, then two a round). The prover adds
   them to what it sends. The verifier's last check then leaves a remainder `u`, which must be the mask's values
   weighed by the challenges. No challenge `ρ` and no sum sent first, as `zero-knowledge.md` has them, are
   needed: the mask is committed before any challenge, and every value sent has a mask of its own. The weights
   are not a product over the index bits, so `u` is not one claim on the commitment: a sumcheck over the
   region's words reduces it to the region's extension at a point, which is. That sumcheck would show sums of
   mask values, so it is covered by the region's odd words: the verifier draws a point, the prover sends the odd
   words' extension there, and the sumcheck runs on both weights at once, lowest variable first so that mask and
   cover mix from the first round on. The masks cannot ride the lincheck, whose claims are weighed over
   instances by a later challenge.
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

### The masked zerocheck under the same test

The test now proves through `hidden.rs`, with the mask's words counted as part of the statement and the cover's
words as random. If what the proof shows of the mask lies in the span of the random bits, the mask stays uniform
to the verifier, and it hides the zerocheck's rounds as a one-time pad. The test found two faults on the way:

| The mask's sumcheck | Result |
|---|---|
| Not covered | Not run: its first message is a plain sum of mask values |
| Covered, highest variable first | Rank 10 values of 22. A cover whose weights are an equality polynomial hides one of a round's two values, not both |
| Covered, lowest variable first | Rank 19 of 21, everything inside. The two missing are the two the verifier can work out from the rest and `u` |
| The same, with the zerocheck's three last values | Rank full (7,040 bits), everything inside |

Not yet run to the end: the mask's sumcheck together with the opening's own messages and cells, where the cover
is shared with what the opening shows of the region. Those runs are long (the view is 60,000 bits and the
elimination is quadratic); until they pass, the region's cover is not known to be enough.

Measured at level 192 with salted leaves, 16 threads, another job running beside them (times are rough):

| Proof | Salted | Salted and masked |
|---|---|---|
| 128 permutations | 522 KiB | 595 KiB |
| 256 permutations | 562 KiB | 635 KiB |
| Two tree paths of 64 levels, wired | 590 KiB, 2.4 s | 639 KiB, 2.8 s |

Those are with the mask in a region of its own. With the pad at every other word and the mask inside it, as
the code now stands, the sizes are the same within a few KiB (597, 642 and 643 KiB) and the pad is whole: so
hiding costs about 75 KiB over the salted proof and 100 KiB over the plain one, and the prover's time for 128
permutations goes from 64 ms to 105 ms. The verifier's part is the mask's weights at the sumcheck's point,
about 500 products of 320 bits as written.

The rank test on this layout (no pad in the circuit, one word of random gates an instance): the zerocheck's
last values with the mask's sumcheck are full rank and inside. The lincheck's messages are **not** hidden by
the words beside the witness: all 32 other statements showed outside. The lincheck ends at the witness's own
values at one point, a slice for each of the 64 bit places, and the commitment's random words are not in
them. So random words inside the circuit are still needed, about 360 in a proof (320 for the slices, 40 for
the rounds before). Where they sit matters (see below). `gadgets/blind.rs` is that
part: sixteen copies, each with 384 random gates of each kind and 32 unread random words, 512 in all. A tree
path of sixteen levels with these parts proves and verifies hidden (`hidden.rs`, its second test). That
test shows the part runs, not that it hides.

### Where this stands: the opening and the lincheck are not hidden (measured 2026-12-08)

Stated plainly, because the merged proof rests on it: **the binary prover is not zero knowledge yet, and the
layouts tried so far do not make it so.** The small test (2^7 instances, level 4, fold 2, one challenge set)
found:

| What is shown | Pad at every other word (2x, as committed) | Pad at three words in four (4x, tried) |
|---|---|---|
| Zerocheck's last values, mask's sumcheck | inside | inside |
| Opening: last cells | inside | inside |
| Opening: cells of rounds 0, 1, 2 | outside, all 32 (rank 25,856 of 36,544) | outside, all 32 (rank 36,224 of 42,944) |
| Lincheck rounds and slices, no pad in the circuit | outside, all 32 | not finished |
| The same, 4 random words an instance in the circuit | outside, all 32 (rank 23,040 of 23,680) | not run |

- **Cells.** A leaf shows each sub-polynomial of a residue class, and classes that fix the low index bit at the
  witness's value hold no pad. Giving the pad both values of two index bits (the 4x layout: 640 KiB and 121 ms
  for 128 permutations, 687 KiB and 186 ms for 256) raised the rank and still left every other statement
  outside. It costs 45 KiB and is not kept; the code stays at 2x.
- **Lincheck.** Random words in the circuit cover it only if they sit on both sides of every index bit its
  rounds split on. Four words at the front of each instance leave it 640 bits short. Unused words cannot be made
  random: their rows force them to zero (`Opening(FalseClaim)`, `Lincheck(FinalCheck)` when tried).

Two ways on, neither built:

1. Random words as unread inputs spread through every kind of part, on both values of every index bit. Cheap
   to try for the lincheck; it does nothing for the cells.
2. Mask the lincheck and the opening as the zerocheck is masked: a second committed random witness `s`, each
   message sent as `m_z + rho * m_s`, the opening taken on `z + rho * s`. This is the standard way and covers
   both, since no cell or message is then the witness's alone. It needs the lincheck's public and wiring terms
   reworked and doubles the commitment; estimated near 700 KiB a proof, not measured.

Until one of them passes the rank test at more than one size and is reviewed, the merged proof is a plan, and
the coin's privacy rests on the prime-field proof in `crates/proof` (1.88 MB a payment, about 10 a block).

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
2. Pad and salts in the commitment; the measured size. Both built.
3. Random rows and the masked zerocheck. Built (`hidden.rs`), with a wiring.
4. The payment circuit: tree paths and hashes are built (`gadgets/merkle.rs`, `gadgets/keccak.rs`). The path
   gadget now hashes from any start state, and from the state after the name "node" it is the coin's own
   `pair` (tested against `crates/hash`): so the tree path under the anchor and the nullifier, both `pair`s,
   are this gadget. The part of random gates and words is built (`gadgets/blind.rs`), and the balance
   (`gadgets/balance.rs`: both sides summed over 72 bits, so a sum that wraps 64 bits is refused; tested). The
   note's two commitments (TupleHash, two blocks), the owner tag and the lock are not built.
