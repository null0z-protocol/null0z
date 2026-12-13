# Zero knowledge for the binary prover: the design (2026-12-09, built, measured on small instances, not reviewed)

The owner needs hundreds of payments in a block. A block of 20 MB holds hundreds only if a payment costs under
about 100 KB, and no proof of this statement at 192 bits is that small. So the payments of a block share one
proof: each wallet proves its payment, and a merger proves that it checked those proofs (`recursion.md`). A
payment then costs its 4.9 KB and a block holds a few thousand. The merged proof is made in the binary prover
(Flock over GF(2^320), `tools/bench/plonky3`), and checking a proof inside it is only fast if that proof is the binary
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

1. **Pad.** Every word of the circuit gets a free word beside it inside the witness (`Circuit::padded`, built
   2026-12-09): a word no gate reads, whose row is `z·1 = z`, filled at random. The pair's free word is the odd
   one in the first half of an instance (of each copy of each kind, in a composite) and the even one in the
   second half: `2w + (w >> top bit)`. So a set of words fixed by low index bits and a set fixed by high index
   bits both hold free words, and every linear message below, the lincheck's included, reads them. The pad was
   first kept outside the circuit, at the odd places of the commitment only: the lincheck never read it and the
   opened cells of a class held none of it (measured, "Where this stands"). If the linear part of the view is
   the same set of values with the payment fixed as with it free, that part of the view tells nothing of the
   payment.
2. **Random rows.** The three values the zerocheck ends in pass through the gates, which the pad does not. So
   the circuit gets `3·K` gates of its own, `K = 384` (320 and a margin): `K` of the form `(s, 0, 0)`, `K` of
   `(0, s, 0)` and `K` of `(1, t, t)`, with `s`, `t` fresh random bits. Each holds as `a·b = c`. They move
   `Az(r)`, `Bz(r)` and `Cz(r)` by three sums that are uniform and independent when the weights `eq(r, ·)` of
   each `K` rows span GF(2^320) over GF(2).
3. **Masked zerocheck** (built: `tools/bench/plonky3/binary256/hidden.rs`). 2,048 of the free words, those of the
   first half of the first instances, are the mask's region. Every fourth word is mask: one 320-bit value for each value the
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
  all but a small set of challenges. It is tested on small instances below, where it holds under two conditions
  the test found; it is not proven, and it is the first thing for a reviewer.
- **Not proven: the random rows' weights span the field.** True for a random `r` with a failure chance near
  `2^-(K-320)`; `K` is chosen for that.
- **Taken from elsewhere:** the masked sumcheck's lemma (Libra, restated in `zero-knowledge.md`).
- **Hashes:** hiding is in the random-oracle model, as in the prime-field proof.
- **Randomness (protocol 14):** each Merkle leaf is hashed with 1,024 bits of salt, and the masks and pad are words,
  all read from the operating system 64 kB at a time (`preset::keccak320::OsWords`, `proof::random`), so no salt
  or mask is a function of another and the claim carries no generator's term; it cost 1.3% of prove time at 2/2
  against ChaCha12 from one 256-bit seed. A limit, stated: if the operating system gives no randomness, the
  prover's own masks make `prove` return no proof, and the hiding tree's salts panic, since the tree's generator
  cannot fail by its type, which `prove` catches: no proof either way (audit #76).

## What the small test shows (measured 2026-12-08)

`tools/bench/plonky3/binary256/zk_rank.rs` proves a small circuit many times with the challenges held fixed (feature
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

### Where this stands (measured 2026-12-09)

The layout of point 1 replaced one that failed. With the pad at the odd places of the commitment only, the
small test put all 32 other statements outside for the lincheck and for the opened cells of every round, and a
pad at three words in four did no better. Random words inside the circuit, on both sides of the index bits, were
the first of the two ways on named here on 2026-12-08; the second (a second committed witness `s`, messages
sent as `m_z + rho·m_s`) was dropped: over GF(2) `rho·L(s)` does not cover `L(z)`.

The test (`zk_rank.rs`): fix the challenges, prove many times with fresh random words, and ask whether the
difference the view shows between two statements lies in the span of what the random words reach. Of 32 other
statements, those outside, at level 4 on 2^7 instances:

| What is shown | 64-word instances, fold 2 then 2 | 128-word instances, fold 4 then 2 |
|---|---|---|
| Zerocheck's last values | 0 | 0 |
| Lincheck rounds and slices | 0 (rank 24,320) | 0 (rank 25,600) |
| Opening: values outside, sumcheck, last word, last cells | 0 | 0 (rank 32,960) |
| Opening: cells of round 0 | 0 | 0 |
| Opening: cells of round 1 | **32** | 0 |
| Opening: cells of round 2 | 0 | no such round |
| Ring switch, with the mask's sumcheck | **32** (8,192 bits short), region of 1,024 words | 0 (rank 67,520 of 68,160), region of 2,048 |

The second column is the layout as built. Cells at the prover's own fold (6, then 4) on 512-word instances:
0 outside, full rank (49,152 of 49,152).

Three conditions came out of the runs. None is proven; all fit every run made.

- **The first fold must take at least 4 variables.** A cell of round 1 is a 320-bit value made of 64-bit words
  with one weight for each word of a leaf. Half the weights are the free words', and a 320-bit value has 5
  directions over 64-bit words: a fold of 2 gives the free words 2 weights, a fold of 3 gives 4, and both fail;
  a fold of 4 gives 8 and passes. The prover's own setting is 6, then 4.
- **An instance must be much larger than a leaf.** At a first fold of 4 (16 words a leaf), instances of 64
  words fail on round 0 (with more instances, at a lower level and at a fold of 5 too); instances of 128 and of
  256 words pass with full rank. So 8 leaves an instance pass and 4 do not. At the prover's fold of 6 that asks
  for 512 words, which passes; a hashing instance has 2,048. A small kind of a composite (the balance, the
  random gates) would have to be widened to that. On 64-word instances a fold of 6 fails, as it should: a leaf
  is then the whole instance.
- **The mask's region needs three random words for each word of mask.** The ring switch sends each opened
  claim as 64 values of 320 bits, one for each bit of a word. The two claims on the region so show 40,960 bits
  and the mask's sumcheck some 30,000 more, and a region of 1,024 words held 32,768 random bits: the run came
  out 8,192 short, exactly the difference for the ring switch alone. The region is now 2,048 words, the mask at
  every fourth: the odd words cover the mask's sumcheck as before and the rest are read by the opening only.
  The ring switch was not in the view measured on 2026-12-08.

One reading of the test, checked. With a mask of its own for each statement, the ring switch and the mask's
sumcheck together came out 640 bits (two values) outside. They are the remainder of the zerocheck's last
check: the verifier has it, it is a function of the mask and the challenges alone, and the two sections
together give it back. With one mask for all statements (`MASKS=1`) nothing is outside. In a proof the mask is
random, so the remainder says nothing of the payment.

What this is and is not. It is a measurement, at one set of challenges for each size, on a toy circuit, of the
linear part of the view. It is not a proof that the rank holds for all challenges or at the real size, and the
sections were run in four groups, not all jointly (the whole view at once is over 150,000 bits and was not
run): a value in one group and a value in another could still tell together what neither tells alone. The
hashes rest on the salts. Until it is proven or reviewed, the coin's privacy rests on the prime-field proof in
`crates/proof` (1.88 MB a payment, about 10 a block).

The second condition is now a rule of the code (2026-12-09). `Circuit::padded` takes the least size of a kind
and fills a smaller kind up to it with free words, the circuit's own words staying in its first half, as the
random words of the test's 128-word instances did. `hidden::prove` refuses a kind under 8 leaves of the first
fold or a first fold under 4 (`ProvingError::TooSmall`, tested). At the prover's fold of 6 a kind is at least
2^15 bits. The rank test of a kind widened this way (`WIDE=13`, a small circuit filled up to 128 words, fold 4 then 2):
0 of 32 outside in all four groups, the lincheck (rank 25,600), the opening's messages (32,960), the cells of
both rounds (30,976) and the ring switch with the mask's sumcheck on one mask (67,520 of 68,160); the hashing's cost does not move (595 KiB, 118 ms for 128 permutations), its kinds being larger
already.

Built with it: composites, public words and wiring carry over to the padded circuit (`Circuit::padded_at`,
`Witness::padded`, `PublicPorts::padded`, `Wiring::padded`), and the hidden proof of a wired tree path with
random gates verifies (`hidden.rs` tests). The plain prover's pinned proof digest was stale and is re-pinned;
which earlier change moved it was not traced.

Measured at level 192 with salted leaves, 16 threads (`HIDDEN=1 LEVEL=192 prove_hash keccak 7`, features
`salt,parallel`):

| Proof | Plain | Hidden | Verify, plain and hidden |
|---|---|---|---|
| 128 permutations | 522 KiB, 55 ms | 596 KiB, 125 ms | 15 ms, 26 ms |
| 256 permutations | 564 KiB, 62 ms | 644 KiB, 148 ms | 15 ms, 28 ms |

Hiding costs 74 to 80 KiB and a little over twice the time: the witness and its commitment are twice as large.

Salted leaves are built (`--features salt`: the hiding tree with 256 random bits a leaf). Measured at level
192, 16 threads:

| Proof (machine idle) | Plain | Salted |
|---|---|---|
| 128 permutations | 498 KiB, 52 ms | 520 KiB, 75 ms |
| 256 permutations | 538 KiB, 86 ms | 565 KiB, 99 ms |
| Two tree paths of 64 levels | 567 KiB, 2.4 s | 591 KiB, 2.5 s |

## What it should cost (the estimate of 2026-12-08; the measured figures are above)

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
4. The payment circuit. Built and tested against `crates/hash`'s own vectors, each proven with its wiring:
   - tree paths and the nullifier, both the coin's `pair` (`gadgets/merkle.rs`, from the state after the name);
   - every `hash` of parts of fixed length (`gadgets/sponge.rs`, 2026-12-09): the message's fixed bytes are
     constants of the links, a circuit of copies moves each part to its place in the blocks, and each block is
     added to the state and permuted. Checked for the note's commitment `cm` and its `inner` (two blocks
     each), the owner tag (21 blocks: it holds the 2,592-byte ML-DSA key) and an output's `rho` (one block);
     `nk_cm` is the same gadget;
   - the part of random gates and words (`gadgets/blind.rs`) and the balance (`gadgets/balance.rs`: both sides
     summed over 72 bits, so a sum that wraps 64 bits is refused).

   - a payment of two plain notes in and two out, as one circuit (`gadgets/payment.rs`, 2026-12-09). Each
     input: `nk_cm`, the owner tag, `inner`, `cm`, the 40 levels up to the root and the nullifier, 67
     permutations; each output: `rho` from the first nullifier and the output's index, `inner` and `cm`, 5
     permutations. Each digest is linked to the part of the next hash it is, every input's root to the
     first's, the values to the balance, the balance's difference to zero; the random gates are among its
     kinds. The root, the nullifiers, the outputs' commitments, the transparent totals and the fee are left
     free, to be made public. Checked against a root, two nullifiers and two commitments computed by
     `crates/hash` for the same keys, notes and paths; a payment that makes one unit more than it spends,
     and a note under another root, are refused. Measured at level 256, 16 threads, one payment an instance:

     | Proof of one payment, 2 in and 2 out | Witness | Size | Prove | Verify |
     |---|---|---|---|---|
     | Plain | 2^24 bits | 397 KiB | 1.4 s | not timed |
     | Hidden, first fold of 5 | 2^25 bits | 423 KiB | 1.8 s | 50 ms |

     Against today's 1.88 MB at 192 bits, with one thing said plainly: the signature is not in it. The
     statement is public: `payment::Statement::public` fixes the root, the nullifiers, the commitments, the
     transparent totals and the fee by links, which the proof's transcript binds; a proof checked against
     another fee or another nullifier is refused. A piece of three Keccak rounds is 128 words, 256 once
     padded: 8 leaves at a first fold of 5 and 4 at the prover's 6, where the size rule would widen every
     piece to twice that. So a payment's proof takes a first fold of 5.

     The first measurement was 9.5 s plain and 17.0 s hidden. One instance of 2^25 bits is not the case the
     prover was written for (many small instances): its lincheck ran over the whole instance on one thread.
     Changed 2026-12-09: the equality table, the weights' sums and the links' weights run on all threads
     (and a word in no link is skipped), and the backward walk of a composite walks each copy of a kind
     apart, in parallel, the copies sharing only the constant. No change to what is proved: the walk's
     test against the forward walk and every other test pass. That gave 2.8 s plain and 3.4 s hidden at
     488 KiB, with nearly half of 2,048 pieces unused, a kind's copies being a power of two. Then the
     pieces were made a kind for each power of two in their number (144 permutations are 128 and 16), each
     hash or path whole in one of them, largest placed first: no piece is left over and the witness is half
     the size, which is the table above.

     Notes of value 0 (`gadgets/dummy.rs`): a part an input takes the note's value, the root its path ends
     in and the anchor. Where the value is not zero the root must be the anchor; where it is zero the
     nullifier's hash starts from the name `dummy` instead of `nf`, by adding the two starts' difference. So
     the prover picks neither: a note of value cannot take a dummy's nullifier, and a dummy given a value
     must be in the tree. Checked against `pair(dummy, nk, rho)` from `crates/hash`. The sizes above include
     it. One wallet spends the payment, as `crates/spend` has it: every input's SLH-DSA key and `nk` are the
     first's too.

     Locks (`gadgets/lock.rs`, spec "Swaps"): a part an input reads the note's lock, the spender's tag,
     the tag the note was paid to, the two hashes of the transaction's `reveal` (SHA-256 and Keccak-256,
     public, the verifier's to work out) and `not_before`. A note with no lock is its owner's; a locked
     one its owner's if the lock's hash is `reveal`'s under the lock's function, or its refund owner's once
     `not_before` has reached the height. A locked note of value has its nullifier under `r`. Checked
     against `crates/note` and `crates/keys`: a claim under each function, a refund, and refused: a wrong
     secret, the other function's hash, a function that is neither, a block too early, a stranger, and a
     note with no lock spent by another. An output's `inner` is now the prover's to give, as in
     `crates/spend`, so an output can carry any lock; that is 4 permutations fewer (140 in all). The
     statement gained the two hashes and `not_before`. The sizes above include all of it.

     One spend key for the whole payment: every input's ML-DSA key is linked to the first's, so the one
     signature of step 4 will answer for all. A note in the tree under another key is refused.

   Not built: the ML-DSA signature (step 4), which is the large one. The tree position is below 2^40 by the path
   having 40 levels.
   In permutations, a real input costs 40 for its path, 21 for its owner tag, 4 for its two commitments
   and 2 for `nk_cm` and the nullifier; an output 3.

   The signature, sized up (2026-12-09; an estimate from gate counts, nothing built). ML-DSA-87's check is
   about 315 Keccak permutations (the matrix from the key's seed is 280 of them) and arithmetic modulo
   8,380,417: 24 transforms of 256 values (24,576 products with a constant) and 16,384 products of two
   unknowns. In this prover a gate is an AND of bits, so a product of two 23-bit numbers with its reduction is
   about 1,400 gates, and one with a constant about 450.

   | Part | AND gates, about |
   |---|---|
   | The payment as built, 140 permutations | 5.4 million |
   | The signature's hashing, 315 permutations | 12 million |
   | Its transforms | 11 million |
   | Its products of unknowns | 23 million |
   | Sampling, hints, norms, packing | 2 million |

   So a payment with its signature is about 53 million gates against 5.4 million: a witness of 2^27 bits hidden
   in place of 2^25, some four times the proving time if it stays in proportion (about 7 s here, more on a
   laptop), and a proof a few KiB larger, since its size grows with the logarithm. The prime-field prover does
   these products natively and pays for the hashing instead; this is the "proof field" question of the spec,
   seen from the other side. Parts to build, in order: numbers modulo q and the transform; the matrix from the
   seed, whose rejection sampling a circuit must do with a fixed number of tries; the challenge's sampling, the
   hints, the norm bounds and the packing of `w1`; then the whole against `crates/keys`' own check.

   Built 2026-12-09, the first part (`gadgets/modq.rs`): numbers modulo q as 23 bits (sum, difference,
   product, product with a constant written in digits 1, 0 and -1), the transform and its inverse as one
   circuit each with the constants built in, and one coefficient of `A z - c t` as a circuit (eight products
   summed before one reduction). Tested against the integers at the edges and at random, the transform
   against its definition (the polynomial at the roots), and the inverse against the transform. Counted:

   | Circuit | AND gates | Copies in one signature | Gates in all |
   |---|---|---|---|
   | Transform | 568,665 | 16 | 9.1 million |
   | Inverse transform | 646,433 | 8 | 5.2 million |
   | A coefficient of `A z - c t` | 8,873 | 2,048 | 18.2 million |

   The arithmetic is so 32.4 million gates, against the 34 million estimated above. None of it is proved in
   a proof yet.

   The second part, an entry of the matrix from the key's seed (`gadgets/expand.rs`): SHAKE128 of the seed,
   the column and the row, five permutations, and a part that reads the first 264 numbers of its output and
   drops up to 8 that are not below q (57,955 gates). An entry that would need a ninth is refused, not
   sampled wrongly; that is a chance near 10^-11 an entry, and a key with such an entry is one the wallet must
   not make: a check `crates/keys` does not have yet. Tested against the sampling written out, with numbers
   passed over at the start, the middle and the last place read, and one entry proved from a public seed (its
   links for another row and column refused). The 56 entries are 280 permutations and 14.0 million gates.

   The third part, what lies between the hashes and the transform (`gadgets/mldsa.rs`), each against FIPS
   204's algorithm written out, with the packings it refuses refused:

   | Circuit | AND gates | Copies | Gates in all |
   |---|---|---|---|
   | Response: 16 coefficients unpacked, bounded, modulo q | 1,615 | 112 | 0.18 million |
   | Hints unpacked from their 83 bytes | 182,107 | 1 | 0.18 million |
   | Hints used on 64 coefficients, `w1` packed | 45,312 | 32 | 1.45 million |
   | Challenge sampled from a block of SHAKE256 | 237,565 | 1 | 0.24 million |

   The challenge is sampled from one block (128 places for 60 coefficients); a signature that would need a
   second is refused, and the wallet signs again, ML-DSA's signing being randomised. That chance is far below
   any that matters.

   With these every part of the check exists as a circuit: 32.4 million gates of arithmetic, 14.0 of the
   matrix, 2.1 of unpacking, and the three plain hashes (the key's, the message's, the challenge's: 32
   permutations, 1.2 million). About 50 million with the payment's own 5.4. Left: SHAKE256 of plain bytes in
   the sponge gadget (it only knows the coin's named hashes), and the whole assembled and checked against a
   signature made by `crates/keys`.

   Found before assembling (2026-12-09), and fixed: memory. The payment's test peaked at 7.4 GB, and a proof
   of one instance the size a signed payment will be (2^28 bits hidden, 79 million gates) at 22.8 GB on a
   machine of 32. Two causes, neither in the proof system:

   - A composite circuit kept every copy's gates written out, 15 GB at that size, though prover and verifier
     walk each kind once. It keeps its kinds only now (`Circuit::flat` writes the gates out for the tests
     that walk a whole instance), and its digest is of its kinds' digests and their numbers.
   - The lincheck held four tables of a 320-bit value for every bit of the instance. A hidden proof of one
     composite instance now takes its first four rounds without them (`lincheck/early.rs`): the weights are
     a kind's times each copy's, made as they are read, and the witness is bits, so one pass sums each
     sixteenth of the weights over the set bits of each sixteenth of the witness, which gives all four
     rounds, and a second writes both tables a sixteenth the size. The proof is the same bytes, tested
     against the old rounds.

   | One hidden instance, 16 threads | Before | After |
   |---|---|---|
   | Payment (2 in, 2 out, 2^25 bits): prove | 1.8 s | 0.7 s |
   | Payment: proof | 423 KiB | 424 KiB |
   | Signed payment's size (2^28 bits, 79 million gates of Keccak rounds): prove | 22.8 GB peak | 3.1 s, 1.5 GB peak |
   | The same: proof, verify | | 561 KiB, 10 ms |

   The last row is not a signature: it is the prover run at that size (`a_hidden_proof_of_one_instance_the_
   size_of_a_signed_payment`, ignored, run by name). It says a signed payment is some 3 seconds and 1.5 GB
   to prove and 561 KiB, where the estimate above was 7 seconds. The proofs that do not hide still use the
   tables; only tests make them.

   The signature assembled and proved (2026-12-09, `gadgets/signature.rs`). One composite circuit is the
   whole of ML-DSA-87's check of a transaction's id under `null0z-tx`: the 56 entries of the matrix from the
   key's seed, the key's hash, the message's, the challenge sampled from the hash the signature gives, the
   response and the key unpacked, 16 transforms, the 2,048 coefficients of `A z - c t`, 8 transforms back,
   the hints unpacked and used, and the hash of the result, which a link holds equal to the signature's. The
   hash gadget learned SHAKE256 of plain bytes for it. The key (its seed and `t1`) and the id are left free
   for a caller to wire; the signature is the prover's alone.

   Tested on a key, an id and a signature made by the coin's own `crates/keys` (`gadgets/vectors/ml_dsa.txt`):
   every link holds; with a bit of the id, of the key (seed or `t1`) or of the signature (challenge, response
   or hints) changed, a link is broken. Then proved hidden and verified:

   | The signature check alone, one hidden instance, 16 threads | |
   |---|---|
   | Gates (with the unused copies of each kind) | 57.9 million |
   | Bits: plain, hidden | 2^27, 2^28 |
   | Witness from the signature | 2.0 s |
   | Prove | 4.2 s |
   | Proof | 561 KiB |
   | Verify | 0.72 s |
   | Peak memory, the whole test | 2.1 GB |

   Verifying is slower than a payment's 50 ms: the verifier walks each kind once, and the transforms are
   large kinds.

   The check joined to the payment (2026-12-09): `payment::signed` is a payment's kinds and the check's in
   one composite, the key in the first input's owner hash wired to the check's (its seed, then `t1`), and
   the transaction's id the last eight words of the public statement. `payment::circuit` stays the statement
   without the signature, which a move between pools is. Tested on the payment above under the coin's key:
   every link holds; a signature over another id, a changed signature, or notes of another key break one.

   | A whole spend: 2 in, 2 out, the signature checked, hidden, 16 threads | |
   |---|---|
   | Gates | 63.4 million |
   | Bits: plain, hidden | 2^27, 2^28 |
   | Witness | 2.7 s |
   | Prove | 4.5 s |
   | Proof | 560 KiB |
   | Verify | 0.82 s |

   So the spend statement of `crates/spend::holds` is whole in the binary prover: 560 KiB and 4.5 seconds,
   against the prime-field proof's 1.88 MB. `crates/keys` now refuses a key whose matrix needs a ninth try and
   a signature whose challenge needs a second block (`provable`, `sampled`), and draws or signs again. The
   witness is 0.75 seconds, each kind's made once. The verifier's 0.8 seconds is the walk of the signature's
   large kinds, and it is what the merge pays for: `recursion.md`, "What the merge must verify", counts it and
   finds the merge as planned does not hold this proof until the kinds are made small and the links go by
   rule.

   The transforms as butterflies (2026-12-09, `gadgets/modq.rs`). A transform is no longer one circuit of
   580 thousand rows: it is copies of two small kinds and the links between them. The four layers with eight
   roots or fewer are `Rooted`, 32 butterflies with their roots built in, 16 copies a transform; the four
   layers of many roots are `Steps`, 8 butterflies whose root is an input fixed by a link, 64 copies a
   transform. A root that is an input costs 1,417 gates a butterfly where a built-in one costs 555, which is
   why only the layers that need it pay it: with every layer so, the spend passed 2^27 bits and would have
   doubled. The transform's last product by `256^-1` moved into `Row`. Same signature, same tamper cases.

   | A whole spend, hidden, 16 threads | Transforms whole | As butterflies |
   |---|---|---|
   | Gates | 63.4 million | 73.9 million |
   | Bits: plain, hidden | 2^27, 2^28 | 2^27, 2^28 |
   | Prove | 4.5 s | 3.7 s |
   | Proof | 573,491 B | 573,123 B |
   | Verify | 0.82 s | 0.31 s |

   The signature check alone is 68.5 million gates, 3.6 s to prove and 0.26 s to verify. What the verifier
   still walks is the other large kinds: the hints' unpacking, the challenge's sampling, an entry's sampling,
   the hints' use and the hashes' packings.

   The hints and the challenge as steps (2026-12-09, `gadgets/mldsa.rs`). The hints' unpacking is `Places`,
   eight places a copy and ten copies, each taking the rows the one before made, the word before its own and
   the two words of the counts; the challenge's sampling is `Picks`, eight bytes of the block a copy and
   sixteen copies, each taking the coefficients and the step the one before left, the last held to the step
   that says all sixty are filled; `Ball` is left the writing of the coefficients as numbers, with no
   products. The hints' use is sixteen coefficients a copy where it was sixty-four. Tested as before against
   FIPS 204's algorithms and their refusals, and on the coin's signature.

   | A whole spend, hidden, 16 threads | Transforms whole | Butterflies | And these steps |
   |---|---|---|---|
   | Rows the verifier walks | 1.97 million | 793 thousand | 376 thousand |
   | Gates | 63.4 million | 73.9 million | 74.1 million |
   | Prove | 4.5 s | 3.7 s | 3.6 s |
   | Proof | 573,491 B | 573,123 B | 573,130 B |
   | Verify | 0.82 s | 0.31 s | 0.21 s |

   An entry's sampling by sixteens (`gadgets/expand.rs`): a copy of `Sample` reads the 24 numbers from where
   its sixteen would stand with none passed over, is told by a link how many the copies before passed over,
   and tells the next. Sixteen copies an entry, 4,729 gates a copy where the whole was 57,955. The verifier
   walks 311 thousand rows; its 0.21 s did not move, so the rows are no longer what its time is.

   The verifier itself (2026-12-09). Counted with `--features count`, the spend's verifier did 8.6 million
   field multiplications and 76 thousand permutations, nearly all of them tables it built and the links it
   hashed for every proof. With the wiring's digest kept, short tables, free rows summed with no product and
   each distinct kind walked once it does 1.5 million and 6,600, and verifies in 64 ms on one thread where
   it took 189 (and 820 this morning). `recursion.md`, "Measured, where the counts above were reckoned", has
   each step and what it means for the merge. The verifier is also in two parts now (`hidden::reduce`,
   `Settling::holds`): the proof's own, 55 thousand multiplications and 6,600 permutations with the circuit
   unread, and the circuit's, 59 ms, which a node does.

   A move (2026-12-09, `payment::moved`): one note spent and made again in a new pool, no signature. It is
   the payment of one note with two hashes more: the new `r = hash(moved, nk, nullifier)` and the new
   `inner` of the old note's owner tag, that `r` and the old lock, which links hold to the output's
   commitment; the value out is linked to the value in, and is a word of the statement, which a move shows.
   The prover chooses nothing of the new note. Tested on the first note of the payment above: the statement
   is the tree's root, the note's own nullifier and its value; another value, another `nk`, another note, or
   an `r` from another hash breaks a link.

   | A move, one hidden instance, 16 threads | |
   |---|---|
   | Gates | 2.9 million |
   | Bits: plain, hidden | 2^23, 2^24 |
   | Prove | 0.31 s |
   | Proof | 390 KiB |
   | Verify | 15 ms |

   The hash that names a moved note's `r` is not in `crates/hash` yet: the circuit takes its start as it
   takes the others' (`Starts::moved`), and the test gives it one of its own.