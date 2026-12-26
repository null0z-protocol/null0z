# How the spend proof hides its witness

A shielded transaction carries a proof that it is a valid spend (`crates/spend::holds`): the notes exist in the
tree, their nullifiers are the ones shown, the amounts balance, and the spender's ML-DSA-87 key signed the
transaction's ID. The proof is made by a binary-field prover, the protocol's fork of Plonky3 in
`vendor/plonky3/flock`, over GF(2^320). That prover is sound but shows linear functions of its witness, so by
itself it does not hide. This document describes what is added so that a proof tells a verifier nothing of the
notes, keys and signature behind it: the construction, the argument for it, what is proven and what is
measured, and what it costs.

Only a wallet's proof hides. A merge of payments' proofs (`recursion.md`) is a proof about proofs that are
public, so it needs no hiding of its own.

## What a verifier sees

The witness `z` is the bits of every wire of the circuit. With the challenges fixed, a proof is made of these
parts:

| Part | What it is | How it depends on `z` |
|---|---|---|
| Commitment | A Merkle tree over the code word of `z`, packed 64 bits to an element | Hashes |
| Zerocheck | Round messages of `Σ eq(τ,x)·(Az(x)·Bz(x) − Cz(x)) = 0`, then `Az(r)`, `Bz(r)`, `Cz(r)` | Degree 2, then linear |
| Lincheck | Round messages that reduce those three values, the public words and the wires to one claim `z(s)` | Linear |
| Ring switch | The claim `z(s)` split into its 64 coordinates | Linear |
| Opening (WHIR) | Sumcheck rounds, values outside the domain, queried cells of each folded word, the last word | Linear |
| Tree paths | Digests of cells not opened | Hashes |

Everything but the hashes and the zerocheck's rounds is a linear function of `z` over GF(2). The construction
uses that: a linear view is hidden by adding random bits that the same linear maps read.

## The construction

Four additions, each in `vendor/plonky3/flock`.

1. **A pad inside the witness** (`Circuit::padded`). Every word of the circuit gets a free word beside it: a
   word no gate and no link reads, filled with random bits. Which of the pair is free depends on the word's top
   index bit, so free words sit at odd places in the first half of each part and at even places in the second.
   Sets of words fixed by low index bits and sets fixed by high index bits therefore both contain free words,
   and every linear message, the lincheck's included, reads them. The padded witness is twice the size.
2. **Random gates** (`gadgets/blind.rs`). The three values the zerocheck ends in pass through the gates, which
   the pad does not. The circuit carries gates of its own for them: 384 of the form `(s, 0, 0)`, 384 of
   `(0, s, 0)` and 384 of `(1, t, t)`, with `s` and `t` fresh random bits. Each holds as `a·b = c`. They move
   `Az(r)`, `Bz(r)` and `Cz(r)` by three independent random sums. The gates are laid in aligned blocks of
   index bits, sixteen copies of the part, which is what the argument below uses.
3. **A masked zerocheck** (`hidden.rs`). A region of 2,048 free words holds the masks: one 320-bit value for
   each value the zerocheck sends, at every fourth word, no two sharing a word. The prover adds each mask to the
   value it sends. The verifier's last check then leaves a remainder `u`, which must equal the masks weighed by
   the challenges. A sumcheck over the region reduces `u` to one claim on the commitment. That sumcheck would
   itself show sums of masks, so the region's odd words cover it: the verifier draws a point, the prover sends
   the cover's extension there, and the sumcheck runs on mask and cover together, lowest variable first, so the
   two mix from the first round. The masks are committed before any challenge is drawn.
4. **Salted leaves** (feature `salt`). Each leaf of each Merkle tree is hashed with 1,024 random bits of its
   own, sent when the leaf is opened. The salt is twice the 512-bit digest's length, which the argument below
   requires. A tree whose codeword is not held (`merkle-tree/src/lean.rs`) does not hold its salts either: they are
   cSHAKE256 of a seed of 512 bits and the leaf's number, under the name `null0z-salt`
   (`merkle-tree/src/salts.rs`). A seed is one tree's, is never sent and is wiped with it.

All of the randomness (pad, random gates, masks, the other salts and the seeds) is read from the operating system,
64 kB at a time (`preset::keccak320::OsWords`, `proof::random`), and none of it is a function of the witness or of
another part of it. If the operating system gives no randomness, no proof is made.

Two rules of layout are enforced by the prover (`hidden::prove` returns `ProvingError::TooSmall` otherwise):

- **The first fold takes at least 4 variables.** An opened cell of a folded word is a 320-bit value made of
  64-bit words, one weight for each word of a leaf. Half the weights fall on free words, and a 320-bit value
  has five directions over 64-bit words, so the free words need more than five weights: a fold of 4 gives
  eight. The payment proof folds 5.
- **A part of the circuit spans at least 8 leaves of the first fold.** A part smaller than a few leaves leaves
  whole rows of the opening with too few free words. `Circuit::padded` widens a smaller part with free words,
  the circuit's own words staying in its first half.

The region's size gives three random words for each word of mask: its free words must outnumber what the ring
switch and the mask's sumcheck show of it.

## The argument

Zero knowledge is argued by a simulator that is given the statement alone. The view splits into three parts.

| Part of the view | Hidden by | Simulated as |
|---|---|---|
| The zerocheck's sent values | One mask each | Uniform, independent values |
| Everything linear in the witness | The pad, the random gates, the region's cover | Uniform on the set of values that pass the verifier's linear checks |
| Roots, salts, sibling digests | The salts | Digests of fresh random strings |

**The masked values.** Each value sent is `a + m` with `m` five words of the region that no other value uses.
This is a one-time pad over GF(2)^320: the sent values are uniform whatever the witness. The remainder `u` is a
function of the masks and the challenges only, so it carries nothing of the witness; it is accounted for in the
linear part, where the region's cover hides the sumcheck that proves it.

**The linear part.** With the challenges fixed, the linear view is `A·z + B·p`, `z` the circuit's words, `p`
the free words, `A` and `B` matrices over GF(2). If the image of `B` contains the image of `A` on the
statement's witnesses, then for uniform `p` the view is uniform on a set that is the same for every witness,
and that set is what the simulator draws from. The pad is read by no gate and no link, so it adds nothing the
verifier's checks forbid.

**The zerocheck's last values.** `Az(r)` moves by `Σ s_i·eq(r, i)` over the random gates' left factors, and
likewise `Bz(r)` over their right factors; `Cz(r)` by the input rows of the factors and of the pad. Each gate has a
zero factor, `s·0` or `0·t`, so its product is zero whatever the drawn bits are, and the three values are linear in
them: no product of drawn bits enters `Cz(r)`. Each sum is uniform in GF(2^320) when the weights `eq(r, i)` of its
words span the field over GF(2). For words that fill 32 bit places of a subcube with 6 free index bits, or all 64
places with 5, the weights span the field for all but `2^-191.9` of the challenges. The part's layout gives each of
the three such a block, so the three are uniform together for all but `3·2^-191.9`.

**The hashes.** With a salt of twice the digest's length, the digest of an unopened leaf is, in the
random-oracle model, a uniform string independent of the leaf's cells, against a distinguisher with any number
of queries. A shorter salt would hide only against a bounded number of queries: a leaf would have fewer inputs
than the digest has values, and an unbounded distinguisher could invert it.

**The salts of a seed.** Under a name of its own, cSHAKE256 is an oracle of its own beside the leaves', the nodes' and
the transcript's. To whoever has not asked it at a tree's seed, that tree's salts are uniform and independent, and
nothing sent depends on the seed but through them. So `q` queries tell them from drawn ones with an advantage of
at most `q·2^-512` a tree, and `q` quantum queries with at most `q·2^-255` (one-way to hiding: Unruh, Journal of the
ACM 62, 2015). With them the proof hides against a bounded number of queries, as the commitments, nullifiers and owner
tags of a transaction do, and not against any number.

**Composition.** A public-coin interactive proof that is honest-verifier zero-knowledge with error `z` compiles,
by Merkle trees with salted leaves and the Fiat–Shamir transform, to a non-interactive proof that is
statistically zero-knowledge with error `z + n·2^(−λ/4+2)` in the random-oracle model (Ben-Sasson, Chiesa and
Spooner, TCC 2016-B, Theorem 7.1), `n` the number of committed leaves and `λ` the digest's length: `2^-126` a
leaf at 512 bits. The same construction is statistically zero-knowledge in the quantum random-oracle model with
no further loss (Chiesa, Manohar and Spooner, TCC 2019, Theorem 8.6), because the classical guarantee already
holds against unbounded distinguishers. The advantage against the salts of each seed is added to it. This is why the
salts are 1,024 bits, and why no mask is drawn from a hash.

### What is proven and what is measured

| Step | Status |
|---|---|
| The masked values are uniform | Proven: a one-time pad on disjoint words |
| The hashes hide, classically and against quantum queries | Proven in the random-oracle model, from the two cited theorems, at the salt length used; for the salts of a seed, up to the advantage above |
| The random gates' weights span the field | Proven for the layout of `gadgets/blind.rs`: aligned blocks, 256 copies; the span tested at the payment's own layout |
| The pad's image covers the witness's in the linear view | Measured on small instances; not proven for all challenges or at the payment's size |

The last row rests on measurement. `zk_rank.rs` proves a small circuit many times with the challenges held
fixed and fresh random bits, and keeps the span over GF(2) of what the proofs show. It then proves 32 other
statements and asks whether what each shows lies in that span: inside, the random bits can produce that view
for any statement; outside, the proof tells statements apart.

| What is shown | Statements outside the span, of 32 |
|---|---|
| Zerocheck's last values | 0 |
| Lincheck rounds and slices | 0 (rank 25,600) |
| Opening: values outside the domain, sumcheck, last word | 0 (rank 32,960) |
| Opening: queried cells, each round | 0 (full rank) |
| Ring switch with the mask's sumcheck | 0 (rank 67,520 of 68,160) |

The run is at 2^7 instances of 128 words, a first fold of 4 then 2, one set of challenges. The 640 bits the
last row is short of full rank are the remainder `u`, which the verifier holds already. The layout rules above
came out of runs that failed without them.

The four groups of the view were measured apart, not jointly, at a small size and one set of challenges. The
alternative that needs no rank condition is to mask the opening as the zerocheck is masked: a committed
uniform polynomial with more free coefficients than the opening shows, so that hiding follows from a count.

## The statement as a circuit

The circuit is a composite: copies of small parts, each a few thousand gates, joined by links that hold a
word of one part equal to a word of another. The verifier walks each distinct part once. Every part is tested
against the same computation in the protocol's own crates.

- **Hashes** (`gadgets/sponge.rs`, `merkle.rs`): TupleHash256 of fixed-length parts, as `crates/hash` computes
  it. A real input costs 40 permutations for its tree path, 21 for its owner tag (which holds the 2,592-byte
  ML-DSA key), 4 for its two commitments and 2 for `nk`'s commitment and the nullifier; an output costs 3.
- **Balance, empty notes and locks** (`gadgets/balance.rs`, `dummy.rs`, `lock.rs`): both sides are summed over
  72 bits, so a sum that wraps 64 bits is refused; a note of value 0 needs no path, and its nullifier is hashed
  under another name; a locked note is its owner's with the lock's secret, or its refund owner's from the
  lock's height.
- **The signature** (`gadgets/signature.rs`, `modq.rs`, `expand.rs`, `mldsa.rs`): the whole of ML-DSA-87's
  verification of the transaction's ID. The matrix is expanded from the key's seed (56 entries, 280
  permutations); arithmetic modulo 8,380,417 is done on 23-bit numbers; the number-theoretic transforms are
  copies of two small butterfly parts; the hints, the challenge's sampling and the packing follow FIPS 204
  step by step. The key in the first input's owner tag is linked to the key the signature is checked under,
  and every input's key to the first's, so one signature answers for the whole spend.

Rejection sampling inside a circuit takes a fixed number of tries. `crates/keys` refuses a key whose matrix
would need a ninth rejection in an entry, or a signature whose challenge would need a second SHAKE256 block,
and draws again; the chance is near 10^-11 an entry.

The statement's public words (the anchor, the nullifiers, the output commitments, the transparent totals, the
fee, the two hashes of `reveal`, `not_before` and the transaction's ID) are fixed by links that the transcript
binds. A proof checked against another fee, nullifier or ID is refused.

### A move

A note carried from an old pool to the newest is proven without a signature (`payment::moved`). The circuit
is a payment of one note with two more hashes: the new `r = hash(moved, nk, nullifier)` and the new `inner` of
the old note's owner tag, that `r` and the old lock. Links hold them to the output's commitment and the value
out to the value in. The prover chooses nothing about the new note. The statement is the tree's root, the
note's nullifier and its value, which a move shows.

## Cost

The payment proof is proven to 256 bits at a code rate of a sixteenth, with a first fold of 5. Measured on a
desktop processor, the build using the instructions of processors since 2013:

| Spend | Proof | Prove | Verify |
|---|---|---|---|
| 2 notes in, 2 out | 568 kB | 5.4 s | 0.31 s |
| 16 in, 16 out | 594 kB | about 10 s | |

The spend of 2 and 2 is about 74 million AND gates, 68 million of them the signature's check, in a witness of
2^27 bits, 2^28 once padded. Size grows with the logarithm of the witness.

What hiding adds, measured on proofs of Keccak permutations at 192 bits with 256-bit salts:

| Proof | Plain | Salted | Salted, padded and masked |
|---|---|---|---|
| 128 permutations | 498 KiB, 52 ms | 520 KiB, 75 ms | 596 KiB, 125 ms |
| 256 permutations | 538 KiB, 86 ms | 565 KiB, 99 ms | 644 KiB, 148 ms |

The pad doubles the witness and its commitment, so proving takes a little over twice as long, and the proof
grows by about a fifth. Reading the randomness from the operating system rather than expanding one seed costs
1.3% of proving time.
