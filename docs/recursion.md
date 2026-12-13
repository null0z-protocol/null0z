# Recursion study (2026-12-06)

Question: can blocks carry one aggregated proof instead of a 4 MB proof per transaction (`benchmarks.md`), at the
spec's rules (256 proven bits, SHAKE256-family hashing only, 512-bit digests, CPU miners)?

Answer: not with any software that exists today, and the numbers suggest not soon. Details and options below.

## 1. What Plonky3's recursion project supports

Plonky3-recursion (github.com/Plonky3/Plonky3-recursion, commit `3a69ba6`, 2026-10-17; "not audited, not for
production" by its own README) verifies Plonky3 proofs inside a circuit and chains layers. As shipped:

- **In-circuit hash: Poseidon2 or Poseidon1 only** (`HashOption` in `recursion/examples/common/mod.rs`). A Keccak
  permutation operation exists in its circuit crate, but the recursive verifier does not use it for Merkle trees or
  Fiat-Shamir. The spec allows SHAKE256 only.
- **Largest field: KoalaBear degree-5 extension, 155 bits** (FRI backend: degree 2 or 4; WHIR backend: 2, 4 or 5).
  Plonky3's own soundness analysis shows fields under about 320 bits cannot reach 256 proven bits.

So using it means breaking two spec rules at once, or extending it (Keccak-based in-circuit Merkle verification,
Goldilocks degree-5 support): a large project.

## 2. The smallest proof a narrow final circuit could give

Recursion only pays if the last layer is narrow. `tools/bench/plonky3/coin_narrow.rs` proves a deliberately trivial
circuit (columns obeying `next = local^2 + 1`) with the spec's settings: Goldilocks degree-5, Keccak Merkle trees at
SHAKE256's rate with 512-bit digests, 16 bits of grinding. Single runs, Ryzen 7 8700F.

| Columns | Rows | Blowup | Queries | FRI folding | Proven bits | Prove | Verify | Proof |
|---|---|---|---|---|---|---|---|---|
| 8 | 2^16 | 8 | 161 | 2 | 256 | 0.7 s | 3.9 ms | 1.06 MB |
| 64 | 2^16 | 8 | 161 | 2 | 256 | 1.1 s | 3.6 ms | 1.17 MB |
| 256 | 2^16 | 8 | 161 | 2 | 256 | 2.9 s | 5.4 ms | 1.40 MB |
| 8 | 2^20 | 8 | 161 | 2 | 256 | 12.3 s | 5.4 ms | 1.79 MB |
| 8 | 2^16 | 8 | 161 | 8 | 256 | 0.6 s | 1.9 ms | 0.71 MB |
| 8 | 2^16 | 16 | 121 | 8 | 256 | 1.3 s | 1.6 ms | **0.60 MB** |

(8-way folding keeps the same proven bits at these query counts: checked with the calculator.)

Even a trivial 8-column circuit gives about 600 KB at 256 proven bits. The floor comes from the Merkle paths:
121 queries x tens of path levels x 64-byte digests. A real recursive verifier is far wider and longer than 8
columns and 2^16 rows, so its proof would be about 1 to 2 MB: more than a whole 800 KB block.

## 3. What verifying a proof inside a proof would cost

An estimate, not a measurement: a recursive verifier must recompute every Merkle path the inner proof opens, with
Keccak. For an inner proof of the Keccak circuit (about 2,600 columns) at 161 queries, per query: hashing an opened
row (about 2,600 x 8 bytes at 136 bytes a permutation, about 150 permutations), its path (about 20), and the FRI
layers (about 100 with 8-way folding): about 275 permutations, so about **44,000 Keccak permutations per transaction
proof verified**. Measured: proving 1,365 permutations took 13 s and 4,095 took 238 s. Verifying a single
transaction inside a proof would take a miner minutes or more, against 2-minute blocks. Not workable on CPUs.

## 4. Conjectured soundness, for comparison

Same settings but 256 **conjectured** bits (the ethSTARK conjecture, about `queries x log2(blowup) + grinding`;
60 queries at blowup 16):

| Circuit | Prove | Verify | Proof |
|---|---|---|---|
| Keccak, 1,365 permutations | 25.9 s | 32 ms | 1.96 MB |
| 8 columns, 2^16 rows | 1.3 s | 0.9 ms | 0.33 MB |

About half the size of the proven setting; still megabytes for a hash-heavy circuit.

## Conclusion

The spec's rules (256 proven bits, SHAKE256-family hashing only, 512-bit digests, 800 KB blocks every 2 minutes,
CPU miners, proving on the user's own computer) cannot all hold with today's hash-based proof systems. Recursion
does not rescue it: the tools do not support those rules, a narrow final proof alone is about 0.6 MB, and verifying
proofs inside proofs with Keccak is far too slow for miners.

## Options for the owner

1. **Try WHIR next (recommended).** Plonky3 ships WHIR, a commitment scheme designed for fewer queries and smaller
   proofs than FRI. Unmeasured at these settings; worth one more benchmark before changing any rule.
2. **Accept conjectured soundness at 256 bits.** Halves proof sizes. Gives up "proven, not conjectured"; most
   deployed STARKs rely on the same conjecture, at lower bit levels.
3. **Raise the block size,** for example to 8 MB per 2 minutes (10x Bitcoin's bandwidth): a handful of transactions
   a block with per-transaction proofs. Few transactions, heavy nodes.
4. **Relax the hash rule inside proofs only** (an algebraic hash such as Poseidon2 for Merkle trees and recursion),
   which recursion needs to be fast. Poseidon2 is not a NIST standard and is far less studied than Keccak, and the
   tooling still caps fields below what 256 proven bits needs.
5. **Wait for research.** Smaller post-quantum proofs (lattice-based SNARKs, newer hash-based schemes) are an active
   area; none is ready to build on.

## Aggregation studied again, over WHIR (2026-12-06)

The question: what is the smallest rule change that lets one proof per block replace the proof in every transaction?
A 2-in 2-out transaction is about 4.9 KB without its proof, so a 20 MB block would hold about 4,000 payments
(13 a second) instead of about 10.

Measured (`tools/bench/plonky3/coin_count.rs`, Ryzen 7 8700F, 16 threads):

| What | Result |
|---|---|
| Keccak permutations to verify one whole proof (26 variables, level 260, fold 4), rate 1 | 14,186 (proof 1.34 MB) |
| Same, rate 2 | 9,631 (proof 0.99 MB) |
| Our prime-field Keccak circuit (Plonky3 `KeccakAir`, 256 proven bits) | about 115 permutations a second |
| Plonky3's binary-field prover (`flock`, `prove_hash keccak 15`, built with `target-cpu=native`) | 16,000 to 18,000 a second, proof 388 KiB, verify 4 ms |

So checking one transaction's proof inside another proof is about 10,000 to 14,000 Keccak permutations, counting
only the hashing (the field arithmetic of the verifier is extra and unmeasured).

- **With every rule kept:** about 85 to 125 s of a 16-thread computer per transaction. A full block of 4,000 would
  need over a thousand such computers every five minutes. Not workable.
- **With a binary-field prover:** under a second per transaction, so a full block is about ten desktop computers or
  one large GPU, and anyone can do it, not only miners. That figure is at 128 bits: `flock` commits with binary
  WHIR (`binary-pcs/src/whir`), challenges in GF(2^192), Keccak-256 trees, list decoding up to the Johnson bound
  (upstream's settings then; the coin's proof has since used GF(2^320) and 512-bit Keccak trees, `docs/limits.md`).
  (An earlier version of this section said 103 bits and a 128-bit field. That is Plonky3's other binary
  commitment, `security/src/binary.rs`, which `flock` does not use.) Ethereum's leanVM, the same kind of prover,
  also targets 128 bits with a 192-bit field. For 256 bits see "A 256-bit binary prover" below.

Prices, smallest change first:

1. **Keep everything, no aggregation.** About 10 payments a block. Price: capacity.
2. **A block proof at about 100 to 128 proven bits, Keccak only, binary field.** Keys, signatures, hashes and
   encryption stay at category 5; each wallet still makes its own proof. The price is one number: forging coins
   would cost about 2^100 to 2^128 hash computations rather than 2^256. That is the level Ethereum is choosing for
   its post-quantum design, and above ANNULAR's 100 bits (ePrint 2026/2596). It breaks the spec's "256 proven bits"
   rule and review item 1. The turnstile still bounds what a forgery could take out of a pool.
3. **A 256-bit binary-field prover.** Keeps every rule. The owner chose this (2026-12-06). Its commitment now
   runs at 256 bits (below); the constraint prover and the verifier circuit are still to build.
4. **An algebraic hash (Poseidon2) inside proofs.** Rejected: its security estimates fell in 2026 (ePrint
   2026/306) and Ethereum dropped it for Keccak (PQAI #1, 2026-11-24).
5. **Hash-based accumulation (WARP, Arc).** Rejected: the aggregator needs each transaction's secret witness, so
   a third party cannot do it without seeing what is spent.
6. **Lattice folding (LatticeFold+, Neo).** Rejected for now: unreviewed preprints, a new assumption.

Review item 10 (miners must not be gated by proving) can still hold with options 2 and 3: aggregation is a separate job
anyone can run, and a block with few transactions needs little of it. That design is not written.

## A 256-bit binary prover (started 2026-12-06)

The owner rejected a block proof below 256 bits. So the binary prover has to reach 256, with Keccak only.

**The field.** GF(2^320), as the quintic extension `y^5 + y^2 + 1` of Plonky3's 64-bit binary field (the quintic is
irreducible over GF(2), and stays so over GF(2^64) because 5 does not divide 64). It mirrors the prime-field setup
(Goldilocks, degree 5). Written as `Poly320` (`tools/bench/plonky3/binary256/poly320.rs`), tested for the field laws,
inverse, square root and Frobenius. Plain code, no vector kernels yet.

**The commitment.** Plonky3's binary WHIR is generic over its challenge field, so `Poly320` drops in with three
one-line trait impls and one buffer widened from 24 to 40 bytes (`plonky3.patch`). Merkle trees use the 512-bit
Keccak sponge. Asked for 256 composed bits (Johnson bound, rate 1/2, 16 grinding bits), the library's own check
refuses the 192-bit field ("grinding required 94, ceiling 56") and accepts the 320-bit one. Measured with
`coin_binary256.rs` on 4 threads, built with `+pclmulqdq` only:

| Committed bits | Field, level | Commit | Open | Verify | Proof |
|---|---|---|---|---|---|
| 2^24 | 192 bits, 128 | 23 ms | 123 ms | 2 ms | 360 KB |
| 2^24 | 320 bits, 256 | 23 ms | 165 ms | 6 ms | 766 KB |
| 2^28 | 192 bits, 128 | 341 ms | 333 ms | 3 ms | 503 KB |
| 2^28 | 320 bits, 256 | 339 ms | 701 ms | 8 ms | 1,080 KB |
| 2^28 | 320 bits, 256, rate 1/4 | 693 ms | 809 ms | 6 ms | 710 KB |
| 2^30 | 320 bits, 256 | 1.41 s | 3.39 s | 9 ms | 1,216 KB |

So 256 bits costs about 1.5 times the proving time and 2.1 times the proof size of 128 bits, in the commitment.
Earlier guesses here (a 512-bit field, 20 to 50 times slower) were wrong.

**Not done, and not yet claimed:**

- "256 bits" is the library's composed bound for the opening. Nobody outside has checked that bound for a 320-bit
  binary field, and `Poly320`'s generator constant is a placeholder.
- Then the verifier circuit, the merging tree and the consensus rules, as planned.
- An aggregated proof would be about 1 MB, one per block, against about 4.9 KB per payment.

**The whole prover at 256 bits (same day).** `flock`'s constraint side now runs on GF(2^320) too: the field name
swapped throughout, a 320-bit unreduced-sum type, the row fold made generic, the fixed generator extended to five
limbs (the next digits of pi), and a `keccak320` preset. `flock`'s own tests pass, 83 of 84, including the tamper
tests and the check that the fixed weights are independent; the one failure is a pinned digest of the old proof
bytes. `prove_hash keccak 13`, level 256, portable build (`+pclmulqdq` only):

| | 128 bits, GF(2^192), AVX-512 kernels | 256 bits, GF(2^320), portable code |
|---|---|---|
| 8,192 Keccak permutations, prove | about 0.5 s | 4.1 s |
| Rate | 16,000 to 18,000 a second | about 2,000 a second |
| Verify | 4 ms | 20 ms |
| Proof | 346 KiB | 1,097 KiB |

The two columns are not like for like: the 192-bit prover has hand-written AVX-512 and GFNI kernels and that
320-bit run had none.

**The vector kernels at 320 bits (same day).** Ported: a packed `Poly320` (eight elements a register, five planes),
the byte-sliced GFNI kernels widened from 24 to 40 output bytes, the row fold, and `flock`'s planar multiply, quad
fold, round-one conversion and multilinear rounds. One 15-multiply Karatsuba (`quintic_mul`) now serves the scalar
and the vector code. The AVX-512 build and the portable build give the same proof bytes (same digest in the pinned
test), and the tests pass under AVX-512: 623 in `binary-field`, 254 in `binary-pcs`, 85 of 86 in `flock` (the one
failure is still the old pinned digest). `prove_hash keccak 13`:

| | Field, level | Code | Threads | Prove | Rate | Verify | Proof |
|---|---|---|---|---|---|---|---|
| Stock | 192 bits, 128 | AVX-512 | 1 | about 0.5 s | 16,000 to 18,000 a second | 4 ms | 346 KiB |
| Stock | 192 bits, 128 | portable | 1 | 1.83 s | 4,500 a second | 6 ms | 346 KiB |
| Ours | 320 bits, 256 | portable | 1 | 4.1 s | 2,000 a second | 20 ms | 1,097 KiB |
| Ours | 320 bits, 256 | AVX-512 | 1 | 1.59 s | 5,150 a second | 17 ms | 1,097 KiB |
| Ours | 320 bits, 256 | AVX-512 | 4 | 0.71 s | 11,500 a second | 17 ms | 1,097 KiB |
| Ours | 320 bits, 256 | AVX-512 | 8 | 0.47 s | 17,500 a second | 18 ms | 1,097 KiB |
| Ours | 320 bits, 256 | AVX-512 | 16 | 0.37 s | 22,000 a second | 18 ms | 1,097 KiB |

Correction: every `prove_hash` run before this table, and its first four rows, used one core whatever `RAYON_NUM_THREADS` said,
because `prove_hash` was built without `--features parallel` (that is why 4 and 16 threads gave the same time
earlier). The last three rows are built with it. The commitment table above (`coin_binary256.rs`) has not been
checked for the same mistake. At 32,768 permutations and 16 threads: 1.24 s, 26,000 a second,
verify 19 ms, proof 1,287 KiB.

So on one core 256 bits costs about 3 times the 128-bit prover (five limbs against three is 15 field multiplies
against 6, and the queries roughly double). At 22,000 to 26,000 a second on this 16-thread desktop, checking one
transaction's proof (about 10,000 to 14,000 permutations) is about half a second, and a full block of 4,000 is
about 48 million permutations: half an hour on one such machine, so about 6 of them inside a 300-second block, on
a Keccak-only stand-in and before the merging tree's own overhead. Nothing here is tuned for the wider field yet.
(Corrected below: the verifier's field multiplications cost more than its hashing, so these figures are about
seven times too low.)

**The transcript at 512 bits (same day).** The Fiat-Shamir sponge is now SHAKE256 with 64-byte outputs
(`p3_keccak::Shake256Hash`, checked against Python's `hashlib`), and the two digests that bind the statement into
it (the circuit's and the public values') are 64 bytes too. With the 512-bit Merkle trees, nothing hashed on the
256-bit path has fewer than 256 collision bits. All of `flock`'s tests pass again, the pinned proof digest
included (re-pinned; the AVX-512 and portable builds agree on it), with 623, 254 and 16 passing in `binary-field`,
`binary-pcs` and `keccak`. Speed and size did not move: 8,192 permutations in 0.36 s (22,000 a second), 32,768 in
1.21 s (27,000 a second), verify 18 to 19 ms, proofs 1,095 and 1,287 KiB, 16 threads. The coin's own rule is
TupleHash256 with a tag per use; this is plain SHAKE256, to be swapped when the prover moves into `crates/`.

**Bigger batches (same day, 16 threads, 32 GB of memory).**

| Permutations | Prove | Rate | Verify | Proof |
|---|---|---|---|---|
| 16,384 | 0.69 s | 23,000 a second | 19 ms | 1,164 KiB |
| 65,536 | 2.4 s | 27,000 a second | 19 ms | 1,354 KiB |
| 131,072 | 4.9 s | 26,000 a second | 20 ms | 1,423 KiB |
| 262,144 | 10.1 s | 26,000 a second | 20 ms | 1,494 KiB |
| 524,288 | 29.7 s | 17,000 a second | 30 ms | 1,613 KiB |
| 1,048,576 | stopped after 9 minutes | | | |

The rate is flat to 262,144 permutations, the proof grows by about 70 KiB per doubling and verification stays near
20 ms. Past that the machine runs out of memory: the million-permutation run peaked at 24 GB and was paging. So
on 32 GB the unit of work is a batch of up to about 260,000 permutations (roughly 20 transaction proofs' worth),
10 s each, and the merging tree joins batches. One proof of a whole block's 48 million permutations does not fit in
memory at this design; that is what the tree is for.

**What the verifier does, counted (same day).** A circuit that checks a proof has to redo the verifier's work, so
the work was counted (`prove_hash` built with `--features parallel,count`, level 256):

| Proof checked | Keccak permutations | Multiplications in GF(2^320) | By a 64-bit element |
|---|---|---|---|
| 1,024 Keccak permutations | 9,237 | 264,280 | 33,197 |
| 8,192 | 12,443 | 270,232 | 32,622 |
| 65,536 | 15,782 | 275,992 | 34,527 |
| 262,144 | 17,664 | 279,098 | 38,243 |
| 8,192 BLAKE3 compressions (10,298 products each) | 10,653 | 107,629 | 29,668 |
| 8,192 SHA-256 compressions (22,271 products each) | 11,580 | 165,558 | 30,925 |
| 8,192 field multiplications (12,393 products each) | 10,691 | 110,911 | 29,668 |

The hashing was known. The multiplications were not, and they are the larger part. They fit one formula across
all four circuits to within 1%: about 52,000 for the opening, plus 2.14 for every committed bit of one instance,
plus 2 for every product of one instance (the verifier walks the circuit's gate list once, in
`lincheck/verifier.rs`). For Keccak that is 52,000 + 140,000 + 77,000. It does not depend on the number of
instances or, much, on the security level (250,621 at level 128).

**A field multiplication as a circuit.** `flock/src/gadgets/mul320.rs` (`tools/bench/plonky3/binary256/mul320.rs`):
Karatsuba down to single bits, 17 coordinate products of 729 bit products, 12,393 products in all, every
reduction free. Tested against `Poly320` and against tampering. Proved at 256 bits, 16 threads: 59,000 a second
at 8,192, 87,000 at 65,536, 102,000 at 262,144. So one multiplication costs about a quarter of a Keccak
permutation to prove. (Montgomery's five-term formula needs 13 coordinate products instead of 17; not done.)
A Merkle node is one permutation (`hash::pair`), so it is the Keccak circuit already measured, plus 1,024
products to choose left or right.

**So checking one binary proof inside another** is about 15,000 permutations of hashing plus 275,000
multiplications worth about 70,000 more: 85,000 to 90,000 permutation-equivalents, about 3.4 s on this desktop.
The half second estimated above counted the hashing only and was wrong by about seven times.

**Checking the wallet's proof instead** (Goldilocks, degree 5, `coin_count.rs` with the same counters): 8,093 to
11,557 permutations and about 470,000 extension multiplications. Each of those is 15 to 25 multiplications of
64-bit integers modulo a prime, which a binary circuit pays for bit by bit: an estimated 60,000 to 200,000
products each, so 0.7 to 2.4 million permutation-equivalents and 30 to 90 s per transaction. Not measured as a
circuit. The conclusion does not need the exact figure: if blocks are aggregated by this prover, the wallet's
proof has to come from this prover too, not from the prime-field one. That is a change to item 1 of the build
list and it moves the zero-knowledge work to the binary prover.

**Two things `flock` does not have, both needed before a verifier circuit can exist:**

1. *Wires between instances.* A batch is one small circuit repeated on independent instances (`flock/src/lib.rs`).
   A verifier is one long computation: the output of one hash feeds the next. Written as a single instance it
   would be about 3.4 billion products, and whoever checks that proof walks all of them (about 7 billion
   multiplications), so it cannot be checked inside the next proof or by a node. It has to be written as many
   small instances (a Keccak round, a 64-bit product) joined by a wiring argument whose table is committed once
   and opened with the witness, as Plonk does. That argument is not in the library; it is new protocol code and
   needs its own soundness bound at 256 bits.
2. *Small instances.* The same wiring makes the gate-list walk cheap: with instances of about 4,096 bits the
   circuit part falls from 217,000 multiplications to about 12,000 per kind of instance, so a verifier is about
   52,000 + 30,000 multiplications and 15,000 permutations: about 36,000 permutation-equivalents, 1.4 s. Estimated
   from the formula above, not measured.

**What that means for a full block,** at today's figures and before the wiring's own cost. A batch holds about
260,000 permutation-equivalents in 32 GB, so one job checks two proofs (two wallet proofs, or two batch proofs
when merging). 4,000 payments is about 2,000 leaf jobs and 2,000 merges.

| Verifier | One job | Desktops like this one for 4,000 payments every 300 s | Wait through 12 levels |
|---|---|---|---|
| As it is today (90,000 each) | about 7 s | about 95 | about 85 s |
| With wiring and small instances (36,000 each, estimated) | about 2.8 s | about 37 | about 35 s |

That is 13 payments a second. The cost scales with use: one payment a second is 3 to 7 desktops. The earlier
"about 6 machines" came from the hashing-only figure and is withdrawn. A GPU port is the usual next factor and
is not estimated here. None of this touches how fast a payment is seen: a wallet's own proof is what the network
relays, and aggregation only decides how many fit in a block.

## Wires between instances (built 2026-12-06)

The first of the two missing pieces is built and measured: `flock/src/wiring/` and `flock/src/wired.rs` in the
Plonky3 checkout, copied to `tools/bench/plonky3/binary256/`.

**What it proves.** A batch is cut into blocks of 2^k consecutive instances. A wiring is a list of links, each
saying one 64-bit word of one instance of a block equals a word of another (or the same) instance of that block.
The same links hold in every block. A word may be read by many links, and a constant can be wired in from a port
the circuit pins.

**Why not a permutation argument.** The usual way (Plonk's grand product, or a product tree checked by GKR, which
`p3-gkr` offers and which does run over this field) costs the prover about 8 multiplications in GF(2^320) for every
wired word. For instances the size of a Keccak round that is many times the cost of proving the round itself.
Equality of words is linear over GF(2), and this prover already has a cheap argument for linear relations, so the
wires are a second one of those.

**The argument.** After the commitment the verifier draws a point over the blocks, a point over the links and one
coordinate `s` over the 64 bits of a word. The claim is that the sum over every block, link and bit of
`eq(block) eq(link) L_bit(s) (z[to] + z[from])` is zero. The prover folds the witness over the blocks with the
block weights (one pass over the witness), then runs a product sumcheck over one block's bits against the links'
weights, sends the 64 slices left at the end, and both sides reduce them to one claim on the committed witness
at a fresh skip coordinate. That claim is opened together with the circuit's own claim in the same WHIR opening.
The verifier's last check evaluates the links' weights at the sumcheck point directly from the list of links.

**Soundness.** If any link fails in any block, the sum is a nonzero polynomial in the drawn weights, of degree 1 in
each block and link coordinate and 63 in `s`. With the sumcheck (degree 2 per round) and the slices' draw (degree
63), the error is at most `L (log blocks + log links + 126 + 2 (k + k_log - 6)) / 2^320`, where `L` is the opening's
list size and `k_log` the instance's size in bits as a power of two. That is the same form and the same order as
the existing lincheck's bound, so it does not lower the 256 bits. It is my derivation, tested but not reviewed;
it joins the list for the outside cryptographers.

**Tests** (4 new, 91 in all passed then): a chain of 320-bit multipliers, each product wired to the next one's factor,
proves and verifies; the claim it leaves is true of the committed words; a witness with one flipped bit is refused
by the prover, and a prover that carries on regardless is caught by the verifier's last check; a changed message or
another list of links is rejected.

**Measured at 256 bits** (`prove_hash chainkeccak 16` and `chain320 14`, env `BLOCK` = k):

| Batch | Blocks | Links | Prove, plain | Prove, wired | Verifier multiplications, plain | wired | Permutations, plain | wired |
|---|---|---|---|---|---|---|---|---|
| 2^14 multipliers | 4 | 15 | 0.20 s | 0.23 s | 112,403 | 127,937 | 11,580 | 11,681 |
| 2^14 multipliers | 32 | 155 | 0.22 s | 0.29 s | 112,403 | 128,614 | 11,580 | 11,713 |
| 2^16 Keccak | 8 | 175 | 2.34 s | 2.61 s | 276,005 | 295,576 | 15,766 | 15,923 |
| 2^16 Keccak | 32 | 775 | 2.44 s | 2.81 s | 276,005 | 298,177 | 15,766 | 16,128 |

The proof grows by 7 to 10 KiB. The prover pays 5% with no links (the second claim alone) and 12 to 30% with
blocks of 32. The verifier pays 16,000 to 22,000 multiplications and 100 to 360 permutations, nearly all of it for
opening a second claim; the links themselves cost about 4 multiplications each. So the earlier estimate for a
verifier of small instances moves from about 36,000 permutation-equivalents to about 42,000 (still an estimate
until the verifier circuit exists).

**Limits of this version.** One kind of instance, and the same links in every block. A verifier circuit needs
several kinds of instance in one commitment with wires across them (the library's regions allow the placement; the
link check across regions is not written), and its top level is not perfectly periodic. Two ways to cover that:
nested blocks (several link checks with different block sizes, each one more claim to open at the 16,000 to 22,000
measured above), or a committed table of links opened beside the witness. To be chosen when the verifier's layout
is known.

## Small instances for the verifier (built 2026-12-06)

A verifier of this prover's proofs walks the instance's gate list once, so a small instance is a cheap one to
check. The two operations a proof-checking circuit is made of are now small instances, joined by wires.

**Links, generalised.** A link is now a list of words of a block whose XOR must equal a constant
(`Link { words, constant }`). Two words and zero is the old equality; one word pins a constant; several words make
one the XOR of the others. The argument and its bound are unchanged (a constant only moves the sum's target, which
the verifier computes itself).

**Keccak: three rounds an instance** (`gadgets/keccak_rounds.rs`). 8,192 committed bits and 4,800 ANDs in place of
65,536 and 38,400. Eight instances in a block, each state wired to the next and each one's round constants pinned by
a link, are one permutation: the same committed bits per permutation as before. Three rounds because that fills
8,192 bits; one round an instance would commit the state twice as often.

**Field multiplication: thirteen 64-bit products** (`gadgets/mul64.rs`). One instance is a multiplication in
GF(2^64): 1,024 bits, 729 ANDs. A GF(2^320) multiplication is 13 of them, by a formula found by exhaustive search
over sums of coordinates (21 such formulas exist; Karatsuba needs 17), so one multiplication fills a block of 16
with 3 idle and commits the same 16,384 bits as the single big instance did. The sums before and after the
products are links: 16 inside a multiplication, 5 to hand its product to the next one. No word holds the 320-bit
result; whoever reads it links to the products.

**Tests** (95 in all pass; 6 for the wires): eight three-round instances equal Keccak-f[1600] (against
`tiny-keccak`); the thirteen products equal the field's own multiplication, edge cases included; two wired
multiplications prove and verify, and a second one fed another factor is refused at the first chain link.

**Measured at 256 bits**, the same work both ways, wired in both columns:

| Work | Instance | Prove | Verifier multiplications | Permutations | Proof |
|---|---|---|---|---|---|
| 65,536 permutations | whole Keccak, blocks of 8 | 2.58 s | 295,576 | 15,923 | 1,362 KiB |
| 65,536 permutations | 3 rounds, blocks of 8, 183 links | 2.59 s | 111,443 | 15,940 | 1,395 KiB |
| 16,384 multiplications | 320-bit, blocks of 4 | 0.23 s | 128,146 | 11,651 | 1,071 KiB |
| 16,384 multiplications | 13 x 64-bit, blocks of 64, 79 links | 0.26 s | 72,456 | 11,705 | 1,053 KiB |

(`prove_hash chainrounds 19` with `BLOCK=3`, `chainkeccak 16`, `chain64 18` with `BLOCK=6`, `chain320 14`.)
The prover pays nothing for Keccak and 15% for the multiplier. The verifier's multiplications fall by 62% and 43%.
What is left is mostly the opening itself: without any wires the small-instance proofs still cost 92,305 and 56,310
multiplications, and 11,500 to 15,800 permutations, which the size of the instance does not change. That floor, not
the gate list, is now what a verifier circuit has to carry.

## Two kinds of instance in one proof (built 2026-12-06)

**Where the verifier's work is.** Counted by phase at 256 bits (`--features count` prints it), wired proofs of
2^32 and 2^28 committed bits:

| Proof | Circuit check | Wires | Opening |
|---|---|---|---|
| Keccak, 3 rounds (`chainrounds 19`) | 34,168 multiplications, 135 permutations | 2,126 and 121 | 75,149 and 15,684 |
| 64-bit products (`chain64 18`) | 5,378 and 118 | 1,697 and 105 | 65,381 and 11,482 |

The opening is nearly all of it, and almost none of that depends on the circuit. Each claim opened costs about
14,400 multiplications (the weights of a claim at the opening's point), so a second claim is not free. Besides
these, about 30,000 multiplications of a 320-bit element by a 64-bit one, which the counts above leave out.

**So not regions.** Giving each kind its own region of the commitment would add a circuit claim per kind, about
14,400 multiplications each. Built instead: a **composite circuit** (`circuit/composite.rs`). One instance holds
2^c copies of each kind of small circuit, each kind at its own aligned offset, and the batch repeats that instance.
Nothing changes for the prover's arguments: it is one circuit, one zerocheck, one lincheck, one claim.

- The copies share one constant (the first copy's). A copy's own constant slot has no row, so it is forced to zero
  like padding; a test sets one and the proof is refused.
- The verifier does not walk the composite's gates. Its two weight vectors are products over the bits of a slot, so
  the copies of a kind collapse: one walk of the kind's gate list, times `eq` of the two points' copy coordinates,
  plus the rows that read the shared constant, summed with additions only. Cost: each kind's gates once, whatever
  the number of copies. The same walk now serves plain circuits and is cheaper there too (31,142 multiplications
  for the three-round Keccak, from 34,168): rows that read only the constant no longer cost a multiplication.
- Wires across kinds are the wires already built, over the composite's words (`Part::word(copy, word)`).
- The witness is put together from each kind's own generator (`Witness::composite`).

**Tests** (97 in all pass): the per-kind walk equals the flat walk of every copy, on a composite of two kinds and on
a plain circuit; blocks of one permutation (eight pieces) and one multiplication whose first factor is the
permutation's first five lanes prove and verify; a multiplication on other lanes is refused at the first wire
across the kinds; a one in a copy's own constant slot is refused.

**Measured at 256 bits** (`prove_hash mixed 11`: 2,048 blocks of one permutation and four chained multiplications,
267 links, 2^28 committed bits), against the same work as two proofs (`chainrounds 14` with `BLOCK=3`, and
`chain64 17`):

| | Prove | Verifier multiplications | Permutations | Proof |
|---|---|---|---|---|
| Two proofs, one per kind | | 166,933 | 21,663 | |
| One composite proof | 0.29 s | 106,544 | 11,782 | 1,073 KiB |

Of the 106,544: circuit check 35,117, wires 6,027, opening 65,400. The wires cost more than before (a table over
the 2,048 words of an instance) and could be cut by evaluating only the words the links name.

**What this means for merging.** Verifying one such proof takes about 11,800 permutations and 106,500
multiplications, plus the 64-bit ones. As instances that is about 11,800 x 65,536 + 106,500 x 16,384 committed
bits, roughly 2.5 x 10^9 (2^31), before the 64-bit multiplications and the glue. A node that merges two proofs
would prove about 2^32 to 2^33 bits: a few seconds on this machine at the measured rate (2^32 bits of Keccak
rounds in 2.6 s). This is an estimate from counts, not a built verifier.

**Limits.** The same links in every instance of the composite, so a top level that is not periodic is still
missing. Not zero-knowledge. The bounds of the wiring and of the composite's walk are this project's own and need
the outside review. (The second claim the wires left is gone: next section.)

## Wires inside the lincheck: one claim (built 2026-12-06)

The wires had their own sumcheck and left a second claim on the witness, about 14,400 verifier multiplications to
open. They are linear relations on the witness, like everything the lincheck already checks, so they now ride in
its sumcheck as one more term, and a wired proof is the plain proof: one commitment, one zerocheck, one lincheck,
one claim, one opening. `wired.rs` and the wiring's own proof, transcript and verifier are deleted;
`prove` is `prove_wired` with no links.

How: the lincheck's sumcheck runs over the bits of one block instead of one instance, with the witness folded over
the blocks at the zerocheck point's block coordinates. The circuit's weights are the same in every instance of the
block, times `eq` of the point's remaining instance coordinates; each link's weight is added at its words under
`alpha^5`, at a skip coordinate and link coordinates drawn after the zerocheck. The verifier's last check is the
old one times that `eq`, plus the links' weights at the sumcheck point. With blocks of one instance and no links
it is the lincheck as it was.

Soundness: the block coordinates come from the zerocheck, drawn after the commitment, so a broken link in any block
survives the fold except with probability `log_blocks / |E|` per candidate witness; the wires add
`L (63 + log_blocks + log_links) / |E|` to the lincheck's error (`L` the opening's list size), less than the
separate check did. This bound is this project's own and goes to the outside review with the rest.

Tests (97 pass): the wiring tests now run through the lincheck. A broken link is refused by the prover; a prover
that carries on fails the lincheck's final check; another constant or a dropped link fails; blocks of 4 and 32
instances and the two-kind composite prove and verify; the claim left is true of the committed words.

Measured at 256 bits, verifier counts for the wired proof, before and after:

| Proof | Multiplications | Permutations | Prove | Proof |
|---|---|---|---|---|
| Composite (`mixed 11`) | 106,544 to 91,601 | 11,782 to 11,713 | 0.29 to 0.25 s | 1,073 to 1,067 KiB |
| Keccak rounds (`BLOCK=3 chainrounds 14`) | 96,556 to 82,268 | 10,844 to 10,786 | 0.13 s | 1,002 KiB |
| 64-bit products (`chain64 17`) | 70,377 to 56,122 | 10,819 to 10,723 | 0.14 s | 980 KiB |

Verification of the composite takes 10 ms. Its 91,601: circuit and wires 40,658, opening 50,943; the wires cost
5,538 multiplications and 169 permutations over the unwired proof. Most of those permutations bind the 267 links
into the transcript, which a digest of the wiring computed once would replace. The merge estimate above drops with
it: about 11,700 x 65,536 + 91,600 x 16,384 committed bits, roughly 2.3 x 10^9.

Next: the verifier written as a composite circuit (its Keccak, its field multiplications, and the glue as links),
then the top level that is not periodic.

## Can one desktop merge? (measured 2026-12-07)

The merge estimate is about 2.3 x 10^9 committed bits per verified proof. A batch of that size and of the same two
kinds of work (Keccak rounds and 64-bit multiplications, wired) was proved on the development machine, a Ryzen 7
8700F (8 cores, 32 GB), at 256 bits:

| Batch | Committed bits | Prove (wired) | Verify | Proof |
|---|---|---|---|---|
| `mixed 11` | 2^28 | 0.26 s | 10 ms | 1,067 KiB |
| `mixed 13` | 2^30 | 0.70 s | 10 ms | 1,198 KiB |
| `mixed 14` | 2^31 (2.1 x 10^9) | 1.35 s | 11 ms | 1,322 KiB |

So one merge is about 1.5 s on one desktop if the estimate holds: about 200 merges in a 300-second block from one
machine, and merges of different transactions run on different machines at once. Not in this number: the
verifier circuit is not written (the estimate comes from counting its multiplications and permutations), the top
level that is not periodic, zero knowledge, and witness generation for the verifier's own run.

Merkle paths inside a proof (`gadgets/merkle.rs`, built the same day): a level is one node-order step (512 ANDs)
and one permutation in eight pieces; a path of `2^k` levels is one composite instance, 216 links a level. Tested
against the `keccak320` commitment's own tree: four real paths prove and end at the committed root; a turned
index bit is refused; another sibling ends at another root. `merkle 6` with 16 levels (64 paths, 1,024 nodes,
2^27 bits): 0.67 s to prove, 10 ms to verify, 1,001 KiB. Open: paths of unequal depth, and binding leaf, index
and root to the rest of the verifier.

## Lattice proofs and a proof-friendly hash, looked at again (2026-12-08)

The owner asked whether either would raise capacity. Nothing was built or run; the figures are the authors'.

- **A proof-friendly hash inside the circuit** would not shrink a payment's proof much: `benchmarks.md` ("Small
  circuits") measured a circuit 16 times smaller as 13 times faster to prove and 24% smaller. The size is the
  commitment's queries, not the circuit. Poseidon2 stays rejected (option 4 above).
- **LaBinius** (ePrint 2026/2103, code at github.com/osdnk/labinius, no licence file seen) is a lattice commitment
  under Flock, the binary prover this study builds on. Authors' figures for 131,072 BLAKE3 compressions on one
  AVX-512 core: Flock 490 KiB and 27 ms to verify; LaBinius with LaBRADOR 96 KiB and 729 ms. They are at 100 bits,
  and the authors say zero knowledge is not done. So it cannot carry a payment's proof (which must hide), and at
  192 bits its size is unmeasured. It could carry a block's merged proof, which hides nothing.
- **Akita** (ePrint 2026/1983, github.com/LayerZero-Labs/akita): 58 to 68 KB, a commitment over large prime fields
  inside the Jolt virtual machine; its level and zero knowledge are not stated in the abstract.
- **LEASH** (ePrint 2026/2898) reports that LaBRADOR's published parameter choice can fail for honest proofs and
  that the bounds in its extraction analysis are inaccurate, and proposes repairs. LaBRADOR is what makes the
  proofs above small.

Standing: a forged proof here needs a break of SHAKE256. A lattice proof would add Module-SIS and a young
construction to what counterfeiting rests on. Worth measuring at 192 bits (it means fetching and building the
code above, which needs the owner's word), and worth using only beside the hash proof, not in place of it,
until it has zero knowledge and review.

## A payment-sized proof in the binary prover (measured 2026-12-08)

A payment is 117 Keccak permutations, 80 of them two tree paths (`benchmarks.md`). The same amount of hashing in
the binary prover (`prove_hash`, AVX-512, 16 threads, the 320-bit field, median of 3), without zero knowledge and
without the payment's arithmetic (values, the balance, the signature):

| Work | Level | Prove | Verify | Proof |
|---|---|---|---|---|
| 128 permutations (`keccak 7`) | 192 | 52 ms | 15 ms | 498 KiB |
| 256 permutations (`keccak 8`) | 192 | 86 ms | 16 ms | 538 KiB |
| 2 tree paths of 64 levels, wired (`LEVELS=6 merkle 1`) | 192 | 2.4 s | 12 ms | 567 KiB |
| 128 permutations | 256 | 56 ms | 16 ms | 661 KiB |
| 256 permutations | 256 | 70 ms | 16 ms | 723 KiB |
| 2 tree paths of 64 levels, wired | 256 | 2.3 s | 13 ms | 757 KiB |

Against the payment proof in use (prime field, with zero knowledge, level 192): about 5 s and 1.87 MB. So before
zero knowledge the binary prover gives a proof about a quarter of the size at the same level, or under half the
size at 256 bits. The wired tree paths are slow for their size (one instance of 2^23 bits); plain permutations
of the same count take a twentieth of a second.

Zero knowledge is not in these figures and not in the library: `p3_binary_pcs::zk` is a reference protocol for
tables of at most 256 rows and 16 columns at up to 120 bits, by its own README not for production. Hiding this
prover means designing it here, as `zero-knowledge.md` did for the prime field (where hiding took the proof
from 1.34 to 2.3 MB at the settings then measured): random padding of the committed bits, masked sumchecks, a
hiding commitment at 192 or 256 bits. Unbuilt, and it would be unreviewed.

## What the merge must verify, counted on the finished payment (2026-12-09)

The payment circuit is whole in the binary prover, signature and all (`zero-knowledge-binary.md`): one hidden
instance of 2^28 bits, 4.5 s to prove, 560 KiB. A merge verifies that proof inside a circuit, so what counts
for it is the verifier's work, and that was sized here before the signature existed. Measured on the proof's
verifier, the payment with and without the signature's check:

| One payment's proof | Without the signature | With it |
|---|---|---|
| Verify, one thread | 50 to 70 ms | 0.64 to 0.82 s |
| Of that, the walk of each kind's gates (`lincheck::verifier::form`) | | 0.58 s |
| Of that, the links (`Wiring::evaluate`) | | 0.03 s |
| Gates the walk multiplies at (AND, copy and free rows of each kind, once) | 95 thousand | 1.97 million |
| Links, and the words in them | 31,715 and 60,922 | 144,468 and 283,028 |

The verifier's work does not grow with a kind's copies, only with its gates: that is why a payment of 140
permutations verifies as fast as one. The signature's kinds are few copies of large circuits (a transform is
580 thousand rows, its inverse 658 thousand, the hints' unpacking 185 thousand, the challenge's sampling 241
thousand), so the walk is 20 times longer with them. Inside a merge each of those rows is a multiplication or
two in GF(2^320), which as a circuit is tens of thousands of gates (`gadgets/mul320.rs`: 13 products of 64 bits).
The estimate above, 2.3 x 10^9 bits a verified proof and 1.5 s a merge, was made for some 50 thousand such
multiplications. The payment without its signature is already near 250 thousand (two a row and one a linked
word); with the signature about 4.2 million: 80 times the estimate, two minutes a merge on this machine where
the plan needs seconds. So the merge as planned does not hold the signed payment as it is built. Nothing
built is lost by this, and a wallet's proof is unchanged: it is the merge's cost that is wrong.

What brings it back, in the order it would be done, none of it built:

1. **Small kinds.** A transform as copies of one butterfly (a product modulo q and a sum, some 700 rows) or of
   a slice of sixteen, the same for its inverse; the sampling, the hints and the challenge as copies of a step.
   The walk then reads thousands of rows where it reads 1.9 million. The prover's work stays about the same
   (the rows are the same rows), though a butterfly whose root is an input costs more than one whose root is
   built in, and the proof needs more links.
2. **Links by rule.** Nearly every link is one of a family: word `j` of copy `c` of one kind to word `j'` of copy
   `c'` of another, for all of a power of two of copies. The sum the verifier takes over such a family is a
   product over the bits of the copy's number, so a family costs tens of multiplications where it has
   thousands of links. This needs the wiring to name families, and the transcript to bind them as it binds
   links now.
3. **Packings.** A hash's packing is a row for every bit it moves (41 thousand rows for the key's 2,592 bytes,
   twice). Where a part is whole words at a word's place the links can carry it with no rows; the coin's
   `hash` puts each part behind its length, which is why its parts are not. That is a change to the hash's
   format, a consensus matter, or a packing shared by rule.
4. **The product itself.** Thirteen 64-bit products by schoolbook is some 50 thousand gates; Karatsuba inside
   the 64 bits would be a third of that.
5. One walk for the pieces' kind where it stands in several bins: the same circuit is walked once for each.

Of 1, the transforms are done (`zero-knowledge-binary.md`, "The transforms as butterflies"): 1.24 million of
the 1.97 million rows are now some 30 thousand, and the signed payment verifies in 0.31 s where it took 0.82.
The hints and the challenge followed as chains of steps, and the hints' use by sixteens: 376 thousand rows
now, 0.21 s. The links are 200 thousand, 383 thousand words. So the count stands at some 750 thousand
multiplications for the rows and 380 thousand for the links, 1.1 million where it was 4.2 million: still 20
times the estimate. An entry's sampling followed (sixteen numbers a copy): 311 thousand rows, 204 thousand
links of 390 thousand words, so about 1.0 million multiplications. The hashes' packings (over 100 thousand
rows, a row or two for every bit moved) are the largest kinds left; then the links.

Where the verifier's time is after these, one thread, the signed spend: 189 ms in all; the walk of the kinds'
gates 101 ms, the links 41 ms, the rest of the sum's check 38 ms, the opening of the commitment 7 ms. So the
order of what is left: the packings (the key's hash and the hash of `w1` take whole words at a word's place,
and can go by links with no rows: 59 thousand; the payment's own, 44 thousand, is the hash format's matter),
the links by rule, and the pieces' kind walked once where it stands in several bins.

With 1 and 2 the signed payment's verifier would be near the unsigned one's; with 3 to 5 that one comes down
toward the estimate. Until then the capacity figures in `spec.md` (4.9 KB a payment, 3,800 a block) rest on a
merge that has not been shown to fit.

### Measured, where the counts above were reckoned (2026-12-09)

The counts above reckon a multiplication or two a row and one a linked word. The prover's own counter
(`--features count`) says what the verifier of the signed spend really did, and it was far more: the tables
it built, not the rows it walked.

| The signed spend's verifier, hidden proof | Multiplications | Permutations | Time, one thread |
|---|---|---|---|
| As it stood after the small kinds | 8,576,714 | 76,518 | 189 ms |
| The links bound by a digest taken once, not hashed for each proof | 8.58 million | 6,600 | |
| A linked word's weight from two short tables, not one over every word | 4.38 million | 6,600 | |
| A kind's walk with a weight a word and a bit, not a table a slot | 3.11 million | 6,600 | |
| Free rows summed with no product, a column worked out when read | 1.76 million | 6,600 | |
| The links' weights built once for constants and words | 1,501,496 | 6,600 | 64 ms |

What each was: 70 thousand permutations bound the 204 thousand links into every proof's transcript (a
`Wiring` now keeps its digest); the links' sum built a table of four million word weights to read 390
thousand of them; a kind's walk built two tables of its `2^k` slots, and a hidden kind is padded with free
rows to twice its size, each of which was walked. None of this changed a proof's bytes except the transcript's
binding of the wiring, and the prover's work is as it was. A distinct kind is also walked once now wherever
it stands (the pieces' kind stood in four bins), and a hash's part of whole lanes at a lane's place is read
where it is with no rows (`sponge::whole`): 256 thousand distinct rows.

Of the 1.5 million left, about 55 thousand are the sumchecks, the mask and the opening, which the circuit's
shape does not move; some 650 thousand are the links (their 2^18 weights, and a product a linked word); the
rest is the walk. At the estimate's rates (16,384 bits a multiplication, 65,536 a permutation, 2.3 x 10^9 bits
in 1.5 s) this verifier is 2.5 x 10^10 bits: 11 times the estimate, some 16 s a merge, 18 merges a block from
one desktop where the plan wants hundreds. Before these changes it was 1.5 x 10^11 bits.

What is left to take, in the order of its size:

1. **Links by rule.** Looked at and set down: a family's sum is a product over the bits of the copy's
   number, but the transforms' links follow the butterflies' order and are families only across the sixteen
   polynomials, where a rule costs about what the sixteen links do. It would not take the 650 thousand away.
2. **The walk.** 256 thousand rows of which the largest kinds are the payment's own packing (44 thousand, the
   hash format's matter), the rooted butterflies (41 thousand), the hints' places (24 thousand) and the
   butterflies with a root given (25 thousand).
3. **Not walking it in the merge at all.** The walk and the links' sum are the only parts of the verifier that
   read the circuit, and they are functions of the public circuit at the proof's points. A merge can leave
   both out: it checks the sumchecks and the opening (55 thousand multiplications, 6,600 permutations, under
   the estimate) and gives out, as public values, the points and what it took the two sums to be. A node then
   works the two sums out itself for each payment in a block, which is what its 64 ms mostly is. That costs a
   block the points (some 150 field elements a payment, 6 KB) and a node tens of milliseconds a payment on
   one thread, and it needs no new proof system. With 1 and 2 done the node's part is smaller still.

Provisional choice: 3, with 2 to make the node's part cheap. It keeps the merge near the estimate whatever
the signature's circuit costs, at the price of a larger block and a node that does more than check one proof.

### The check in two, built and measured (2026-12-09)

`lincheck::reduce` and `hidden::reduce` are the verifier with the circuit's gates and links unread: the
transcript, the sumchecks, the mask and the opening. They take the one value the circuit gives the sumcheck's
target (the public words' sum and the links' constants) as told, and give back a `Settling`: the points, the
slices, that value, and what the sumcheck ended at. `Settling::holds` is the rest, for who has the circuit:
it works the told value out again, walks the kinds and sums the links. `verify` is the two together, as before.

On the signed spend's hidden proof (`a_payment_has_the_coins_root_nullifiers_and_commitments`): told nothing,
the first part runs and what it leaves does not hold; told the value, it holds; with a slice changed it does
not.

| The signed spend's check, one thread | Multiplications | Permutations | Time |
|---|---|---|---|
| The proof's own part (`reduce`), a merge's | 55,203 | 6,600 | 7.6 ms |
| The circuit's part (`Settling::holds`), a node's | 1,446,295 | 0 | 59 ms |

The settling is 131 field elements, 5.2 KB. At the estimate's rates the first part is 1.34 x 10^9 bits, under
the 2.3 x 10^9 the merge was sized for: about 0.9 s a merge, and it no longer depends on what the payment's
circuit is. A block of 300 payments would carry 1.6 MB of settlings and cost a node 18 s on one thread to
settle (a second or two on sixteen), before the walk is made smaller.

### The first part as a circuit: the rounds (2026-12-09)

A start on it: `gadgets/rounds.rs`, the rounds of a product sumcheck as `reduce` runs them. A round takes
the polynomial at 0 and at infinity and a challenge `r`, and the claim after is
`q0 + r (running + q_inf + r q_inf)`: two products in GF(2^320), the sums by links. The first claim, the
messages, the challenges and the last claim are held free for the transcript's part and the rest to link to.
Tested at 27 rounds against the verifier's own arithmetic (`extrapolate_01inf`), proved and verified; any
changed word of the free values breaks a link.

Each product is the thirteen 64-bit ones (`Mul64`), their factors and sums made by links: 26 links a product,
1,409 for 27 rounds. It commits what the whole 320-bit product would, 16,384 bits (measured: both forms of
the 27 rounds are 2^20 bits of products), so the 1.34 x 10^9 bits and 0.9 s above stand. What the 64-bit
form buys is the walk: who checks this circuit walks one kind of 1,024 bits and 729 gates, not one of 16,384
and 12,393.

**With the transcript** (2026-12-09, same file). The circuit now draws each round's challenge itself, as the
verifier's sponge does: `state' = SHAKE256(state, q0, q_inf)` at 512 bits, two permutations, and `r` is the
last 40 bytes of `state'` read backwards (lanes 7 down to 3, each with its bytes turned: a kind of no gates).
The state and the claim before the rounds, the messages, and the state and the claim after are free; the
challenges are not the prover's to give. Tested against the real sponge (`FlockChallenger` from the same
state): the same 27 challenges and the same last claim; a challenge fixed to another value breaks a link.

| 27 rounds with their transcript, one instance | |
|---|---|
| Gates | 3.2 million |
| Bits | 2^22 of permutations, 2^20 of products |
| Links | 12,984 |
| Prove, not hidden, 16 threads | 0.70 s |

**On a real proof** (`wiring/tests.rs`, `the_rounds_circuit_runs_a_proofs_own_rounds`). A proof of 128 chained
multiplications is made and its lincheck reduced; the circuit is given the sponge's state and the claim as
the rounds start, and the proof's messages. It draws the verifier's own challenges (`Settling::point`) and
ends at the verifier's claim (`Settling::expected`), and its links hold. To have the sponge's state the test
has both sides bind a word and draw 64 bytes before the lincheck, and follows the sponge from there with a
model of it that `reduce` runs on; the settling it gives holds against the circuit, so the model is the
proof's sponge.

**Where the first part's work is** (counted by phase on the signed spend's `reduce`, one thread):

| Phase | Multiplications | Permutations |
|---|---|---|
| Public words, commitment, zerocheck | 917 | 78 |
| Lincheck rounds | 346 | 88 |
| Mask sumcheck | 7,102 | 31 |
| Opening of the commitment | 46,838 | 6,403 |
| All | 55,203 | 6,600 |

The sumchecks, which the rounds' circuit is the pattern for, are a seventh of the multiplications and 3% of
the permutations. The opening is the rest: its Merkle paths are nearly all the permutations and its folds
most of the multiplications. It is the next piece and the large one.

### The opening: a row under the root (2026-12-09)

`gadgets/opened.rs`: one row the opening shows, hashed as the commitment's tree hashes a leaf (from the zero
state, 17 lanes at a time put over the state, a permutation a block) and carried up its path (`merkle`, a
permutation a level) to the root. The row, the index bits, the siblings and the root are free. Tested against
the tree itself (`keccak320::Mmcs`, 64 rows of 32 words): the circuit's root is the commitment's; a changed
lane, index bit or sibling is refused.

The signed spend's opening shows these rows (printed from the verifier):

| Round | Rows shown | Tree's leaves | A row | Permutations a row: leaf + path |
|---|---|---|---|---|
| 0 | 266 | 2^18 | 32 words of 64 bits | 2 + 18 |
| 1 | 123 | 2^15 | 16 elements, 80 words | 5 + 15 |
| 2 | 47 | 2^14 | 16 elements | 5 + 14 |
| 3 | 30 | 2^13 | 16 elements | 5 + 13 |

A circuit's shape cannot follow which rows a proof happens to show, so it checks each row by a whole path of
its own, where the proof shares the paths' common nodes: 9,213 permutations for the rows, against the 6,403
the verifier does for the whole opening. With the 200 of the sumchecks the first part is about 9,400
permutations and 55,203 multiplications: 1.52 x 10^9 bits, not 1.34 x 10^9, and about 1.0 s a merge. It is
still under the 2.3 x 10^9 the merge was sized for.

**A row folded** (`gadgets/fold.rs`, same day). The row's multilinear extension at the round's folding point,
the last coordinate folding neighbours first: `v' = v0 + x (v0 + v1)`. A product is thirteen 64-bit ones
joined by links, taken thirteen and not sixteen to a product; in the first round the row is of words and the
first fold is a coordinate by a word, five products. Tested against the verifier's own `eval_base` and
`eval_ext`: the same value; a changed word of the row, the point or the value breaks a link, and a word with
a second limb is refused.

| A row folded | 64-bit products | Gates | Links |
|---|---|---|---|
| 32 words, round 0 | 275 | 200 thousand | 683 |
| 16 elements, later rounds | 195 | 142 thousand | 395 |

For the signed spend's 466 rows that is 112 thousand 64-bit products, 1.1 x 10^8 bits: small beside the
paths.

**The rows' indices drawn** (`gadgets/draws.rs`, same day). The verifier's sponge gives eight bytes a draw from
the end of its state, and an index is their low bits; when the state's eight lanes are spent it becomes
`SHAKE256(state)`, one permutation. The number of draws does not depend on what is drawn, and repeats are
kept: the library was written so, for a circuit of fixed shape. The circuit: the chain of hashes, and for
each draw a kind of no gates that turns a lane's bytes and gives its low bits a word each, as a path takes
its index. Lanes left over from the challenge before are read first. Tested against the sponge itself
(`sample_bits`), 266 draws of 18 bits with no lane left and with three: the same indices; a bit fixed to
another value is refused. 34 permutations for the first round's 266 indices.

Not built: the three pieces joined (a row under the root, at a drawn index, folded), the points the indices
stand for, the rounds' constraint and the last polynomial.

Not built: the rest of the first part (the transcript before and after the rounds, the commitment's opening,
the folds); the settlings carried up a tree of merges and bound into the block's
statement; whether a merge's own verifier is settled the same way or walked inside the next merge; the
block rule.

### The opening: a round's rows joined (2026-12-09)

`gadgets/query.rs` puts the pieces above together for one round: every row shown is hashed to its leaf,
taken up its path to the root, and the same lanes folded at the round's point. All rows share the one root
and the one point by links; each row's index bits and value are left free, for the draws and the next
round. The three pieces now stand in runs of copies inside a larger circuit (`Part::from`), where each was
a circuit of its own.

Tested on a real `keccak320` commitment (`a_rounds_rows_are_under_one_root_and_folded_at_one_point`): five
rows of 32 words in a tree of 64, each root the commitment's, each value `Poly::eval_base` at the point.
A row placed at another index, a changed value, a changed index bit, or a fold at another point breaks a
link.

The indices joined, and the rows packed (later the same day). The round's circuit now holds the draws
too: the transcript's state before goes in, each row's index bits are the draws' by links, and the state
after comes out. So a row's place is the transcript's and nothing the prover gives. The test draws eleven
indices with the verifier's own sponge (`FlockChallenger::sample_bits`), across two of its hashes; a true
row of the tree shown at a place it does not stand breaks a link. A row's copies now stand one row's after
another's with no place left empty between rows.

Sizes of the signed spend's four rounds in this layout, each as an instance of its own (the circuits built
and counted, not proven):

| Round | Rows | Levels | Row | Bits | Products |
|---|---|---|---|---|---|
| 0 | 266 | 18 | 32 words | 2^30 | 416.8 million |
| 1 | 123 | 15 | 16 elements | 2^29 | 182.8 million |
| 2 | 47 | 14 | 16 elements | 2^27 | 52.1 million |
| 3 | 30 | 13 | 16 elements | 2^27 | 45.7 million |

Together 1.88 x 10^9 bits and 697 million products, each round padded to a power of two. The estimate
above was 1.52 x 10^9 bits for the whole first part and the merge was sized for 2.3 x 10^9, so the rows
alone are within it, with the rounds' sumchecks and the mask still to add (about 0.1 x 10^9 by the
counts). As one instance the four would pad to 2^31. The time is still reckoned, about 1.2 s a merge at
the measured rate, not run.

### The point an index stands for (2026-12-09)

A row shown at an index says something about the next round's polynomial at one point: the verifier takes
the index to an element of the domain (a basis element for each bit set) and that element down the
subspace polynomials, `x -> x^2 + x`, a coordinate each. Both steps are linear over GF(2) in the index's
bits, so each bit of each coordinate is a fixed sum of index bits. `gadgets/stands.rs` is that as a kind
with no products at all: the cost of this step in a merge is its bits and nothing else. It gives the
verifier's own point (`BinaryWhirDomain::query_point`) for indices of 18 bits into 14 variables and of 15
into 10 (`an_index_stands_for_the_verifiers_point`).

What uses the point, read from the verifier: a round weighs every row's value by a power of one challenge
into the running claim, and at the end the weights are worked out at the folding point.

### The weight of a point (2026-12-09)

The weight of a row's point `p` at the folding point `r` is the product over the coordinates of
`1 + r + r p` (the verifier's `SelectStatement::weights_at`; an earlier note here had `1 + p + r`, which is
the weight of a corner of the cube and not this one). `gadgets/weigh.rs` is that: a coordinate of `r` by
one of `p` is five products in `GF(2^64)`, and each factor after the first is thirteen more into the
product so far. It gives the verifier's own weight for a point of 14 coordinates
(`a_point_is_weighed_as_the_verifier_weighs_it`), and another weight or another point breaks a link.

Measured: a point of 14 coordinates is 239 products in `GF(2^64)`, padded to 256: 2^19 bits and 186,624
products as an instance of its own. What that means for a merge: the signed spend's opening shows 466 rows,
so at 14 coordinates each the weights are about 0.23 x 10^9 bits and 81 million products, unpadded. That is
more than the 0.1 x 10^9 reckoned above for everything outside the rows. Rows and weights together come to
about 2.1 x 10^9 bits against the 2.3 x 10^9 the merge was sized for, before the powers of the challenge
(two whole products a row, a tenth more) and the out-of-domain points. Later rounds have fewer coordinates,
which takes some back. The room left is thin: the merge's size stays a reckoning until the whole is built.

### Values under a challenge's powers, and the rounds as they are (2026-12-09)

`gadgets/combine.rs`: values weighed by the successive powers of one challenge and summed, from a power
already reached, as the verifier takes a round's rows into its claim (`combine_evals`) and their weights
into the last one. Written as `c^shift (e[0] + c (e[1] + ..))` it is one whole product a value, not two,
and a few for `c^shift`. It gives the verifier's own sum for eleven values after no power, one and six;
another sum breaks a link. The first round's 266 values after two powers are 3,471 products in
`GF(2^64)`: 2^23 bits padded, 7 million unpadded. Small.

The signed spend's opening as its configuration has it (printed from the library, 2^28 bits, first fold 5):

| Round | Rows | Variables of the polynomial the rows speak of | Out-of-domain points |
|---|---|---|---|
| 0 | 266 | 17 | 1 |
| 1 | 123 | 13 | 1 |
| 2 | 47 | 9 | 1 |
| last | 30 | 5, sent whole (32 values) | none |

So the weights are 266 x 293 + 123 x 221 + 47 x 149 = 112,124 products in `GF(2^64)`, 0.23 x 10^9 bits: the
reckoning at 14 coordinates each was right in sum. With the sums (0.01 x 10^9) the opening stands at about
2.12 x 10^9 bits of the 2.3 x 10^9, counted from built circuits, before the three out-of-domain weights,
the last 30 rows against the polynomial sent, and the sumchecks (0.03 x 10^9 by the counts).

### A round taken into the claim, one circuit (2026-12-09)

`gadgets/query.rs` now holds a whole round's use of its rows: the draws, each row under the root and
folded, the point its index stands for, that point's weight at the folding point, and the two sums under
the round's challenge, of the values and of the weights. Free: the transcript's state before and after,
the root, the round's point, the challenge, the folding point, the two sums. The test builds the
verifier's own `SelectStatement` from the same rows and compares both sums (`combine_evals`, and
`weights_at` under the same powers): equal; a row shown elsewhere, either sum changed, or another point
breaks a link.

Sizes of the signed spend's three rounds that speak of a next polynomial, each an instance of its own:

| Round | Rows | Variables | Bits | Products | Products before the weights |
|---|---|---|---|---|---|
| 0 | 266 | 17 | 2^30 | 512.3 million | 416.8 million |
| 1 | 123 | 13 | 2^29 | 206.7 million | 182.8 million |
| 2 | 47 | 9 | 2^27 | 64.0 million | 52.1 million |

The bits did not rise: the weights and sums went into the room each round's padding to a power of two
already left. So the count above of 2.12 x 10^9, which added the weights to padded rounds, was too high:
the opening with its weights is still 1.88 x 10^9 bits with the last round's rows as they stood, and 829
million products where it was 697 million. A merge is then about 1.2 s by its bits; the products rose by
a fifth, which the rate measured on other circuits does not separate out. Still a reckoning.

### The out-of-domain point, and the polynomial sent (2026-12-09)

`gadgets/outside.rs`: a round asks its commitment one value outside the domain. The transcript gives an
element `x`, the point is its squarings (the last coordinate `x`), and its weight at the folding point is
the product of `1 + p + r` over the coordinates: two whole products a coordinate after the first. It gives
the verifier's own weight (`EqStatement::weights_at` of `Point::expand_from_univariate`) at 17 variables
and at 9. At 17 it is 416 products in `GF(2^64)`, 2^20 bits padded: three of them in a spend are nothing
beside the rows.

`gadgets/sent.rs`: the last round has no next commitment. The polynomial is sent whole (32 elements for the
spend) and each of the last 30 rows' folded values must be its value at the row's point,
`v' = v[2i] + x v[2i+1]` from the last coordinate, an element by a word each: 155 products in `GF(2^64)` a
row, 2^19 bits padded. The verifier's statement of the point holds on the polynomial at the circuit's value
and at no other (`SelectStatement::verify`); another value or another point breaks a link.

**The last round joined** (same day). `query.rs` takes a round marked last: the same draws, paths and
folds, then each row's value held to the polynomial sent at the row's point, with no challenge and no sums.
The test solves for a polynomial through eleven real rows' values (elimination over the small field) and
the round holds to it; with one element changed it does not, whichever polynomial the witness was made
with. The spend's last round (30 rows, 13 levels, 5 variables) is 2^27 bits and 51.7 million products.

All four rounds of the spend's opening, each one circuit of its own: 2^30 + 2^29 + 2^27 + 2^27 =
1.88 x 10^9 bits, 835 million products.

With these every kind of step the opening's verifier takes has its circuit. What is left for the opening
is joining across rounds: the three out-of-domain weights into the rounds' weight sums, the rounds'
sumchecks between them (the `rounds` circuit), the closing product `claim = weights x value`, and one
transcript through all of it.

### The opening's transcript as it really runs (2026-12-09)

To join the rounds the transcript's exact order is needed, so a real verification (the hidden payment, first
fold 5) was traced: every observe and every sample of the challenger printed, then the probe removed. Lanes
are 8 bytes; an element is 5.

```text
    the fold before a round:   a first message of 25 lanes, a challenge; then 10 lanes and a challenge a round
    the round's commitment:    its root observed
    the out-of-domain point:   5 lanes sampled
    its answer:                5 lanes observed
    a grind:                   1 lane observed, 16 bits sampled, which must be zero
    the rows' indices:         a lane a row, in strata (below)
    the round's challenge:     5 lanes sampled
    the next fold:             25 lanes, a challenge; 10 lanes and a challenge a round
    ...
    the last round:            the polynomial sent observed whole, a grind, the indices, the last fold
```

Two things the circuits above did not have, found by this trace:

**The indices are drawn in strata.** The rows' count is split into powers of two, the largest first; a power
`2^c` gives one row to each of the `2^c` equal parts of the tree, and the transcript draws only the row's
place within its part (`assemble_query_indices`). The payment's 266 rows are 256 draws of 7 bits, 8 of 12 and
2 of 14. `draws.rs` and `query.rs` had every row drawn over the whole tree, checked against `sample_bits`
alone and not against the verifier's own schedule: wrong for the coin's configuration. Corrected the same
day in `query.rs`: a row's high index bits are fixed to its stratum by links and the low ones are the
draw's, and the test now compares with the verifier's stratified draws. A lane a row either way, so no size
changes.

**A grind before the indices.** Each round's proof carries a witness that must make 16 sampled bits zero
(`query_pow`). No circuit has it yet. It is one more lane into the hash that the answer already goes into,
and a check that 16 bits of the result are zero: small, but without it the indices are drawn from the
wrong state.

**A fold's first message** is 25 lanes because 15 of them are not the prover's: each fold seeds the sponge
with a fingerprint of its own shape (`SumcheckShape::domain_separator`, rounds, grind bits, basis) before
its first round. They are constants of the configuration, so in a circuit they are fixed words of the first
round's hash. The folds themselves have no grind (the trace shows none between a message and its
challenge).

**The step between a fold and the rows** (`gadgets/asked.rs`, same day): the root bound, the out-of-domain
element read from the new state, the answer and the grind's witness bound, and sixteen bits of the state
after held to zero; the rows' indices are then drawn with seven lanes left. Two permutations and no other
gates: 2^18 bits. Run beside the verifier's own challenger (`observe`, `sample`, `grind`, `sample_bits`): the
same point, the library's own witness passes, the witness before it does not, and the next index is the one
the challenger gives.

Still to build for one transcript through the opening: the round's challenge taken from the lanes the
indices left (it can lie across two states), the folds' rounds with their fifteen fixed lanes, the last
round's step (the polynomial sent bound in place of a root, then its grind), and the states of all of them
linked end to end.

### One layout for the opening (2026-12-09)

A circuit's kinds cannot nest, and links join words of one circuit only, so the whole of a verifier has to
be one composite. `gadgets/layout.rs` is how the pieces share it: a gadget asks for a run of copies of each
kind it needs by the kind's name, a kind used by several is one kind, and each gadget reads its words
through a part that starts at its run. The witness is filled the same way, a kind's copies as their input
words in the order the runs were taken. `query.rs` and `asked.rs` are moved onto it; their sizes fell a
little, the draws' permutations now being copies of the same kind as the paths' (the spend's rounds:
509.9, 206.1, 63.7 and 51.5 million products; the bits as before).

**A round through one transcript** (`gadgets/opening.rs`): the step before the rows, the out-of-domain
point's weight and the rows in one layout, linked: the rows are drawn from the state the grind leaves, under
the root that was bound; the element read is the point's; its answer and its weight are the first terms of
the round's two sums, at the challenge's first power, the rows' from the second (the claim carried in has
the power before: `Constraint::new_with_existing_claim`).

Tested beside the verifier's own objects on a real commitment: its challenger (root, point, answer, grind,
indices in strata) gives the same eleven indices; and its `Constraint` of the same out-of-domain answer and
rows gives the same sum into the claim (`combine_evals`) and the same weights at the folding point
(`eval_constraints_poly`). With what the transcript and the proof give fixed, the round holds; either sum
changed, or another answer, breaks a link.

**The round's challenge is bound.** It is the next element the transcript gives after the indices: the
lanes the draws left, from the last down, bytes turned; when fewer than five are left the state is hashed
(one more permutation) and the rest come from the end of the new state. Eleven rows after the grind leave
four lanes, so the test's challenge lies across two states; it equals the verifier's challenger's sample,
and the state the circuit leaves gives the challenger's next draw.

Still free in a round, to be bound when the rounds are joined: its point and the folding point (the folds'
challenges), and the claim the sum goes into.

### The folds' rounds, with their fingerprint (2026-12-09)

`gadgets/folds.rs`: the rounds between an opening's commitments (`SumcheckData::verify_rounds`), on the
shared layout. They are the product sumcheck's rounds already built (two messages, the challenge read from
the end of the new state, the claim after `q0 + r (claim + q_inf + r q_inf)`), but a run opens by binding
the fingerprint of its own shape: fifteen lanes between the state and the first messages, which depend on
the number of rounds alone. The circuit fixes them by links, so a run of another shape does not fit it.

Tested beside the library's `verify_rounds` for runs of 5, 4 and 1 rounds, the fingerprint taken from the
library's own `SumcheckShape::domain_separator`: the same challenges, the same claim after, and the
transcript left where the library's is (its next draw is read from the circuit's end state). Sizes
(2^21, 801,024), (2^20, 400,512), (2^18, 100,128) products.

### The last round's step

`opening::Last`: the polynomial sent whole is bound with the grind's witness in one hash (state, 2^n
elements, witness), the grind's bits are held to zero, the rows are drawn from the state that hash left
with seven lanes of it, and the polynomial bound is the one the rows are held to, each at its point.

Tested beside the verifier's challenger on a real commitment of rows of sixteen elements: the same eleven
indices in strata; the rows are under the root and fold to the polynomial's value; another polynomial
breaks a link whichever witness is given.

With these, every step of the opening's transcript is a circuit on the shared layout whose state before and
after are words. What is left of the opening is to take them in the verifier's order into one layout and
link them: each state to the next, the folds' challenges to the rows' points and to the folding points,
each round's sum into the claim the next folds start from, and the closing product.

### The order the verifier takes, read from its code, and a correction

Read from `WhirVerifier::replay` (the binary opening binds its variables suffix first):

1. the first folds' rounds, from the claim the opening starts with;
2. for each round: the next polynomial's root bound, its out-of-domain point asked and answered, the grind,
   the indices; the rows shown are of the commitment **before**, folded at the last folds' challenges
   reversed; the round's challenge; the claim takes the round's sum (added to it, the claim's own power
   being one); then the next folds' rounds;
3. the last round: the polynomial sent, the grind, the rows of the last commitment held to it;
4. the last folds' rounds, and the closing product: the claim is the sum of every constraint's weights by
   the polynomial sent at the last folds' challenges reversed. A constraint of `n` variables is weighed at
   the last `n` of all the folds' challenges, reversed.

**Correction.** `opening::Round` linked the root a round binds to the root its rows are under. They are two
roots: the one bound is the next polynomial's, the rows are under the one before. The link is removed and
the test now binds a root that is not the rows'. The transcript and the sums were right; a merge built on
the old link would have refused every honest proof.

The proofs carry the rows of a round under one shared Merkle proof, not a path each. The circuit checks a
path each, so the merger rebuilds each row's path from the shared proof; nothing in the circuit changes.

### The closing product

`gadgets/closing.rs`: the polynomial sent, as its values on the corners, at a point of elements (`v' =
v[2i] + x (v[2i] + v[2i+1])`, last coordinate first), then the claim equal to the weights' value by it.
Equal to the library's `eval_ext` for 5 variables and 1; a wrong claim breaks a link. (2^20, 373,248)
products for the spend's 5 variables.

### The opening joined (2026-12-09)

`gadgets/joined.rs`: every step in the verifier's order in one layout, joined by links: the transcript's
state from step to step; the root a round binds to the next round's rows; each round's rows folded at the
folds before it, reversed; each round's weights at all the folds after it, reversed; the claim of a run of
folds from the claim before plus the round's sum; the closing check's claim from the last folds, its
polynomial from the last round, and its weights the sum of every round's and the first constraint's.

Left free, for what comes before the opening to bind: the transcript's state and the claim the first folds
start from, the first commitment's root, and the first constraint's weights at the folding point.

The witness runs the transcript twice: a round's weights are taken at challenges drawn after it, so the
first run learns them and the second fills the copies.

Tested beside the library's own steps taken by hand in the order of `WhirVerifier::replay`, on one
transcript, with two real commitments (one round, a last round, three runs of folds): `verify_rounds` for
each run, the challenger for roots, points, answers, grinds and indices, a `Constraint` for the round with
`combine_evals` into the claim, `VariableOrder::Suffix.eval_constraints_poly` over all the challenges for
the weights, `eval_ext` for the polynomial sent. The circuit gives the same challenges, the same claim,
the same weights, the same state after, and the product closes; other weights for the first constraint
break a link whichever witness is given. (2^25, 12,881,920) products.

It is not yet the real verifier run on a real proof: the steps were ordered by my reading of its code, and
the second commitment's rows are all one value so that an honest last round exists without a prover.

**The spend's opening as one circuit**: 2^31 bits (2.15 x 10^9), 824,442,880 products, all but the first
constraint. This is the built size the earlier sum of rounds (1.88 x 10^9) stood for.

### The opening on a real proof (2026-12-09)

`gadgets/paths.rs` deals every row its own path from the one pruned proof a round's rows share: the shared
nodes are worked out level by level and the proof's siblings taken in its order.

Test `a_real_opening_is_checked_by_the_joined_circuit`: the library's prover commits 2^20 bits and opens
one claim (security 32 bits to keep it small; first fold 6, one round of 40 rows, last round of 12 rows,
folds of 4 and 4); the library's verifier accepts it on a challenger that keeps every byte it binds and
draws. Then, from the proof alone:

- the transcript's bytes, run again as the circuits take them, agree draw for draw, and give the state
  before the opening's first folds and the state at the end;
- the claim the opening starts from is the one the reduction before it leaves
  (`BitRingSwitchClaims::verify_deferred`, `claimed_sum`); with no out-of-domain sample on the first
  commitment (the parameters' default) the first constraint is that reduction's weight alone, at every
  fold's challenge, the last first (`weight_at`);
- the joined circuit's witness is made from the proof's messages, roots, answers, grind witnesses, rows and
  rebuilt paths. Every link holds; the end state is the verifier's; the product closes on the verifier's
  weights. Another starting claim breaks a link.

(2^28, 87,359,488) products. This is the first time the merge's verifier of the opening has checked a
proof it did not make up. Still outside it: the reduction before the opening (its sumcheck, and its weight
at the folding point as a circuit), and the check's other half (the zerocheck and its sumchecks).

The Merkle cap: the test builds its trees with one root. The library asks for a cap height by the
parameters; a cap of more than one root would need the row's cap entry chosen by the index's top bits.

### One instance cannot be proved at this size: the merge has to be many small instances (2026-12-09)

Proving the joined circuit of the real proof above (one instance of 2^28 bits) stopped on a single
allocation of 10.7 GB. The prover's linear check keeps two vectors of one challenge-field element for
every bit of an instance (`Circuit::add_fold_transpose`: `u` and `m`, each `2^k_log` elements of 40
bytes): 80 bytes a bit of an instance, whatever the number of instances. At 2^28 bits that is 21 GB; at
the spend's opening, 2^31 bits, 172 GB. This PC has 32 GB.

So the size counted in bits was right but the time reckoned from it (about 1.2 s, as if a bit of one great
instance cost what a bit of many small instances costs) was not a measurement and does not stand. The
prover is built for instances of 2^17 to about 2^24 bits repeated many times, which is how the spend is
proved.

What follows: the merge's circuit must be a small instance repeated, its copies wired across the
instances of a block (a link already names an instance and a word, so links across instances exist). The
gadgets do not change: they take their words through the layout's parts. The layout has to deal each
kind's copies over the instances and turn each word into an instance and a word in it. No merge time is
known until that is built and run.

### Dealt over small instances, proved: the first measured figures, and where the time goes

`layout::Dealt`: each kind's copies dealt over the `2^b` instances of a block in order; a word of the whole
circuit becomes an instance and a word in it; the same links, now across instances
(`Opening::dealt`, `Dealt::wiring`, `Opening::witness_dealt`). The gadgets are unchanged.

The real proof's circuit above, dealt over 256 instances of 2^20 bits (341,248 products each), is proved
and the proof checked (`FLOCK_PROVE_MERGE=1`). Measured on this PC:

| | time |
|---|---|
| the circuit alone, no links | 0.35 s |
| with its 240,733 links across the block | 56 s |
| checking the proof | 0.6 to 0.7 s |

So the circuit's own cost is what the bits promised (0.35 s for 2^28 bits), and nearly all the time is the
links. The reason is in the prover's linear check (`lincheck/prover.rs`): for a block it builds two tables
of one challenge-field element for every bit of the **block** (`comb` spread over the slots, and the
witness lifted from bits), 2^28 elements of 40 bytes each here, and runs its product sumcheck over them.
The prover was built for blocks of a few instances; a merge whose every part is linked to every other is
one block the size of the whole.

At the spend's opening (2^31 bits) this would be eight times the memory and time: not possible on this PC.
What it rules out is this way of proving the links, not the circuits. The ways out, to be weighed next:

1. a linear check that does not spread over the block: the circuit's part is the same for every instance
   and can be folded over the slots as it is over blocks; the links' part is sparse (240,733 words of
   4 million) and needs the witness only at linked words;
2. or parts that do not share a block: each row's path and fold as its own small block, what crosses
   between parts made public words and matched outside, at a cost in proof size and checking.

No merge time for a payment is known until one of these is built.

### The links' cost removed: the slot rounds without block-sized tables (2026-12-09)

Way 1 above, built (`lincheck/linked.rs`). The proof and the verifier are unchanged: only how the prover
finds its round messages. The sumcheck binds a block's slot variables first. Over a block the weights are
`eq(slot) x instance + links`, and the witness enters linearly, so while the slots are bound:

- the first part is a product of `2^b` values: `eq` over the slots against each instance's bits summed at
  one instance's weights;
- the second is a product of one value a word of the block: the word's link weight against its bits
  summed at the skip weights (a byte at a time).

Once the slots are bound, what is left is one instance's tables, as an unlinked proof has: the instance's
weights times `eq(slot)` at the bound point, plus the links' weights folded over the slots, against the
witness folded over all instances. The fold kept for the opening's split is this one-instance fold, which
gives the same split (the split folds the same leading coordinates).

Checked before the old path was removed: on blocks of 8 of 8, 4 of 32 and 2 of 16 instances, with and
without links, the proof was equal, message for message, to the old prover's.

Measured on the real proof's circuit (2^28 bits, 256 instances of 2^20, 240,733 links), this PC:

| | before | now |
|---|---|---|
| proving | 56 s, about 21 GB | 0.45 s |
| checking | 0.6 to 0.7 s | 0.09 s |

The proof is now made and checked in the normal test run. Memory for the links is one challenge-field
element for each word of the block, twice (0.3 GB here; 2.7 GB at 2^31 bits).

### A real opening at a spend's size, proved: the first merge time that is a measurement (2026-12-09)

`a_real_opening_of_a_spends_size_is_proved` (ignored; run by hand, about 90 s in all): the library's prover
opens one claim on a commitment to 2^28 bits at 128 bits of security, its verifier accepts, and the joined
circuit checks that same proof: three rounds and the last, of 266, 80, 39 and 26 rows, folds of 6, 4, 4, 4
and 4.

| | |
|---|---|
| the circuit, whole | 2^31 bits, 1,015,545,856 products |
| dealt | 2,048 instances of 2^20 bits, 495,872 products each; 2,636,380 links and the given values |
| proving it | 3.1 s |
| checking its proof | 0.81 s |

A step smaller, two rounds (2^24 bits committed, 128 bits): 2^30 bits, 509,870,080 products, proved in
1.7 s, checked in 0.64 s.

What this is and is not. It is the opening's verifier alone, for one claim: the reduction before it, the
zerocheck and the linear check of the spend's proof are not in it, and a spend's opening carries two
claims. It is one PC's time with every core at work. So one payment's merge costs at least 3 s here, not
the 1.2 s reckoned from bits before anything was proved.

A correction to the first figures recorded for these runs (7.3 s and 4.6 s here, 0.88 s and 0.48 s for the
small one): the test built the wiring (2.6 million links, placed and hashed) inside the clock, on both
sides. The wiring is fixed by the opening's shape and is made once, not for each proof; the figures above
are proving and checking alone.

Two things the larger runs found:

- **Each step has its own grinding.** The library grinds each round's queries by the bits its parameters
  come to, at most the 16 asked, and the terminal test by its own: here the last was fewer than 16, and a
  circuit holding it to 16 fails on a true proof. The step's bits are now read from the library
  (`BooleanWhirPcs::grinding`, added to the fork), which also says no fold is ground at these parameters;
  the circuits check no grind in a fold.
- **A step of seven rows or fewer cannot be laid out**: its indices are read from the lanes the transcript
  has left and at least one hash after them. Only toy security has so few; the layout now refuses it
  rather than wiring to a copy that is not there. The layout also refuses two different circuits under
  one name.

### Where the circuit's size was going: padding. Dealt exactly, it halves (2026-12-09)

The spend-sized opening's kinds, counted (`KIND` lines of the ignored test):

| kind | copies | a copy | products | bits |
|---|---|---|---|---|
| keccak (a piece of a permutation) | 68,016 | 2^13 bits, 4,800 | 326 million | 557 million |
| mul64 | 286,388 | 2^10 bits, 729 | 209 million | 293 million |
| node | 6,606 | 2^12 bits, 512 | 3 million | 27 million |
| hold | 29,537 | 2^9 bits | none | 15 million |
| the packs, draws, points and reads | under 1,000 in all | | none | 2 million |

That is 539 million products in 0.9 billion bits. The circuit was counted at 1,015 million products in
2^31 bits because a composite rounds each kind's copies up to a power of two, and both great kinds sit
just past one (68,016 past 65,536; 286,388 past 262,144): nearly half of it was padding.

`layout::Dealt` now gives an instance exactly the copies the block needs of each kind, as parts of a power
of two each (34 keccak pieces as 32 + 2; a kind may be several parts of the instance's circuit). The whole
circuit keeps its rounding: it is only how words are named, and is never proved.

Measured, same real proof (2^28 bits committed, 128 bits), this PC:

| | before | now |
|---|---|---|
| instances | 2,048 of 2^20 bits, 495,872 products | 2,048 of 2^19 bits, 267,308 products |
| in all | 2^31 bits, 1,015 million products | 2^30 bits, 547 million products |
| proving | 2.9 s | 1.45 s |
| checking | 0.8 s | 0.8 s; 0.13 s once the links are weighed on every core |

Over 512 instances of 2^21 bits the same takes 1.75 s. The prover's stages before this change (3.0 s):
commitment 0.24 s, zerocheck 0.28 s, linear check 1.7 s, opening 0.7 s; the linear check was then tightened
a little (set bits walked, the links' weights scaled where their table is made, bind and round in one pass).

### Open: the merge's own proof is costly to check, by its links

Checking took 0.8 to 0.9 s whatever the circuit's size, and by measurement 0.85 s of it was the links: the
verifier weighs the wiring at a point with a few products for each link, and there are 2.6 million. (The
opening's own check is 5 ms.) That weighing now runs on every core, and a node checks the proof in 0.13 s;
the count of products is the same. For a person's node that
is nothing. For a merge above this one, which must check this proof inside a circuit, it is some eight
million field products, thirty times the opening's whole count of mul64. A merge tree needs the links in
a form that is weighed in few steps: they repeat by row and by kind, so a rule for a row's links and a
count of rows could stand for them; or the wiring's weights committed once for a shape and opened at the
point. Neither is built. This is to be settled before the merge tree, not after.

### The links' cost to a merge above: counted, and settled by handing the claim on (2026-12-09)

Counted on the spend-sized opening's wiring (the ignored test's `LINKS` lines): 2,636,748 links are 1,284
shapes, a shape being the kinds and words joined. 1.5 million of them join one piece of a keccak
permutation to the next. Under the numbering copies have today the shapes fall into 608,010 runs.

A rule for each shape, weighed in closed form, was weighed and set aside: it needs every shape's copies
numbered in aligned powers of two, which is the padding just removed, and even then some fifty thousand
field products inside a merge, about what the opening's own circuit costs. A commitment to the wiring
costs another opening to check.

What is built instead (`wiring/fold.rs`): **a merge does not weigh the wiring. It takes the weight as
given and hands the claim on**: "the wiring's weight at these coordinates is v". The wiring is fixed by
the circuit's shape, so claims of it fold. Claims `W(l_k, w_k) = v_k` become one by a sumcheck of
`sum_y W(y) sum_k c^k eq((l_k, w_k), y)`, over the links' variables first (each claim's `eq` against what
it weighs each link's words), then over the words' (the claims' `eq` against each word's weight from the
links at the point bound). Whoever ends the chain, the block's verifier, weighs the wiring once.

`Wiring::fold` makes it, `Wiring::folded` replays it without the wiring, `Wiring::holds` weighs. Tested:
true claims fold to a true claim, the same for prover and verifier; a false claim among them is refused
or leaves a false claim.

Measured on the real spend-sized wiring (2,636,748 links and the given values; 46 rounds), this PC:

| | |
|---|---|
| weighing the wiring at a point, as the verifier does today | 0.09 s on every core (0.85 s on one) |
| folding two claims into one | 1.1 s |
| checking the fold | 91 microseconds: 46 rounds and two `eq`, some three hundred field products |

So inside a merge above, the links cost a few hundred products where they cost 23 million (counted below). The fold
is a second or so of the merger's work for each pair of proofs joined, on tables a field element for each
word of the block; nothing has been done yet to make it cheap.

**The verifier's last check, with the weight given** (`Settling::weighed`): told the wiring's weight, it
checks the circuit and the public words against the sumcheck's end without reading a link, and returns
the claim of the weight to hand on. Tested on a real wired proof: the true weight gives a claim that holds
and folds; another weight gives none.

Counted at a spend's size (field products of the verifier of the merge circuit's proof):

| | field products |
|---|---|
| weighing the wiring at the point | 23,274,868 |
| the links' `eq` table and their constants (the target) | about 4.3 million |
| the rest of the last check: the circuit's kinds, the pin, the public words | 34,069 |
| the opening | 33,871, and 6,759 permutations |

So with the weight handed on, what a merge above must itself do for the last check is 34 thousand
products, the size of the opening's own.

**The links' constants, folded the same way.** 71,762 of the links fix a word to a value that is not
zero (paddings and domain words of the shape, and the few values given: roots, messages). Their sum over
the links is the target's other part: `T(l, b) = sum_links eq(l, link) sum_v b[v] c_link[v]`, `v` a bit
of a word, `b` the weights the check gives the 64 bits. `Settling::constants` takes the sum as given,
checks it against the target with the public words, and returns the claim; `Wiring::fold_constants` and
`folded_constants` fold such claims over the links' variables and then the six of a bit, and the claim
left weighs the bits by `eq` of a point. Tested as the weights are, on a real wired proof and with a
false claim. Measured on the spend-sized wiring: two claims folded in 1.7 s (28 rounds; each bit's
constants are walked apart, which one walk would do), the fold checked in 0.14 ms.

With both claims handed on, a merge above reads no link. What it does itself for the last check is the
34 thousand products of the rest.

Still open here: the values given (roots, messages) differ from proof to proof, so they are not the
shape's; provisional choice, the shape's wiring holds zero there, and the merge adds the few given
words itself at links the shape names (an `eq` at an index and a word's bits each). And the fold's
transcript still binds the claims and rounds plainly, with no shape or name bound in.

### The reduction before the opening: its weight as a circuit, joined to the opening (2026-12-09)

The commitment packs 64 bits to a word, so a claim about the bits at a point becomes, by the reduction
before the opening, a sum against a weight over the words; the opening's first fold closes on that
weight at the folding point. Until now the opening's circuit took the weight as given. It is now worked
out inside (`gadgets/switch.rs`):

```text
    E      = the product over the coordinates of 1 + a ⊗ 1 + 1 ⊗ r      a the claim's point, r the folding point
    weight = the sum over u of eq(c, u) row u of E                     c the batching point
```

`E` is an element of the challenge field tensored with itself, a 320 by 320 matrix of bits. A factor
scales its rows by `1 + r` and adds it with its columns scaled by `a`: 640 field products a coordinate,
the columns read by turning the matrix, 64 bits square at a time, a kind of no gates (`turn`). The first
factor needs no product. `eq` of the batching point is 320 products, the last sum 320.

Tested: the weight is `BitTensor`'s and `eq`'s own on random points; the links hold on the witness and
on no other weight; and in the joined opening, on a real proof, the weight worked out in the circuit is
the verifier's own `weight_at` (the batching point read back from the reduction's table, by a new
`DeferredClosing::batching`). The opening's `Proof` no longer carries the weight: it carries the claim's
point and the batching point. An older hand-built test of the joined opening, whose weight was whatever
made the product close, is removed: the real proof's test covers it.

Measured, this PC. Alone at a spend's 22 coordinates, dealt over 2,048 instances: 183,040 products in
`GF(2^64)`, 1,075 squares turned, 438,080 links; an instance of 2^17 bits and 65,610 products; proved in
0.42 s, checked in 0.04 s.

Joined to the spend-sized opening:

| | before | with the weight inside |
|---|---|---|
| products in `GF(2^64)` | 286,388 | 469,428 |
| links | 2,636,748 | 3,074,943 |
| an instance of the block | (2^19 bits, 267,308 products) | (2^20 bits, 332,918 products) |
| proved | 1.45 s | 3.2 s |
| checked | 0.13 s | 0.17 s |

**The time doubled for 25% more work, by a power of two.** The circuit's bits came to 1.10 thousand
million, 2.5% past 2^30, so the block is 2^31 bits, half of it empty. What the rest of the verifier adds
(the reduction's two sums, the zerocheck, the linear check) goes into that empty half until it is full;
or the weight can be made cheaper to bring the whole back under 2^30. Known ways, not built: the first
few factors of `E` are of low rank (a factor's rows are sums of a few products chosen by bits), and the
hold kind keeps 512 bits for 320.

**The reduction's two sums, in the same circuit.** The reduction sends an element of the field tensored
with the words' field, 320 rows of a word each. Its columns, by the weights of a word's 64 bits, must be
the value claimed; its rows, by `eq` of the batching point, are the sum the opening's first folds start
from. Both are in `switch.rs` now: the rows are held as the inputs of five more squares turned, whose
outputs are the columns; 64 field products for the value; 320 products of an element by a word, five in
`GF(2^64)` each, for the sum, which reuse the weight's `eq` table. In the joined opening the sum is
linked to the claim the first folds start from, so that claim is no longer given. Tested: on random
elements against `BitTensor`'s columns; another weight, value or sum each breaks a link; and on the real
proof the value worked out is the value the proof was made for, and the links hold with the start claim
tied to the sum.

Measured again at a spend's size with the sums inside: 471,860 products in `GF(2^64)`, 3,079,822 links,
an instance of (2^20 bits, 333,647 products); proved in 2.7 s on this run (3.2 s on the last: the block
is the same 2^31 bits, the difference is the machine's), checked in 0.16 s.

Not yet in the circuit for the reduction: its transcript (binding the claim's point, the bits' weights
and the 320 rows, and drawing the batching point and the claims' weights), and the bits' weights worked
out from the point's last six coordinates (63 products).

### Cheaper: the proofs' code rate set to a quarter (2026-12-09, provisional)

A merge pays for every row the proof it checks shows: a leaf's hashes, a path, a fold. The rows are as
many as the code's rate makes them, so the rate of the proofs being merged sets the merge's size. Measured
at a spend's size (2^28 bits opened, 128 bits, this PC), the merge circuit with the reduction's weight and
sums inside; the ignored test reads `FLOCK_RATE`:

| rate | rows shown a round | products in `GF(2^64)` | permutation pieces | an instance of 2,048 | the proof checked: committed, opened |
|---|---|---|---|---|---|
| 1/2 | 266, 80, 39, 26 | 471,860 | 68,016 | (2^20 bits, 333,647 products) | 39 ms, 159 ms |
| 1/4 | 123, 60, 34, 24 | 337,528 | 41,512 | (2^19, 222,109) | 75 ms, 211 ms |
| 1/8 | 80, 47, 30, 21 | 292,646 | 32,016 | (2^19, 182,071) | 131 ms, 379 ms |
| 1/16 | 60, 39, 26, 20 | 270,296 | 27,224 | (2^19, 164,452) | 252 ms, 610 ms |

The merge's own proof is a proof to be merged in its turn, so it is made at the same rate, and a lower
rate makes its own commitment longer. Both together, proved and checked:

| rate throughout | merge proved | checked |
|---|---|---|
| 1/2 | 3.2 s | 0.18 s |
| 1/4 | 1.5 to 1.8 s | 0.09 to 0.11 s |
| 1/8 | 2.5 s | 0.10 s |

**Chosen, provisionally: a quarter** (`CommitmentParams::default`, `log_inv_rate: 2`). It halves the
merger's work with the reduction inside, back to where the opening alone stood at a half, and costs the
maker of a payment's proof about 90 ms more in the commitment and its opening. The circuit's bits are
about 740 million at a quarter, so some 330 million of the 2^30 are free for the rest of the verifier.
Past a quarter the reduction's weight, which does not shrink with the rate, is the floor (183,040 of
the products). The links fall with the rows: 1,994,454 at a quarter, and their two folds take 0.9 s and
1.0 s. One pinned shape in the suite changed with the default (the small real opening: rows 19 and 9).

### The folds made cheaper (2026-12-09)

Two changes to `wiring/fold.rs`, the proofs the same as before (the verifier's replay and the tests are
untouched):

- The constants' fold walked the links once for each of a word's 64 bits. It walks those with a constant
  once, adding a link's weight into each bit set.
- The weight's fold built `eq` over all the block's words, 2^24 elements a claim. A claim's `eq` at the
  words is its `eq` at the slots by its `eq` at an instance's words, so the slots' rounds run on tables a
  slot long (the slot's words' weights summed by the claim's `eq`), and the words' rounds on tables an
  instance long.

Measured on the spend-sized wiring at a quarter rate (1,994,454 links):

| | before | now |
|---|---|---|
| the constants' fold, two claims | 1.0 s | 0.17 s |
| the weight's fold, two claims | 0.88 s | 0.59 s |

What is left of the weight's fold: each claim's weights for every link and `eq` over the links (0.14 s),
the links' rounds (0.06 s), the words' weights at the links' point (0.14 s), and the sums over the
block's words.

### At 192 bits: the rate set to an eighth (2026-12-09, provisional)

The payment's proof in the node and wallet is proven to 192 bits (the owner's standing decision), and the
figures above were taken at 128. At 192 a proof shows more rows, so the merge was measured again, every
proof at the same rate and bits (`FLOCK_SECURITY=192`, `FLOCK_RATE`):

| rate | rows shown a round | products in `GF(2^64)` | permutation pieces | circuit bits of 2^30 | merge proved, checked | the two folds |
|---|---|---|---|---|---|---|
| 1/4 | 192, 93, 52, 37 | 420,982 | 64,184 | 982 million | 2.95 s, 0.13 s | 0.31 s + 1.09 s |
| 1/8 | 125, 74, 46, 33 | 351,846 | 49,760 | 797 million | 2.23 s, 0.11 s | 0.30 s + 0.82 s |
| 1/16 | 93, 61, 41, 31 | 316,386 | 42,176 | 694 million | 3.49 s, 0.09 s | 0.17 s + 0.64 s |

At a quarter the circuit is 91% of 2^30 bits, with no room for the rest of the verifier. **Chosen: an
eighth** (`RATE` in `crates/proof`). A payment's own proof at an eighth is 456 kB, where it is 561 kB at a
quarter, and takes the same 5.0 s to make and 0.33 s to check. So at 192 bits a merge is about 2.2 s to
prove with the reduction inside plus 1.1 s of folds, and 26% of the circuit is free.

### What the whole verifier still needs, counted against the room left (2026-12-09)

Read from the verifier itself (`hidden::checked`), a payment's proof is checked in this order: the
commitment bound; the masked zerocheck's rounds; the linear check's rounds; the mask's sumcheck; then one
opening of **three** claims (the linear check's, and two on the mask's region). The circuit built so far
runs the opening of one claim.

The three claims go through the reduction together: one batching point, each claim its own element sent
and its own chain of factors, the weights summed by the powers of one challenge. So the reduction's
weight, the costliest fixed piece (8,320 products in `GF(2^64)` a coordinate), is paid once a claim.

The shapes, printed by `the_claims_of_a_payments_opening_have_these_shapes` for the signed payment of two
notes: 2^28 bits, so 22 coordinates over the words. The linear check's claim has all 22 free. A region's
claim has 8 zeros, 5 free, a zero, 7 free and a one.

A coordinate that is 0 or 1 makes its factor `1 ⊗ (1 + r)` or `1 ⊗ r`, a scalar on one side. Scalars commute
out of the product and the weight is linear in the rows, so every such coordinate is one product at the
end, where a free one is 640. The verifier in the fork does this for leading zeros only; the circuit can
do it for all ten.

Counted from the gadget's own formulas at 192 bits and a rate of an eighth (not yet built):

| piece | products in `GF(2^64)` | bits |
|---|---|---|
| the circuit as measured, one claim | 351,846 | 797 million |
| two more claims' weights, 12 free coordinates each | about 183,000 | about 188 million |
| the three sumchecks' rounds, about 80 | about 2,100, and 160 permutations | about 13 million |
| the mask's weights at its point (a table over 10 coordinates, 540 values) | about 20,000 | about 21 million |
| the zerocheck's first round (64 values weighed) and the rest | a few thousand | under 10 million |
| together | | about 1,030 million of 1,074 million |

It fits in 2^30 bits with about 4% to spare, and only with the shortcut for fixed coordinates. Without it
the two region claims cost a full 183,000 products each and the circuit passes 2^30, which doubles the
merger's work. A rate of a sixteenth gives 100 million bits more room for 1.3 s more proving.

Order of building: the reduction for several claims with fixed coordinates, measured on a real opening
of three claims shaped as above; then the three sumchecks on the shared layout, each run against a real
payment's proof; then the transcript between them.

### The reduction for three claims, built and measured (2026-12-09)

`gadgets/claims.rs` runs several claims through the reduction as the verifier does: one folding point and
one batching point, each claim's weight on its free coordinates alone, a product for each fixed one, and
the weights and sums added by the powers of one challenge. Its small test checks the weight and the sum
against the verifier's own tensor arithmetic, fixed coordinates included, and that another weight or sum
breaks a link.

At a payment's shapes (22 free; and twice 12 free with 10 fixed), dealt over 2^11 instances:

| | products in `GF(2^64)` | squares turned | proved alone | checked |
|---|---|---|---|---|
| one claim, as before | about 185,600 | 1,080 | | |
| three claims | 390,341 | 2,240 | 0.89 s | 0.05 s |

So the two extra claims add about 204,700 products and 1,160 squares: about 229 million bits, not the 188
million counted. The whole verifier then counts to about 1,070 million of the 1,074 million bits the
circuit has at a rate of an eighth. That is no margin. Provisional decision: the merge stays at an eighth
until the joined circuit is measured with three claims; if it passes 2^30 the payments' rate goes to a
sixteenth, which measured 100 million bits smaller for 1.3 s more merging.

### Three claims joined to the opening, and the rate set to a sixteenth (2026-12-10)

`joined::Opening` has a `claims` field, each claim's coordinates free or fixed, and runs `claims` where it
ran `switch`. `a_real_opening_of_three_claims_is_checked_by_the_joined_circuit` commits, opens at three
claims (two with zeros first, a zero between and a one last), has the real verifier accept, and checks
the circuit's weight and values against the verifier's and that its links hold.

At a payment's size and 192 bits (`FLOCK_CLAIMS=1`), the whole circuit is 2^31 bits and what matters is
the dealt one:

| rate | instances | mul64 | keccak | an instance | block | proved | checked |
|---|---|---|---|---|---|---|---|
| an eighth | 2^11 | 556,715 | 49,760 | 2^20 | 2^31 | 5.8 s | 0.14 s |
| a sixteenth | 2^11 | 521,255 | 42,176 | 2^20 | 2^31 | 8.4 s | 0.13 s |
| an eighth | 2^8 | | | 2^22 | 2^30 | 3.1 s | 0.14 s |
| an eighth | 2^7 | | | 2^23 | 2^30 | 3.6 s | 0.15 s |
| a sixteenth | 2^9 | | | 2^21 | 2^30 | 4.1 s | 0.12 s |
| a sixteenth | 2^8 | | | 2^22 | 2^30 | 4.3 s | 0.12 s |

Why 2^11 fails: an instance holds at least one copy of every kind, and the eighteen small kinds (packs,
draws, points) come to about 57,000 bits an instance, which is 120 million bits over 2,048 instances
against the 1.3 million they need. The folds of the link claims took 0.3 s and 0.9 to 1.1 s in every row.

Counted from the kinds' copies, an instance at an eighth and 2^8 is about 99% full, and at a sixteenth
and 2^9 about 91%. The pieces not yet built count to about 34 million bits, 3%. So the rate is a
sixteenth and the block 2^9 (provisional). `crates/proof` has `RATE = 4`: a payment's proof measured
400,335 bytes, 6.2 s to make and 0.36 s to check.

### The mask's sumcheck as a circuit (2026-12-10)

`gadgets/mask.rs` runs the part of `hidden::checked` between the linear check and the opening: the cover's
point drawn from the transcript, the rounds (the first told the cover's sum), and the close of the claim
on the value sent, with the weights of the mask's values and the cover's weights at the rounds' point.

`hidden`'s test `the_masks_circuit_runs_a_proofs_own_mask` makes a real hidden proof, runs the verifier up
to the mask, and gives the circuit the transcript's state there. The circuit's cover point, its rounds'
point and the claim they end at equal the verifier's, the honest proof closes, the links hold, and another
value sent breaks them.

Two things the verifier's code did not say and the test showed:

- The linear check ends on a draw, so three lanes of the transcript's state are still to give out when
  the cover's point starts. The shape carries that count (`left`).
- A limb's weight `y^l` moves words (`y^5 = y^2 + 1`), which costs no product. A value's five table entries
  are summed first, so the weights cost a product a value, 108, not 540.

At a payment's shape (12 rounds, 108 values): 689 products in the challenge field, so 8,957 in `GF(2^64)`,
31 permutations and 655 elements held. About 10 million bits, 1% of the merge's circuit, where 21 million
was counted.

The fork's transcript types gained a way to read what is bound and what is left to draw
(`HashChallenger::buffers`, `BinaryChallenger::inner`): a circuit that runs the transcript on starts from them.

Left for the mask: the weights come from the zerocheck, the state from the linear check, and the value and
the points go to the opening's claims. Those joins wait for the zerocheck's and the linear check's circuits.

### The masked zerocheck as a circuit (2026-12-10)

`gadgets/zerocheck.rs` replays `zerocheck::verify_masked`: the coordinates drawn, the first round's 64
values bound and the skip challenge read, the rounds, and from them the weight of each of the mask's
values and what the three evaluations leave of the claim, which is the claim the mask's sumcheck starts
from.

The transcript was recorded from the real verifier first. It is plainer than its code reads: one header
of 232 bytes bound at the start (the protocol's name, the shape, the circuit's digest), then draws and
values with no labels between. With no grinding (the coin's setting) a round is the rounds gadget's hash.

`hidden`'s test `the_zerochecks_circuit_replays_a_proofs_own_zerocheck` makes a real masked zerocheck, has
the verifier replay it, and gives the circuit the state the header leaves. The circuit's skip challenge,
its point, every weight and what is left equal the verifier's; the links hold; and with what is left held
to the proof's, another evaluation breaks a link.

The Lagrange basis at the skip challenge is 252 products: the 64 nodes the polynomial is zero on are in
every basis value, so their product is made once.

At a payment's shape (22 rounds): 469 products in the challenge field, so 6,097 in `GF(2^64)`, 73
permutations (20 of them the first round's hash of 64 values) and 248 elements held. About 7 million bits.

With the mask's sumcheck that is two of the three sumchecks. Left: the linear check's rounds, and the
transcript between the pieces (the header's hash, the commitment bound before it, the evaluations bound
after).

### The linear check as a circuit (2026-12-10)

`gadgets/lincheck.rs` runs `lincheck::reduce`, the part of the linear check that does not read the circuit:
the batching challenge and the coordinates drawn, the three evaluations batched with the target, the
rounds (the rounds gadget's own), the 64 slices bound and the skip coordinate read, and the claim left to
open: the slices by the Lagrange basis at that coordinate. The basis is given out too, since it is the
weights of a word's bits in the opening's first claim.

What the rounds end at is not closed in the circuit. Closing it takes the proven circuit's gates and
links (`Settling::holds`), which is a node's part by the plan; the merge gives out the settling's values.
The target is told, as `reduce` takes it.

`hidden`'s test `the_linear_checks_circuit_runs_a_proofs_own_rounds` makes a zerocheck and a linear check,
has the verifier reduce them with its transcript recorded, and gives the circuit the state at the linear
check's first draw. The batching challenge, the rounds' challenges, what they end at, the skip coordinate,
the basis and the value equal the verifier's; the links hold; and with the value held, another slice
breaks a link. The test has no public words and no links, so the draws for them are not exercised here
(the same drawing code is, in the mask's and the zerocheck's tests).

At a payment's shape (22 rounds): 300 products in the challenge field, so 3,900 in `GF(2^64)`, and about 65
permutations. About 5 million bits.

The three sumchecks are now circuits, each agreeing with the verifier alone: about 22 million bits
together, 2% of the merge's circuit. Left of the verifier is the joining:

- the three hashes where one piece's last bound values and the next piece's header meet (the commitment
  and the zerocheck's header; the evaluations, the linear check's header and the point; the mask's value
  and the opening's first bytes);
- the links between pieces: the zerocheck's weights and what it leaves into the mask; its point and
  evaluations into the linear check; the linear check's claim and the mask's two into the three claims;
- the headers' own bytes. The linear check's header holds a digest of the links, which carry a payment's
  public values, so it differs by payment and is a node's to give.

### The sumchecks joined (2026-12-10)

`gadgets/sumchecks.rs` is the three sumchecks as one circuit, on one layout, with the two hashes where
they meet and the links that hand one's results to the next:

- the first hash takes what the transcript binds before the zerocheck (the statement's seed and the
  commitment, 53 words in the test) and the zerocheck's header; the zerocheck starts from its state;
- the second takes the zerocheck's last state, its evaluations, the linear check's header, the
  zerocheck's point and the evaluations again; the linear check starts from its state;
- the mask starts from the linear check's last state with three lanes left, takes the zerocheck's
  weights and what it left of its claim.

The headers are whole words (29 and 44), and each is now given by a function (`zerocheck::header`,
`lincheck::header`), so a merger and a node can make them.

`hidden`'s test `the_verifiers_circuit_checks_a_hidden_proof_whole` makes a real hidden proof and
gives the circuit only what the verifier is given: the words bound first, the headers and the proof's
messages. The mask closes, the claims left equal the verifier's, the transcript ends in the verifier's
state, the links hold, and another commitment does not close.

What the opening's transcript does between the mask and its first folds, recorded from the verifier:
it binds the mask's value and the reduction's statement (a header, then for each claim its point, the 64
weights of a word's bits and the 320 rows sent), draws ten elements (the batching point's nine and the
challenge the claims are weighed by), binds the opening's own header of 72 words, draws one element, and
starts the folds. Two hashes and a run of draws, all on values the circuits already hold.

The region's two claims are not of one shape: the cover's point ends in a one of its own before the
last one, so it has 11 free coordinates and the mask's 12.

### The lead into the opening (2026-12-10)

`gadgets/lead.rs` is the transcript between the last sumcheck and the opening's first folds:

- one hash of what is bound before, the reduction's header (33 words for three claims) and, for each
  claim, its point, the 64 weights of a word's bits and the 320 rows sent: 17 kB for a test's three claims;
- ten elements read from that state and six more hashes of a state: the batching point's nine coordinates
  and the challenge the claims are weighed by;
- one hash of the state and the opening's header (72 words); the folds start from its state.

In `a_real_opening_of_three_claims_is_checked_by_the_joined_circuit` the lead is given the verifier's own
bytes and draws the verifier's batching point and challenge, and ends in the state the opening circuit
starts from. It is 2^25 bits alone, 9.8 million products.

`gadgets/read.rs` reads an opening's proof into what the opening circuit takes (shape, messages, rows with
their paths rebuilt): it was test code, and the whole verifier needs it in the library. The opening
circuit can now sit in a layout with other pieces (`take_in`, `links_at`, `fill`).

### The whole verifier (2026-12-10)

`gadgets/verifier.rs` puts the sumchecks, the lead and the opening on one layout and links what one hands
the next:

- the lead binds the mask's last state and the mask's value; the opening starts from the lead's last
  state, takes its batching point and challenge, and opens under the root the transcript bound first;
- the three claims are the sumchecks' own. The linear check's point is the zerocheck's challenges over
  the instances, the last first, then its own rounds' in the order drawn; its bits' weights are the
  Lagrange basis at its skip coordinate; its value is the slices' at that coordinate. The cover's claim
  is on the cover's point and of the cover's sum; the mask's on the mask's point and of the mask's value;
  both weigh bit `b` of a word by `x^b`. Fixed coordinates are bound as zero or one;
- each claim's point, weights and element sent are the same words in the lead's hash and in the
  reduction's working.

`hidden`'s test `the_verifiers_circuit_checks_a_hidden_proof_whole` makes a real hidden proof of a small
circuit and gives the verifier circuit what a verifier is given: the words bound first, the four headers
and the proof. The opening closes on the three values claimed, all 2.3 million links hold, and they do
not hold under another root. As one great instance the circuit is 2^31 bits there; dealt over a block and
at a payment's size it is the 2^30 measured before plus the 2% the sumchecks and the lead add.

Still free in the circuit, for who checks its proof to settle: the words bound first (the statement's
seed and the commitment), the four headers (the shapes'), and what the linear check is told the public
words and the links come to.

Next: the verifier dealt over a block and proven (a real merge of one payment), then two proofs in one
circuit with the links' claims folded, then the block rule.

### A merge of one payment-sized proof, proved (2026-12-10)

`hidden`'s ignored test `the_verifiers_circuit_of_a_payments_size_is_proved` makes a hidden proof the size
of a payment's at a payment's settings (192 bits, rate a sixteenth, first fold 5; 399 kB), fills the whole
verifier's circuit dealt over a block, checks every link, proves the circuit and checks that proof.

| Block | Circuit | Proved | Checked | Merge's proof |
|---|---|---|---|---|
| 2^9 instances of 2^21 bits | 2^30 bits | 4.3 s | 0.12 s | 472 kB |

The first run came to 2^31 bits and 8.2 to 9.6 s at blocks of 2^8, 2^9 and 2^10. The circuit's own work
is 986 million bits, but a circuit dealt over a block holds a copy of every kind in every instance, and
the hashes with a message of their own shape each had a packing kind with one copy: the lead's first
hash, 17 kB, was a kind of 2^19 bits, 268 million bits over 512 instances. Those messages are now held
in the common holders of an element (`sponge::Kept`, `links_kept`, `rows_kept`), five lanes a copy, and
the absorbing is links as before: the lead's two hashes and the sumchecks' two. The whole fits 2^30 again.

Kinds with one or two copies that remain: the packing of a skip's 64 values (two copies of 2^16 bits),
the last polynomial's (2^15), and small ones. They fit; they are the first place to look if the circuit
grows.

What this is not yet: the public words bound first, the headers and the linear check's target are free
in the circuit, and the proof checked is of a stand-in circuit of a payment's size, not a payment's.
The merge's proof is larger than the proof it checks, 472 kB against 399 kB: one merge saves nothing; the
saving is a block carrying one proof for many payments.

### What who checks a merge does itself (2026-12-10)

A payment's public values are not public ports: the payment's circuit is a composite, and its values are
the constants of its links. So they reach a merge in three places, all of which the checker of the merge
can work out from the transaction alone: the statement's seed (the words bound first), the linear check's
header (it holds the digest of the links), and the linear check's target (the links' constants at the
coordinates drawn).

`Verifier::pins` gives the links that hold the merge circuit's free words to those: the words bound first
but the root, the four headers, and the linear check's settling (the zerocheck's point, the coordinates
drawn, the batching challenge, the point, the slices, the target, what the rounds end at). The settling
is given out by the merge's maker beside its proof, about 120 elements, 4.8 kB a payment; the checker
holds it to the payment's circuit and links with `Settling::holds`. With the pins and `Verifier::links`,
nothing of the merge circuit is free but the proof merged.

Measured in the same test at a payment's size: the settling's walk 0.9 ms (a stand-in circuit with no
links; a payment's links add their weighing), the merge's links and pins made into a wiring 1.7 s, the
merge's proof checked 0.12 s. A settling with another target breaks the pins. The 1.7 s is nearly all the
shape's 2.6 million links, the same for every merge: to be made once and kept, with the pins added.

### Several proofs in one merge (2026-12-10)

`gadgets/merge.rs`: `Merge` is the verifiers of several hidden proofs on one layout, each kind's copies the
first proof's then the next's, with every verifier's links and pins. The verifier's own entry points now
have a form that takes a place in a shared layout (`take_in`, `links_at`, `pins_at`, `fill`).

Measured with `FLOCK_PROOFS` in the same ignored test: the payment-sized proof (399 kB) merged that many
times, every link and pin checked on the dealt witness, the merge proved and its proof checked. 192 bits,
a block of 2^9 instances, this PC.

| Proofs merged | Circuit | Proved | Checked | Merge's proof | Wiring made |
|---|---|---|---|---|---|
| 1 | 2^30 bits | 4.4 s | 0.12 s | 473 kB | 2.2 s |
| 2 | 2^31 bits | 9.2 s | 0.29 s | 496 kB | 4.3 s |
| 4 | 2^32 bits | 24.2 s | 0.78 s | 515 kB | 8.9 s |

So the proof stays near half a megabyte while what it stands for doubles: four payments, 1.6 MB of
proofs, are 515 kB. The proving is a little worse than linear, 4.4, 4.6 and 6.1 s a proof, and so is the
checking, whose cost is weighing the links. The wiring's making is linear and is a shape's: to be made
once for each count merged.

What follows for a block: on one machine a flat merge takes five to six seconds a payment, so 300 payments
are about half an hour, six block times. A block of hundreds needs the merging shared between machines
and a merge of merges, whose proof is not a hidden one (no mask, links over a block, one claim opened) and
is of a 2^30-bit witness and more: its verifier is a variant of this one and is the next piece.

### A merge of a merge (2026-12-10)

A merge's own proof is not a hidden one: it has links over a block, no mask, and one claim opened. Its
verifier is the same pieces with three differences, now a flag of the shape (`Sumchecks::masked`):

- the zerocheck must leave nothing of its claim (the words are linked to zero) where a hidden proof's
  mask took what it left;
- the linear check draws coordinates for the links, which a payment-sized test never did;
- the lead binds the linear check's last state alone, and one claim goes to the opening.

`hidden`'s test `the_verifiers_circuit_checks_a_proof_with_links_and_no_mask` runs it on a real proof with
links (chained multiplications over blocks of 32): the opening closes on the claim, the links and the pins
hold, another target breaks them.

At size, in the ignored test with `FLOCK_AGAIN` (the block the second merge is dealt over):

| Merged | Its witness | Circuit | Proved | Checked | Proof | Its settling |
|---|---|---|---|---|---|---|
| a merge of one payment | 2^30 bits | 2^30 bits | 4.2 s | 0.11 s | 473 kB | 0.11 s |
| a merge of two payments | 2^31 bits | 2^30 bits | 4.2 s | 0.11 s | 472 kB | 0.23 s |

So the tree closes: a merge costs the same to merge again whatever it stands for, about the cost of one
payment, and the proof stays 472 kB. A node of two children is the 9.3 s measured for two proofs.

From these, not measured as a whole: about nine seconds of one machine for each payment in a tree of
twos, so 300 payments in a block time take about ten machines, and nine levels of nine seconds each.

**What is not solved: the settlings.** Who checks a node must hold the child's free words to the child's
statement, headers and settling, and check the settling against the child's circuit and links
(`Settling::holds`: 0.11 to 0.23 s) with the child's wiring made (seconds today). The child's wiring holds
the pins of its own children, so its digest is its own. Done by the block's checker for every node of
the tree this is minutes a block, which defeats the merge. The way through is in the library already and
not yet joined: every merge node has the same links, so their weights' claims fold into one
(`Wiring::fold`), the pins' constants likewise (`fold_constants`), and the folded claim is carried up and
weighed once at the top.

### The settlings: the plan (2026-12-10, provisional)

No new circuit is needed. Every node's settling travels with the block, and the block's checker settles
them all itself, cheaply, because every merge node has the same circuit and the same links.

What a settling's check is made of (`Settling::terminal`, `Settling::constants`):

1. the circuit's form at the point, a walk of the kinds: a millisecond a node;
2. the links' weight at the point, `W(l, w)`: 0.1 to 0.2 s a node if weighed, but `W` hangs on which
   words the links join and not on their constants, so it is one function for every merge node. The
   node is told the weight, `Settling::weighed` gives the claim, all the nodes' claims fold into one
   (`Wiring::fold`, checked by `Wiring::folded`, a sumcheck's rounds), and the one is weighed once;
3. the links' constants at the coordinates drawn, `T(l, b)`, which the target rests on. `T` is linear in
   the constants: the shape's (round constants, fixed zeros and ones), the same for every node, and the
   pins', a node's own. The pins are about 700 words, weighed directly in well under a millisecond; the
   shape's part is told, the claims of it fold (`fold_constants`) and are weighed once.

A pin is a link of one word and a constant, so which words are pinned is the shape's and only the values
are a node's. The wiring's digest, which a node's linear check binds and its parent pins, must then be
cheap to make for a node: the digest of the shape once, then hashed with the node's pins' values. Today it
is one hash of every link (2.6 million); that is the first change.

What a block then carries for N payments: the top proof (472 kB); for each of about 2N nodes its settling
(4.8 kB, most of it the 64 slices) and two elements told; and the folds' rounds. About 10 kB a payment:
300 payments are 3.5 MB where their proofs were 120 MB, and a 20 MB block holds about 1,900 where it
held 49. The checker's work is a few milliseconds a node and two weighings.

Order of work: the compositional digest; the tree's checker as a function (given the top proof, the
transactions and the settlings); a tree of merges made and checked by it in a test; then the block rule
in the node.

### The settlings: the light check, measured (2026-12-10)

Built, in the order of the plan's first two steps:

- **Pins apart from the shape.** `Merge::links` gives the shape's links and then a pin of zero for each word
  pinned; `Merge::values` gives a node's values for them. `Wiring::pinned` sets them, and its digest is the
  unpinned wiring's digest hashed with the values (`Wiring::digest_pinned`), so a node's wiring is bound by
  one small hash. The shape's wiring is made once (2.2 s); a node's own copy is 0.2 s where it was 2.2 s,
  and who only checks needs no copy at all.
- **The pins' part of the constants' sum** alone (`Wiring::pinned_constants`): 778 pins in 0.3 ms.
- **`Settling::pinned`**: the claim of the unpinned wiring's constants, the node's pins weighed beside it.

The checker's path for one merge node, on the real merge of a payment-sized proof: told the links' weight
and the shape's constants' sum, `Settling::weighed` and `Settling::pinned` take **2.5 ms** where
`Settling::holds` took 112 ms, and a wrong word in either is refused. The two claims left fold
(`Wiring::fold`, `fold_constants`): the folds' rounds are 7 kB and are checked in 0.1 ms, and the unpinned
wiring is weighed at what is left, twice, in **113 ms, once for every node of the shape in a block**.

Still to build: the function that walks a whole tree with these (the nodes' statements worked out from the
transactions upward), a tree of several nodes run through it, and the block rule. A tree's shapes: the
leaves' merge, then one shape a level until the sizes repeat, each with its own fold.

### A tree walked by its checker (2026-12-10)

**A proof's statement with no proof in hand.** What a merge's pins hold a child's free words to is now
worked out from the child's circuit and the parameters alone (`verifier::Stated`): the words bound first
(the statement's, and the commitment's own before its root), the zerocheck's header, and the opening's
two headers (`read::headers`, through three small additions to the fork: `deferred_header`,
`batching_header`, `BitCommitment::headers`). The opening's second header turned out to be two: the
opening's and the first fold's batching draw's. The linear check's header is each proof's own
(`lincheck::header_pinned`, from the shape's digest and the pins' values). Both verifier tests hold these
against the bytes the real verifier bound.

**The walk** (`gadgets::tree`). `tree::pins` takes the merges under a top as a tree (`Merged::Leaf` with
the values its statement gives, `Merged::Node` with its shape, what it merges and what is carried of it:
its settling and the two sums told), settles each node lightly, and returns the top's pins; the claims left
are folded by the maker (`tree::fold`) and checked once a shape (`tree::holds`). The top's proof is then
checked whole with those pins.

Run at size (`FLOCK_NODES=2 FLOCK_AGAIN=9`): two merges of a payment-sized proof under one top.

| | |
|---|---|
| The top: two merges merged | 2^31 bits, proved in 8.4 s, checked in 0.20 s, 492 kB |
| The walk of the two merges under it | 6.2 ms |
| The shape's folds checked and its wiring weighed | 119 ms, once |
| Carried of a merge | 6.7 kB (its settling and two elements) |
| The folds' rounds | 7.0 kB a shape |

A wrong weight told is refused by the walk. The pins the walk returns are the ones the top was proved
under, so nothing of the two merges' proofs is read by who checks.

Carried is 6.7 kB a node where the plan said 4.8: a payment costs a block its own settling and about one
merge's, about 13 kB, so 300 payments are about 4 MB and a 20 MB block holds about 1,500.

Not done: the leaves here are still the stand-in proof with its values given (a payment's own statement
and settling, with its links, are not walked); the shapes of a deep tree (one a level until sizes repeat)
are not listed; the block rule.

### A real payment merged, and walked as a leaf (2026-12-10)

The stand-in is no longer the only thing merged. `gadgets::tests`' signed payment (two notes, an ML-DSA
signature over the id, the coin's hashes), proved hidden at the coin's settings, goes through the same
test when `FLOCK_MERGE` gives a block (`FLOCK_MERGE=9`): its proof has links, so the verifier's circuit
draws the links' coordinates and is told the links' target.

| | |
|---|---|
| The payment's proof | 400,813 bytes |
| Its merge | 2^9 instances of 2^21 bits, proved in 4.4 s, checked in 0.12 s, 472 kB |
| Pins of the merge | 873 words (778 for the stand-in, which had no links) |

So a real payment merges at the cost measured for the stand-in.

**A payment as a leaf of the walk.** A payment's links are now a shape's too: every payment of N notes has
the same links, with one pin for each public word last, and the transaction's values pin them
(`crates/proof`'s `wiring`, by `Wiring::pinned`). `tree::pins` then takes a payment as a node whose only
child is the leaf of its stated values. Measured on the signed payment (204,560 links, 76 pins): the
walk returns the pins the merge was proved under in **43 ms a payment**, and the shape's fold and
weighing take 8 ms once. The full settling took 51 to 69 ms, so for a payment the links were never the
dear part: the walk of the payment's own circuit is (it has many kinds of part; a merge has few and takes
2.5 ms). 300 payments are about 13 s of one core, and payments are independent, so it divides over cores.
Cutting it further means folding the circuit's form as the links are folded; not done.

This changes what a payment's proof binds (the links' digest), so proofs made before it no longer check.

### A tree's shapes, from the parameters alone (2026-12-10)

A verifier's circuit was sized from a proof read; now it is sized with no proof in hand, so a node makes
every level's circuit at start-up:

- `read::shape`: the opening's shape (the folds, each round's rows and grinding, the polynomial sent) from
  the commitment's parameters (`BooleanWhirPcs::schedule`, added to the fork). `hidden::claim_shapes`: the
  three claims a hidden proof opens, which coordinates the mask's region fixes.
- `Verifier::of`: the whole verifier of every proof of a circuit under links of a count, hidden or not,
  with what such a proof states. Both verifier tests hold it equal to the shape read from a real proof.
- `tree::Level`: the merge of some proofs of the level under it, dealt over a block, with its links.

Listed for a tree of twos over signed two-note payments at the coin's settings (`FLOCK_LEVELS=2` on the
payment's test):

| Level | Merges | Circuit | Links |
|---|---|---|---|
| 1 | two payments | 2^9 instances of 2^22 bits | 5,215,806 |
| 2 | two merges of level 1 | 2^9 instances of 2^22 bits | 5,009,596 |
| 3, 4, 5 | two merges of the level under | the same circuit and links as level 2 | |

**A tree has two shapes of merge and no more**: the merge of payments, and the merge of merges, which is
its own child from the second level up. So a block's checker weighs two wirings of merges and one of
payments (one for each count of notes), whatever the tree's depth. A level takes 4.4 to 4.8 s to make,
once, when a node starts.

### Two real payments merged and checked end to end in the coin (2026-12-10)

**A merge made from proofs.** `gadgets::taken::Taken` reads a proof (hidden, or a merge's own) into what
its verifier's circuit is given and what the merge's checker is told, replaying the transcript for the
settling; `tree::Level::prove` makes the merge's proof from the proofs taken; `tree::Carried::of` makes
what a block carries of a proof. The tests' inline derivations are now a library's.

**The coin's side** (`crates/proof/src/merge.rs`): `Merger::<N>::new` makes a payment's circuit and links
and the merge of two payments (4.7 s, once); `merge` takes two transactions with their proofs and gives
the merge's proof, what is carried of each payment, and the fold; `checks` takes the two transactions
**without their proofs** and says whether the merge is theirs. The ignored test
`two_payments_are_merged_and_the_merge_is_checked` runs it on two signed spends of the coin's:

| | |
|---|---|
| The two payments' proofs | 799 kB, 11.3 s to make both |
| The merge | 494 kB, **54.7 s to make** |
| Checked from the transactions alone | **0.98 s** |
| Another fee, or another value brought in | refused |

**The merge's time is not the proving.** Of the 54.7 s, proving is about 9 s. The rest is making the
merge's witness: the verifier's own work done in software to fill the circuit's rows, 14.4 s a proof
merged on one thread (timed in the fork's test: rows filled in 14.4 s, dealt into a witness in 0.08 s),
and the remainder in copies of the links and rows. Every figure given before for "the merger's work per
payment" was the proving alone, so it was low by this much: today a payment costs its merger about 27 s,
not 4.4. The filling is plain single-threaded code that was written to be checked, not to be fast: it
runs the opening's pass twice over a copy of all rows, and the proofs of one merge are filled one after
another though they share nothing. It is the next thing to cut.

The check's 0.98 s is mostly a copy of the merge's five million links to set its pins (0.4 s) and the
merge's own proof (0.25 s); the walk of the two payments is under 0.1 s.

### The filling cut, a tree in the coin, and the block rule (2026-12-10)

**The filling.** Timed inside the opening's fill: of 14.4 s a payment-sized proof, 12 s were the queried
rows (each row's path of hashes, its fold and its weight), worked one after another and twice. The rows of
a round share nothing, so `query::fill` now works them side by side and lays them down in order. Filling a
payment-sized proof: **14.4 s to 4.6 s**. The second pass is still run (the weights need challenges drawn
after the rows); cutting it would halve what is left.

**A tree in the coin.** `proof::merge::Merger` now holds both shapes of merge and merges any power of two
of payments, a merge of merges read by `Taken::wired`. Run through the wire bytes and the check a node is
given (`proof::proves`):

| Payments | Made in | Checked in | In the block |
|---|---|---|---|
| 2 | 35 s holding one shape; 57 to 59 s holding both | 1.0 s | 514,583 bytes |
| 4 (two levels) | 190 s: 56 s each pair, 69 s the top | 1.2 s | top proof 491 kB and 6 carried |

Fewer payments, another fee, another value brought in, or a cut byte: refused.

**Memory is now the limit on this PC.** The same merge of two takes 35 s when the merger holds one shape
and 57 s when it holds both, on 32 GB: the second shape's links push the prover into swapping. In the
fork's own test a merge of two is 8.2 s of filling and 8.6 s of proving (14.5 s of proving built for
processors of 2013, as the coin is). So the times above are this PC short of memory, not what the work costs.

**The block rule** is in `docs/block.md`: the header is unchanged, `txs` commits to the merge by its hash,
and the merge is checked last.

### The slow merge found: a witness built for every hash step (2026-12-10, later)

**The memory claim above was wrong.** Watched while it ran, a merge of two peaks at 8.7 GB with 9 GB
free. The time went elsewhere, and neither overflow checks nor the thread count changed it.

**The cause.** To fill a hash's rows the filler needs the state after each piece of a permutation
(three rounds). `sponge::permute` got it by building a whole witness of the rounds' circuit for one
instance: a program compiled, three tables allocated, a parallel loop started, each time, for every piece
of every hash of every opened row. Inside the rows now worked side by side these fought each other, so
in the coin's larger process the filling took 25 s a proof and did not speed up with threads.

**The cure.** `KeccakRounds::after` works the rounds on lanes, tested equal to the circuit's for every
piece. The circuit argument that was only passed down for this is gone from the helpers.

| | Before | After |
|---|---|---|
| Merge of two real payments, in the coin | 59 to 67 s | **18 s** |
| Tree of four, two levels | 190 s | **57 s** |
| The fork's own tests | 96 to 113 s | 36 s |

Four payments in a block: 544,576 bytes (two: 512 kB), so about 15 kB for each payment more. Checked in
1.4 s.

**What is left is the proving.** A merge of two is 2^31 bits and about 16 s to prove on this PC built as
the coin is, and a tree of N payments has N - 1 of them: about 16 s a payment. 300 payments in a 300 s
block is about 16 such PCs side by side.

### Any even count, and merges made after mining (2026-12-10, evening)

**Runs.** A merge is now a list of trees: the payments are cut into the powers of two that make their
count, the greatest first. Six real payments (four, then two): merged in 86 s with the merger made, 1,057 kB
in the block against 2,402 kB of proofs, checked in 2.5 s. A transaction that keeps its proof sits in the
same block and is checked by it.

**Late merges.** A block mined with proofs is accepted with a merge in their place, its ID unchanged; the
fork store makes one for a held block, keeps it, serves the block with it, and deletes the proofs' files
(`docs/block.md`).

**What it saves, worked from the measured sizes, not yet run at this size.** A full block of 49 payments
is 19.6 MB of proofs. Merged: 48 payments in two runs (32 and 16) are two top proofs of about 490 kB and
about 13 kB carried a payment, and the 49th keeps its 400 kB: about 2 MB. So about a tenth, not the
twenty-sixth I gave before from the per-payment figure alone: each run's top proof is a fixed cost. A year
of full 20 MB blocks: about 0.2 TB in place of 2.1 TB. Checking such a block: about 5 s in place of 18 s.
One tree for any count (dummy leaves) would take it to about 1.1 MB a block.

### Live: real payments mined, merged later and synced through two nodes (2026-12-10, night)

On the test network (5 s blocks), on this PC, ports 18551 and 18552, three wallets:

1. Node 1 runs `--archive --merge --mine`. The miner's wallet pays a second wallet; then both pay a third
   at the same moment, and the two payments land in block 30 with their proofs.
2. 45 s later node 1 logs `block 30: a merge stands for its proofs`: the real merge, made in the background
   while it went on mining. Its record is 514,383 bytes against 801 kB of the two proofs.
3. Node 2 starts empty, with node 1 as its peer. It is at the tip 20 s later, having taken block 30 with the
   merge and checked it with the real verifier. It holds 916 kB of proofs for the chain where node 1, which
   has not shed yet, holds 1,202 kB.
4. Stopped and started again, node 2 checks its stored chain, the merged block with it. The third wallet,
   reading through node 2, finds its two payments of 5.

**A fault the run showed.** The wallet refused node 2's chain (`invalid data`): it checked each block
against its header by the hash with the merge in it, which a block merged later does not have. One check now
serves the node and the wallet (`Block::rooted`), and a test holds it for the light form.

Not seen live: the miner's own merge before mining. With blocks 5 s apart a payment is mined long before a
merge of 18 s is ready, which is the rule working as meant: a merge never holds a payment back.

### One tree for any count (2026-12-10, late)

The runs are gone: a merge is one tree again, for any count from two up. The count is filled to a power of
two with the last payment again, and a half that is the same payments as its twin is merged once, taken
twice by the merge above, and carried once in the block. Checking a proof twice proves nothing false, and
the checker fills the list the same way from the transactions, so nothing new is trusted.

| Payments | Leaves | Merged in | In the block | Proofs replaced | Checked in |
|---|---|---|---|---|---|
| 3 | 4 | 41 s | 539 kB | 1,198 kB | 1.4 s |
| 5 | 8 | 94 s | 578 kB | 1,998 kB | 1.8 s |
| 8 | 8 | 131 s | 603 kB | 3,198 kB | 1.8 s |

Eight is the first tree of three levels run on real payments. Six payments in runs were 1,057 kB; five in
one tree are 578 kB. Worked from these (490 kB and about 14 kB a payment), not yet run: a full block of 49
payments is about 1.2 MB in place of 19.6 MB, a sixteenth, and a year of full blocks about 0.13 TB in place
of 2.1 TB.

### A full block merged for real (2026-12-10, late)

49 real payments, the most a 20 MB block holds, filled to 64 leaves, on this PC:

| | |
|---|---|
| The payments' proofs | 19,590 kB, proved in 268 s |
| Merged in | 907 s (15 min), 18.5 s a payment |
| In the block | 1,172 kB: a seventeenth |
| Checked from the transactions alone | 5.1 s |

So the worked figure (about 1.2 MB) holds: a year of full blocks is about 0.12 TB in place of 2.1 TB.
Peak memory was not measured in this run.

**The test, not the merge, was wrong.** The run ended on a failed assertion: the merge of 49 also checked
as a merge of the first 48. Every payment of the test was the same transaction, so the 48th filling the
tree states exactly what the 49th did. The test's payments are now each another transaction (`not_before`),
and with them a list one short is refused (run with four). In a block two payments cannot state the same:
they would spend the same notes.

### Payments of 4 and 16 notes (2026-12-10, late)

The merger no longer knows the count of notes: there is one for each shape, each made when first asked for,
and a merge is one tree for each shape the payments have. A payment alone in its shape keeps its proof.

| Payments | Proofs | In the block | Merged in | Checked in |
|---|---|---|---|---|
| 2 of 4 notes | 838 kB | 513 kB | 27 s | 1.1 s |
| 2 of 16 notes | 839 kB | 512 kB | 27 s | 1.2 s |
| 3 of 2 notes and 2 of 4 | 2,042 kB | 1,051 kB | 92 s | 2.2 s |

A payment of 4 or 16 notes is proved in about 10 s (a payment of 2 in 6 s) and merges as fast as one of 2.
Each shape in a block costs its own top proof of about 490 kB, so a block of all three shapes is about 1 MB
more than one of a single shape. Each merger is several gigabytes while it is held; all three at once was
not measured.

### Many machines (2026-12-10, night)

A merge is cut into jobs (`merge::merged_by`, `merge::work`): the leaves in twos, then the merges in twos,
each round's jobs at once; a part made once serves its twins. A `merger` program does jobs over TCP and the
node hands them out with `--mergers`.

- Five real payments cut into six jobs and done one at a time here: the same merge (579 kB), checked.
- The same through two `merger` programs on this PC, jobs two at a time: the same merge, checked. 153 s
  against 94 s for one process: two provers on the same cores, each job 45 s in place of 18 s. So one PC
  shows the jobs and the links work and says nothing of the gain.
- Live on the test network: the node gave a waiting pair, then block 79's pair, to a merger, and stored
  the merge.

A job is 0.4 to 1.1 MB out and 0.5 MB back. Not run: more than one machine.
