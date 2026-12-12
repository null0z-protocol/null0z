# Proof system benchmarks (2026-12-06)

Machine: AMD Ryzen 7 8700F (8 cores, 16 threads), 32 GB RAM, Windows 11, Rust 1.100.1 (GNU host), built with
`-C target-cpu=native`. One run per setting: treat times as rough. The programs are in `tools/bench/plonky3/`.

## Which systems can reach the target at all

The target is 256-bit **proven** soundness (spec: "Cryptographic stack"). Plonky3's own soundness analysis
(`p3-security`: unique-decoding and Johnson-bound regimes, no conjectures), run by `tools/bench/plonky3/coin_soundness.rs`
with placeholder circuit numbers (4,000 constraints of degree 3, 2^20 rows, 200 batched columns, 512-bit Merkle
hash, 16 bits of query grinding), gives the fewest FRI queries that reach a proven level:

| Field FRI works over | Bits | Blowup | Queries for 128 proven | Queries for 256 proven |
|---|---|---|---|---|
| BabyBear or KoalaBear, degree-4 extension | 124 | any | never | never |
| Goldilocks, degree-2 extension | 128 | any | never | never |
| Mersenne31, degree-4 (Stwo's QM31) | 124 | any | never | never |
| BabyBear, degree-8 extension | 248 | 8 | 75 | never |
| Goldilocks, degree-5 extension | 320 | 2 / 4 / 8 / 16 | 225 / 113 / 75 / 57 | 481 / 241 / 161 / 121 |

- **Stwo** works over QM31 (124 bits): it cannot reach 256 proven bits, or even 128, without a different field,
  which would be a fork. Not built.
- **Binius64** (the successor of the archived Binius) works over GF(2^128) and fixes `SECURITY_BITS = 96` in its
  verifier (`crates/verifier/src/verify.rs`). Same limit. Not built.
- **Plonky3** has a Goldilocks degree-5 extension (320 bits). It is the only one of the three that can be set up for
  the target without a fork, so it is the one measured.

## Plonky3: proving Keccak-f[1600]

`tools/bench/plonky3/coin_keccak.rs`: Plonky3's Keccak AIR over Goldilocks; Merkle trees hashed by a Keccak sponge at
SHAKE256's rate (17 lanes). Plonky3 commit `0d803737`. 1,365 permutations is a stand-in for the hashing in one
2-input, 2-output spend (40 tree levels, commitments, nullifier, owner tag and ML-DSA's SHAKE expansion per input);
it leaves out ML-DSA's arithmetic, SHA-256 and everything else.

| Extension | Merkle digest | Blowup | Queries | Proven bits (calculator) | Prove | Verify | Proof |
|---|---|---|---|---|---|---|---|
| degree 2 | 256 bits | 2 | 100 | below 128 (stock benchmark setting) | 4.1 s | 27 ms | 2.4 MB |
| degree 5 | 512 bits | 2 | 481 | 256 | 4.7 s | 53 ms | 11.8 MB |
| degree 5 | 512 bits | 4 | 241 | 256 | 7.6 s | 41 ms | 6.3 MB |
| degree 5 | 512 bits | 8 | 161 | 256 | 13.4 s | 38 ms | 4.5 MB |
| degree 5 | 512 bits | 16 | 121 | 256 | 28.3 s | 33 ms | 3.6 MB |

Scaling at degree 5, blowup 8, 161 queries:

| Permutations | Prove | Verify | Proof |
|---|---|---|---|
| 85 | 0.7 s | 33 ms | 4.0 MB |
| 341 | 2.8 s | 34 ms | 4.2 MB |
| 1,365 | 13.4 s | 38 ms | 4.5 MB |
| 4,095 | 238 s | 41 ms | 4.8 MB |

## What it means

1. **A proof is about 4 MB at the target, however little it proves.** The size comes from the circuit's width (the
   Keccak AIR has thousands of columns, each opened at every query) times the queries 256 proven bits need. A block
   is 800,000 bytes, so a per-transaction proof does not fit even alone. The spec's "each transaction keeps its own
   proof, no recursion at launch" cannot work at this soundness.
2. **Verification is cheap**: 33 to 53 ms a proof. Checking a block is not the bottleneck.
3. **Proving the hashing alone takes about 13 seconds** on an 8-core desktop at blowup 8, before ML-DSA's arithmetic
   and SHA-256 are added. Time grows faster than the work at 4,095 permutations (238 s), which suggests memory
   pressure. Phones are out of reach for now.
4. **None of these proofs is zero-knowledge yet.** The benchmark measures soundness settings only; hiding the
   witness (required for privacy) adds randomness to the trace and commitments, and costs more.

## Options for the owner

- **A. Recursion per block (recommended to study).** Each transaction proof is checked by a second, narrow circuit,
  and the block carries one aggregated proof. A narrower final circuit means fewer opened columns, so a smaller
  proof. Cost: the recursion circuit is more code to audit (threat 1), and miners must aggregate. Plonky3 has a
  separate recursion project; whether its final proof at 256 proven bits fits a block is unmeasured.
- **B. Much larger blocks.** At about 4.5 MB a transaction, a block of 50 MB would hold about 10 transactions a
  block. Not a usable payment network.
- **C. Lower the proven target.** Using conjectured instead of proven soundness at 256 bits needs far fewer
  queries (the calculator shows 161 queries already give about 496 conjectured bits); proofs shrink roughly in
  proportion. This gives up the spec's "proven, not conjectured" rule.
- **D. A narrower hashing circuit.** Proof size tracks width, so a Keccak AIR with fewer columns and more rows
  would shrink every proof. Engineering work inside Plonky3, unmeasured.

Not measured yet: ML-DSA-87 verification inside a circuit, SHA-256 at the target, WHIR (Plonky3's other
commitment scheme, built for smaller proofs), zero-knowledge mode, recursion.

## WHIR (added the same day)

`tools/bench/plonky3/coin_whir.rs`: Plonky3's WHIR commitment scheme at the coin's settings: Goldilocks with a degree-5
extension, Keccak Merkle trees at SHAKE256's rate with 512-bit digests, 16 bits of grinding, 256-bit target. WHIR's
configuration takes the field size into account and refuses a target the field cannot reach; `JohnsonBound` is its
proven regime (no conjectures), `UniqueDecoding` the most conservative, `CapacityBound` conjectured. It commits one
polynomial of 2^VARS values and opens it at one point. This is the commitment scheme alone, not a whole proof: a
STARK built on it adds the circuit's own checks (sumcheck rounds) on top. Single runs.

| Values | Regime | Starting rate | Fold | Prove | Verify | Proof |
|---|---|---|---|---|---|---|
| 2^19 | Johnson (proven) | 1/2 | 4 | 0.18 s | 1.9 ms | 615 KB |
| 2^19 | Johnson (proven) | 1/4 | 4 | 0.25 s | 1.5 ms | 457 KB |
| 2^19 | Johnson (proven) | 1/8 | 4 | 0.43 s | 1.3 ms | 390 KB |
| 2^19 | Johnson (proven) | 1/16 | 4 | 0.78 s | 1.3 ms | 351 KB |
| 2^19 | Johnson (proven) | 1/8 | 5 | 0.35 s | 1.3 ms | 384 KB |
| 2^19 | unique decoding (proven) | 1/8 | 4 | 0.42 s | 3.6 ms | 1,101 KB |
| 2^19 | capacity (conjectured) | 1/8 | 4 | 0.40 s | 0.7 ms | 209 KB |
| 2^23 | Johnson (proven) | 1/8 | 4 | 8.7 s | 2.1 ms | 547 KB |
| 2^26 | Johnson (proven) | 1/8 | 4 | 107 s | 164 ms | 640 KB |

2^19 values is about the size of the 8-column test circuit; 2^26 is about the size of the 1,365-permutation Keccak
trace.

**What it means.** At the same 256 proven bits, WHIR's commitment is about 0.35 to 0.65 MB where FRI's whole proof
was 3.6 to 4.8 MB: roughly seven times smaller. Proving the largest size took 107 s against FRI's 13 s, but the
two are not like for like (FRI's run proves a whole Keccak circuit, WHIR's commits one long column), so speed needs
a real comparison. Still unmeasured: a whole proof over WHIR (Plonky3's multilinear STARK side), zero-knowledge
WHIR (HVZK-WHIR), the real spend circuit.

**For block size.** (Superseded by the whole-proof measurement below.) If a whole spend proof lands near 0.5 to
0.8 MB proven, 5-minute blocks give roughly:

| Data budget | Block | Payments a block | Payments a day |
|---|---|---|---|
| Bitcoin's | 2 MB | 2 to 4 | 600 to 1,150 |
| 5x Bitcoin | 10 MB | 12 to 20 | 3,500 to 5,800 |
| 10x Bitcoin | 20 MB | 25 to 40 | 7,200 to 11,500 |

## A whole proof over WHIR (2026-12-06)

`tools/bench/plonky3/coin_proof.rs`: Plonky3's multilinear STARK (`p3-multi-stark`, SuperSpartan-style: one sumcheck over
the constraints, then one WHIR opening of the committed trace) proving the same Keccak AIR as the FRI runs above
(2,633 columns, 24 rows a permutation), with the same settings as the WHIR runs: Goldilocks degree-5, Keccak Merkle
trees at SHAKE256's rate with 512-bit digests, 16 bits of grinding, Johnson bound (proven), folding 4. Every proof
was verified. Single runs.

| Permutations | Trace values | WHIR level | Starting rate | Prove | Verify | Proof |
|---|---|---|---|---|---|---|
| 85 | 2^23 | 256 | 1/2 | 0.9 s | 31 ms | 1.12 MB |
| 85 | 2^23 | 256 | 1/4 | 1.3 s | 30 ms | 0.86 MB |
| 85 | 2^23 | 256 | 1/8 | 2.1 s | 31 ms | 0.76 MB |
| 85 | 2^23 | 256 | 1/16 | 3.8 s | 31 ms | 0.70 MB |
| 341 | 2^25 | 256 | 1/2 | 3.0 s | 32 ms | 1.26 MB |
| 341 | 2^25 | 256 | 1/4 | 4.3 s | 46 ms | 0.93 MB |
| 341 | 2^25 | 256 | 1/8 | 8.3 s | 29 ms | 0.82 MB |
| 341 | 2^25 | 256 | 1/16 | 41.9 s | 46 ms | 0.75 MB |
| 1,365 | 2^27 | 260 | 1/2 | 11.9 s | 32 ms | 1.45 MB |
| 1,365 | 2^27 | 260 | 1/4 | 19.4 s | 42 ms | 1.07 MB |
| 1,365 | 2^27 | 260 | 1/8 | 204 s | 70 ms | 0.94 MB |
| 1,365 | 2^27 | 260 | 1/4, folding 6 | 13.7 s | 54 ms | 1.16 MB |
| 1,365 | 2^27 | 256, capacity (conjectured) | 1/4 | 18.3 s | 34 ms | 0.65 MB |

4,095 permutations at rate 1/4 ran out of memory (a single 8 GB allocation failed on the 32 GB machine).

**Security, by the prover's own report** (`p3_multi_stark::security_report`, 1,365 permutations, rate 1/8, level 260):
constraint batching 301 bits, zerocheck 309, constraint sumcheck 307, WHIR opening 257.4. Asking WHIR for 256 gives
an opening of 253.9 bits, because the opening is batched over the trace's columns; asking for 260 puts every
algebraic term above 256. The report then adds the hash's collision term, which the benchmark states as 256 bits
(512-bit digests), so its union bound reads 255.6: a 2^-256 hash term plus anything is just under 256. That 255.6 is an
artefact of adding two different kinds of number, and longer digests would not change it; see "The 255.6-bit
reading" below. The benchmark's transcript hash is Keccak-256 (Plonky3's stock challenger),
where the coin would use SHAKE256 with a 512-bit state; that does not change the proof's size.

**What it means.**

1. **A whole proof is about 1 MB, not 0.5 MB.** At 256 proven bits the full-size run is 0.94 MB (rate 1/8), 1.07 MB
   (rate 1/4) or 1.45 MB (rate 1/2). The opening is all of it: the sumcheck is 2.5 KB. It is larger than the
   commitment-alone runs above (0.55 to 0.64 MB at similar sizes) because one opening now covers 2,633 columns; a
   narrower circuit would give some of that back (not measured).
2. **Proving is fast until memory runs out.** 12 to 19 s for the hashing of one spend at rates 1/2 and 1/4, about
   the same as FRI's 13 s, for a proof a quarter of FRI's size. Rate 1/8 took 204 s at full size: the codeword alone is
   8.6 GB, so the machine was short of memory, not of speed. Rate 1/4 is the practical setting on a 32 GB desktop.
3. **Verification stays cheap**: 30 to 70 ms.
4. **Still not zero-knowledge.** `p3-multi-stark` says so itself ("nothing this backend accepts hides anything").
   Plonky3 has a zero-knowledge WHIR (`whir/src/pcs/zk`) and masked sumchecks (`sumcheck/src/zk`), but the
   multilinear STARK does not use them yet. A private spend proof needs that wiring, or another prover over the
   same commitment; its cost in size is unmeasured.
5. **Still the stand-in circuit.** Keccak only: no ML-DSA arithmetic, no SHA-256, no balance or range checks.

**For block size**, at 1.07 MB a proof (rate 1/4) plus 4,918 B for the rest of a 2-input, 2-output transaction:

| Block | Transactions a block | Transactions a day | Payments a day at 5 a transaction |
|---|---|---|---|
| 10 MB | 9 | 2,600 | 13,000 |
| 20 MB (current, provisional) | 18 | 5,200 | 26,000 |
| 40 MB | 37 | 10,700 | 53,000 |

At rate 1/8 (0.94 MB) a 20 MB block holds 21, for ten times the proving time on this machine.

## What zero knowledge costs (2026-12-06)

`tools/bench/plonky3/coin_zk.rs` runs Plonky3's hiding WHIR (`whir/src/pcs/zk`, HVZK-WHIR, eprint 2026/391) with the
settings of `coin_whir.rs`, so the two differ only in hiding. One polynomial of 2^27 evaluations (the size of the
whole-proof run above), one opening, level 260 so the report reads 256 bits, Johnson bound, 16 grinding bits, mask
message 16 at rate 2^-8. Single runs, Ryzen 7 8700F.

| Rate | Fold | Hiding: proof | Hiding: prove | Hiding: verify | Plain: proof | Plain: prove | Added |
|---|---|---|---|---|---|---|---|
| 1/4 | 6 | 1.88 MB | 38 s | 9 ms | 0.95 MB | 47 s | 0.93 MB |
| 1/4 | 4 | 2.15 MB | 46 s | 13 ms | 0.86 MB | 69 s | 1.29 MB |
| 1/2 | 6 | 2.35 MB | 9 s | 15 ms | 1.39 MB | 24 s | 0.96 MB |
| 1/2 | 4 | 2.55 MB | 10 s | 18 ms | 1.24 MB | 41 s | 1.31 MB |

For comparison, hiding at rate 1/4, fold 6: 0.96 MB with conjectured soundness (capacity bound) at 256 bits, and
0.93 MB with proven soundness at 128 bits.

Smaller runs (2^19, 2^23) show the same thing: hiding adds 0.8 to 1.3 MB whatever the size, so it is close to a
fixed cost. The mask settings move it little (2^23, rate 1/4, fold 4: 1.68 to 2.01 MB across mask lengths 3 to 64
and mask rates 2^-3 to 2^-10; only a mask rate of 1/2 is bad, 3.5 MB). Folding 6 variables a round is best for the
hiding prover; 8 is worse (2.39 MB at 2^23).

**What it means.**

1. **A private proof is about 2 MB at 256 proven bits, not 1 MB.** The whole-proof run above (1.07 MB, one opening
   over 2,633 columns) plus 0.9 to 1.3 MB for hiding gives 2.0 to 2.4 MB. A 20 MB block then holds 8 to 10
   transactions, a 40 MB block 17 to 20.
2. **This is an estimate, not a measured private proof.** Hiding WHIR is not wired into `p3-multi-stark`; the masked
   sumcheck's own cost is not included (the plain sumcheck is 2.5 KB, so it should be small); the circuit is still
   the Keccak stand-in.
3. **The hiding is honest-verifier zero knowledge, and unfinished.** The library says its hiding security reports
   are "diagnostic only" and that the full hiding reduction "remains unavailable". Nothing here is a certificate
   that the proof hides the witness. That is a question for the external cryptographers before any use.
4. **The level is what costs.** The same hiding proof is 0.93 MB at 128 proven bits and 0.96 MB at 256 conjectured
   bits. Other coins' figures are at those lower levels (for example 0.63 MB at 163 classical proven bits with
   Poseidon2 trees), so they are not comparable to ours without saying so.

## The 255.6-bit reading (2026-12-06)

The report's union bound treats the hash as one more term of error 2^-256 and adds it to the algebraic error
(2^-257.8 at level 260, rate 1/4): 2^-256 + 2^-257.8 = 2^-255.6. Checked by stating the hash term as 400 bits
instead: the report then reads 257.8, the WHIR opening alone.

The two terms are not the same kind of thing. The algebraic error is per hash query: after q queries a cheating
prover has succeeded with probability at most q * 2^-257.8. A collision is not per query: after q queries its
probability is about q^2 / 2^513 (birthday bound on 512 bits), which is negligible until q nears 2^256 and then
rises to a constant. A hash with "256-bit collision resistance" in NIST's sense has exactly this shape, so the
report's 2^-256 is the hash's rating, not an error that is paid on every query.

Adding the two properly, the expected work to forge is the q at which q * 2^-257.8 + c * q^2 / 2^512 reaches 1:

| Constant c in the hash term | Work to forge | With the algebraic level raised to 264 |
|---|---|---|
| 1/2 (plain birthday bound) | 2^256.2 | 2^256.5 |
| 1 | 2^255.8 | 2^256.0 |
| 3.5 (the published theorem, below) | 2^255.0 | 2^255.1 |
| 4 (3.5 plus SHAKE256 standing in for a random oracle) | 2^254.9 | 2^255.0 |

So the proof is as strong as SHAKE256 itself, to within a bit either way, and the bit depends on a proof-technique
constant, not on a known attack.

**Longer digests cannot help.** SHAKE256's capacity is 512 bits, so any use of it, whatever the output length, has
collisions in its internal state after about 2^256 queries. No NIST hash does better: SHA3-512 has a larger
capacity but a 512-bit output. Going past 256 collision bits needs a non-standard Keccak instance, which the hash
rule forbids, and would buy under one bit.

**Raising the algebraic level is nearly free but gains little.** Level 261 gives 258.9 bits for 10 KB more, level
264 gives 261.3 for 17 KB more (1.075 MB to 1.092 MB): at most 0.3 bits of work, as the table shows.

**Resolution.** The target is met as NIST counts it: every algebraic term at or above 257 bits per query, so their
sum stays under 2^-256, and a hash rated at 256 collision bits. The spec now states the target in those two parts.

### The constant, from the literature

Chiesa and Yogev, "Building Cryptographic Proofs from Hash Functions" (the textbook of this field, version of
2026-03-25, snargsbook.org), Theorem 25.2.1: a proof made non-interactive the way ours is (Merkle commitments plus
a hash chain for the verifier's randomness, the BCS transformation) has, against a prover making t hash queries,

    error <= state-restoration error of the interactive proof + 3.5 * t^2 / 2^lambda

where lambda is the hash output length in bits (512 here). The 3.5 covers both the Merkle trees (Lemma 18.5.10)
and the hash chain; it holds once t is at least about twice the proof's length times its logarithm, which any
attack near 2^255 queries is. The original paper (Ben-Sasson, Chiesa, Spooner 2016) states it as O(t^2 / 2^lambda).

Theorem 31.2.1 of the same book gives the first term: state-restoration error <= (t + k) * round-by-round error,
with k the number of rounds. WHIR's analysis is round-by-round, so this is the q * 2^-257.8 used above.

SHAKE256 is not a random oracle, and the sponge's own proof (Bertoni, Daemen, Peeters, Van Assche, Eurocrypt
2008, Theorem 2) adds at most about N^2 / 2^(c+1) for N permutation calls and capacity c = 512: half a unit of c.

So the proven figure is 2^255.0 work, 2^254.9 with the sponge term. The textbook's own parameter rule
(Section 28.3.2, lambda = 2 * bits + 3) says the same from the other side: 512-bit digests prove 254.5 bits, and
256 proven bits would need 515-bit digests and a capacity to match, which no NIST hash has.

What this is and is not. It is an upper bound that a proof technique reaches, not an attack: the best known
attack on the hashing is still a plain collision, 2^256 work (the c = 1/2 row). The theorem is classical; the
quantum version (Chiesa, Manohar, Spooner 2019) is O(t^2 * error + t^3 / 2^lambda), which with 512-bit digests
leaves the hash term at about 2^170 quantum queries and the algebraic term at 128 bits, the floor the spec
already states. Not found in print: a tight (matching attack) constant for multi-round proofs; Chiesa and Yogev's
tight analysis (2021) covers Micali's one-round construction only.

### A wider Keccak, studied (2026-12-06)

What it would take. With digest length d and capacity c the hash term is 3.5 * t^2 / 2^d + t^2 / 2^(c+1). For the
work to forge to pass 2^256 with the algebraic term at 2^-257.8, d must be at least about 516 bits.

| Hash for the proof's trees and transcript | Permutations per tree node | Proven work to forge |
|---|---|---|
| SHAKE256, 512-bit digests (today) | 1 | 2^255.0 |
| Keccak capacity 544, 520-bit (65-byte) digests | 1 (two digests are 130 bytes, the rate is 132) | 2^257.6 |
| Keccak capacity 576, 576-bit digests (whole 64-bit words) | 2 (144 bytes, the rate is 128) | 2^257.8, the algebraic term |

Measured, the third row (`tools/bench/plonky3/coin_wide.rs`, the same run as above: 1,365 permutations, rate 1/4,
fold 4, level 260): proof 1,158,916 bytes against 1,074,959 (8% more), verify 81 ms against 74 ms, prove 222 s
against 30 s. Two permutations per node explain a doubling of the tree hashing; the rest of the proving time is
probably this checkout's fast Keccak path not covering the wider shape (not confirmed). The second row was not
measured, since Plonky3's trees work in whole 64-bit words; by size of digest it would add about 1.6% and no time.

Only the proof system's own hashing would change. The commitment tree, nullifiers and block IDs rest on plain
collision resistance, where a break is a collision and nothing is lost in the proof, so SHAKE256 stays there.

What the tight analysis says (Chiesa and Yogev, "Tight Security Bounds for Micali's SNARGs", 2021, read in full).
The earlier bound for Micali's one-round construction was t * error + 4 * t^2 / 2^lambda. They show that when
every tree node's hash input also names its position in the tree, one collision no longer forges anything: it
only doubles the prover's chance. The hash term becomes C * t / 2^lambda with C about 12 times the proof's length
in bits, and they give attacks that nearly match. Two limits: the theorem holds only while lambda >= 2 log t + 6,
which for 512-bit digests is t up to 2^253, and it is proved for one-round proofs; the multi-round case is "left
for future work". So it does not prove 256 bits for us either, and it too would need about 518-bit digests.

Conclusion. Every route to 256 proven bits leaves FIPS 202 for a Keccak instance with no official test vectors
and no other user, to close a gap that is a property of the proofs and not of any attack. Recommendation: do not
widen; state the hashing part of the target as 256 bits against the best known attack, 255 proven (253 by the
tight route). Worth taking from the paper whatever is decided: put each node's position into the hash input of
the proof's Merkle trees. Two 64-byte digests leave 8 bytes of SHAKE256's 136-byte rate, so a position fits
without a second permutation, and it removes the reuse of one collision across a tree.

## Small circuits: how fast a payment can be made (2026-12-06)

Question: what limits an "instant" payment, the proving time, the proof size or the block time? Same machine and
settings as above (level 260, Johnson bound, fold 4, 16 grinding bits, 16 threads). `coin_proof` is the whole proof
without zero knowledge; `coin_zk` is the hiding commitment alone.

| Keccak permutations | Variables | Whole proof, rate 1 | Whole proof, rate 2 | Hiding commitment, rate 1 | Hiding commitment, rate 2 |
|---|---|---|---|---|---|
| 42  | 22 | 0.45 s, 1.02 MB | 0.61 s, 0.79 MB | 0.31 s, 1.76 MB | 0.48 s, 1.48 MB |
| 85  | 23 | 0.83 s, 1.13 MB | 1.11 s, 0.87 MB | 0.63 s, 2.11 MB | 0.96 s, 1.81 MB |
| 170 | 24 | 1.52 s, 1.21 MB | 2.19 s, 0.91 MB | 1.24 s, 2.17 MB | 1.86 s, 1.85 MB |
| 341 | 25 | 2.92 s, 1.27 MB | 4.28 s, 0.95 MB | 2.43 s, 2.24 MB | 4.05 s, 1.88 MB |
| 682 | 26 | 5.87 s, 1.34 MB | 8.64 s, 0.99 MB | 5.21 s, 2.30 MB | 8.56 s, 1.92 MB |

Verification is 8 to 42 ms throughout.

What it shows:

- Proving time doubles with the circuit; proof size hardly moves (the queries are a fixed cost). A circuit 16 times
  smaller proves 13 times faster and is only 24% smaller.
- Estimated circuit sizes, by counting hashes in the spec (not built, so treat as a guess): a 2-input, 2-output
  spend without the signature is about 110 permutations (24 variables); one ML-DSA-87 verification is about 315
  more (matrix expansion 280, public-key hash 20, challenge 10), plus arithmetic that is small beside them. With
  one signature per transaction the whole spend is about 470 permutations (26 variables).
- So on this desktop a full payment should prove in roughly 6 to 10 s at rate 1, and a payment that needs no
  ML-DSA check in roughly 1.5 to 3 s. Phones are unmeasured and will be several times slower.
- Proving time is therefore not the wall. Proof size is: about 2 MB with zero knowledge whatever the circuit, so a
  20 MB block holds about 10 payments however fast they are made.

Rule this suggests for the circuit: verify one ML-DSA signature per transaction, not one per input (all inputs of a
wallet share the spend key), or the 4/4 and 16/16 shapes pay 315 permutations per input.

## The spend circuit as built, without the signature (2026-12-07)

The circuit in `crates/proof` (every input and output, locks, balance; no ML-DSA-87 check, no zero knowledge),
padded to each shape with dummy inputs and outputs of value 0, proven at 256 bits and sent through its wire format.
One run each on this desktop, in a test build (optimized, overflow checks on), so the times are rough.

| Shape | Rows | Proof | Proving, 1 thread | Proving, 16 threads | Verifying |
|---|---|---|---|---|---|
| 2 in, 2 out   | 4,096  | 1.03 MB | 27 s  | 4.6 s | 0.12 s |
| 4 in, 4 out   | 8,192  | 1.07 MB | 58 s  | 9.4 s | 0.13 s |
| 16 in, 16 out | 32,768 | 1.19 MB | 308 s | 44 s  | 0.19 s |

What it shows:

- Size is as estimated: about 1 MB, growing 16% from the smallest shape to the largest. A proof's size moves by a
  few KB from run to run.
- Threads matter: Plonky3 proves on one thread unless its `parallel` feature (the `rayon` crate) is on. The
  earlier measurements had it on; the crate did not until now. With it the smallest shape proves in under 5 s.
- 44 s for a 16/16 payment is slow but usable for what that shape is for (an exchange or pool paying many). The
  trace is 4,077 columns, just under the 4,096 where the committed table doubles: the signature's columns must
  go in a table of their own or reuse these.
- Verifying includes building the verifier's keys each time; a node would build them once per shape.

## The spend proof with zero knowledge (2026-12-08)

The circuit above under the hiding prover of `crates/proof/src/hide.rs` (`zero-knowledge.md`): the committed table
is 4,096 columns by the rows (2^24 values at 2 in, 2 out, with the spare rows; measured with 64 of them, now 288, the table's size unchanged), opened at 25 points. Single runs,
this desktop, 16 threads, optimized test build. "Count" is Plonky3's `hiding_base_case_security_report`, round by
round, which upstream calls diagnostic and not a certificate.

| Bound | Level | Fold | Rate | Mask rate | Mask length | Proof | Prove | Verify | Count |
|---|---|---|---|---|---|---|---|---|---|
| Johnson | 260 | 4 | 1/4 | 1/2 | 4 | 3.95 MB | 6.0 s | 0.23 s | 197.6 |
| Unique  | 276 | 4 | 1/4 | 1/2 | 4 | 5.65 MB | 6.4 s | 0.32 s | 260.3 |
| Unique  | 276 | 6 | 1/4 | 1/4 | 4 | 4.43 MB | 5.7 s | 0.11 s | 260.3 |
| **Unique** | **272** | **6** | **1/4** | **1/4** | **4** | **4.39 MB** | **5.2 s** | **0.11 s** | **256.28** |
| Unique  | 272 | 6 | 1/4 | 1/8 | 4 | 4.38 MB | 6.4 s | 0.08 s | 256.28 |
| Unique  | 272 | 6 | 1/8 | 1/4 | 4 | 4.38 MB | 8.1 s | 0.11 s | 256.6 |
| Unique  | 272 | 6 | 1/2 | 1/4 | 4 | 4.59 MB | 4.4 s | 0.13 s | 256.5 |
| Unique  | 272 | 5 | 1/4 | 1/4 | 4 | 4.63 MB | 5.8 s | 0.14 s | 256.28 |
| Unique  | 272 | 7 | 1/4 | 1/4 | 4 | 5.95 MB | 5.4 s | 0.19 s | 256.5 |
| Unique  | 272 | 6 | 1/4 | 1/4 | 3 | 4.37 MB | 5.2 s | 0.11 s | 256.28 |

The row in bold is what the crate uses. At 16 in, 16 out (2^27 values, 31 points) it gives 6.10 MB, 77 s to prove
and 0.2 s to verify.

What it shows:

- **A private proof is 4.4 MB, not the 2 MB estimated on 2026-12-06.** That estimate ran the hiding commitment at
  the Johnson bound and read the plain commitment's report. The hiding commitment's own count at that bound is
  197.6 bits there, and over levels 260 to 272, both folds and mask codes from length 4 at rate 1/4 to length 64
  at rate 1/256 it never passes 230: the list terms of the hiding part run out of field (2^320). Only unique
  decoding reaches 256, at level 272, and unique decoding needs about twice the queries.
- Of the 4.39 MB, 4.05 MB is the commitment's opening and 0.33 MB the 8,192 values the zerocheck ends in.
- Nothing among the settings moves the size by more than a few percent from the bold row except the level.
- Proving is no slower than without hiding (5.2 s against 4.6 s); verifying is the same.
- A 20 MB block holds 4 such proofs. Smaller would need a lower level, a larger extension field with the Johnson
  bound (not tried: Plonky3 has no larger extension of Goldilocks), or another proof system.

## The level against the size (2026-12-08)

The owner asked for faster and lighter payments. The real spend proof, 2 inputs and 2 outputs, fold 6, 512-bit
tree hashes, single runs on the same machine while another program mined on one thread. "Count" is upstream's own
of its hiding commitment.

| Level | Regime | Rate | Count | Proof | Prove | Verify |
|---|---|---|---|---|---|---|
| 256 | unique decoding | 1/4 | 256.3 | 4.38 MB | 5.4 s | 106 ms |
| 256 | unique decoding | 1/2 | 256.5 | 4.58 MB | 4.8 s | 124 ms |
| 256 | Johnson | 1/4 | 229.4 (short of it) | 2.43 MB | 5.0 s | 57 ms |
| 192 | unique decoding | 1/4 | 192.5 | 3.47 MB | 5.4 s | 72 ms |
| **192** | **Johnson** | **1/4** | **195.5** | **1.88 MB** | **5.2 s** | **45 ms** |
| 192 | Johnson | 1/2 | 192.3 | 2.22 MB | 4.2 s | 46 ms |
| 192 | Johnson | 1/8 | 195.7 | 1.76 MB | 7.4 s | 40 ms |
| 192 | Johnson, fold 4 | 1/4 | 179.6 (short of it) | 2.24 MB | 6.4 s | 48 ms |
| 128 | unique decoding | 1/4 | 128.8 | 2.45 MB | 5.1 s | 40 ms |
| 128 | Johnson | 1/4 | 130.3 | 1.43 MB | 5.2 s | 24 ms |
| 128 | Johnson, 256-bit tree hashes | 1/4 | 130.3 | 1.20 MB | 5.2 s | 24 ms |

- **The level sets the size and nothing else does much.** The bold row is the setting taken (provisional): 1.87 MB
  as built, 2.37 MB and 64 s at 16 inputs and 16 outputs. A 20 MB block holds 10.
- **No setting makes proving faster.** It is about 5 s at every level: the time goes into the table (its
  commitment and the sumcheck), not the queries. Built for processors with AVX2 (`-C target-cpu=x86-64-v3`) it is
  4.5 s, about a sixth less; not taken, since the programs would then not start on older and cheaper processors.
  Faster needs a smaller table, which is work on the circuit.

## Where a payment's proving time goes (2026-12-08)

One proof of the smallest shape (2 inputs, 2 outputs), 16 threads, while another program mined on one thread.
Timed with temporary code that was not kept.

| Step | Time |
|---|---|
| Committing the table | 0.5 s |
| The zerocheck: its first round, over the base field | 0.3 s |
| The zerocheck: its other 11 rounds, over the extension | 1.4 s |
| The second sumcheck | 0.2 s |
| Opening the commitment at the table's point | 1.6 s |
| Opening it at the 24 mask points (about 45 ms each) | 1.1 s |
| All | about 5 s |

The table is 4,096 rows by 4,096 columns. 117 permutations at 24 rows are 2,808 rows, with 288 spare; the
columns are Plonky3's 2,633 for Keccak and 1,444 of ours.

What was looked at to make it smaller, and why none was built:

- **Fewer permutations.** The time halves only when the table does, at 73 permutations or fewer. 80 of the 117
  are the two inputs' tree paths (depth 40). Hashing the spend keys outside the owner tag takes off 17 and leaves
  100: the same table. A tree of depth 32 halves the largest shape (16 and 16: 789 to 661, under the 670 that fit
  16,384 rows) and not this one.
- **Fewer columns.** Keccak's own 2,633 are more than 2,048, so the width cannot halve with this arithmetization.
- **The mask points.** They lie in one small block of the table, and the library still walks the whole table for
  each. A prover that used this would save about 1 s and give the same proof bytes, but it means keeping our own
  copy of the commitment library.
- **Another hash inside the tree** (one made for proofs, as other private coins use) would cut the work many
  times over. It is not a NIST hash, and the spec has one hash for everything.
- **Keccak by lookups**, a different arithmetization with far fewer cells, needs a lookup argument added to a
  zero-knowledge design that has had no outside review yet.


## What is left to take off a payment's proof without new cryptography (measured 2026-12-08)

The owner asked for more payments in a block of the same size. The 2-in 2-out proof, level 192, as built:

| Change | Proof | Against 1,879,817 B |
|---|---|---|
| As built: postcard, 512-bit tree digests | 1,879,817 B | |
| Whole 64-bit numbers at 8 bytes each (`serde_bare` in place of postcard's variable length) | 1,779,305 B | 5.3% less |
| 384-bit tree digests (what level 192 needs; the hash term falls from 256 bits to 192) | 1,719,255 B | 8.5% less |
| Both | 1,644,281 B | 12.5% less |
| Rate 1/8 in place of 1/4 (table above) | 1.76 MB | 6% less, 2 s slower |

All of it together is one more payment in a 20 MB block: 11 or 12 in place of 10. None was kept: the first
adds a dependency to the proof's bytes, the second takes the hash term down, and neither changes what a block
holds by more than one payment. Most of a proof is the values WHIR opens at its queries, not their tree paths.
A proof's size is set by the proof system at a level, so more payments in the same bytes means fewer proofs in
the block: one proof for many payments (`recursion.md`).
