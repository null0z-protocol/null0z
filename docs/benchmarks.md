# Proof system benchmarks (2026-12-06)

Machine: AMD Ryzen 7 8700F (8 cores, 16 threads), 32 GB RAM, Windows 11, Rust 1.100.1 (GNU host), built with
`-C target-cpu=native`. One run per setting: treat times as rough. The programs are in `bench/plonky3/`.

## Which systems can reach the target at all

The target is 256-bit **proven** soundness (spec: "Cryptographic stack"). Plonky3's own soundness analysis
(`p3-security`: unique-decoding and Johnson-bound regimes, no conjectures), run by `bench/plonky3/coin_soundness.rs`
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

`bench/plonky3/coin_keccak.rs`: Plonky3's Keccak AIR over Goldilocks; Merkle trees hashed by a Keccak sponge at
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

`bench/plonky3/coin_whir.rs`: Plonky3's WHIR commitment scheme at the coin's settings: Goldilocks with a degree-5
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

**For block size.** If a whole spend proof lands near 0.5 to 0.8 MB proven, 5-minute blocks give roughly:

| Data budget | Block | Payments a block | Payments a day |
|---|---|---|---|
| Bitcoin's | 2 MB | 2 to 4 | 600 to 1,150 |
| 5x Bitcoin | 10 MB | 12 to 20 | 3,500 to 5,800 |
| 10x Bitcoin | 20 MB | 25 to 40 | 7,200 to 11,500 |
