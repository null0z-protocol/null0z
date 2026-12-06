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

Recursion only pays if the last layer is narrow. `bench/plonky3/coin_narrow.rs` proves a deliberately trivial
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
