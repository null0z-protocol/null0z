# Zero knowledge in the prime-field prover: the earlier design

This describes the spend proof the protocol used before the binary-field prover replaced it. No current
transaction carries such a proof and its code is no longer in the tree; it remains in the repository's history.
The proof in use is described in `zero-knowledge-binary.md`. This page is kept because the comparison explains
the choice of field, and because the masked sumcheck it used is the model for the current prover's masked
zerocheck.

## The proof

The statement was written as an execution trace with constraints between rows (an AIR) over the Goldilocks
field, with challenges from its degree-5 extension of about 2^320 elements. The trace was committed as one
multilinear polynomial of `12 + n` variables: 4,096 columns by `2^n` rows, `n` from 12 to 15 for the three
transaction shapes. The commitment was Plonky3's hiding WHIR (`HidingWhirPcs`, after HVZK-WHIR on WHIR).

The protocol had four steps.

1. **Zerocheck.** The constraints at every active row, batched by powers of a challenge and weighed by
   `eq(τ, x)`, sum to zero. Round degree 4.
2. The prover sends each column's value at the zerocheck's point `r` and at the next row, `r + 1`.
3. **A second sumcheck** joins those 8,192 values into one claim on the committed polynomial at a point
   `(c, r')`. Round degree 2.
4. **Opening.** The commitment is opened at that point and at one point for each mask.

## How it hid

The last 288 rows of the table were not part of the trace. The prover filled them at random.

- **Random rows.** 32 uniform field elements in every column. Each shown value (a column at `r`, at `r + 1`,
  and the joined value at `r'`) is a fixed function of the trace plus a linear function of that column's random
  cells, so the shown values are uniform when those linear functions are independent.
- **Masks.** 32 small multilinear polynomials in rows and columns no constraint reads, one for each sumcheck
  round.
- **Masked sumcheck.** For a claim `Σ f = H` and a mask `g` that is a sum of one-variable polynomials, the
  prover sends `G = Σ g`, the verifier answers a challenge `ρ`, and the two run the plain sumcheck of
  `f + ρ·g` for the claim `H + ρ·G`. At the end the verifier needs the masks' values at the challenges, which
  come from the commitment. With uniform masks the round messages are uniform among those that pass the
  verifier's checks for the end value `f(r)`, so they show that value and nothing else. This is the masked
  sumcheck of Libra, after Chiesa, Forbes and Spooner.
- **Hiding commitment.** A committed polynomial is seen only at the points opened.

A simulator draws the shown values uniform, computes the end values the verifier's checks require, draws each
sumcheck's view uniform among those that pass, and hands the opened values to the commitment's simulator.

Two steps of that argument were not closed: a bound on the set of challenges at which the random rows'
functionals are dependent, and the hiding commitment's guarantee for several opening points at once, some of
them structured. The binary prover's design does not use either.

## Soundness

Each challenge is an element of the extension, so each step of the two sumchecks errs with probability a small
multiple of `2^-320`. The commitment was set at the Johnson bound, a rate of a quarter at the start, six
variables folded a round, and 16 bits of grinding at each query round, for 192 bits.

## What it cost

Two notes in and two out:

| | Without hiding | With hiding, 256 bits | With hiding, 192 bits |
|---|---|---|---|
| Proof | 1.03 MB | 4.39 MB | 1.87 MB |
| Prove | 4.6 s | 5.2 s | 4.9 s |
| Verify | 0.12 s | 0.11 s | 0.04 s |

Nearly all of the proof was the commitment's opening. The largest shape, 16 notes in and 16 out, was 2.37 MB at
192 bits.

## Why it was replaced

| | Prime field | Binary field |
|---|---|---|
| Proof, 2 in and 2 out | 1.87 MB at 192 bits | 568 kB at 256 bits |
| The ML-DSA-87 signature | Checked outside the proof | Checked inside it |
| Cost of hiding | The proof grows from 1.03 MB to 4.39 MB at 256 bits | About a fifth |

The statement is mostly hashing: tree paths, commitments, nullifiers and, once the signature is inside, the
expansion of the key's matrix. Keccak is bit operations, which a binary field proves directly and a prime field
proves bit by bit. In the binary prover everything the verifier sees beyond the hashes and the zerocheck's
rounds is linear in the witness over GF(2), so a pad inside the commitment hides it and the pad shares the
commitment's opening. In the prime field hiding needed a separate hiding commitment, which is where the size
went.
