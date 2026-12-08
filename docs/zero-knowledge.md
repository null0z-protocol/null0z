# Zero knowledge in the spend proof (2026-12-08)

Status: **designed and built in this repository, not reviewed by anyone outside it.** The parts are published
(a hiding WHIR, a masked sumcheck); how they are put together here is new and is the thing to review. No mainnet
before an outside cryptographer has read this file against `crates/proof/src/hide.rs`.

What is claimed: a proof shows the public values of a transaction and nothing else about the trace (notes, keys,
values, tree paths), to a verifier who draws its challenges honestly. The challenges come from a hash of the
transcript (Fiat-Shamir), so the claim for the proof as sent is the usual one in the random-oracle model.

What is not claimed: a machine-checked or peer-reviewed proof of that; statistical bounds worked out to the last
bit; anything about side channels of the prover (timing, memory).

## Parts and where they come from

| Part | Source | What is taken from it |
|---|---|---|
| Hiding commitment | Plonky3 `p3-whir` 0.9.0-rc.2, `HidingWhirPcs`, after "HVZK-WHIR" (ePrint 2026/391) on WHIR (ePrint 2024/1586) | A committed multilinear polynomial is seen only at the points opened |
| Masked sumcheck | Libra (ePrint 2019/317, section 4.1), after Chiesa, Forbes and Spooner (ePrint 2017/305) | A sumcheck's messages show only the summand's value at the end point |
| Random rows | The common device of zero-knowledge STARKs and of Libra's low-degree extension | The values the proof opens of the trace are uniform |
| Zerocheck over an AIR | As in Plonky3's multilinear prover, written again here in about 150 lines | Constraints on every row as one sum |

Plonky3's own multilinear prover (`p3-multi-stark`) has no zero knowledge and is no longer used.

## The committed table

One multilinear polynomial `T` over Goldilocks, of `12 + n` variables: 4,096 columns (the trace has 4,077) by
`2^n` rows, the column's bits first. `n` runs from 11 (1 in, 1 out) to 15 (16 and 16); the three shapes
transactions use are 12, 13 and 15.

The last 288 rows (`SPARE`) are drawn at random by the prover, every column:

- Rows `active .. active+32` are the **random rows**: 32 uniform field elements a column.
- The last 256 rows of the last 16 columns (4,080 to 4,095) are the **masks**, 4,096 cells for 32 masks of 128.
  The trace is 4,077 columns wide, so no constraint reads these columns (`prove` asserts it). The same rows of
  the other columns are random and used for nothing but point 2 below.

`active = 2^n - 288`. The constraints are asked only of the rows before `active`: the "first row", "last row" and
"has a next row" selectors are fixed columns the verifier computes (row 0, row `active-1`, rows below
`active-1`), and each row's weight is zero from `active` on.

A mask is a multilinear polynomial of 7 variables over the base field (128 cells). Its first three variables are
always set to `(θ, θ², θ⁴)`, `θ` the extension's generator: in the monomial basis the eight terms are then
`1, θ, …, θ⁷`, which span the degree-5 extension, so the result is a multilinear polynomial of 4 variables with
uniform coefficients in the extension. A sumcheck of round degree `d` sets `d` of those to `X` and the rest to 0: a uniform polynomial `g_i(X)`
of degree `d`.

## The protocol

Transcript (TupleHash, tag `proof`): shape and public values; the commitment; then, in order:

1. **Zerocheck.** Challenges `τ` (n elements) and `α`. Claim: `Σ_x W(x)·C(x) = 0` over the rows, `W(x) = eq(τ,x)`
   below `active` and 0 from it on, `C(x)` the constraints at row `x` batched by powers of `α`. Round degree 4.
   Masked (below) by masks `0 .. n`.
2. The prover sends `values[j] = T_j(r)` and `nexts[j] = T_j(r+1)` (the multilinear extension of each column and of
   each column moved up a row, at the zerocheck's point `r`), all 4,096 columns.
3. **Second sumcheck.** Challenges `c` (12 elements) and `λ`. Claim:
   `Σ_y U(y)·K(y) = Σ_j eq(c,j)·(values[j] + λ·nexts[j])`, with `U(y) = Σ_j eq(c,j)·T_j(y)` and
   `K(y) = eq(r,y) + λ·eq(r,y-1)`. Round degree 2. Masked by masks `16 .. 16+n`. It ends at a point `r'`.
4. **Opening.** The commitment is opened at `1 + 2n` points: `(c, r')`, which is `U(r')`; and each mask at the
   challenge of its round, `e_i = g_i(r_i)`.
5. The verifier checks the two end equations:
   `end₁ - ρ·Σ e_i = W(r)·C(values, nexts, fixed(r))` and `end₂ - ρ'·Σ e'_i = U(r')·K(r')`.

### The masked sumcheck

For a claim `Σ_x f(x) = H` over `n` variables, with one mask `g_k` a variable and `g(x) = Σ_k g_k(x_k)`:

- The prover sends `G = Σ_x g(x) = 2^(n-1)·Σ_k (g_k(0) + g_k(1))`. The verifier answers `ρ`.
- The two run the plain sumcheck of `f + ρ·g`, whose claim is `H + ρ·G`.
- At the end point `r` the verifier needs `f(r) + ρ·Σ_k g_k(r_k)`; the `g_k(r_k)` come from the commitment.

The masks are in the commitment before any challenge, and `G` is sent before `ρ`.

## Soundness

Every challenge is an element of the extension, about `2^320`. Per round of Fiat-Shamir:

| Step | Error at most |
|---|---|
| `τ`: a nonzero constraint polynomial sums to zero by chance | `n / 2^320` |
| `α`: a nonzero constraint cancels in the batch | (number of constraints) `/ 2^320` |
| `ρ`: a false sum made true by the mask's sum | `1 / 2^320` |
| a zerocheck round | `4 / 2^320` |
| `c`, `λ`: a false value hidden in the join | `13 / 2^320` |
| a round of the second sumcheck | `2 / 2^320` |

(`ρ'` and the rounds of the second sumcheck likewise; a prover who tries `Q` hashes gains a factor `Q`.) All far
under `2^-256`. What is left is the commitment: that the opened values are those of one polynomial.
That is Plonky3's, at these settings:

| Setting | Value |
|---|---|
| Soundness | the Johnson bound (proven, no conjecture). Until 2026-12-08 unique decoding at level 272, for 256 bits |
| Level asked for | 208: the 192-bit target and the 16 bits of work ground at each query round |
| Rate | 1/4 at the start |
| Folding | 6 variables a round |
| Mask code | rate 1/4, message length 4 |

Plonky3's own count of its hiding commitment (`hiding_base_case_security_report`, round by round) reads 195.47 bits or more
at every shape, and a test holds it there (`the_commitment_counts_the_target_at_every_shape`). **Upstream calls this
count diagnostic: "it neither rejects the configuration nor certifies the compiled PCS or the preceding hiding
reductions."** It is the best count there is, not a certificate. The same test checks that `1 + 2n` opening
points are within what the settings allow at each shape.

## Why it hides

A simulator is given the public values and no trace, and must produce a transcript distributed as the real one.

**1. `values`, `nexts` and `U(r')` are uniform.** Each is a fixed linear function of the active rows plus a linear
function of the spare rows. For one column the random rows enter `values[j]` with weights `eq(r, ·)`, `nexts[j]`
with `eq(r, ·-1)`, and `U(r')` with `eq(r', ·)` (times `eq(c,j)`): 15 base-field functionals on the column's 32
random cells (an extension element is five base-field elements), 10 of them the column's own and 5 shared across
columns. If they are independent, then `values`, `nexts` and `U(r')` together are uniform and independent of
the active rows and of the masks. (For the 16 mask columns and for `U(r')` the mask rows enter these values too;
the random rows add an independent uniform term on top, so the claim is the same.) *Argued, not proven:* they are independent unless the
challenges `r`, `r'` fall in a small set (the vanishing of a determinant in them). The bound on that set has not
been worked out; it is the first thing for a reviewer. A test checks only the consequence one can see
(`a_larger_shape_is_proven_and_what_it_shows_is_random`: no shown value is zero, where a zero column would show
one without the rows).

**2. A masked sumcheck shows only its end.** Fix the challenges. What the verifier sees of a masked sumcheck is
`G`, each round's polynomial and each `e_k`. This is a linear function of the masks' coefficients plus a fixed
part from `f`. That needs `f` not to depend on the masks. The zerocheck's `f` reads only the trace's columns,
at Boolean rows and between them, and the masks are in columns it never reads. (As first built the masks sat in
columns 0 to 255, which the constraints do read between rows; a review inside this repository found it and they
were moved.) The second sumcheck's `f` is `U·K`, and `U` does read the mask rows, linearly: on each of those rows
`U` also sums 4,080 random cells that are no mask's, so `U` there is uniform whatever the masks are, and given
`U` the masks are still uniform. The lemma: that linear function is one-to-one on the masks, and its image is exactly what satisfies
the verifier's `n + 1` checks (one a round, one at the end). So with uniform masks the view is uniform among the
views that pass the checks for the end value `f(r)`, whatever `f` is. A test confirms the lemma's linear algebra
numerically at 3 rounds of degree 4 and one random point (`a_masked_sumcheck_shows_only_its_end`, with `f = 0`,
which is enough for a statement about the linear part): rank equals the number of mask coefficients, and the
view's length is that plus `n + 1`. The general statement is Libra's; it is restated here
for a mask that is a sum of one-variable polynomials, and that restatement is the second thing to review.

Each mask is used once: masks `0..n` by the zerocheck, `16..16+n` by the second sumcheck (`prove` asserts
`n ≤ 16`).

**3. The commitment shows only the opened values.** That is the claim of HVZK-WHIR for Plonky3's
`HidingWhirPcs`, here for `1 + 2n` points at once. Taken from upstream and its paper, not checked here.

**The simulator.** Draw the commitment's part with the commitment's simulator. Draw `values`, `nexts` uniform.
Compute `end₁' = W(r)·C(values, nexts, fixed(r))`; draw a zerocheck view uniform among those passing its checks
with that end value (pick the `e_i` and rounds freely, solve for the rest). Draw `U(r')` uniform, and a second view
the same way for `U(r')·K(r')`. Hand the opened values to the commitment's simulator. By 1 to 3 this is the real
distribution, up to the exceptional challenges of point 1 and the commitment's own error.

## What a reviewer should look at first

1. The independence claim of point 1, with a bound.
2. The lemma of point 2 in general, that 4-variable masks read on a diagonal are uniform polynomials, and the
   claim that `U` on the mask rows is uniform given the masks.
3. That HVZK-WHIR's claim covers several opening points of one polynomial, some of them at non-random,
   structured points (the masks' points are mostly zeros and ones), and that the masks and the trace sharing one
   polynomial costs nothing.
4. The upstream count, which upstream itself does not certify, and the choice of 272.
5. That `prove` draws all randomness from one 32-byte seed from the operating system (`getrandom`), expanded by
   `rand`'s `StdRng` (ChaCha12): the hiding is computational in that generator.
6. Honest-verifier only: the step to the non-interactive proof is Fiat-Shamir in the random-oracle model.
7. Wiping is partial. `prove` wipes its seed, the trace, the table and what the second sumcheck folds from it.
   Not wiped: the generator's state (`StdRng` has no wipe), the masks, the zerocheck's folded tables, and the
   copies upstream's commitment makes and drops. `#![forbid(unsafe_code)]` also means the writes are asked of
   the compiler, not forced. Closing this needs wiping inside upstream or a wiping allocator. And `proof::verify` (unlike
   `proof::checks`, which the node uses) does not catch a panic of upstream's verifier on a malformed opening.

A first review was made by a fresh model session with only the code and this file (2026-12-08). It found no
soundness fault and the mask placement above, now mended. That is not an outside review.

## What it costs

Measured on this desktop (16 threads, optimized test build), 2 inputs and 2 outputs:

| | Without hiding (before) | With hiding (now) |
|---|---|---|
| Proof | 1.03 MB | 4.39 MB |
| Proving | 4.6 s | 5.2 s |
| Verifying | 0.12 s | 0.11 s |

(The table is at the 256-bit level, as first built. At 192 bits, the setting since 2026-12-08, the proof is
1.87 MB, 4.9 s to prove and 0.04 s to verify, 2.37 MB at the largest shape, and a block holds about 10.)

Of the 4.39 MB, 4.05 MB is the commitment's opening and 0.33 MB the 8,192 shown values. A 20 MB block holds about
4 such payments, where the spec had hoped for 18. The largest shape (16 in, 16 out) is 6.10 MB, 77 s to prove and
0.2 s to verify. `docs/benchmarks.md` has the settings tried, and why the smaller figure estimated before (about
2 MB, at the Johnson bound) does not stand: upstream's count of the hiding commitment never reaches 256 bits at
that bound in this field.
