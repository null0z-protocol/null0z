# The merge: one proof for a block's payments

A shielded payment carries a proof of about 568 kB (`zero-knowledge-binary.md`). A block's room for proofs is 40 MB, so
a block of payments that each keep their own proof holds about 70. The merge is how more fit: a proof that the payments'
own proofs check. A block then carries the transactions, a 64-byte hash where each merged proof stood, and one merge. A
node reads the transactions and the merge and never reads the merged payments' proofs.

A block that carries a merge is refused while `state::MERGES` is off, and each payment carries its own proof. The
block rule and the programs' part below are for when it is on.

The merge is made by the same binary-field prover that makes a payment's proof, the protocol's fork of Plonky3 in
`vendor/plonky3/flock`, over GF(2^320) with Keccak trees of 512-bit digests. The statement it proves is "the verifier of
each of these proofs accepts". That verifier is written as a circuit over GF(2) (`vendor/plonky3/flock/src/gadgets`),
and the circuit is proven like any other. A merge can be merged again, so merged payments form a tree whose top is one
proof.

The coin's side is `crates/proof/src/merge.rs`; the block rule is in `crates/state`, `crates/forks` and `crates/node`.

## What a merge is

A merge takes the proofs of some payments and gives one proof in their place. Three properties define it.

- **It is made from public data.** The merger is given the transactions, what each brings in from transparent inputs
  (`t_in`), and the proofs the transactions carry. It holds no key, no note and no witness of any payment. Anyone can
  merge.
- **It is checked from the transactions alone.** `proof::merge::checks` takes the transactions without their proofs and
  the merge's bytes. It works out each payment's statement from the transaction, as it would for the payment's own
  proof, and accepts or refuses.
- **It changes no statement.** A merge proves that each payment's proof checks against that payment's public values: the
  anchor, the nullifiers, the output commitments and second commitments, the transaction's ID, the transparent totals,
  the fee, the two hashes of `reveal`, and `not_before`. A merge checked against another fee, another `t_in`, fewer
  transactions or another order is refused.

A wallet's work is unchanged. What changes is what a block holds and what a node checks: one proof of about 1 MB for up
to four payments of a shape, in place of 568 kB each.

## The verifier in two parts

A verifier of this prover does two kinds of work. It replays the proof's transcript and checks the sumchecks and the
opening of the commitment: work that depends on the proof and on the sizes of the circuit, and not on what the circuit's
gates are. Then it closes the linear check: it evaluates the circuit's gates, its public words and its links at the
points the transcript drew. That last step reads the whole circuit. It is linear in the circuit and involves no hashing.

For the signed payment the second kind is most of the work: every distinct gate row and every linked word costs a
product or more in GF(2^320). Inside another circuit, each such product is thirteen 64-bit products of 729 gates each. A
merge that did this work in-circuit would be many times the size of one that does not, and its size would follow the
payment's circuit.

So the check is cut in two, and the cut is in the library (`hidden::reduce`, `lincheck::reduce`).

| Part | Function | Reads | Done by |
|---|---|---|---|
| The proof's part | `hidden::reduce` | The proof, the circuit's digest and sizes | The merge, as a circuit |
| The circuit's part | `Settling::holds` | The circuit's kinds, the public words, the links | A node, in the clear |

`hidden::reduce` runs the transcript, the masked zerocheck, the linear check's sumcheck, the mask's sumcheck and the
opening. Where the linear check needs the one value that the public words and the links' constants give its target, it
takes that value as told. It returns a `Settling`:

| Field | What it is |
|---|---|
| `zerocheck` | The zerocheck's point |
| `alpha` | The challenge that batches the zerocheck's three claims |
| `ports` | The coordinates drawn for the public words |
| `wires` | The coordinates drawn for the links: a skip coordinate, then the links' |
| `point` | The linear check's point: a block's slot, then an instance's words |
| `slices` | The witness's 64 slices at the point |
| `target` | What the public words and the links' constants are taken to come to |
| `expected` | What the sumcheck ends at |

`Settling::holds` is the rest: it works `target` out from the public words and the links, walks each kind of the circuit
once at the point, sums the links' weights, and compares with `expected`. `hidden::verify` is the two together.
`Settling::fits` checks every length of a settling against the circuit's shape; each public method of a settling calls
it ahead of any arithmetic, because the lengths size the tables the checks build and a settling read from bytes is a
stranger's.

A merge proves the first part for each proof it takes. The settling of each is given out beside the merge, and whoever
checks the merge does the second part. In a tree it is made lighter for every proof under the top (below, "Settling a
tree"), because every proof of a shape has the same circuit and the same links.

## Building blocks

The verifier's circuit is made of three things the prover offers: small instances repeated, links between them, and
composite circuits.

### Links

A batch is cut into blocks of `2^log_block` consecutive instances. A `Link` is a list of 64-bit words of a block, each
named by its instance's slot in the block and its place in the instance, whose XOR must equal a constant. Two words and
zero make them equal (`Link::equal`); one word and a constant pins it (`Link::fixed`); several words and zero make one
the XOR of the others. A `Wiring` is the links of one block, and the same links hold in every block of the batch.

Links are linear relations on the witness over GF(2), so the linear check carries them as one more term of its product
sumcheck: the links' sums, weighed at coordinates drawn after the zerocheck, must add up to the constants'. No second
claim is left to open. A wired proof is one commitment, one zerocheck, one linear check and one opening (`prove_wired`,
`verify_wired`). The soundness error the links add is at most `L (63 + log_blocks + log_links) / 2^320`, with `L` the
opening's list size.

A wiring keeps a digest of its links, and the linear check's header binds the digest. `Wiring::pinned` sets the
constants of a wiring's last links, and its digest is the unpinned wiring's digest hashed with those constants
(`Wiring::digest_pinned`). A wiring of millions of links is therefore hashed once for a shape, and each proof of the
shape binds its own constants with one short hash.

In the gadgets a sum of field elements, an equality between one gadget's output and the next one's input, a fixed
padding word and a round constant are links and cost no gate.

### Small kinds

A verifier of this prover walks each distinct kind of circuit once, whatever the number of its copies. The verifier's
circuit is therefore made of a few small kinds, each with many copies.

- **Three rounds of Keccak** (`gadgets/keccak_rounds.rs`). Eight instances wired in a chain, each with its rounds'
  constants pinned by a link, are one permutation of Keccak-f[1600]. A piece has 4,800 products.
- **A product in GF(2^64)** (`gadgets/mul64.rs`): 729 gates. A product in GF(2^320) is thirteen of them joined by links,
  by a formula found by search over sums of coordinates. Karatsuba needs seventeen. One product in the large field fills
  a block of sixteen copies with three idle.
- **A Merkle node** (`gadgets/merkle.rs`): the two children in order, chosen by an index bit, then their hash, which is
  one permutation.
- **Kinds of no gates.** A word held (`rounds::Hold`), a challenge read from the transcript's lanes with its bytes
  turned (`rounds::Read`), an index's bits, the point an index stands for, a matrix of bits turned. They place bits for
  the links and cost no product.

### Composite circuits and the layout

A composite circuit (`Circuit::composite`) holds a power of two of copies of each of several kinds, each kind at its own
aligned offset. For the prover it is one circuit: one zerocheck, one linear check, one claim. For a verifier the copies
of a kind collapse into one walk of the kind's gates.

The gadgets do not place their own words. A `Layout` (`gadgets/layout.rs`) lists the kinds in order of size. Each gadget
says which kinds it needs and how many copies (`Layout::take`), is given the copy its run starts at, and reads its words
through a part that starts there. A kind that several gadgets use is shared. The witness is filled the same way: each
kind's copies as rows, in the order of the runs.

## The verifier as a circuit

`gadgets/verifier.rs` is the whole of `hidden::reduce` as one circuit: the three sumchecks (`gadgets/sumchecks.rs`), the
lead into the opening (`gadgets/lead.rs`) and the opening (`gadgets/joined.rs`). `Verifier::of` makes its shape from the
proven circuit and the parameters alone, with no proof in hand: the number of rounds of each sumcheck, the opening's
schedule of folds and rows (`read::shape`), and the three claims a hidden proof opens (`hidden::claim_shapes`). Every
proof of one circuit at one setting has the same verifier.

The parts, in the verifier's order:

| Part | File | What it checks |
|---|---|---|
| Masked zerocheck | `zerocheck.rs` | The rounds of the gate check, with what the mask must account for |
| Linear check | `lincheck.rs` | The sumcheck that reduces the zerocheck's values, the public words and the links to one claim |
| Mask's sumcheck | `mask.rs` | That the remainder the zerocheck leaves is the masks weighed by the challenges |
| Lead | `lead.rs` | The transcript from the last sumcheck to the opening's folds |
| Ring switch | `switch.rs`, `claims.rs` | Three claims about bits turned into one sum over 64-bit words |
| Opening | `opening.rs`, `query.rs`, `folds.rs`, `closing.rs` | The commitment opened at that sum: rows under roots, folds, the closing product |

### The transcript

The proof is non-interactive: every challenge is read from a SHAKE256 sponge that has absorbed the messages so far. The
circuit runs that sponge itself, so no challenge is the merger's to choose.

The transcript's state is 512 bits, eight lanes. A step absorbs the state and some messages and gives the next state, by
one Keccak permutation or more (`gadgets/sponge.rs`). A challenge in GF(2^320) is 40 bytes: five lanes from the end of
the state, each with its bytes turned. When the lanes are spent the state is hashed again and reading goes on from the
end of the next state.

```text
    state' = SHAKE256(state, messages), 512 bits
    r      = the last 40 bytes of state', read backwards
```

The state runs through the whole verifier by links: each piece starts from the state the one ahead of it ends in. Where
a piece ends on values bound and the next begins by binding its header, the next state is the hash of all of it. The
messages of the lead's and the sumchecks' hashes are held as elements in a shared kind and absorbed through links
(`sponge::Kept`), so those hashes need no packing kind of their own.

Four headers enter the transcript: the zerocheck's, the linear check's, the ring switch's and the opening's. Three are
fixed by the proven circuit's shape and the parameters. The linear check's holds the digest of the proven circuit's
links, whose constants are the payment's public values, so it is each proof's own.

### The masked zerocheck

The zerocheck proves that every gate holds: the sum over `x` of `eq(τ, x)·(Az(x)·Bz(x) − Cz(x))` is zero. In a hidden
proof each value the prover sends has a mask added (`zero-knowledge-binary.md`), and the verifier's last check leaves a
remainder that the mask's sumcheck accounts for.

The circuit (`gadgets/zerocheck.rs`) follows `zerocheck::verify_masked`. It reads the coordinates `τ`, five lanes each.
The first round is a polynomial on a window of 128 nodes, zero on the first 64 and sent on the other 64; the circuit
binds the 64 values and reads the skip challenge `z`. Each later round binds two coefficients and reads a challenge
`chi`.

```text
    claim  = the sum over the values of L_(64 + i)(z) value_i
    claim' = claim + r (c1 + c2) + chi (c1 + chi c2)
    left   = a b + c + claim
```

`L_i` is the window's Lagrange basis, `r` the round's coordinate of `τ`, and `a`, `b`, `c` the three evaluations the
proof ends on. `L_i(z)` is the product of `z + node` over the other nodes by one constant; the product over the 64 first
nodes is in every one and is made once. The circuit also gives the weight of each mask in `left`: `L_(64 + i)(z)` for
the first round's values, then `chi + r` and `chi^2 + r` for a round's two coefficients. `left`, the weights and the
three evaluations pass to the next pieces.

### The linear check

The linear check reduces the three evaluations, the public words and the links to one claim on the committed witness.
The circuit (`gadgets/lincheck.rs`) follows `lincheck::reduce`. From the state the bound evaluations leave it reads the
coordinates for the public words and for the links and the batching challenge `alpha`. Then it runs the rounds
(`gadgets/rounds.rs`), binds the 64 slices of the witness the prover sends, and reads a skip coordinate.

```text
    running  = a + alpha b + alpha^2 c + alpha^3 + target
    running' = q0 + r (running + q_inf + r q_inf)             a round
    value    = the sum over the slices of L_i(skip) slice_i   the claim left to open
```

A round has two messages, the round's polynomial at 0 and at infinity, and costs two permutations and two products in
GF(2^320). `target` is the value told. What the rounds end at is not closed inside the circuit: closing it takes the
proven circuit's gates and links, which is `Settling::holds`. The circuit leaves free the coordinates, `alpha`,
`target`, the point, the slices and the end value, and they are the settling. `value` is the first of the claims the
opening proves, on the zerocheck's point over the instances and then the linear check's own point, with the Lagrange
basis at the skip coordinate as the weights of a word's 64 bits.

### The mask's sumcheck

The masks lie in a region of the committed witness. The remainder `left` must equal the masks weighed by the weights the
zerocheck gave. A sumcheck over the region proves it, covered by the region's odd words so that its messages show
nothing.

The circuit (`gadgets/mask.rs`) reads the cover's point `c`, then runs the rounds. The first round differs from the
rest: it is sent the cover's sum for its value at one, and its value at zero is the claim it starts from.

```text
    running' = running + r (cover_sum + running + q_inf + r q_inf)       the first round
    at_point = the sum over the masks v and their limbs l of weight_v y^l eq(p, 4 (5 v + l))
    cover    = p_last by the product over the others of 1 + c_i + p_i
    running  = (at_point + cover) value                                   the close
```

`p` is the rounds' challenges. A mask is five words, at every fourth word of the region, which is the `4 (5 v + l)`. A
limb's `y^l` moves words and costs no product, so a mask's five entries are summed and then multiplied once by its
weight. The piece leaves two more claims for the opening: the cover's extension at `c` equals the cover's sum, and the
region's extension at `p` equals `value`. Both read a word as a field element, bit `b` weighing `x^b`.

### The lead and the ring switch

Between the last sumcheck and the opening the verifier binds what the opening is asked (`gadgets/lead.rs`): the mask's
last state and the mask's value, the ring switch's header, and for each claim its point, the weights of a word's bits
and the element the prover sends. It then reads the batching point, the challenge `lambda` that weighs the three claims,
and after the opening's header one element that nothing uses. The folds start from that state.

The commitment packs 64 bits to a word, and the opening proves sums over words. The ring switch turns a claim about bits
at a point `a` into such a sum. The prover sends an element of the field tensored with the words' field, a 320 by 64
matrix of bits. Its columns, by the weights of a word's bits, must give the value claimed. Its rows, by `eq` of the
batching point `c`, give the sum the opening's first folds start from.

```text
    value  = the sum over v of low(v) column v
    sum    = the sum over u of eq(c, u) row u
    E      = the product over the coordinates of 1 + a ⊗ 1 + 1 ⊗ r
    weight = the sum over u of eq(c, u) row u of E
```

`weight` is what the opening's first constraint comes to at the folding point `r`, needed at the end to close. `E` is an
element of the field tensored with itself. A factor scales its rows by `1 + r` and adds the element with its columns
scaled by `a`. The columns are read by turning the matrix, 64 bits square at a time, which is a kind of no gates. The
first factor needs no product.

A hidden proof opens three claims (`gadgets/claims.rs`). Each has its own point and its own element sent; the folding
point and the batching point are shared. Their sums and weights are combined under powers of `lambda`. Where a claim's
coordinate is fixed at 0 or 1, as the mask's region fixes them, the factor is a scalar, `1 + r` or `r`, so the product
runs over the free coordinates and the fixed ones are one product each at the end. In a payment's proof two of the three
claims have ten of their 22 coordinates fixed.

### The opening

The commitment is opened by binary WHIR. The opening is a run of rounds. Each round folds the committed polynomial over
some variables by a sumcheck, commits to the folded word, asks the new commitment one value outside its domain, and asks
the old commitment for rows at drawn indices. The last round sends the remaining polynomial whole. The circuit follows
the opening's verifier step by step (`gadgets/joined.rs`).

**The folds' rounds** (`gadgets/folds.rs`). A run of folds is a sumcheck with the same two messages a round and the same
claim update as the linear check's rounds. It opens by binding a fingerprint of its own shape, fifteen lanes that depend
on the number of rounds alone. Links fix the fingerprint, so a run of another shape is not this circuit's.

**The out-of-domain value** (`gadgets/asked.rs`, `gadgets/outside.rs`). After a run of folds the transcript binds the
next commitment's root and gives one element `x`. The point asked is `x` and its squarings; the prover's answer is bound
with the grind's witness; and the grind is checked: the low bits of one lane of the next state are zero. The number of
bits is each step's own, read from the commitment's parameters. The weight of this point at the folding point, `Π (1 +
p_i + r_i)`, enters the closing check.

**Rows under a root** (`gadgets/query.rs`, `opened.rs`, `fold.rs`, `draws.rs`). The verifier asks to see rows of the
commitment the round folds. For each row the circuit does what the verifier does:

1. *Draws the index* from the transcript, eight bytes a draw. The indices are drawn in strata: the count of rows is
   taken as a sum of powers of two, and a power `2^c` gives one row to each of `2^c` equal parts of the tree, so the
   high bits of an index are fixed and the transcript gives the rest.
2. *Hashes the row to its leaf*, as the commitment does: from the zero state, 17 lanes at a time put over the state's
   first lanes and the state permuted; the digest is the first eight lanes. A payment's row is hashed with its 1,024
   bits of salt, which the proof shows with the row.
3. *Carries the leaf up its path* to the round's root, one Merkle node a level, the index's bits choosing the side.
4. *Folds the row to its value*: the row's multilinear extension at the round's folding point, `v'[i] = v[2i] + x (v[2i]
   + v[2i+1])` a coordinate. In the first round the row is of 64-bit words, and a coordinate by a word is five products,
   a limb each.
5. *Finds the point the index stands for* in the next polynomial (`gadgets/stands.rs`): the index to an element of the
   round's domain, and that element down the domain's subspace polynomials. Both steps are linear in the index's bits,
   so this is a kind of no gates.
6. *Weighs the point* at the opening's folding point (`gadgets/weigh.rs`): `Π (1 + r + r p)` over the coordinates.

The rows' values and their weights are each summed under the powers of the round's challenge (`gadgets/combine.rs`). The
first sum is added to the claim the next folds start from. The second is added to what the claim must come to at the
end.

A proof carries a round's rows under one pruned proof: the siblings that no row's path can work out, level by level. The
circuit checks one path a row, so the merger works the shared nodes out and deals each row its siblings
(`gadgets/paths.rs`, `read::Read`).

**The last round** (`opening::Last`, `gadgets/sent.rs`). The remaining polynomial is sent whole as its values on the
corners of a small cube, and bound with the grind's witness. Rows of the last commitment are drawn, opened and folded as
above, and each row's value must equal the sent polynomial at the row's point. This round has no challenge and no sums.

**The closing product** (`gadgets/closing.rs`). The claim the last folds end at must equal the weights' value at the
folding point times the sent polynomial at the last folds' point. The weights' value is the sum of every round's weights
and the first constraint's, which is the ring switch's `weight`.

Almost all of the circuit is the rows. Their leaves and paths are nearly all of the permutations, and their folds and
weights most of the products. The three sumchecks and the lead are a small part of the whole.

### Joined by links

`Verifier::links` gives the links of every piece and then the links that join them:

- the transcript's state runs through, from the words bound first to the last fold;
- the zerocheck's evaluations are the linear check's claims, and its weights and remainder are the mask's;
- the lead binds the mask's last state and value, and the opening starts from the lead's last state with its batching
  point and `lambda`;
- the opening's first rows are under the root the transcript bound first, and each round's root is the root the next
  round's rows are under;
- each claim's point is the challenges its sumcheck drew, with a zero or a one in each fixed coordinate; its weights of
  a word's bits are the linear check's Lagrange basis or the powers of `x`; its value is the sumcheck's;
- the rows of a round are folded at the challenges of the folds ahead of it, and a round's weights are taken at the
  challenges of all the folds after it;
- the closing check's claim is the last folds', and its weights are every round's and the ring switch's, summed.

After these links the circuit's free words are of two sorts. Some are the proof merged: its messages, its rows and their
paths. Nothing holds them but the checks themselves, and the merger fills them. The others are what the checker of the
merge works out for itself, and are held by **pins**, links of one word to a constant (`Verifier::pinned_at`,
`Told::values`):

| Pinned | Where the checker gets it |
|---|---|
| The words the transcript binds first, without the commitment's root | The proven circuit and the parameters (`verifier::Stated`) |
| The zerocheck's, the ring switch's and the opening's headers | The same |
| The linear check's header | The digest of the proven circuit's links with the proof's own constants (`lincheck::header_pinned`) |
| The settling: the zerocheck's point, `alpha`, `target`, the end value, the coordinates, the point, the slices | Given out by the merger and held to the proven circuit by the checker |

Which words are pinned is the same for every merge of a shape; only the values differ. `Merge::links` gives the shape's
links with every pin at zero, and `Wiring::pinned` sets the values. With the links and the pins, nothing of the merge's
circuit is free but the proofs merged.

A payment's public values are not public ports of its proof. The payment's circuit is a composite, and its public values
are constants of its links (`proof::shape`, `proof::stated`). They reach the merge through the linear check's header,
which holds the digest of the links with those constants, and through the settling's target, which is the constants
weighed at the coordinates drawn. Both are pinned, so a merge is of exactly the transactions it is checked against.

### Several proofs in one circuit

`gadgets/merge.rs`: a `Merge` is the verifiers of several proofs on one layout. They share nothing but the layout: each
kind's copies are the first proof's, then the next's. Each verifier has its own links and its own pins. The coin merges
two proofs at a time.

### Dealt over small instances

The prover keeps a 40-byte field element or two for every bit of one instance, whatever the number of instances. A
merge's circuit as one great instance is far past what memory holds that way. The merge's circuit is therefore a small
instance repeated, with the links crossing the instances of one block.

`Layout::deal` deals each kind's copies over the `2^log_block` instances of a block in order. A word of the whole
circuit becomes an instance and a word in it, and `Dealt::wiring` turns the whole circuit's links into links across the
block. An instance holds exactly as many copies of a kind as the block needs, in parts of a power of two each: rounded
up to one power of two, a kind a little past one would double the instance. The gadgets are unchanged by dealing,
because they reach their words through the layout.

The coin deals a merge over 2^9 instances (`merge::LOG_BLOCK`). The batch is one block, so the whole merge is one block
of 512 instances wired together.

On the prover's side the linear check binds the block's slot variables first. Over a block its weights are `eq(slot)`
times one instance's weights, plus the links' weights, and the witness enters linearly. So while the slots are bound it
needs no table the size of the block (`lincheck/linked.rs`). Once the slots are bound, what is left is one instance's
tables.

## The tree of merges

### A merge of a merge

A merge's own proof is not a hidden proof. It is a plain wired proof (`prove_wired`): links over a block, no mask, one
claim opened, and unsalted trees. Its verifier is the same pieces under a flag of the shape (`Sumchecks::masked`), with
these differences:

- the zerocheck must leave nothing of its claim, where a hidden proof's mask takes what is left;
- the mask's sumcheck is absent, and the lead binds the linear check's last state alone;
- one claim goes to the ring switch and the opening, with no fixed coordinates;
- the rows are hashed to their leaves without salt (`read::Tree`: `SALT` is 16 words for a payment's tree and 0 for a
  merge's).

`Taken` (`gadgets/taken.rs`) reads a proof into what its verifier's circuit is given. `Taken::hidden` reads a payment's
proof and `Taken::wired` a merge's. Both replay the transcript to the linear check's end to get the settling, under the
target the links themselves give.

### Levels and shapes

`tree::Level` is the merge of some proofs of the level under it: the verifiers, the layout dealt over a block, the links
with their pins unset, and what a proof under it states. A level is made from the circuit of the level under it and the
parameters alone.

A `Merger` (`crates/proof/src/merge.rs`) holds two levels for payments of one count of notes:

| Level | Merges | Reads its proofs as | Its own proof |
|---|---|---|---|
| First | Two payments | Hidden: masked, salted, code rate a sixteenth | Plain, unsalted, code rate a quarter |
| Second | Two merges of the first level | Plain, unsalted, code rate a quarter | The same |

A walk of a tree therefore meets three shapes of proof, and `tree::Shape` describes each: a payment, a merge of two
payments, and a merge of two merges. A shape is a circuit over its block, its links with the pins unset, the number of
its pins, and what every proof of it states.

There is one merger for each of the three shapes of payment: 2, 4 and 16 notes in and as many out (`tx::SHAPES`). A tree
is of one shape of payment. Each merger takes seconds and gigabytes to make, so it is made when the first merge of its
shape is asked for, and kept (`merge::MERGERS`). `merge::ready` makes all three at once; a node that merges calls it as
it starts.

**A tree has at most four leaves** (`tx::MERGED_MOST`). The second level's circuit verifies proofs of the first level. A
tree of eight needs a merge of two merges of four, and a merge of four is a proof of the second level's circuit, which
no level reads: the second level is not its own child. A merge of more than four payments of a shape needs a level whose
circuit verifies its own proofs. Until one exists a merge covers the first four payments of each shape in a block, and
the rest keep their proofs.

### Settling a tree

The top's proof is checked whole. A merge under the top is not checked at all by a node: the merge above it proved that
its proof checks, and left free, pinned, what its linear check came to. The same holds for each payment under a merge of
two. So for every proof under the top, the checker must hold a settling to that proof's circuit and links.

Done in full (`Settling::holds`) this means weighing the links of each proof, and a merge's links are millions.
`gadgets/tree.rs` makes it light by using what the proofs of one shape share. Every proof of a shape has the same links;
only the pins' values differ. A settling's check has three parts:

1. **The circuit's form at the point**: a walk of each kind once. Each proof's own; done directly.
2. **The links' weight at the point.** The weight depends on which words the links join and not on their constants, so
   it is one function `W` for every proof of the shape. The checker is told the weight and keeps the claim "`W` at these
   coordinates is this value" (`Settling::weighed`, a `WiringClaim`).
3. **The links' constants at the coordinates drawn**, which the target rests on. This sum is linear in the constants.
   The pins' part is the proof's own and is weighed directly (`Wiring::pinned_constants`). The rest is the shape's
   (round constants, paddings, fixed zeros and ones) and is one function `T` for every proof of the shape. The checker
   is told that sum and keeps the claim (`Settling::pinned`, a `ConstantsClaim`).

All the claims of one shape then fold into one. Claims `W(l_k, w_k) = v_k` become a single claim by a sumcheck of `Σ_y
W(y) Σ_k c^k eq((l_k, w_k), y)`, over the links' variables and then the words' (`Wiring::fold`). The claims of `T` fold
the same way (`Wiring::fold_constants`). The merger makes the two folds; the checker replays their rounds without the
wiring (`Wiring::folded`, `Wiring::folded_constants`) and then weighs the shape's wiring once, at the two points left
(`Wiring::holds`, `Wiring::constants`). So a block's checker weighs each shape's links once, however many proofs of the
shape the tree has.

What a merge carries for this is a `Carried` for each proof under the top: its settling, the links' weight as told, and
the shape's constants' sum as told. `Carried::of` makes it, from the settling and the shape's unpinned links.

The walk is `tree::pins`. It takes what a merge merges as a tree: a `tree::Merged::Leaf` holds the values a transaction
states, and a `tree::Merged::Node` holds a shape, what is under it, and what is carried of it. A payment is a node of
the payment's shape whose only child is the leaf of its stated values. For each node the walk:

1. walks what is under the node and gets the node's own pins' values;
2. refuses if their count is not the shape's;
3. takes the two claims from what is carried: `Settling::weighed` checks the circuit's form and the weight told against
   the sumcheck's end, and `Settling::pinned` checks the sum told and the pins' own part against the target;
4. works out the node's linear check's header from the shape's digest and the pins' values;
5. appends what the node's parent pins: the shape's stated words, the header and the settling.

It returns the pins of the top. Nothing of any proof under the top is read.

### What a merge is, as bytes

`proof::merge::Merged` is one tree:

| Part | What it is |
|---|---|
| `proof` | The top merge's proof |
| `carried` | A `Carried` for each proof under the top, each merge ahead of what it merges, a twin left out |
| `folds` | For each of the three shapes, the two folds of its proofs' claims, or none where the tree has no proof of the shape under its top |

A block's merge is a list of these, one for each shape of payment the merged payments have, in the order of
`tx::SHAPES`, encoded with `postcard` (`merge::merged`).

`Merger::checks`, given the transactions and a `Merged`:

1. rebuilds the tree from the transactions and the carried list (`Merger::under`), filling as the merger filled;
2. walks it (`tree::pins`), which gives the top's pins and each shape's claims;
3. checks the pins' count against the top level's, and that nothing carried is left over;
4. checks each shape's folds and weighs each shape's links once (`tree::holds`);
5. sets the pins in the top level's links and verifies the top proof (`verify_wired`).

`merge::checks` does this for each shape's tree, under `catch_unwind`: the bytes are a stranger's, and a panic in the
verifier is a merge of nothing.

### Any count, and twins

A tree's leaves are a power of two. A count that is not one is filled with the last payment again: three payments are
four leaves, the third taken twice. Where the two halves of a merge are the same payments, the half is merged once,
taken twice by the merge above, and carried once (`merge::twins`). The checker fills the list the same way from the
transactions, so nothing more is trusted. Verifying one proof twice proves nothing false.

A payment that is the only one of its shape is not merged, and neither is the fifth or a later one of a shape.
`tx::merges` says which of a list of transactions one merge covers: the first four of each shape that at least two have.
`merge::merged` refuses a list that does not keep to this.

### Jobs and machines

A tree's pieces are independent, so they can be made on different machines.

- `merge::merged_by` cuts each shape's tree into jobs: the leaves in twos, then the merges in twos, each round's jobs
  handed out at once. A part made once serves its twins.
- A job is bytes: the shape's place in `tx::SHAPES`, the number of leaves, the transactions with what each brings, and
  the parts of its two halves if it is a merge of merges. A job of two leaves carries the transactions with their
  proofs; a job above carries them without.
- `merge::work` does a job and returns its part: the merge's proof and what is carried under it. It refuses a job of no
  shape and catches a prover's panic.
- `merger <address> <directory> (<node's name>... | --anyone)` (`crates/node/src/bin/merger.rs`) is a program that does
  one job at a time over the nodes' encrypted link, on which each end shows who it is. It works for the nodes named, or
  for anyone if told so. `node --merge --mergers <address>,...` hands jobs to such machines, each one job at a time.

The node that asked checks the finished merge. A machine that answers wrongly or not at all costs that merge and nothing
else: the block is mined with the payments' own proofs.

## Why the merge needs no hiding

A payment's proof hides its witness with a pad, random gates, masks and salted leaves (`zero-knowledge-binary.md`). A
merge's own proof has none of these, at any level.

The merger is given the transactions, their `t_in` and their proofs, and nothing else. Each leaf reads a payment's proof
bytes and public values; each level above reads the proofs of the level below. The merge's witness, its carried
settlings and its folds are a function of public values and of the payments' proofs.

The argument is a direct reduction. Let a distinguisher tell two sets of payment secrets apart from the statements and
an unhidden merge. A second distinguisher, given the statements and the payments' proofs, computes the merge itself and
runs the first. So whatever a merge shows about the payments' secrets, their proofs already show, and those are zero
knowledge against an observer who holds the whole proof. This covers a merged block whose payment proofs never reach the
chain: they crossed the network as transactions, and if they had not, they could be handed to the observer at no loss.

Soundness is untouched: salts and masks serve hiding only, and binding is Keccak's collision resistance over 512-bit
digests, salted or not. The payments' own salts and masks stay, and they are what the reduction's last step rests on.

An unhidden merge is also deterministic: two mergers of the same payments make the same bytes.

### Parameters

| | A payment's proof | A merge's own proof |
|---|---|---|
| Field | GF(2^320) | GF(2^320) |
| Proven bits | 256 | 256 |
| Code rate | A sixteenth | A quarter (`merge::MERGE_RATE`) |
| First fold | 5 variables | 5 variables |
| Merkle leaves | Salted with 1,024 bits | Unsalted |
| Mask, pad, random gates | Yes | None |
| Claims opened | 3 | 1 |
| Witness | One instance | One block of 2^9 instances |

A merge's settings are the payment's with the rate changed (`Merger::new`). The first level reads payments at a
sixteenth and proves at a quarter; the second reads and proves at a quarter.

The rate is the one free choice. A lower rate gives a smaller proof with fewer rows to open and a larger code word to
commit. For a payment, size matters and so does the next step: the merge pays for every row a payment's proof shows, and
a sixteenth is the rate at which the whole verifier of one payment fits a merge's circuit. For a merge's own proof,
memory matters more than bytes. The proof room of a block is 40 MB and a merge is about 1 MB of it at either rate, while
the memory decides which machines can merge.

| A merge of four at 256 bits | Rate a sixteenth | Rate a quarter |
|---|---|---|
| Peak memory | 22.5 GB | 12.6 GB |
| Time | 87 s | 58 s |
| Size | 714 kB | 1,029 kB |

Soundness is the same opening term at both rates. By the commitment's own report at 256 bits, in the Johnson-bound
regime, for one claim on 2^30 to 2^38 bits: the opening term is 256.4 to 257.0 bits at a quarter (256.2 to 256.7 at a
sixteenth) and the ring switch about 308.5 (306.5), with a list of 2^5.3 (2^7.3). The sumcheck terms do not depend on
the rate.

## The block rule

### What a merged block carries

A block has one field for a merge, empty or one merge (`state::Block::merge`). On the wire it follows the header, ahead
of the coinbase.

| Part | In a block with no merge | In a merged block |
|---|---|---|
| A merged payment | The transaction with its proof | The transaction with 64 bytes where the proof stood: the proof's hash (`Tx::light`, `Tx::pruned`) |
| A shielded payment the merge does not cover | The transaction with its proof | The same |
| The merge | Empty | One tree for each shape merged |

The header has no field for the merge. `Header.txs` is a hash of the merge, the coinbase and every transaction, with the
merge and each proof entered as its hash (`Block::txs_root`). So the block's ID commits to the merge, a block with
another merge is another block, and a block is still its header's when the merge and the proofs are dropped to their
hashes.

Two limits apply (`tx::BLOCK`, `tx::PROOFS`):

| Limit | Bytes | What counts |
|---|---|---|
| The block | 20,000,000 | The coinbase and the transactions, each proof and the merge as 64 bytes |
| Proofs beside it | 40,000,000 | Each proof and the merge, beyond their 64 bytes |

Three quarters of each limit is the most that transactions moving no note may take.

### What a node checks

`State::apply` checks the rules in order, the cheap ahead of the dear. For a merged block:

1. The header's rules, the work, the sizes, and that the block is its header's (`Block::rooted`).
2. Each transaction in order: its own rules, nothing spent twice in the block, the pools' balances. A shielded
   transaction that carries its proof's hash is noted as the merge's, with its `t_in`; one that carries a proof is noted
   as its own.
3. The coinbase and the tree's root.
4. The merge, asked once of all the transactions noted as its, in their order (`Proved::Merge`).
5. Each remaining proof (`Proved::Tx`).

The merge is checked ahead of the single proofs because it is one check, and a false merge attached to an honest block
is refused at the cost of that one check.

`proof::proves` answers both questions. For a merge it sorts the payments by shape, fills each shape's list as the
merger does, and checks each tree. It refuses if a payment is of no shape, is the only one of its shape, or is past the
fourth of its shape; if the number of trees is not the number of shapes present; or if any tree fails. A block in which
a transaction carries a proof's hash and no merge covers it is refused.

A node also sets the merge against what it has checked itself (`Node::agreed`). It remembers payments whose own proof
failed when they arrived. If a merge passes a payment whose proof failed at this node, or fails where every payment's
proof held in this node's pool, the node logs an alarm and does not follow the block: one of the two verifiers is wrong.

A node that did not merge needs the mergers to check a merge. It makes them when the first merged block arrives.

### Who merges, and when

**A miner, for its next block** (`node --merge --mine`). A thread takes the waiting shielded payments that pay most, at
most eight (`node::MERGED`), leaves out those still in their Dandelion stem, keeps those `tx::merges` covers, and merges
them (`Node::merge`). When the miner next makes a block it carries the merge if every one of its payments still waits;
those go first, in the merge's order and without their proofs, then whatever else fits. Otherwise the block is made with
the payments' own proofs. A merge never holds a payment back. A miner that merges earns nothing for the merge itself:
its gain is the fees of the payments that fit.

A merge is made for one fixed set of payments. When the waiting set changes, the next merge starts from nothing. A merge
reaches a block only if it is finished while all of its payments still wait and the miner then finds the block.

**A node that keeps every block, afterwards** (`node --archive --merge`). A block mined with its proofs may be held,
sent and checked with a merge in their place. It is the same block: `Header.txs` stays the hash taken with no merge, and
`Block::rooted` accepts either form. A thread takes the oldest block of the active chain that has payments to merge,
makes the merge without holding the chain, keeps it, and deletes the proofs' records that merges have made needless
(`Node::merge_old`, `Forks::unmerged`, `Forks::merged`, `Forks::shed`). A merge made afterwards covers only payments
that no transparent input pays into, so each `t_in` is zero. Anyone can attach a merge to an honest block, so the fork
store checks a late merge ahead of keeping it (`forks::late_holds`).

### Keeping and dropping

A pruning node keeps a block's proofs apart from the block and drops them after a day or two. A merge mined with its
block is kept in the same record and dropped with the proofs. A merge made afterwards is kept in files of its own
(`merges`) that are never deleted: it is what the old block is checked by.

A merged block is fetched whole. A peer that asks for a block without its proofs is shown a late merge as its hash, and
takes the block whole. A block whose merge is only a hash, or that has no merge and a proof that is only a hash, is not
taken as a new block: it lacks what proves it.

`Forks::forged`, which traces payments that a mended verifier refuses, cannot judge a merged payment whose own proof is
gone. It lists those apart.

## Cost

Measured at 256 bits on a 16-thread desktop processor, with the build using the instructions of processors from 2013 on.
Payments of 2 notes in and 2 out.

| | A payment's proof | A merge of two | A merge of four |
|---|---|---|---|
| Made in | 5.4 s | 14 to 19 s | 41 to 54 s |
| Peak memory | | 12.0 GB; 12.8 GB working set in a running node | 12.6 GB; 13.1 GB working set in a running node |
| Bytes | 565 to 569 kB | 985,270 to 987,593 | 1,025,573 to 1,028,967 |
| Checked in | 0.31 s | 0.35 s | 0.86 s |
| Proofs it stands for | | 1,136 kB | 2,272 kB |

The merge times are of merges made by running nodes on a test network. A run of the merger alone gives 29 s for two and
58 s for four.

What the figures show:

- **Size.** A merge is one top proof of a little under 1 MB. A merge of four is about 40 kB more than a merge of two: it
  holds four more `Carried` and the folds of one more shape. A merge of two saves about 150 kB against the two proofs. A
  merge of four is under half of the four proofs.
- **Per shape.** Each shape of payment in a block has its own tree and its own top proof.
- **Checking.** A node checks a merge of four in 0.86 s, against 1.24 s for four proofs at 0.31 s each. The saving is in
  bytes sent, stored and counted against the proof room more than in a node's time.
- **Merging rate.** One such machine merges about 4.1 payments a minute at a rate of a quarter. At a sixteenth it merges
  2.6 to 2.9.
- **Memory.** A merge of two holds a 16 GB machine by itself: measured at 12.1 GB resident on such a machine, with
  nothing else large running. Merges of a tree run one after another, so the peak does not grow with the count.
- **A checking node.** A node holds about 265 MB without the mergers and 2.1 to 2.9 GB once they are made. The first
  merged block a node meets waits for the mergers: 24 to 87 s as measured.

Counting the proof room alone, with four payments of a shape merged a block's 40 MB holds the merge and about 68 further
payments of 568 kB: about 72 payments of one shape where it holds 70 unmerged. The merge as it stands does not raise a
block's capacity by much. What it gives is a block that carries fewer bytes for the payments it merges, and an old block
whose proofs can be replaced.

## Limits

- **Four payments of a shape a block.** The second level verifies merges of two payments, and no level verifies merges
  of four. A tree of eight or more needs a level that verifies its own proofs.
- **Memory.** A merge needs about 13 GB free. A node starts a merge without asking whether the memory is there.
  `merge::merged` catches a prover's panic, and a failed allocation is not a panic: it ends the process.
- **Time against the block.** A merge of four takes most of a minute and is of a fixed set. A payment that arrives while
  it runs is not in it, and a payment another miner takes makes it useless.

## Alternatives considered

Four other designs are set against the one used. Each is given with the result that sets it aside.

**Plonky3's own recursion, over a prime field.** Plonky3's recursion project verifies Plonky3 proofs inside a circuit
with Poseidon hashes only, and its largest field is a 155-bit extension. The coin's rules are SHAKE256-family hashing
and 256 proven bits, which a field under about 320 bits cannot reach. With the coin's settings (a degree-5 extension of
Goldilocks, Keccak trees with 512-bit digests), a trivial circuit of 8 columns already gives a proof of 0.60 MB at 256
proven bits, because the floor is the Merkle paths. Verifying one payment's proof inside another costs tens of thousands
of Keccak permutations, and the prime-field prover makes about 115 permutations a second.

**Aggregation over WHIR in a prime field.** A WHIR opening needs fewer hashes to verify: 10,000 to 14,000 permutations
for one payment's proof. At 115 permutations a second that is 85 to 125 s of a 16-thread computer for each payment
merged. The binary-field prover makes 16,000 to 18,000 permutations a second, which brings the same work under a second.
That difference is why both the payment's proof and the merge are made by the binary prover.

**Lattice-based folding and lattice commitments.** Folding schemes over lattices (LatticeFold+, Neo) and lattice
commitments under the same binary prover (LaBinius with LaBRADOR: 96 KiB by its authors' figures, at 100 bits) give far
smaller proofs. A merge hides nothing, so their lack of zero knowledge would not matter for it. They are set aside
because they rest on Module-SIS, a second assumption beside the hash on which counterfeiting would then depend, and
because the published figures are at 100 bits. Hash-based accumulation (WARP, Arc) needs each payment's secret witness,
so a third party cannot merge.

**A proof-friendly hash.** An algebraic hash such as Poseidon2 inside the circuit makes a verifier circuit far smaller.
It is set aside for two reasons. Its security estimates are less settled than Keccak's, and a forged proof would then
need only a break of that hash. And it does not shrink a payment's proof much: a circuit 16 times smaller gives a proof
24% smaller, because the size is the commitment's queries.

**The binary prover verifying itself.** It keeps every rule: SHAKE256 alone, 512-bit digests, 256 proven bits, and
nothing but a hash to break. Its cost is the size of a verifier made of Keccak permutations and products in GF(2^320),
about 12 GB and a quarter of a minute for two proofs. The cut of the verifier in two, the links that cost no gate, the
small kinds and the dealing over instances are what bring it to that size.
