# The block rule: what a block carries and the order a node checks it in

Provisional, 2026-12-10. Built in `crates/state` (`Block`, `State::apply`), `crates/forks`, `crates/peer` and
`crates/proof` (`merge`, `proves`). Where this and the code differ, the code is the rule and this is wrong.

## What a block carries

On the wire: the header, then the merge, the coinbase and each transaction, each after its length as a `u32`.

| Part | Bytes | What it is |
|---|---|---|
| `version` | 2 | Consensus rules version |
| `height` | 8 | Blocks before this one |
| `prev` | 64 | The previous block's ID |
| `time` | 8 | Seconds, as the miner claims |
| `difficulty` | 8 | What it was mined at |
| `tree` | 64 | The commitment tree's root after this block |
| `state` | 64 | The hash of the state the block is built on |
| `last` | 64 | Zeros: the place of the newest final block, for when relays vote |
| `txs` | 64 | A hash of the merge, the coinbase, the results and every transaction; the merge and each proof as its hash |
| `nonce` | 8 | Varied by the miner |
| merge | 4 + n | Empty, or one proof in place of the shielded transactions' own |
| coinbase | 4 + n | The reward |
| results | 4 + n | What the calls to full contracts came to (`full-contracts.md`), empty where there are none; from `tx::FULL_FROM` on |
| transactions | 4 + n each | In a merged block a shielded one carries 64 bytes where its proof was |

The merge has no field of its own in the header. `txs` already stood for the proofs by their hashes; it now stands for the merge
the same way, so the ID commits to the merge, a block with a changed merge is another block, and a block is
still its header's with the merge dropped to its hash.

**The merge** (`proof::merge::Merged`, as `postcard` bytes): the top merge's proof; for every proof under it
(each merge, then each payment) what its linear check came to and two sums (`Carried`); and for each of the
three shapes (a payment, a merge of two payments, a merge of two merges) one fold of its proofs' claims.
Measured: 512 kB for two payments, 545 kB for four: about 15 kB for each payment more.

## The order a node checks a block in

Cheap before dear; the first rule broken refuses the block and changes nothing.

0. **No merge** (`state::unmerged`), before it is stored and first of the body's rules: while `state::MERGES` is
   off, a block that carries a merge is refused before anything of the merge is read, and its payments carry
   their own proofs. The merge's rules below wait for it.
1. **Before it is stored** (`Forks::take`): the parent is known; height, difficulty and time are what the
   parent's chain requires; the proof of work meets the difficulty (one RandomX hash); at most 60,000,000
   bytes (20,000,000 without the proofs and 40,000,000 of proofs, each limit checked in step 2's rules); it has what proves it (every proof, not their hashes; a merge in their place once `state::MERGES` is on).
2. `version`, `last`, `height`, `prev`, `time`, `difficulty`, the work again, then `state`.
3. Size. `txs` is the hash of what the block holds. Transparent bytes within their share.
4. Each transaction in order: in a merged block a shielded one carries no proof of its own; its nullifiers
   are unspent; `not_before` has come; each transparent input is unspent; what its coins carry and its sums are
   as the rules ask; its anchor is recent; its bond is as the rules ask; then what costs: its signatures, the
   code of the contracts it calls and, **in a block without a merge, its proof**; then nothing is spent twice
   in the block, and the shielded pool does not go below zero. What the calls to full contracts may take together
   is within a block's steps.
5. The fees and the coinbase add up.
6. `tree` is the root after the block's commitments.
7. **In a merged block, the merge**, asked once of all the shielded transactions in their order with what
   each one's transparent inputs bring. It is this late because it is dear: about 1 s.
8. The calls to full contracts are done, one after another, and come to what the block says. This comes last because
   nothing else is left to refuse the block for: up to 5 s for a full one.

## What a merge covers

A block that carries a merge is refused while `state::MERGES` is off, and each payment carries its own proof. This and the
sections after it are the rules of a merge for when it is on; until then no node makes, sends or takes one.

- The block's shielded transactions that carry 64 bytes where their proof was, in the block's order. A
  transaction that keeps its proof is checked by it, in the same block.
- Payments of every shape (2, 4 and 16 notes). A merge is one tree for each shape the payments have, in the
  order of the shapes, since a tree is of one shape. A payment that is the only one of its shape keeps its
  proof (`tx::merges`).
- Any count from two up of a shape, in one tree. A count that is not a power of two is filled to one with the last
  payment again. Where the two halves of a merge are the same payments, the half is merged once, taken
  twice and carried once, so the filling costs one merge a level and almost no bytes.

A merge is one top proof of about 490 kB and about 14 kB a payment, so it pays from the second payment on.
Measured on real payments: two 512 kB, three 539 kB, four 545 kB, five 578 kB, eight 603 kB (against
3,198 kB of proofs), checked in 1.4 to 1.8 s; 49, a full
block, 1,172 kB. Two payments of 4 notes 513 kB, two of 16 notes 512 kB; three of 2 notes with two of 4,
two trees, 1,051 kB.

## A merge made after the block was mined

A block mined with its proofs may be held, sent and checked with a merge in their place. It is the same
block: `txs` is what it was with no merge, and a node takes either form (`State::apply`: the header's hash
holds with the merge, or without it). So a node that keeps old blocks can merge them at leisure and delete
the proofs.

- **By `node <dir> <address> --archive --merge ...`**, where `--merge` does nothing while `state::MERGES` is off.
  `--archive` keeps every block for good; with `--merge` a thread takes the oldest block that has payments to merge, merges them without holding
  the chain, keeps the merge and deletes the proofs' files that merges have made needless
  (`Node::merge_old`, `Forks::unmerged`, `Forks::merged`, `Forks::shed`). A mining node merges what waits
  for the next block first.
- What is merged: the block's payments of two notes that no transparent coin pays into, two or more of a shape; the
  rest keep their proofs. The merge is kept in its own files (`merges`), which are never deleted, and from
  then on the block is read and served with it.
- After a restart the node looks through the chain again from the first block; blocks that have a merge are
  passed over.

## Who makes the merge

Whoever makes the block, before mining it: the header commits to it.

**A miner that merges on its own PC** (`node --merge --mine ...`). A thread of the node takes the
waiting payments that pay most, up to 8 of them, and merges them
(`Node::merge`, `proof::merge::merged`). When the miner next makes a block it carries the merge if every
payment of it still waits: those first, without their proofs, then whatever else fits with its own proof.
Otherwise it mines the proofs as before, so a merge never delays a payment.

**The cost**, measured on this PC: a merge of two payments 18 s, a tree of four 57 s; about 16 s a payment,
nearly all of it proving, against a block every 300 s. So one PC merges under twenty payments in time, and
the limit of 8 is about two minutes. 300 payments need about 16 such PCs merging pairs side by side, and
nothing yet passes work between them.

## Many machines

A merge is a tree, so its pieces can be made on different machines and the miner only puts them together.

- `merger <address> <directory> (<node's name>... | --anyone)` is a program that does one job at a time: every core
  and several gigabytes for about 18 s a job. The link is the nodes' encrypted link, and each end shows who
  it is on it (2026-12-11): the merger keeps an identity in its directory and prints its name, and with
  nodes' names it works for those nodes alone. With none it works for whoever reaches it.
- A merger named to the node as `<address>=<name>` must be that merger, or its part is not taken.
- `node ... --merge --mergers <address>,<address>,...` cuts each merge into jobs: the payments in twos,
  then the merges in twos, a round at a time, each round's jobs handed out at once (`merge::merged_by`). A
  job carries two payments with their proofs, or the two parts under it; the answer is a part: a proof and
  what it carries, about 0.5 MB.
- The finished merge is checked before it is used, so a merger that answers wrongly or not at all costs
  that merge and nothing else: the block is mined with its proofs.
- Rounds for a full block (64 leaves): six. With one job taking about 18 s, 32 machines would take about
  2 minutes and 8 machines about 3 (ten job-times). **Worked out, not run**: tried only on one PC, where
  two mergers share the same cores and are slower together than one.

## Not decided or not built

- Many machines merging for one miner over real lines (the link is ready for it: run on one PC
  2026-12-11, three jobs and a merge of two payments mined), and any market in which others make merges for a miner.
- A node test with two real payments merged and mined: the node's part is tested with a stand-in merge.
- One tree for payments of every shape: each shape present costs its own top proof of about 490 kB.
- A merged block is fetched whole; the saving of sending a proof once does not apply to its merge.
- `Forks::forged` (tracing forged payments after a verifier is mended) passes over merged blocks.
- The node makes the merger (9 s, several GB) the first time it is asked a merge, while holding the chain's
  lock.
