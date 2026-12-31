# Null0z (NLZ): specification of a post-quantum private proof-of-work coin

The owner's design as given on 2026-12-06, with the decisions taken since written in (logged at the end).
Where the owner left a choice open, the rule "most secure option, even if slower" decided it.

## Goal

A proof-of-work cryptocurrency with:

- Bitcoin's economics.
- Monero-grade privacy as the default: sender, receiver and amount hidden in every shielded transaction. A
  transparent pool, public like Bitcoin, is optional (see Transparent pool), so exchanges and auditors can take
  part.
- NIST category 5 post-quantum security (the level of ML-DSA-87) everywhere consensus or long-term privacy depends
  on it. The spend proof's soundness is 256 proven bits since protocol 14 (classical, 2^-256 in the Johnson-bound
  regime; O(t^2 2^-256) against a quantum query attacker, Chiesa-Manohar-Spooner 2019); 192 from 2026-12-08 to
  protocol 14. A payment's proof at 2 in and 2 out is 644 kB.
- No elliptic-curve cryptography in any consensus or privacy component.

The chain is a store of value first: slow and as secure as can be made. Payments that feel instant are wanted
too, and are to come from above it, not by weakening it (see the decisions log, 2026-12-07).

Guiding principle: always choose the most secure option, even if it is slower. All proving is done locally on the
user's own device. There is no delegated or third-party proving.

## Monetary policy

- 300-second block target (provisional: chosen when proofs were thought to be about 1 MB; they are 1.9 MB with
  zero knowledge, see Capacity).
  Bitcoin's schedule is kept in time, not in blocks: everything per block is Bitcoin's halved. 25-coin initial
  subsidy, halving every 420,000 blocks (about 4 years), 10^-8 smallest unit, 200-block coinbase maturity (about
  16.7 hours, as Bitcoin's 100 blocks).
  The curve, eras and dates are Bitcoin's until the halving falls below a tail of 0.3 coins a block, at block
  2,940,000 (year 28; 19,531,250 units against 30,000,000), when 20,835,912.5 coins have been issued; from there
  0.3 a block for ever (`money::TAIL`, `TAILS`, `subsidy`), about 0.15% a year at year 28 and falling, 21 million
  at block 3,486,958. Half the tail is the relays' pool's, half the miner's (`money::relay_share`), so both are paid
  from issuance when fees alone would not pay them, and users never pay for privacy (E18, the owner, 2026-12-14,
  in place of the cap of 2026-12-13).
- No pre-mine.
- A treasury share (the owner's decision, 2026-12-09): for the first four years (blocks 1 to 419,999, up to the
  first halving) 6.9% of each block's subsidy, 1.725 coins, is the treasury's, 6.9% (1.725) goes to the relays'
  pool (10% from the first halving, when the treasury's share ends; protocol 15), and the miner has the rest,
  21.55; fees are all the miner's. From the first halving on there is no treasury share. It is taken from the
  subsidy, so the supply curve is unchanged: 724,498.275 coins in all, 3.45% of 21 million. It is paid in the
  open, to one transparent
  address fixed in the rules (`coinbase::TREASURY`), as a transparent coin every node makes for the block
  without any transaction (`coinbase::treasury`); what the treasury receives is public, and what it then does
  with coins it shields is as private as anyone's. The share of block h is two coins (`coinbase::vested`,
  protocol 15): half at block h + 200, as a reward matures, and the rest, with an odd unit, a year on, at
  h + `YEAR`, a quarter of the four years' blocks (105,000), so the whole treasury is its own by year 5. No coin
  exists before block 1.
- Difficulty recalculated every block, so a small new chain cannot stall. Timestamps must be later than the median
  of the previous 11 blocks and no more than two targets ahead of a node's clock (since 2026-12-11). Since
  protocol 14 the difficulty is ASERT (Bitcoin Cash's aserti3-2d, absolute form; `chain::difficulty`) anchored as
  Bitcoin Cash anchored at its fork. Up to block 288 (`ANCHOR`, a day at 300 s) it runs
  from the first block at difficulty 1 with a half-life of four targets (`RAMP`), so it climbs to any miners' rate
  within those blocks, running about `4 * log2(hashes a target)` targets ahead while it does; after it, from block
  288's time and difficulty with a half-life of 36 targets (three hours at 300 s), so that lead is dropped. Block
  288 itself is reckoned from the median of the last eleven times, so one time set ahead cannot anchor the chain
  low for good (alone, ten minutes ahead made it 29% easier). The ramp's first miners take its lead once:
  about `4 * log2(hashes a target)` blocks early, 73 at a thousand hashes a second and 153 at a thousand million, bounded
  and never again; whether the ramp's blocks pay less on the main network is open (the owner's).
  Anchored at the first block for good, a chain had to stay `36 * log2(hashes a target)` targets ahead, days at
  a large rate. Either way the difficulty is the anchor's times two to the power of how far the parent is behind
  a block a target from the anchor, in half-lives, and halved again for every half-life a block's time is more than
  six targets after its parent's. It is a function of five numbers (the first block's time, block 288's time and
  difficulty, the parent's time and the block's own), worked from the anchor each time, so no rounding compounds:
  the relative form before it truncated at each step and, after a stall, stuck at 16 or below while a thousand
  hashes a second made 200,000 blocks in nine hours. With random block times the anchor's
  difficulty is 0.57 to 1.62 of the miners' in 90% of simulated starts. After a day with no block the chain is back
  to its pace within the blocks the day lost and four half-lives' worth more (tested). The fall within a wait is
  undone by the next block, whose parent's time counts in full; a time set two targets ahead gains at most an
  eighteenth of a halving, once. Why the fall (2026-12-11, `docs/difficulty.md`): a miner far
  larger than the chain can come and go, and no rule that sets a block's difficulty before it is mined can
  lower it while it is mined. Why three hours (2026-12-13, provisional; `chain` tests): a miner that comes in
  while the difficulty is below the steady one and leaves when it passes 1.1 or 1.3 of it gains, a hash, 12 to 20%
  over the miners always there at a one-hour half-life, 5 to 12% at two hours, 1 to 9.5% at three and up to 7% at
  six; recovery after a large miner leaves grows with the half-life.
- Coinbase amounts are public, so miner issuance can be audited. Coins forged inside the shielded pool are caught
  by turnstiles (see Proof versions).
- A cap, no tail (protocol 15, in place of the owner's tail of 2026-12-07, under the owner's delegation): the
  subsidy halves to nothing. Miners are paid 22.5, 11.25, 5.625 and so on, by era, and by fees alone from about
  year 60; the relays' pool, filled at 10% of the subsidy after the first halving and paid out slowly, carries
  relays' pay to about year 75, and their lasting pay then comes from users (names, or a share of the fee floor,
  to be decided by about year 50). Chosen for a bounded supply; a tail can still be added by upgrade if fees fall
  short.

## Cryptographic stack

| Function | Primitive | Standard |
|---|---|---|
| Commitments, Merkle tree, nullifiers, block IDs | SHAKE256 as TupleHash256, 512-bit output | FIPS 202, SP 800-185 |
| Stealth payments | ML-KEM-1024 | FIPS 203 |
| Spend authorization | ML-DSA-87, verified inside the proof | FIPS 204 |
| Backup authorization | SLH-DSA-SHAKE-256 | FIPS 205 |
| Note encryption | AES-256-GCM, key and nonce derived with SHAKE256 | FIPS 197, SP 800-38D |
| Validity proofs | STARK (FRI) built only on SHAKE256 | no NIST ZK standard exists |
| Node transport | ML-KEM-1024 + AES-256-GCM | FIPS 203 |
| Release signing | ML-DSA-87 plus SLH-DSA dual signature | FIPS 204, 205 |
| Proof of work | RandomX with settings of its own, SHAKE256-512 block ID | n/a |

- Why 512-bit digests: STARK soundness rests on collision resistance. NIST rates collisions on a 256-bit hash at
  category 2 and on a 384-bit hash at category 4, so only 512-bit outputs match category 5.
- Proof soundness target: a cheating prover succeeds with probability at most 2^-256 per hash query (256-bit
  soundness), from proven (not conjectured) FRI bounds. Forging a proof is then a search of the same size as
  AES-256 key search, so NIST's category 5 accounting applies to it as to AES-256: quantum cost counted in gates
  under a limit on circuit depth (about 2^298 / MAXDEPTH gates in NIST's call for proposals), not the naive 2^128
  Grover steps. Proven quantum bounds for Fiat-Shamir (quantum random oracle model) currently lose a square
  root, so the proven floor is 128-bit query security; that the depth-limited cost matches AES-256 rests on
  Grover being the best attack, which the external cryptographers must confirm.
- The target has two parts, which are not added together. Algebraic soundness: every term of the proof system's
  report at or above the target: 256 bits since protocol 14 (192 from 2026-12-08, 256 before). With zero knowledge the commitment runs
  at the Johnson bound (proven, no conjecture) and level 208 (the target and 16 bits of work), where Plonky3's
  count of its hiding commitment reads 195.47; that count is a diagnostic upstream does not certify
  (`zero-knowledge.md`). At 256 only unique decoding reaches the target in this field, and the proof is 4.39 MB.
  Hashing: SHAKE256 with 512-bit digests, rated at 256 collision bits. A report that adds the hash as a 2^-256
  term reads 255.6; that is the hash's rating counted as a per-query error, and longer digests would not change
  it, because SHAKE256's 512-bit capacity caps collisions at 2^256 queries (`benchmarks.md`).
  The published Fiat-Shamir theorem for hash-based proofs carries a constant of 3.5 on the hash term, so the
  proven work to forge is 2^255; the best known attack, a collision, is 2^256 (`benchmarks.md`).
- Domain separation: every hash is TupleHash256 with a fixed tag (cm, nf, rho, owner, node, enc, block) as its
  customization string; parts are length-encoded so they cannot run together. Implemented in `crates/hash`.
  Tree nodes and nullifiers hash two 64-byte digests: they use `pair`, plain cSHAKE256 with the tag and no length
  encoding (fixed length needs none), because TupleHash's encoding pushes 128 bytes past one permutation's 136-byte
  rate and the spend proof hashes 41 of these per input.
- AES-256-GCM key rule: each note's key and nonce come from that output's own ML-KEM shared secret, and a key
  encrypts exactly one note. No code may encrypt twice under one key.

## Keys and addresses

- One 256-bit seed (24-word mnemonic) derives everything with SHAKE256:
  - Spend keys: an ML-DSA-87 key pair and an SLH-DSA key pair, kept on a hardware wallet or offline device.
  - Nullifier key `nk`: 64 bytes.
  - View keys: one ML-KEM-1024 key pair per address (the main address and each subaddress), so subaddresses
    cannot be linked to each other. Each active address costs one decapsulation per output when scanning; wallets
    show that cost and set a limit on active subaddresses once decapsulation speed is measured.
- Owner tag = hash(owner, ML-DSA public key, SLH-DSA public key, nk_cm, address index, enroll_cm, move_cm), with
  `nk_cm = hash(nk_cm, nk)`, `enroll_cm = hash(enroll_cm, s)` for the enroll secret `s`, which no spend uses
  (see "A third switch"; a channel's note holds its payer's), and `move_cm = hash(move, move key)` (protocol 15):
  the move key is an ML-DSA-87 key drawn from the seed under its own label, never from the spend key, and signs
  under its own context, `null0z-move`. No rule uses it before a later protocol, where it may only move a note to the
  same owner, so a running wallet can move its notes without holding the spend key (see "The pool schedule"). whoever is given the keys and `nk_cm` can check a tag and cannot spend from it, which
  a payment channel needs (`channels.md`). Committing to both keys from
  genesis lets a later proof version authorize with SLH-DSA even if ML-DSA is broken, with no new keys or addresses
  (the coins still pass the turnstile into the new version's pool; see Proof versions). The index gives each
  address its own tag; without it every subaddress would carry the same tag and be linkable. The SLH-DSA set is
  SLH-DSA-SHAKE-256s (smaller signatures than 256f, for the circuit).
- Spend public keys never appear on chain, only inside hashes.
- Address = ML-KEM encapsulation key (1,568 B) + owner tag (64 B) + second owner tag (64 B, see "Changing a
  primitive quickly") + checksum, about 1.7 KB, exchanged by QR code
  or payment link, with a 32-byte fingerprint shown for confirmation.

Payment:

1. The sender encapsulates to the recipient's view key, producing a 1,568-byte ciphertext and a shared secret.
2. The encryption key, nonce and note randomness `r` are derived from the shared secret.
3. The note (value, rho, 512-byte memo) is encrypted with AES-256-GCM.
4. The commitment is `cm = hash(cm, value, owner tag, rho, r)`.

Receiving: decapsulate every output and try to decrypt it. View tags do not help, because computing the tag
already needs the shared secret. Cost: one decapsulation per output per active address.

## Transaction and spend circuit

Public fields: version (2 B), anchor (64 B), `not_before` (8 B, see Swaps), reveal (32 B, see Swaps), pool (4 B, protocol 15,
see "The pool schedule"), nullifiers (64 B each), output commitments (64 B each), second commitments (64 B each),
output ciphertexts (2,344 B each: ML-KEM 1,568 + sealed note 776), seals (1,280 B with 4 or 16 outputs, see "Private
contracts"), moves (protocol 15: value 8 B, `inner` and
`inner2` 64 B each, and an output as above), fee (8 B, public), transparent inputs and outputs (see Transparent pool), what crosses of a token or an object (see
"Tokens and objects in a note"), proof. The signature is a private witness
and is never published. The transaction ID hashes every
field but the proof, together with the network's name and block 0's ID, so a transaction is valid on one chain only. ML-DSA signs the
ID with the fixed context string "null0z-tx", so a spend key's signature can never be taken for anything else.

The anchor must be a root of the transaction's pool's tree (protocol 15; before it, of the one tree, `Header.tree`):
its root at the end of one of the last 200 blocks of the active chain (about 16.7 hours), or its root now: a
consensus rule. Wallets pick the newest such height divisible by 10, so the anchor does not reveal when the wallet
last synced or how slow its computer proves.

The STARK proves, for each input:

1. The leaf `pair(leaf, cm, cm2)` is under the anchor (binary Merkle tree, depth 40: 2^40 leaves, room for thousands
   of years of full blocks). A payment opens `cm` alone and takes `cm2` as the leaf holds it.
2. The commitment opening is correct: `cm = hash(cm, value, amount, asset, rho, inner)`, `inner = hash(inner, owner tag,
   r, lock)`, where `amount` and `asset` are what the note holds beside its coins ("Tokens and objects in a note").
3. The owner tag is correct, and the `nk` of step 5 is the one under its `nk_cm`.
4. A valid ML-DSA-87 signature over the transaction ID: one for the whole transaction, by the one key every
   input's owner tag is checked against (a wallet's inputs share its spend key). A check per input would cost
   about 315 Keccak permutations each (`docs/benchmarks.md`).
5. `nf = pair(nf, nk, rho)` for a plain note, `pair(nf, r, rho)` for a locked one (see Swaps), and
   `pair(dummy, nk, rho)` for a note that holds nothing, its value and its amount both 0.
6. The lock, if any: either the owner spends and the lock's hash function (SHA-256 or Keccak-256) of `reveal` is
   the lock's hash, or the refund owner spends
   (steps 3 and 4 against the refund owner tag) and `not_before` is at least the lock's height. A sale's lock: the owner
   spends, or the first output is the note the lock names ("Private sales"). A contract's: the contract's program allows
   the transaction, or the person the note goes back to spends from the lock's height on ("Private contracts").

A dummy input, of value 0 and amount 0, skips the membership check, as in Zcash's Sapling, so wallets can pad to a
standard shape.
Nothing ties a dummy's `rho` to a transaction, so its nullifier has a tag of its own. Under the real tag, a swap
party, who knows a locked note's `r` and `rho`, could publish that note's nullifier with a made-up note of no value
and leave the real one unspendable. The whole statement is written out as code in `crates/spend` (`holds`), which
the circuit is tested against.
The circuit computes `cm` from the note's opening and the leaf from `cm`; it takes neither as a free input, so the
all-zero empty leaf can never be spent. Positions are range-checked below 2^40.

And for the whole transaction:

- Each output value is in [0, 2^64).
- Inputs + `t_in` = outputs + `t_out` + fee, checked as integers with explicit carries (no field wraparound).
  `t_in` and `t_out` are the public totals of the transparent inputs and outputs, zero in a fully shielded
  transaction.
- The same sum over what the notes hold beside their coins, one thing in the whole transaction, with what enters and
  leaves the pool of it ("Tokens and objects in a note").
- Each output's `rho = hash(rho, first nullifier, output index)`, so nullifiers are unique.
- Standard shapes only: 2 inputs and 2 outputs, 4 and 4, or 16 and 16 (provisional, set with benchmarks), padded
  with dummy inputs and outputs that hold nothing, so the shape says little.
- Standard fee steps by transaction size, so a 16-output transaction pays for the scanning it costs every wallet.
  The steps are a relay rule: 1,000 units for 2 outputs, 2,000 for 4, 8,000 for 16 (the owner's number, 2026-12-12). A proof is
  about 1 MB at every shape, so the steps follow the outputs, not the bytes. Wallets pay exactly the step, so the
  fee tells nothing about the wallet.

ML-DSA-87 stays inside the proof because it lets the spend key live on a hardware wallet while the computer proves.
Spending needs both the signature and `nk`, so breaking lattices alone does not let anyone spend; breaking
lattices and stealing a computer's `nk` does. The SLH-DSA proof version is therefore built, audited and tested
before mainnet, ready to switch to, not left as a plan.

Open decision: the proof field (ML-DSA needs arithmetic mod 8,380,417, Keccak suits binary fields). Benchmark
Plonky3, Binius and Stwo; choose the fastest that meets the soundness target.

### Tokens and objects in a note

A note holds coins and an amount of at most one other thing, a token or an object (`docs/contracts.md`), so either may be
held and paid as privately as coins are, in a transaction of the same size and shape as any other.

- A note's fields are `value` (8 B, coins), `amount` (8 B) and `asset` (64 B). `asset` is a hash of the thing's form on the
  wire without its amount, which starts with its kind: 32 bytes of `hash(asset, form)`, then 32 of `second(asset2,
  form)`, so that a second form for one hash needs both functions broken. An object's amount is 1. A note of coins
  alone has `amount` 0, and then `asset` is 0 (`note::Thing`).
- `cm` and `cm2` both commit to the two fields beside `value`, not through `inner`, which a payer gives as it likes. The
  sealed note carries them, and the randomness it is sealed with is drawn from them too.
- The proof shows a second sum, over the amounts: those of the notes spent and what enters from the open are those of the
  notes made and what leaves. One `asset` serves the whole transaction: every note with an amount above 0 is of it. A
  note is a dummy only if its value and its amount are both 0.
- Two amounts and an asset are public words of the proof (`tx::Crosses`), all 0 when nothing crosses, so a private
  payment of a token shows nothing of it. The transaction alone says what they are: an entry of `carried` at the place
  after its last transparent output stands for the pool, with the thing's whole form and the amount that enters;
  without such an entry, what the transparent outputs of a shielded transaction carry leaves the pool. Never both
  ways in one transaction, and one thing only.
- A transaction with a shielded part makes and destroys nothing: what the transparent coins it spends carry is what its
  entries say. It calls no contract, spends no contract's coin and posts no bond when something crosses. A thing with a mark
  (`PUBLIC_ONLY`, `FREEZABLE`) never enters.
- The state keeps how much of each thing each pool holds (`State::inside`), and its form for as long as that is not 0
  (`State::form`). An output's deposit does not stay with it, so the least fee of a transaction that takes a thing into a
  pool is the thing's deposit, where that is more (`Tx::floor`, a rule of relaying): the coin that carried it pays its
  way in. What leaves a pool in a block, over all its transactions, must have been in it before the block, whatever a
  proof says; what enters in the same block makes no room for it, so the transactions of a block are checked in any
  order. A miner's template keeps the same count. A token's supply does not change when some of it crosses.
- Who is paid a thing learns its hash. `GetAsset` asks a node for the form, which every node has in its state; a wallet
  asks it by three relays, as it reads the chain, once for each thing, and of no node in the open but its own computer's.
- Nothing becomes a public word of the proof that the transaction's ID does not fix, with what its transparent inputs
  bring: those inputs are named in it, and what each holds and carries is fixed by its name. So a proof once found good
  for an ID stays so.
- A wallet's payment of coins spends a note that holds something beside its coins only when the others are too little, and
  those of one thing alone; what they hold returns to the wallet.
- A move of a note to a newer pool carries coins alone (`tx::Minted`), so a release that seals a pool must first give moves
  the two fields.

## Proof versions

- Each proof version has its own commitment tree and pool. All versions share one nullifier set, and `nf` is
  computed the same way in every version, so a note can never be spent once in each.
- Coins move to a newer version by a migration transaction, proven under the new version against the old tree,
  which reveals the amount moved.
- Consensus keeps a public balance per pool: coinbase paid in, plus migrations and transparent coins in, minus
  fees, migrations and transparent coins out.
  A block that would drive any pool below zero is invalid. Coins forged in a pool by a soundness bug can therefore
  never leave it, and the attempt shows.
- After a break of a version's cryptography (for example ML-DSA), a consensus height is set after which that
  version's spends are refused; its remaining coins can only migrate, authorized by SLH-DSA under the new version.
- This costs some privacy at migration, accepted for inflation detection.

### Changing a primitive quickly (2026-12-09, from the owner's ask; provisional, the gaps not built)

The owner's concern: an attack nobody foresees, found by a machine, against a primitive the coin rests on.
What matters then is how fast the coin can leave that primitive. The rule this section sets: **the answer to
a break is a height in a signed release, never new cryptography written under pressure.** Every fallback is
built, tested and reviewed beforehand and sits in the node unused.

What is in place:

| If this breaks | What the coin has |
|---|---|
| The proof system | A pool and a turnstile per proof version; a new version and a move, with no reset |
| ML-DSA | Every owner tag and transparent address commits to an SLH-DSA key from genesis; a height switches spends to it, with no new keys or addresses |
| A release key | Releases carry two signatures, ML-DSA and SLH-DSA |
| A transaction's format | A version in every transaction; miners signal readiness in headers |
| Moving coins fast | A move needs no signature and nothing from the owner but `nk` (built in the binary prover 2026-12-09: 0.31 s to prove, 15 ms to verify) |

What is not, in order of what a break would cost:

1. **SHAKE256 is under everything, and nothing stands behind it.** Commitments, the tree, nullifiers, owner
   tags, block ids, the proof system, the key derivations and the fallback signature (SLH-DSA-SHAKE) are all
   Keccak. A weakness there has no version to move to, and two parts cannot be fixed later: the owner tag and
   the nullifier are computed alike in every version by design. The hedge is a second hash of another family.
   **Corrected 2026-12-09:** this section first put the second hash *inside* the tag,
   `tag = SHAKE256(.., H2(..))`. That is not a hedge: the outer hash is still SHAKE, and so are `inner`, the
   commitment and the tree above the tag, so a break of SHAKE breaks the nest too. What works is a second
   chain beside the first, a **shadow commitment**:

       owner2 = H2(owner2, ML-DSA key, SLH-DSA key, H2(nk), index, H2(s), H2(move key))   beside the owner tag
       inner2 = H2(inner2, owner2, r, lock)                                 given by the payer, as `inner` is
       cm2    = H2(cm2, value, amount, asset, rho, inner2)                  in every output, beside `cm`

   The first name in each is its tag (`hash::Second`), not a value of the first chain: no value under SHAKE goes
   into the second chain, so it stands if SHAKE falls.

   The spend circuit computes `cm2` from the same `value`, `amount`, `asset` and `rho` as `cm`, so no value exists
   under one hash that does not under the other. The receiver's wallet checks `inner2` against its own `owner2` when it
   reads the note, as it checks `inner`. Nothing reads `cm2` today. If SHAKE falls, a proof version built on
   H2 builds its tree from the `cm2` already on chain and opens only the H2 chain: owner, value and the
   enroll secret are all bound there without SHAKE. The nullifier stays as it is: what stops a double spend
   is that it is one fixed function of `nk` and `rho`, which holds for a broken hash too. The tree needs no
   hedge either, since it is built from public leaves and can be built again.
   H2 is BLAKE2b-512 (RFC 7693) since protocol 14, SHA-512 before: 512 bits out as the coin's own digests are,
   of another family (ARX, not a sponge), already under `argon2` (`blake2`). BLAKE3 is fewer products but its
   256-bit strength is under the coin's level.
   Cost, measured in the binary prover: `cm2` is the name's block, whose state is a constant, then 208 bytes in
   two blocks: 67,714 products an output under BLAKE2b (`flock/src/gadgets/blake2b.rs` and `shadow.rs`, checked
   against RFC 7693's vector and `blake2`). A signed payment of two notes is 75,784,595
   products, 135,428 of them the two second commitments, in 2^27 bits; a move is 3,432,543 in 2^23. On chain
   64 bytes an output; 64 bytes an address.
   A move makes its output itself, both commitments of it. The tree's leaf is of `cm` and `cm2` together, so a move
   opens the old note's `cm2`, takes `owner2` from it and works out the new `inner2`: whoever makes the move, which may
   be a computer beside the hardware wallet that holds the spend key, cannot leave a note its owner could not spend
   after a switch to H2. It costs one permutation more an input (38,400 products), and in a move the two
   `inner2` and the old `cm2` under BLAKE2b.
   Limits, said plainly: (a) it must be in at genesis, since a note made without `cm2` has no H2 chain;
   (b) between a break of SHAKE and the switch, proofs can be forged, and forged notes would carry good
   `cm2`; the weekly pool close and the turnstile bound that to the pool and show it, they do not undo it;
   (c) transparent addresses need the same, `t_addr2` beside `t_addr`.
   **Built in the coin's crates 2026-12-10.** `hash::second` is BLAKE2b-512 (SHA-512 before protocol 14) of a
   128-byte block holding the name
   (`cm2`, `inner2`, `owner2`, `nk2`, `enroll2`), then the parts end to end, each of a fixed length.
   `keys::owner2` is in every address (an address as text is 3,414 characters, "Addresses as text"); `note::seal` makes
   `inner2` and `cm2`; every output carries `cm2` on the wire and in the transaction's ID; a coinbase output
   publishes `inner2` beside `inner` and `coinbase::valid` opens both commitments to the public value;
   `spend::holds` demands `cm2` of the same value and `rho`; the proof states `cm2` (8 more public words an
   output) and a transaction whose `cm2` is to another value has no proof (tested by proving one).
   `note::receive` refuses a note whose `cm2` is not to the receiver's own `owner2`: the proof takes `inner2`
   from the payer, so only the receiver can tell. Such a note is not received at all (provisional): it could
   be spent today, but a wallet that counted it would hold coins a break of SHAKE takes away.
   What this does not cover: (d) a lock names its refund owner by the first tag alone, so under the second
   chain a locked note keeps its owner's way out and loses its refund's. Locked notes are short-lived (swaps,
   channels, savings renewed yearly), so a second refund tag can be added to notes made later without a gap;
   (e) the pointer note of a saving gives the backup wallet the first owner tag only, so the backup cannot
   check the saved note's `cm2`. (c) above is built the same day: a transparent address is two halves, one
   under each hash, and a spend opens both ("Transparent pool").
2. **ML-KEM alone hides who is paid.** A break gives no coins but opens every payment ever recorded to its
   reader. The hedge is a second key agreement of another family beside it (NIST chose the code-based HQC in
   2025), both secrets hashed into the note key. Addresses grow by its key and each output by its ciphertext.
   This can come in an address version later, but what was sent before stays exposed, so earlier is better.
3. **Formats that say which primitive.** Transactions carry a version. Addresses, the node handshake and
   stored wallet files should each carry one too, so that a new primitive is a new number and not a new
   format. To be checked against the code and added where missing.
4. **The switch itself.** Signalling by miners is right for a planned change and too slow for a break. For a
   break: a release that names a height, both signatures on it, and nodes that refuse the old version's
   spends from there. The 90-day stop of old software (proposed above) bounds how long a node can miss it.
   The switch should be run on the test network, start to finish, before mainnet and after each change to a
   fallback.
5. **The fallbacks built.** The spec says the SLH-DSA proof version is ready before mainnet. It is not built
   yet in the binary prover; nor is any second hash or key agreement.

#### A third switch, and any after it (2026-12-09, the owner's point; the commitment built, the rest not)

Two switches prepared beforehand are not enough if both fail. The coin must be able to take a primitive that
does not exist today, everywhere it uses one, after genesis. Three things make that possible, and the first
has to be in before genesis.

1. **An authorization that names no scheme.** Moving coins to a new signature needs their owner to prove the
   coins are theirs with something still unbroken. Today that is one of two signatures: if both fall, nothing
   in an owner tag says who may enroll a third. The fix is one more part in the owner tag and in the
   transparent address: `enroll_cm = hash(enroll, s)`, where `s` is a secret from the seed, kept with the
   spend keys on the offline device and never used in ordinary spending. A later proof version can then
   accept: "I know `s` under this tag, and I bind this new key", for a key of any scheme, written years
   after the address was made. It rests on the hash alone, and with the shadow commitment (above), on
   either of two hashes. `nk` is already a hash-only secret every spend needs, but it lives on the computer;
   `s` is the cold one. Cost: 67 bytes more in the owner hash, which still fits its 21 blocks, so no
   permutation more in a spend (reckoned from the message's length: 2,739 bytes becomes 2,806 of 2,856).
   A coin whose `s` is used this way moves once, to a tag under the new scheme.
   Built 2026-12-09 on the owner's word: `s` is drawn from the seed with the spend keys (`keys::Spend::enroll`),
   its commitment is the owner tag's last part and is inside a transparent address's `other`, and the spend
   circuit takes it in the tag's last block with no row more (`crates/proof`, `an_owner_tag_binds_its_enroll_secret`).
   Every address changed with it. The binary prover's payment circuit has the part too, every input's linked
   to the first's, and gives this crate's new tags, leaves and root (vectors made again from `crates/hash`).
   Not built: any proof version that takes `s`.
2. **A number at every place a primitive is used**, so that a new one is a new number and old data still
   reads. By place:

   | Place | How a new primitive comes in | Bound at genesis? |
   |---|---|---|
   | Spend authorization | A proof version that takes `s` and enrolls the new key | Yes: `enroll_cm` in the tag |
   | Proof system, tree hash, commitments | A proof version with its own pool and tree | No |
   | Owner tag, commitment | Cannot change for coins that exist; hedged by the shadow commitment under a second hash | Yes |
   | Who is paid (key agreement) | An address version with the new key; wallets hand out new addresses | No, but what was sent stays exposed |
   | Note encryption | A note version | No |
   | Node transport | A handshake that names what each side speaks, the strongest common one taken | No |
   | Release signing | Each release names the hash of the keys that sign the next: a new scheme is enrolled by the old ones while they hold, or by a hash-only secret of the signers if they do not | No, but from the first release |
   | Block ids, proof of work | A fork at a height, the old chain's last id carried in the new format | No |
   | Wallet files and backups | A version in the file; the seed stays, the keys are derived again | No |

3. **The switch rehearsed for a scheme not yet written.** The test network should carry a dummy third
   scheme end to end: enrolled by `s`, activated by a height, coins moved. Then adding a real one later is
   filling in a slot whose every step has run before.

The limit, said plainly: every path above rests on a hash. If every hash the coin uses is broken at once,
no secret can be proven and the chain's own history can be rewritten; no design survives that, and none
claims to. Two unrelated hash families inside the parts that cannot change is the most that can be done
for it.

RandomX and AES-256-GCM are not in the list: a break of the first changes who mines and is met by a fork, and
the second is replaced by a note version.

#### Defences for attackers not yet known (2026-12-09, the owner's ask; proposals, provisional, not built)

An attacker far better at finding flaws than people are is most likely to find, in this order: a bug in the
code, a flaw in the newest mathematics (the proof system, then lattices), and last a flaw in an old
primitive. The coin should notice each, bound it, and switch. Beyond the switches above:

1. **Tripwires.** At genesis, coins are locked under each primitive alone, with no one holding a key: a
   SHAKE256 image and a BLAKE2b-512 image taken from a public constant (preimage), an ML-DSA public key whose
   `t1` is a public constant (forgery), an ML-KEM ciphertext to a key from a public constant whose shared
   secret unlocks (decryption). Anyone who breaks one can take the coins, in public, and is paid to. Nodes
   treat the spend as proof of the break: wallets warn at once, and the matching fallback switches on at a
   set number of blocks later with no release needed. This is the fastest adaptation there is, since it waits
   on no person. The reward grows with the subsidy so that claiming stays worth more than hiding.
2. **Both keys at once.** A spend of a k-of-n address, one of one among them, is signed under ML-DSA-87 and SLH-DSA,
   both required (about 37.5 KB a signer), so a silent break of one scheme steals nothing there. Every other
   transparent spend is signed under ML-DSA-87, and under both from a height a release names. In the shielded
   pool it would need SLH-DSA verified in the circuit, which is not sized.
3. **Loss bounded by time.** Already here: a pool and turnstile per proof version, the weekly pool close,
   the 90-day stop of old software. To add: a ceiling on what the tripwire's fallback period lets leave a
   pool, so a break found by an attacker first cannot empty it in the blocks before the switch.
4. **The code, where a flaw is likeliest.** Consensus code kept small and in one language with no unsafe
   code (as now); every parser fuzzed; a second, independent implementation of block and transaction
   validity run against the first on every block of the test network; releases built reproducibly and
   signed by both schemes; and before each release, the strongest AI models available set to attack the
   code and the circuits, their findings fixed first. The last is the direct answer to an AI attacker: the
   same tools, used earlier.
5. **No silent downgrade.** Where two sides choose a primitive (the node handshake, an address version a
   payer picks), the choice is inside what is signed or hashed, so a party in the middle cannot push both
   to the weaker one.
6. **Less to break.** Every primitive added is one more that can fail in a way that matters. The rule: a
   second primitive is added only as a hedge beside a first (either holding is enough), never as one more
   that must hold.

#### A second coin, public and separate (2026-12-09, the owner's decision; recorded, not built)

A second coin with the same defences and no privacy: its own chain, genesis, supply and name. The two are
not interchangeable and no coin of one becomes a coin of the other. They trade only by swap, as any two
chains do, with the hash and time locks this coin already has (see "Swaps").

What it is, in terms of this code: the transparent pool and its channels alone. Kept: both spend keys and
the enroll secret in every address, the tripwires, versions at every primitive, dual-signed releases, the
node, the store, the proof of work. Dropped: notes, the tree, nullifiers, the spend proof, the pools and
their turnstiles, ML-KEM. A payment is one ML-DSA-87 signature and key, about 7 KB, checked without any
proof; instant payments are the channels already built. Most of the work is removal, and the crates split
that way already (`tx`, `state`, `channel`, `node` against `note`, `tree`, `spend`, `proof`).

What must differ so the two cannot be confused: the transaction ID's tag and the key derivation labels (a
signature or key of one chain means nothing on the other), the network's handshake name, the address text.
Decided by the owner (2026-12-09), if it is built: one node program with a chain parameter, not a second
code base; and the two chains mined together (merged mining), since two chains on one proof of work
otherwise split the hashrate and leave the smaller open to the larger's miners. A swap between the two shows its public half on
the public chain, amount included; the wallet should say so.

## Coinbase

- A coinbase output publishes its value, its `rho` and `inner = hash(inner, owner tag, r, lock)`, and its
  commitment is `cm = hash(cm, value, rho, inner)`. Every note commits the same way, so coinbase notes are like
  any other once in the tree, and anyone can check that a coinbase pays exactly the subsidy plus the fees, no more
  and no less, in at most 16 outputs (so a pool can pay several miners). Implemented in `crates/coinbase`.
- `rho = hash(rho, "coinbase", height, index)`: fixed by the chain, so a miner cannot choose a `rho` that
  collides with someone else's note.
- Coinbase commitments enter the tree only at height + 200, which enforces maturity even though spends are private.
- Since protocol 15 a miner may take its part in the open instead (the owner's decision, 2026-12-13): a coinbase
  also carries public outputs, a value and a transparent address each, which count with its notes towards the
  amount due and the 16 outputs. Each becomes a transparent coin no transaction made, `hash(mined, height, index,
  value, t_addr)` with index 0, and enters the unspent set at height + 200 like a note's commitment enters the
  tree, so it is spendable from the next block. Private stays the default: `node --mine` takes the address in its
  file, shielded unless the file holds a transparent one. The treasury's coin and the relays' pay are unchanged.

## Transparent pool (optional privacy)

Added 2026-12-07 by the owner's decision: with privacy forced on every transaction, no exchange could list the
coin. The model is Zcash's: two pools, coins move between them in the open.

- A transparent output is a value (8 B) and a transparent address (48 B, since protocol 10; 128 B before). Unspent ones are a public set, as in
  Bitcoin; the set's total is the transparent pool's balance, exact and checkable by anyone. One holds 1,000 units at
  least (`tx::LEAST`, 0.00001 coin): every node keeps each until it is spent, and that is the least fee, so one worth
  less could not pay for its own spending. A transaction with less in one is not a transaction: no node reads it. A
  block's miner makes none smaller either. In a wallet a rest smaller than that is fee.
- Transparent address `t_addr = hash(t_addr, hash of an ML-DSA-87 public key, other)` with
  `other = hash(t_other, hash of an SLH-DSA public key, enroll_cm)`, each address with an enroll secret of its own.
  Since 2026-12-10 that is the address's first half. Its second half is the same under the second hash (BLAKE2b-512 since protocol 14),
  `second(t_addr2, ML-DSA key, second(t_other2, SLH-DSA key, second(enroll2, s)))`, and likewise `other` and a
  shared address have two halves. Since protocol 10 (2026-12-12) each half is cut to 24 bytes, so an address
  is 48 bytes ("Transparent addresses" below). A spend must open both: the node compares the whole 48 bytes,
  so taking a coin with keys that are not its owner's needs a second preimage under SHAKE256 and under BLAKE2b-512
  at once.
  This is stronger than the shielded pool's second commitment, which nothing reads until a switch. The
  keys are derived from the seed for this use and are never the shielded spend keys, so a transparent payment says
  nothing about a wallet's shielded notes. Committing to both keys keeps the SLH-DSA fallback of the owner tag.
- A shared address is `hash(t_shared, payer's address, receiver's address, height)`. An input spends from it
  with both keys' signatures, or with the payer's alone when the transaction's `not_before` is at least `height`.
  It is what a payment channel locks (`channels.md`, "In the transparent pool").
- A locked address is `hash(t_locked, owner's address, refund's address, height, lock)`, with its second half
  as the others have (2026-12-10, provisional). `lock` is the SHA-256 of a 32-byte secret. An input spends
  from it with the owner's signature and the secret, which the input carries and the chain so shows, in a
  block below `height` only (since 2026-12-11); or with
  the refund's signature alone when the transaction's `not_before` is at least `height`. It is what a payment
  through a hub waits in (`channels.md`, "Through a hub"). An input that spends from one is 88 bytes longer.
- A transparent input names the output it spends (transaction ID 64 B, index 4 B) and carries the ML-DSA-87 public
  key (2,592 B), what the address holds beside it (48 B) and a signature over the transaction ID (4,627 B),
  context string "null0z-transparent": 7,336 bytes. A block holds 12,000,000 bytes of transparent inputs and
  outputs, three fifths of its 20 MB, about 1,611 payments of one coin (from the reset after protocol 18; 4,000,000
  before). The kind byte comes before the key, and an input that shows no key and no signature, the coin of a
  contract, is the output it spends and its kind alone: 69 bytes.
- A spend of an ordinary transparent address is signed under ML-DSA-87 alone. It shows `other`, the hash that holds
  the address's SLH-DSA key and its enroll secret, and neither of them. A one-input, two-output payment is 7,577
  bytes, 7,448 of them transparent, so a block's 12 MB of transparent room holds about 1,611 of them (537 in the 4 MB before).
- From `tx::BOTH_FROM`, a height a release names if ML-DSA is in doubt, such a spend carries both signatures: the
  input shows the SLH-DSA key (64 B), the enroll secret's two commitments (128 B), which with the key open `other`,
  and the SLH-DSA-SHAKE-256s signature over the transaction ID (29,792 B): 29,984 bytes more a key
  (`tx::Fallback`), carried once a transaction by the first input the key signs (`TInput::authorized_after`). Below
  that height a spend that carries one is refused, so a spend has one form at each height. No coin moves at the
  switch: every address has committed to both keys from the start. Not built: the shielded pool's SLH-DSA proof
  version.
- A spend of a k-of-n address carries both signatures of every signer at every height. One of one is such an address,
  for savings and large sums.
- Whoever can forge ML-DSA-87 can take the coins of an address whose key a spend has shown. So a wallet spends every
  coin of an address together, up to 128 in a transaction, 40 beside a proof, less those worth less than a step of the
  fee, and sends the change to an address of a range kept for change (`wallet::CHANGE`), the next one each time, fewer
  than 32 past the last one mined (`wallet::AHEAD`), so a wallet read back from its words finds them all.
- One transaction format. A transaction may have transparent inputs and outputs, shielded ones, or both:
  - Transparent only: no proof. Inputs = outputs + fee, checked by every node directly.
  - Shielding (transparent in, notes out) and unshielding (notes in, transparent out): the proof's balance takes
    the public totals `t_in` and `t_out`. The amounts crossing are public; which notes are involved is not.
- Standard shapes apply to the shielded part only. A transparent payment is about 7.5 KB.
- Shielded addresses as text (2026-12-12, provisional; transparent ones: "Transparent addresses" below): the
  network's prefix (`nlz`; `nlzt0` and `nlzt1` on the test networks), the kind (`s`), then the address and an
  8-byte checksum
  `hash(check, network, kind, address)`, jumbled together (`hash::jumble`: four Feistel rounds under the tag
  `jumble`, as Zcash's F4Jumble) and written in hex: 3,414 characters. The prefix shows the network at a glance; the checksum refuses a typo or another
  network's address; the jumble makes every character depend on the whole address, so one that matches another
  at both ends, as people compare, costs a search over whole addresses. The older form (the kind, the bytes and
  a 4-byte checksum, no prefix or jumble) is still read on the test networks.
- The transaction ID covers everything but the proof and the transparent signatures, so a signature made again
  does not change the ID that later inputs name.
- A transparent input spends an output from an earlier block, never one made in its own block, so a block's
  transactions can be checked in any order. A chain of payments takes a block each.

Rules that keep the shielded pool the main one (where this differs from Zcash):

- Coinbase is shielded only. Every coin is born hidden and reaches a transparent address only by a deliberate
  unshielding. (Zcash began the other way round: coinbase had to be transparent.)
- At most 12,000,000 bytes of a block (three fifths of its 20 MB, not added to it; a fifth before the reset after
  protocol 18) may be transparent inputs and outputs: 1,611 one-input transparent payments (7,577 bytes each, one
  signature; 320 with both). The rest can only be filled by shielded transactions, whose proofs have 40 MB of
  their own beside the block.
- No discount for giving up privacy: a transaction with a transparent input or output pays at least the fee of
  the smallest shielded shape, whatever its size (relay rule, with the fee steps).
- One shielded pool from genesis, entered and left only through these public crossings, with standard shapes
  and fee steps. Zcash carries three shielded pools and variable shapes.
- Notes are sealed with ML-KEM-1024. Zcash seals notes with elliptic-curve key agreement, so its shielded history
  can be recorded now and opened by a quantum computer later; this chain's cannot.
- Dandelion++ and Tor/I2P for every transaction, transparent ones included (see Network).

Where this is not better than Zcash yet: a Zcash shielded payment is a few kilobytes and takes seconds; here it
is 1 to 2 MB and 12 to 19 seconds, so the block holds few of them until proofs are aggregated. A small shielded
set is weak privacy whatever the rules, so shielded capacity stays the main engineering goal.

What it costs, stated plainly:

- Transparent coins have a public history: they can be traced, clustered by address reuse and refused by a
  recipient. Only shielded coins are fungible.
- Every coin used transparently is one fewer in the shielded set. On Zcash most activity stayed transparent and
  the shielded set stayed small for years.
- Crossing links: shielding an amount and unshielding the same amount soon after connects the two transparent
  addresses by amount and timing.

Wallet rules, to keep the default private:

- The address a wallet shows is shielded. A transparent address is shown only when asked for, labelled as public.
- Coins received transparently are shielded by the wallet itself, unless a setting turns this off for those who
  must hold coins in the open; a user can still send from the transparent balance on purpose. A coin is shielded
  whole (its amount is public already), once it has 10 confirmations and its wait (below) is over: started by the
  clock, never by the payment arriving. Coins of different transparent addresses are never shielded in one
  transaction, which would show one owner; nor is a coin shielded as part of a payment to someone else, nor one
  worth less than the fee.
- Unshielding is the user's choice of two ways, and the wallet says what each shows. At once: the whole amount
  now, with a warning if it is equal or close to one recently shielded. Spread: pieces to new addresses over time,
  by the one schedule every wallet follows. The wallet shows the pieces and their times and sends nothing until
  the user agrees.
- The schedule is the same in every wallet, because a wallet that picks its own sizes and waits stands out; the
  hiding comes from many wallets acting alike. Provisional, adapted from Zcash's ZIP 318 (written for moving
  funds between its shielded pools) and ZIP 315:
  - Pieces are 1, 2 or 5 times a power of ten, from 0.01 coin to 10,000. The amount fixes them: each decimal
    digit becomes the fewest of 5, 2 and 1 at its place (123.45 is 100, 20, 2, 1, 0.2, 0.2, 0.05), and what is
    over 10,000 goes in pieces of 10,000. What is under 0.01 stays shielded. Sizes drawn at random would match
    nobody else's and let an observer add them back up.
  - A piece is a transaction of its own in the smallest shape, with one transparent output of exactly the piece
    and the standard fee paid from notes, so every wallet's pieces look alike.
  - Pieces go in random order (largest first would show how far along a wallet is). Each piece, and each
    automatic shielding, waits a number of blocks drawn on its own from an exponential distribution with a mean
    of 72 blocks (6 hours); a draw over 576 blocks (2 days) is drawn again.
  - A wallet that was closed when pieces fell due sends one on opening and gives the rest new waits, so opening
    it does not show as a burst.
  - What the schedule does not hide (ZIP 318 says the same of its own): each piece's amount is public; the
    number of pieces and the time they take hint at the size of the sum; one who already knows the total can
    look for pieces that add up to it; and with few wallets crossing there is little to hide among.
- An address is used once; wallets derive a new one per request.

### Full contracts

A program that somebody puts on the chain, with a store, coins, tokens and objects of its own (`full-contracts.md`). A
transaction with public coins calls one from `tx::FULL_FROM` on: it names what the call reads and writes and the most steps it
takes, gives coins and what they carry, and says the least that must come back, and what the program pays out are further
outputs of the transaction. A no undoes all of it and gives back what was given. The block says what its calls came to, and
every node does them again.

The time a program is told is the median of the last eleven blocks' times, and not the last block's own,
which may lie before that of the one under it. A block has to be later than that median ("Consensus"), so what a program is told
never goes back. Today it runs five or six blocks behind. Once relays make the blocks, it is the later of that median and
the time told before ("Network", *Relays make the blocks*).

### Transparent addresses (protocol 10, 2026-12-12)

The owner asked for a transparent address short enough for an exchange's form, as a hash of the key with the
network's prefix and a checksum, settled before the main network starts. It is 48 bytes on chain and 88
characters as text (provisional, chosen without the owner within that request).

*On chain* (`keys::T_ADDR`): the first 24 bytes of `hash(t_addr, ...)` (SHAKE256) and the first 24 of
`second(t_addr2, ...)` (BLAKE2b-512), as the 128 bytes before were their first 64 each. The same cut applies to
what an address holds beside its key and to every address made from others (shared, locked, k-of-n, a relay's
receiver, the treasury).

*As text* (`tx::address`): Bech32m (BIP 350). The prefix names the network: `nlz` on the main network, `tnlz`
on the public test network, `rnlz` on the local one. Then the separator `1`, a version (`q`, 0), the 48 bytes
in 77 characters of five bits, and a six-character checksum over all of it:

```
nlz1q<77 characters><6 characters>     88 characters on the main network, 89 on a test network
```

The alphabet has no `1`, `b`, `i` or `o`; an address is read in lower or upper case, all of it one or the
other. The checksum finds any error of up to four characters, and an address of another network or version is
refused before coins are sent. 88 characters fit the fields exchanges give Monero (95) and Cardano (103)
addresses; Bitcoin's taproot addresses are 62. Shielded addresses keep their own form: they carry an ML-KEM key
of 1,568 bytes and cannot be short.

*What it costs.* A second preimage, the attack that takes a coin from an address, is a search of 2^384
(2^192 by Grover's algorithm), or 2^192 (2^96) if one of the two hashes falls; before, 2^1024 and 2^512. A
collision, which matters only for an address several parties make together (shared, locked, k-of-n), costs
2^192 (about 2^128 by quantum search), the level of SHA-384's collisions, NIST's category 4: one below the
coin's target of 5 for this one property. If one of the two hashes falls, a collision is a search on the other
half alone, 24 bytes: 2^96 (about 2^64 by quantum search). A channel's payer, a hub or a k-of-n member who
grinds its own key so the address it makes with the others equals one it spends alone takes the coins paid to
it; until a break of one hash is mended, coins at such an address are only as safe as 2^96. 32 bytes, the size Bitcoin and Ethereum use, would have made 62
characters at a collision cost of 2^128 (category 2); 64 bytes would have kept category 5 at 113 characters,
past Bech32m's 90. Each output is 80 bytes smaller and each input 80 bytes smaller (7,336 bytes).

Protocol 10 changes the outputs' bytes, so it starts a new chain: the test networks begin again.

### Multisignature addresses (protocol 9, 2026-12-12)

A transparent address may need `k` of `n` keys: `t_multi(k, members) = (hash(t_multi, k, n, members' first
halves), hash2(t_multi2, k, n, members' second halves))`, each member an ordinary transparent address
(`keys::t_multi`). It is 48 bytes like every other address, so anyone pays to it as to any, and until it is
spent nothing shows that it is one. Uses: a treasury several people hold, cold storage, and later a vault for
wrapped coins, which needs no further change to the rules (no vault or bridge is built or decided).

- *The spend* (input kind 5): the input's own key, what its address holds beside it and its signature are the
  first signer's; then `k`, `n`, the members in the address's order, and the other `k - 1` signers, each a key,
  what its address holds beside it, a signature over the transaction's ID and its SLH-DSA leave. Exactly `k` members sign, each once and in the members' order, so a spend has one form. At most
  `tx::MULTI_MOST` (16) members, no two alike. Only ML-DSA-87 and SLH-DSA: no elliptic curve.
- *The ID* names the input's address, not who signs: members sign one after another, in any order and on
  separate machines, and one signature serves every coin of the address the transaction spends.
- *Cost.* An input is 7,339 bytes, 48 more for each member and 7,268 more for each signer after the first,
  and each signer's SLH-DSA leave, 29,984 bytes, once a transaction: the transparent bytes of a one-coin spend of
  2 of 3 to two outputs are 74,831, of 5 of 9 186,875, of 16 of 16 596,983. Checking is `k` ML-DSA-87 and `k`
  SLH-DSA verifications. A block's transparent room (12 MB) holds 64 one-coin spends of 5 of 9. It pays the fee
  floor of its size.
- *Wallet:* `multi-address` makes the address from the members' public addresses, `multi-spend` writes the
  spend of its coins (no words), `multi-sign` shows what the spend pays and, given the code it shows, adds one member's signature (a
  member signs only a spend it has seen), `multi-send` sends it.

## Disclosure (against money laundering)

Proposed 2026-12-08 at the owner's wish: privacy is for people who have nothing to launder, and the coin should
not pay anyone to launder. Provisional until the owner confirms it. General information, not legal advice: what
an exchange or a business must check is set by the law where it operates.

What the chain cannot do, said plainly: it cannot tell clean coins from dirty ones, freeze coins or refuse a
person. Each of those needs someone who decides, and a proof-of-work chain with no owner has no such party; a key
that could see or stop everything would also be the one thing every thief and every hostile state went after.
So no master view key and no freeze, in this proposal or any later one, unless the owner decides otherwise.

What it does instead is make honesty provable and leave laundering nothing extra to gain:

- The ways in and out are public. Exchanges take deposits and pay withdrawals through the transparent pool, where
  amounts and addresses show as in Bitcoin, so they can run the checks the law asks of them. The pool balances
  are exact, so the whole shielded total is always known.
- Payment disclosure (built 2026-12-08, `wallet::Disclosure`). The holder of a note hands over the opening of its
  commitment: amount, owner tag, `rho` and `r`. Anyone hashes it and finds the commitment on the chain; `rho`
  ties it to the transaction that paid. It shows that one payment and nothing else: it cannot spend, opens no
  other note, and without `nk` does not show when the note is spent. With it a holder answers "where did these
  coins come from" for an exchange, a tax office or a court. A locked note is not disclosed (its `r` gives its
  nullifier). Limits: it shows that the address was paid, not who holds the address, and whoever is given it can
  pass it on.
- View keys. One address's view key shows an auditor everything paid to that address, for a business that must
  keep open books. An address made for the purpose keeps the rest of the wallet closed.
- No reward for hiding. Nothing in consensus pays for mixing, there is no fee discount for shielded over
  transparent or the reverse, and wallets explain what each crossing shows.

Open, for the owner:

- Proof of clean origin. A spender could prove in zero knowledge that their coins descend only from deposits in
  a set that leaves out listed ones, without showing which (Privacy Pools, Buterin and others, 2023). Who keeps
  a list stays outside consensus: each exchange chooses whose it accepts. It needs every note to carry where its
  value entered, through the circuit: a large change, to weigh after the first circuit is whole.
- A signed statement that the one disclosing holds the address (an ML-DSA-87 signature by the spend key over the
  asker's challenge), so a disclosure cannot be borrowed from the payer.

Built 2026-12-08 (`wallet::report`): every disclosure of a period in one file, one a line, for a tax return or an
audit. The period is a range of places in the tree, given to `wallet report`; locked notes are left out as in any
disclosure, and so is change, which `rho` shows to be an output of the wallet's own payment.

## Blocks

- `Header.txs` commits to the wire bytes of the coinbase and every transaction, each proof as its hash (tag
  `light`). A block with a corrupted proof has a different ID from the honest one and cannot get the honest block
  refused, and a block is still its header's without its proofs: each proof's hash stands where the proof was.
  A proof is never 64 bytes, so a hash is never taken for one. From the reset after protocol 18 each transparent
  input's keys and signatures are taken in as their hash too (tag `signed`, over the input's whole wire bytes),
  beside the address that signs (`TInput::signer`): the unsigned form, which a wallet reads (`GetBody`, answered
  with `Body`). A payment of one coin is 422 bytes there and 7,577 whole. A block whose signatures were changed on
  the way is not its header's, as with a proof, and a node refuses it as a bad copy, not as a bad block. The
  transaction's ID names each input's signer, the address, in place of its key and `other`, so a wallet computes
  IDs from the unsigned form; the address is their hash, so the ID binds the key as the coin does.
- A waiting transaction is told of by its ID (`Have`) and sent only to a peer that asks (`GetTx`), so its proof
  comes to a node once, not once from each peer that holds it. A node asks one peer; if nothing comes it asks
  the next peer that tells of it after 60 seconds, and a block that holds it is fetched whole.
- A proof crosses the network once. A node asks for a new block without its proofs (`GetLight`), puts back the
  ones it holds from relaying the transactions, and asks for the whole block only if one is missing. A proof
  checked when its transaction was relayed is not checked again in the block. A wallet reads blocks without
  proofs: it checks none.
- Two limits a block (provisional, 2026-12-10). 20,000,000 bytes for the header, coinbase and transactions
  with each proof and the merge counted as the 64 bytes of its hash: what is kept for good. 128,000,000 bytes
  (40,000,000 since later the same day, so about 98 payments, 40 MB a full block, 0.13 MB a second; the figures in the rest of this item are the first setting's)
  for the proofs and the merge themselves, which travel beside the block and are dropped after a day or two
  by every node that is not an archive. So a block holds about 316 payments of two notes with their own
  proofs and no merge (a payment is 5.1 kB without its proof and 404 kB with it), and one computer checks
  those in 19 s (measured on 16 threads; 96 s on one), nothing for a proof it checked when the payment
  waited. The cost is traffic and a pruning node's disk: a full block is 121 MB, 0.4 MB a second to each
  node, and one to two days of full blocks' proofs are 35 to 70 GB. Until this day the one limit of 20 MB
  counted the proofs, a block held 49 payments, and hundreds needed a merge inside the block's time, which
  takes 16 computers. The merge stays for what it is good at, once blocks may carry one:
  an archive node replacing old proofs at leisure, and a miner that has one may still carry it.
- A block must verify (every proof in it) in a small fraction of the 300 seconds, or slow verification raises the
  orphan rate and favours large miners. Block size is lowered if measured verification time requires it.
- A block that carries a merge is refused while `state::MERGES` is off, and each payment carries its own proof. Once it
  is on, a block may carry one merge in place of its shielded transactions' proofs (provisional, `docs/block.md`):
  a proof that each of them has a proof. `Header.txs` commits to it as it does to a proof, by its hash, and
  each merged transaction carries 64 bytes where its proof was. A node checks the merge once, after every
  cheaper rule, from the transactions alone. A merge covers the block's payments of each
  shape that two or more of them have; the others keep their proofs in the same block. A block mined with its proofs may
  also be held and sent with a merge made later in their place: it is the same block. The
  merge adds a recursion circuit to audit (threat 1), and making it takes far longer than checking it, so a
  miner merges only if asked to (`--merge`), a few payments a block, and never holds a payment back for it.
- Nodes check nullifiers against the spent set and append commitments.
- A block on the wire: the header's fields in order (354 B), then the merge (empty if none), the coinbase and
  each transaction, each after its length as a `u32`. A node keeps blocks in numbered files that only grow, each block after its RandomX hash.
- A node prunes by default. A block it has verified is needed again only to undo a reorganization or to serve a
  peer, so a node keeps the blocks of the last 2,016 heights (about a week) and,
  for older ones, only what they left behind: the state, and the headers of the active chain. About once a day
  (every 288 heights) it writes a snapshot (state, the undo data of the last 2,016 blocks, the headers of the blocks it
  keeps), then deletes the block files with nothing newer than that. Restarting reads the snapshot and checks only the
  blocks after it. The header of an older block goes once into files that only grow (`headers`, 527 bytes a block and
  its ID), when the block is final, and is read from there: a node's memory has eight bytes for it, and no snapshot has
  it again. Before relays vote no block is final and the snapshot has them all. Proofs are kept apart from the rest of each block and for less time: those of the blocks
  since the snapshot before the last, 288 to 576 heights (one to two days; 6 to 12 GB when every block is full,
  where keeping them a week took 40 GB). The rest of a week of full blocks is about 0.1 GB. A block without its
  proofs can go back on the chain it was taken off and be read by a wallet; a node that must check it (a new
  node, or one switching to a branch it stored more than a day ago) needs it whole, from a node that still has
  the proofs. An archive node (a setting) deletes nothing; a new node needs one to verify the chain from
  its first block, so the network depends on some existing, as Bitcoin's and Monero's do. Once relays make the
  blocks (`money::RELAYS_FROM`) proofs are kept by time: an hour and ten minutes at least (`turns::KEPT` and a
  sixth), and until no block they are of may still become final, after which their files are deleted, a new one being
  begun every ten minutes. A node that
  opens takes its blocks up to its last final one without their proofs, for it checked them before it wrote that one
  down, and checks those above it. So a node that was away for more than an hour finds the proofs of what it missed at
  archive nodes alone, and may go by the votes: it takes a relays' block without the proofs of its payments
  (`GetLight`) if the block is final, was made while the node had no peer, and was over an hour old when it had one
  again (the file `away` of its directory). Every other rule of the block is checked, its signatures too. A block made
  while the node had a peer is asked for until it comes with its proofs, however long that takes: two thirds of the
  coins could else make false ones, keep the proofs back for an hour, and have the nodes that were there take them. A
  mined block is taken with its proofs alone, whatever its work, and an archive node takes every block so.
  Without pruning, full blocks would add about 2.1 TB a year, nearly all of it proofs. Open: the state itself (the nullifier set
  above all) is held in memory and written whole, which needs a database before it is large.
- Without its proof a 2-input, 2-output transaction is 4,918 B. Its zero-knowledge proof measures 1.87 MB (2.37 MB
  at 16 and 16; `benchmarks.md`, `zero-knowledge.md`), so a block holds 10 such transactions, or 8 of the largest.
  The signature check is not in the circuit yet and will add to the proving time more than to the size.
- The nullifier set grows at most ~5.6 GB per year and is never pruned.
- Validating nodes keep the tree frontier, nullifier set and headers. Archive nodes keep ciphertexts for scanning.

### The state in every block

A header names the hash of the state its block is built on, the one the block before it left (`state::State::root`;
block 0 names the empty state's). So whoever has checked the headers can check anything a node says of the chain's
state without having read the chain: a wallet its trees and the relays, that a coin is unspent, what a contract holds,
or that a block of long ago is of this chain. It is the state before the block and not after it: nothing in it then
depends on the block's own ID, and a miner reckons it once for each new last block.

    state = hash(state, wallet part, node part, root of the nullifiers, root of the entries)

- **Wallet part** (tag `state_wallet`), what a wallet needs to pay and be paid: each pool's tree as its frontier; the
  root of a tree of every block's ID, each at its height; of each block whose rewards still mature its height and
  leaves; the leaves of the bonds the last block returned; the root of the relays' bonds.
- **Node part** (`state_node`): each pool's balance, the window of the limit on leaving, the frontier of the blocks'
  tree, the roots the last 200 blocks left, the maturing rewards and the last returns whole, the relays' pool, the bond
  in force and the relays' checks, and the times of the relays' last words ("Places" below) where any is kept.
- **Nullifiers:** all that were spent, of every pool.
- **Entries:** each coin in the open with what it carries, each token's supply, what each pool holds beside coins, each full
  contract, each place in a contract's store, each wrong proved against a relay. An entry stands at
  `hash(entry, kind, name)`, and what stands there is `hash(content, bytes)`.

Heights, times and difficulties are not in it, for the headers give them, nor the contracts' programs, which each
contract names by its hash.

**A set's root** (`tree::Set`) is the same whatever order its entries came in. A set of at most 16 entries is one hash of
their places and contents, in the order of the places, under a tag of that set (`set_spent`, `set_entries`, `set_bonds`). A
larger one is `pair(fork, left, right)`: the entries whose place has a 0 as its next bit, and those with a 1. A change costs
the group it falls in and one hash for each level above. The group and the halves beside its path show what stands at a place,
or that nothing does; whoever checks takes the sides of the path from the bits of the place asked about, never from the answer.

## Swaps (hash lock and time lock)

Atomic swaps with other chains: either both sides of a trade happen or neither.

- A note may carry a lock: a hash, which hash function it is (SHA-256 or Keccak-256), a block height, and a refund
  owner tag. The lock is in the note's
  commitment and travels encrypted with it, so a locked note looks like any other on chain.
- The owner spends it by publishing the secret as the transaction's `reveal`. After the lock's height, the refund
  owner may spend it instead. A locked note's nullifier comes from its `r`, which both parties know, so the claim
  and the refund have the same nullifier and only one of them can ever be spent.
- Every transaction carries `not_before` (no block below that height may include it; wallets set the current height)
  and `reveal` (32 bytes, random unless claiming), so claims and refunds look like ordinary payments.
- SHA-256 for Bitcoin and Litecoin, whose scripts check it (`OP_SHA256`). Keccak-256 (Ethereum's, not SHA3-256) for
  Ethereum and every EVM chain, where it is the native hash, and for QRL 2.0 (Zond), an EVM fork whose signatures are
  ML-DSA-87: the one partner where both sides of a swap stay post-quantum. QRL 2.0 is on testnet with no mainnet date
  (December 2026), and which hash operations it keeps must be checked in its code before building swap tooling.
  Finding either preimage is a 2^256 search, the size of AES-256 key search, and the lock only has to hold for the
  hours a swap lasts. Monero has no scripts; its swaps
  use elliptic-curve adaptor signatures, so swaps with Monero itself are not possible without elliptic curves.
- The proof checks the lock of every input the same way, locked or not, so that which inputs are locked stays hidden.
  Neither hash is computed inside the proof: `reveal` is public, so the verifier hashes it with both functions and
  the proof compares the lock's hash with the one the lock names. This costs no hashing in the circuit.

A swap, Alice selling coins to Bob for bitcoin:

1. Alice picks a secret `x` and sends Bob a note locked to `SHA-256(x)` (for a Bitcoin swap), refundable to her at a height about 48
   hours ahead.
2. Bob's wallet finds and opens the note, and waits until its commitment is deep in the tree.
3. Bob locks bitcoin to Alice in a Bitcoin hash-time-locked contract with the same hash and a shorter timeout
   (about 24 hours).
4. Alice claims the bitcoin, which publishes `x` on Bitcoin.
5. Bob takes `x` from Bitcoin and claims the note before Alice's refund height.

If either stalls, each takes their refund after their timeout. The rule that keeps it safe: whoever chose `x` locks
with the longer timeout. What it does not hide: `x` is public on Bitcoin, so anyone who sees the Bitcoin claim can
find the matching `reveal` here and link the two halves of the swap. Swaps that avoid this use adaptor signatures,
which rely on elliptic curves.

**The shared secret links both halves.** One secret opens both sides of a swap, by design: that is what makes it
atomic. Whoever claims first shows it on their chain, and anyone who reads both chains can match it to the other
side: a Null0z claim's `reveal` is public, and its SHA-256 or Keccak-256 is the hash in the other chain's contract.
So a swap tells an observer that this shielded spend and that Bitcoin, Litecoin or EVM payment belong together, and
when. The notes, amounts and addresses on the Null0z side stay hidden; the link between the two payments does not.

The wallet (2026-12-12, provisional; `crates/wallet/src/swap.rs`):

- `swap-secret` makes a secret and its lock: SHA-256 by default, for Bitcoin, Litecoin and EVM's SHA-256
  precompile, or Keccak-256 for EVM contracts that use their own hash. The lock file goes to the other side.
- `swap-lock` pays an address a shielded note locked to the hash, the payer's again after a number of blocks. With
  it the payer sends itself a pointer note of value 0, placed just before the locked note, as a saving does
  ("Protection for holders"): its view keeps the note it cannot open, so it can take it back.
- The payee's wallet keeps a note locked to it by another and shows it apart ("Swapped"), never as balance: the
  payer can still take it back from the lock's height. `swap-claim` spends it with the secret, which becomes the
  transaction's `reveal`. `swap-refund` takes a note back from the lock's height.
- `swap-hex` prints a secret as the other chain takes it, 32 bytes in hex; `swap-import` takes one read off the
  other chain, checks that it opens the lock, and writes it for `swap-claim`.
- `swap-watch` reads the chain for a `reveal` that opens a lock: how the other side learns the secret once its
  counterpart has claimed here.
- `swap-htlc` prints the other chain's half, without touching that chain or its keys: for Bitcoin and Litecoin the
  hash-time-locked script (`OP_IF OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 <hash> OP_EQUALVERIFY <claim key> OP_ELSE
  <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <refund key> OP_ENDIF OP_CHECKSIG`) and its P2WSH address; for EVM
  chains such as Base, the hash, recipient, refund address and time to give an HTLC contract whose claim takes
  a `bytes32` preimage (one that takes `bytes` lets the side that made the lock claim there with a longer preimage
  of the same hash, which opens nothing here). The secret
  must be 32 bytes on both sides (`OP_SIZE 32`), as a `reveal` is, so a secret that opens one side opens the
  other. Signing on the other chain is that chain's wallet's work: no elliptic-curve code is in Null0z.

## Private sales

A note is sold in one transaction that pays the seller and takes the note, with the seller away: both happen or neither.
On the chain it is a payment of its shape and nothing more.

- A note for sale carries a lock of a third kind: the hash of the note it is sold for, `hash(sale, value, amount, asset,
  inner, inner2)`, where a swap's lock has its refund owner, the byte 2 for its kind, and zeros elsewhere
  (`note::Terms`). What it names is all of that note but its `rho`, which the buyer's transaction makes. A lock of this
  kind with anything but zeros there opens for nobody, and one that names zeros for its owner alone.
- Two may spend it: its owner as if it had no lock, or anyone whose transaction makes the note it names as its first
  output. The proof shows that one of the two holds and not which. It works the hash out from the first output in every
  payment, so that whether anything was sold in one stays hidden. A move of a note to a newer pool works none out:
  nobody pays in it, and its owner alone moves a note that is for sale.
- The seller chooses `inner` and `inner2`, of an owner tag and an `r` that the buyer never learns, so the note the buyer
  makes is the seller's alone. Nothing the buyer seals to that output matters: the seller works the note out from the
  transaction's first nullifier, and the lock binds what else the note holds, so none can be slipped into it.
- Its nullifier comes from its `r`, as every locked note's does, so a sale and the seller's taking it back have the same
  one, and only the first of them is mined.
- `inner` and `inner2` are made anew for each sale. Two sales for one note would be two notes for the seller all the same,
  since `rho` differs, but a buyer of both in one transaction would pay once.

The wallet (`crates/wallet/src/sale.rs`, provisional):

- The seller pays the note to an owner tag of its own address at an index drawn for the sale from the words and the
  note's `rho`, sealed to address 0's key, with the price in the memo; the note it is sold for takes its `r` from the same
  two. So the words alone find what is for sale, at which price, and what was paid for it, and an offer shows no address
  of the wallet's and nothing its other offers show.
- The offer is text: the note's opening, the price, `inner` and `inner2`, what is sold in full, and the first 8 siblings of
  the note's leaf. Whoever has it can buy, and can tell from the nullifier when the note is gone, but not to whom.
- A wallet keeps the roots of each tree's full branches of 256 leaves and the leaves of the last (`tree::Branches`): 64
  bytes for each 256 notes. No later note changes the first 8 siblings of a leaf in a full branch, so the buyer's wallet
  makes the rest of the path itself, under its own newest root, and asks no node about the note. An offer written after
  its branch is full is good for as long as the note is for sale; one written before is good until it fills.
- The buyer's wallet checks that its view of the chain holds the note at that place with what the offer says. A note that
  was sold since is refused by the nodes, and the buyer's coins stay its own.

## Private contracts

A note may belong to a rule and not to a person. Whoever has the contract's key can take such a note, if the
transaction does what the rule asks; the proof shows that it does. Nobody else learns that a contract was called, which
one, what it holds or what its rule says: the call is a payment of 4 or of 16 notes like any other.

**A contract** is a program and a key of 32 bytes. Those who take part have both. Each of its notes also carries a state,
sixteen words of 64 bits.

- The note's owner tag is `hash(rule_owner, hash(rule, program), hash(rule_state, state), key)`, and its second owner tag
  is BLAKE2b under the name `rule2` over the same three.
- Its lock is of a fourth kind: where a swap's lock has its hash, 32 bytes that the way back's seal is under; the height it
  comes back at; the owner tag of the person it comes back to; and the byte 3.
- Taken by its rule it counts as holding something whatever it holds, so it is under the anchor, and its nullifier is
  `pair(nf, r, rho)`. Its person takes it back as any locked note, with the same nullifier; one that holds nothing is
  then a dummy like any other.

**A call,** in a payment of 4 or 16 notes, has its places:

| Place | In | Out |
|---|---|---|
| First and second | The contract's notes | What the contract goes on in |
| Third | The caller's own note | Seen by the program |
| Fourth | | Seen by the program |

- One transaction calls one contract. Each of its two places has a state of its own and may be empty.
- Of each of the first two outputs the caller says whether it is the contract's. If so, the proof works out its owner tags
  from the same program and key and the state after, and with them `inner`, `inner2` and the seals below. Its lock is that
  of the note taken at the same place, or else of the one taken at the other; only where none is taken does the caller
  choose it. So a call cannot change to whom a contract's notes go back, or when. Where both places take a note and one
  goes on, that one has its own place's: what the other held is then with its rule.
- With no note taken the program is not asked: whoever pays in says the state. Nor does a program that is told nothing
  goes on learn whether the caller pays into the contract anew: a rule whose notes are to stay says `goes_on`.
- So a contract's note does not show how it came to its state: its payer may have said it, and whoever may end a note can
  pay in one that looks like what a call left. A wallet shows which were paid in, as far as that is sure, and of each from
  which height it goes back and whether to this wallet.
- The proof does the same work in every payment of 4 and of 16, called or not.

**The program** is 4,096 orders of 8 bytes on sixteen numbers of 64 bits, which begin as zeros. It says yes if the first
number is 1 at the end. An order's bits, from the lowest:

| Bits | What they say |
|---|---|
| 0 to 2 | What is done: 0 and, 1 exclusive or, 2 sum, 3 difference, 4 shift up, 5 shift down, 6 compare (1 if the first is less, 2 if they are equal, else 0), 7 the second alone |
| 3 to 6 | The first number |
| 7 to 10 | The second |
| 11 to 14 | Where the result goes |
| 15 | The second is bits 16 to 63 of the order instead |
| 16 | The second is the word at hand instead, if bit 15 is 0 |

The word at hand for order `i` is word `i mod 256` of the list:

| Words | What they hold |
|---|---|
| 0 to 15, 16 to 31 | The state before and after at the first place |
| 32 to 47, 48 to 63 | The same at the second place |
| 64 to 76, 77 to 89 | For each place: whether a note was taken, its value and amount, whether it goes on, the height it comes back at, the owner tag it comes back to |
| 90 to 129 | For each of the first four outputs: value, amount, `inner` |
| 130 to 137 | The asset, or zeros if no amount is in, out or crossing |
| 138 to 145 | The caller's owner tag, or zeros if the third note holds nothing, has a lock or is not its spender's own |
| 146 | `not_before` |
| 147 to 162 | Sixteen words the caller gives |
| 163 to 170 | `hash(rule_told, those words)` |
| 171 to 255 | Zeros |

A state is zeros where there is no note.

**The seals.** Whoever takes part must learn what a contract goes on in, and no address belongs to it. A transaction of 4 or
16 notes carries 1,280 bytes for the first two outputs, 640 for each, random where nothing goes on:

- 384 bytes under the contract's key: the state, value, amount, asset, `r` and the lock;
- 256 bytes under the lock's 32 bytes: the owner tag, value, amount, asset, `r` and the height, then zeros.

Each 64 bytes are the plain ones xored with `hash(tag, key, cm, i)`, the tag `rule_key` and `i` from 0 to 5 for the
first, `rule_back` and 6 to 9 for the second. They have no tag of their own: the proof shows that they hold what the note
holds, and whoever opens them works out `cm` from them.

**The way back.** From the lock's height on, the person it names spends the note as a swap's refund, in a payment of any
shape. Until then only the rule moves it. Its 32 bytes and its owner tag come from that person's words and the note's `rho`,
so the words alone find the note on the chain, whether the contract is known or not. A contract's note stays in the pool
it was made in, and a wallet pays into none that would come back only after its pool is sealed.

**A rule as text** (`crates/rule/src/text.rs`) is what a person reads, and the program is made from it, so a wallet shows the
text and not a description of the program. A line names words of the state (`state`) or of what the caller tells (`told`),
or gives a condition (`need`); all conditions must hold. `crates/rule/rules` has three: a sum held between two and a judge,
money put aside for another, and a thing paid for in parts. A person is named in a state by the hash of a secret, which a
call shows to the proof alone.

A contract crosses between those who take part as text: how programs are made of texts (version 1), its key, the height it
began at and its rule. A wallet makes the program itself, and finds the contract's notes by an owner made of that program:
a text shown beside notes it does not rule finds none of them.

**Payments of the shape of a call.** A call has at least 4 notes in and out, and most payments need 2. So a wallet makes
one private payment in four, of those that 2 would do for, one of 4, and fills it with notes of value 0 (`Ledger::room`,
provisional). Which ones is drawn under `nk` from the first note a payment spends, so one made again has the same shape,
and nobody else can tell a payment of 4 that needed it from one that did not.

## Capacity

Each proof costs about the same whether its transaction pays one person or fifteen, so capacity is counted in
payments, not transactions.

- Transparent and shielded room are apart. Shielded: the proofs' own 40 MB beside the block, unchanged by the
  signatures. Transparent: 12 MB a block (`tx::TRANSPARENT`; 4 MB before the reset after protocol 18), counted
  in the bytes of its transparent inputs and outputs, out of the block's 20 MB without proofs; shielded
  transactions without their proofs are a few kilobytes each, so the 8 MB left for them is not what bounds
  them. Where a key's SLH-DSA leave (29,984 bytes) is asked for, it is carried once a transaction, by the
  first input the key signs:

  | Transaction | Bytes | In a block (12 MB) |
  |---|---|---|
  | Payment, 1 input, 2 outputs | 7,577 | 1,611 |
  | Payment, 4 inputs, 2 outputs | 29,585 | 407 |
  | Payment, 1 input, 2 outputs, with both signatures | 37,561 | 320 |
  | Claim or refund of a locked output, 1 output | 7,609 | 1,604 |

- Wallets batch: an exchange, pool or merchant paying many people uses one 16-output transaction. At 4.4 to 6.1 MB
  a proof and 20 MB blocks, a day's 288 blocks hold about 1,150 two-output transactions, or about 860 of sixteen
  outputs (some 13,000 payments). OPEN for the owner: this is far below what was planned at 1 MB; the ways out are
  a larger block, a lower proven level, or a proof system with a smaller hiding proof (`zero-knowledge.md`).
- Payment channels (later, its own design): two parties lock coins once with the existing hash and time locks, pay
  each other off chain as often as they like, and settle once. A design is in `channels.md`: shielded. Its one
  change to the owner tag (`nk_cm`) is in the circuit, and `crates/channel` makes and checks the payments. Not yet
  in the wallet, and not safe before the proof checks the signature (`channels.md`).
- The proof-version upgrade path lets a smaller proof system replace this one later without a reset.

## Governance and funding

- Rules change the way Bitcoin's and Monero's do: people choose to run new software. Miners signal readiness for an
  upgrade in block headers (version bits), so an activation height is set only once most hashrate is ready.
- Holder polls, later, as a wallet feature: private and non-binding. A voter proves ownership of unspent value at a
  snapshot anchor without revealing which notes, with a nullifier per poll so each note votes once; ballots stay
  encrypted until the poll closes.
- A treasury in consensus for four years (the owner's decision, 2026-12-09, replacing "no development fund"): 6.9%
  of the subsidy until the first halving, to one transparent address (see Monetary policy). Who holds that
  address's keys and what the treasury pays for are the owner's to set down before launch; the address in the code
  today is a placeholder anyone can spend from, for test networks only. After four years audits, bounties and
  wallets are funded by donations and grants.
- No on-chain governance: votes never change the rules by themselves. It would put more code where a bug means
  inflation, and let whoever holds or buys the most coins change the supply.

## Protection for holders

Proposed 2026-12-08 at the owner's wish for some form of insurance. Provisional until the owner confirms it.

What cannot be insured: the price. Nothing in a protocol can promise what a coin will be worth, and this one
does not try.

An insurance fund in consensus is not proposed. It would need money (new coins break the 21 million; a share of
the subsidy or the fees breaks "nothing to anyone but miners") and someone to judge claims, who would hold the
power the rest of the design refuses to give anyone. With private notes a claim of theft could not even be
checked. The owner may decide otherwise; the smallest form would be a voluntary fund outside consensus, paid by
donations and run by named people under the law of some country.
The owner chose that form on 2026-12-09: a fund outside the coin, run by a foundation independent of it, paid by
donations (miners', for one), optional, paying a claim only once the claimant is identified and the loss shown.
It needs no rule here and costs no privacy to anyone who makes no claim. Nothing in this repository builds it.

What the protocol does protect holders from, each a rule and not a promise:

- Counterfeit coins. A proof bug could mint coins nobody sees. Every proof version has its own pool with a public
  balance, and no more can leave a pool than entered it: forged coins cannot dilute the 21 million beyond that
  pool, and the day a pool is short the loss is known. Limit, said plainly: the shortfall falls on whoever is
  still in that pool, so the answer to a suspected bug is a new proof version and a move through the turnstile.
  Behind it: formal verification, two audits, a bounty for inflation bugs, six months of public testnet.
- Quantum computers. No elliptic curves anywhere; a second, hash-based spend key (SLH-DSA) ready if ML-DSA
  breaks.
- A lost backup (a wallet feature, no new rule; built 2026-12-08, `wallet::save`). The wallet keeps savings in
  notes locked as swaps are: the owner spends at any time with a secret from the seed, one for each note; from a
  height about a year off (105,120 blocks), a second wallet, whose words are kept somewhere else or by an heir,
  may spend instead. The wallet saves a note again once its lock is within about three months (26,280 blocks).
  Lose the words and the second wallet recovers the coins; die and the heir has them. The saving wallet needs
  only the second wallet's address. Beside each saved note it sends that address a note of value 0 whose memo
  opens the saved one, so the second wallet finds it from its own words alone; anyone can send such a pointer,
  so it counts only once the chain holds the commitment it opens. Limits: it does not help against theft (a
  thief with the words spends at once); the second wallet sees each saved amount and when it is spent; and
  savings left unrenewed for a year are the second wallet's to take. Both numbers are provisional.
- Theft (open, for the owner). A vault needs a new kind of lock: a spend that waits a day or a week in the open
  and that a recovery key can pull back in that time. It is a change to the circuit and to consensus.
- A buyer or seller who does not deliver: the swap and escrow locks (see Swaps).

### Finding a proof bug sooner (proposed 2026-12-09 from the owner's ideas; none built)

The owner's concern: the proof system is young, tools that find bugs get better every month for attackers too,
and a chain nobody commands is slow to fix. The pool balance above caps a forgery at what the pool holds, but
it shows nothing until the pool runs short, and until then the forger can take out other people's coins.

- A delay and a throttle on leaving the pool. A transparent output paid from a shielded spend could be spent
  only 576 blocks (48 hours) later, and no more than a set share of the pool's balance could leave in any 288
  blocks; what is over waits its turn. A forger then drains slowly and in the open, with no one having to act.
  Payments inside the pool are not touched. A consensus rule, small; the share is not chosen.
- Software that stops. A node refuses to follow the chain about 90 days after its release unless updated, and
  rule changes take effect at heights set on a calendar. A fix then reaches every node within weeks. Updates
  forced every week were considered and are not proposed: nobody can review a release a week, every release
  can add a bug, and whoever publishes it would in effect hold the coin. Cost, said plainly: the coin then
  depends on someone publishing releases.
- A new pool on a schedule. Moving every coin through the turnstile is an audit: if the old pool runs short
  while notes are still in it, a forgery is proven within one period. Each note costs one payment a period.
  Today a day holds about 2,880 payments (10 a block), 20,000 a week, so not even a yearly move of a million
  notes fits. With one merged proof a block (`zero-knowledge-binary.md`; planned, not built) a payment is
  4.9 KB and a block holds about 3,800: 1.1 million a day, 7.6 million a week. A weekly move of a million notes
  would then take an eighth of the chain, a daily one nearly all of it. Costs: every move shows its amount; a
  wallet must come online each period (a late note can still move, the old pool stays open for that); and a
  new pool on the same code has the same bug, so this finds a forgery and only a fix ends it.
- Limit of all three: a forger need not leave the pool. Forged notes can be paid to someone inside it, in a
  swap for another coin, and the loss then falls on whoever leaves last. The fund above is for that.

#### The pool schedule (one pool per proof version since protocol 18, provisional)

Protocol 18 keeps one shielded pool for each version of the proof, a new one only at a height a release names
(decided 2026-12-15). It replaces protocol 15's pool a period.

- `money::OPENINGS`: for each pool after the first, two heights `(opens, sealed)`; empty on the main and public test
  networks. `money::pool_at(height)` is the number of openings at or under `height`, the newest pool. Each pool has
  its own tree; the header's `tree` is `tree::over`, a hash (tag `pools`) of every pool's root in order.
- A transaction names its pool (`Tx.pool`, in the ID; 0 when nothing is shielded) and an anchor of that pool, and
  its notes go into that pool's tree. From `opens` both pools take any transaction. From `sealed` the old pool
  takes only moves out (`money::sealed`), at the root it had when sealed, and its outputs enter no tree.
- `money::STOPS`: heights from which until which no transaction with a shielded part is valid, in any pool
  (`Reject::Stopped`); empty. Transparent payments, mining, the relays' pay and the bonds go on.
- A move (`Tx.moves`, at most 16, in the ID) is a note made in the open as a reward is (`tx::Minted`: value,
  `inner`, `inner2`, sealed note), its `rho` `tx::moved_rho(nf[0], i)`, past every output's. It goes into the
  newest pool's tree, its value counts in the statement's `t_out`, so the proof is unchanged, and anyone opens
  both commitments to its value (`Reject::Move`). Its amount shows. Before the first opening no move is valid.
- Every pool's balance is kept (`State::pools`), each transaction checked in the block's order: a spend that
  would take its pool below zero is invalid (`Reject::Pool`), the forgery's proof. A reward, and a bond's return,
  enters the pool that is newest when it comes due, value and commitment together.
- The limit on leaving: the chain is cut in windows of `money::WINDOW` blocks (288) from block 0. By block `k` of a
  window, what has left the shielded pools is at most `start * LEAVES / 1,000 * (288 + k) / 576` plus the shielded
  rewards minted in the window so far, `start` the pools' balance as the window began and `LEAVES` 20 (1,000 on the
  test networks). What leaves is a transaction's transparent outputs and bond less its own transparent inputs, and
  its fee above 16 floors (`state::FREE`). Over it, a transaction waits for a later block (`Reject::Window`).
- Transactions that move nothing take at most three quarters of a block beside their proofs (`tx::UNMOVED`), only
  from each `opens` until a year after its `sealed` (`money::keeps_room`).
- The wallet: with no opening named nothing moves, and every payment is from the one pool. From `opens` it pays
  from the newest pool first, one pool a transaction, and each note of the old pool moves alone at a height drawn
  under `nk` from its nullifier between `opens` and `sealed`, over a `PERIOD` at least, so an opening sealed at once
  does not move every wallet's notes in one block; one made in the old pool after `opens`,
  as a payment's change there is, is drawn over what is left before `sealed`, or in the `PERIOD` after with less
  than an eighth of `PERIOD` left. A note of a sealed pool is in no balance until it moves; `wallet move now` moves
  them all at once, which ties them together. A payment's notes stay in its pool: a move would show its amount.

A wallet that keeps no spend key while it runs (`wallet serve`) moves its due notes at its next payment, when the
key is given, each alone and before the payment (the Planner, 2026-12-14). A key that can only move notes to the
same owner, so moves could go in the background at the drawn heights, is on a later protocol's list: the address
commits to it, and the circuit opens each move to the input's owner tag (not built, not measured).

Not built: the hold, free or subsidised moves (a move pays the fee floor as any payment does), joining and
splitting notes before a move. The rest of this section is the proposal as written before.

- A period of one week (2,016 blocks; the owner's direction, 2026-12-09, in place of the 4 weeks first
  written here: moves are free and paid for, so a short period costs the holder nothing but being online). A
  new pool opens at each period's first block. The period is also the hold, below.
- Three pools are in use at once: the newest takes every new note; the one before still pays, to itself or to
  the newest; older ones only move out. No pool ever closes, so a wallet that was away loses nothing: its
  first act is to move.
- A wallet pays only from the two newest pools, and every payment's outputs are in the newest. Coins in use so
  move in the course of paying, at no cost beyond the payment; only coins at rest need a move of their own.
- A move shows its amount (see "Proof versions"). To make that say little: the wallet moves each note alone,
  at a time drawn at random over the period, never with a payment, and first joins or splits notes inside the
  old pool so the amounts moved are not the ones it was paid. A payment from the old pool to the newest would
  show the payment's whole amount; the wallet moves first and pays after. Fixed amounts (powers of two) would
  show less still and cost ten to twenty moves a wallet; not proposed.
- Moves get a share of each block they cannot be crowded out of (a quarter, say), so a rush of payments
  cannot stop the audit. After the merged proof a week holds 7.6 million payments.
- The alarm. A pool three periods old should hold only what was lost or forgotten. Nodes show each old pool's
  balance and how it falls; a spend that would take a pool below zero is already invalid and is the proof of
  a forgery.
- What it does not give. A forger who moves forged coins on to the newest pool before the honest holders do
  is paid in full, and the shortfall falls on whoever moves last: without the hold above, the schedule sets how soon that shows (at
  most three periods), not who loses. Coins nobody will ever move (lost wallets) hide a forgery of up to
  their sum in each pool. And every pool on the same code has the same bug.
- The hold (the owner's idea, 2026-12-09; provisional, not built): coins leave a pool only at its period's
  close. A move to the next pool, or a payment out to the transparent side, is a request: it is mined with
  its amount and waits. At the close the requests of that pool are added up. If they are no more than what
  the pool was paid in, all are paid at once. If they are more, coins were forged in that pool, the excess is
  the forged amount, and nothing is paid: no forged coin has left. This is what the hold changes: without it
  the forger is paid first and the last honest mover is short; with it a forgery larger than the room below
  shows before anything leaves. What to do with a pool that failed (pay in proportion, or hold it until the
  proof is repaired) is a decision for that day and is not written here.
  What a move cannot do: test one coin. A forged note looks like every other and passes a move; only the
  pool's sum is tested. So the room a forger has is the coins that did not ask to leave that period (lost
  wallets, wallets that were away): a forgery up to their sum fits under the total, and those owners find
  the pool empty when they come back. A weekly period keeps that sum small only if wallets move weekly, which
  is why the moves are free, paid to the miner and made by the wallet without being asked.
  Payments inside a pool are not held. A small amount could be let out at once, as a bank does: as an
  allowance for the whole pool a day, not for a payment, since amounts inside are hidden and a large sum
  split into small payments would pass any limit set for one payment. The allowance is what a forger could
  take before the close; none is proposed yet.
  Capacity: a million notes at rest are 13 percent of a week's room after the merged proof, and fifty times
  a week's room today, so the weekly period waits on that proof.
- A move pays no fee (the owner's wish, 2026-12-09; provisional). What makes that safe: a note can move once
  a period, and making a note cost a fee, so free moves cannot be made out of nothing. Limits it needs: free
  only for a move of one note to one note (or several joined into one), only in the moves' share of the
  block, oldest pool first, and not for a note under a least value, since one paid transaction of sixteen
  dust outputs would else buy sixteen free moves a period for ever. The weak point: a miner earns nothing for
  a move and merging it costs work. The share cannot be used for anything else, so leaving it empty gains
  nothing either, and the default software fills it; no rule can force a miner to, because what waits is not
  something consensus sees. If miners leave moves out, the fallback is a fee after all, or a part of it
  prepaid when the note is made.
- Paying miners for moves out of the subsidy (the owner's idea, 2026-12-09; provisional, no number chosen).
  A small part of each block's subsidy is not paid outright: the miner earns it a move at a time, up to a set
  number of moves a block, and what a block does not earn is added to what later blocks can. The pay is set
  for a move, not as a share: a share halves with the subsidy (2 percent is 52,000 units a move over 950
  moves at 25 coins, and 630 at the 0.3-coin floor). Decided by the owner (2026-12-09): a move pays the miner twice what an
  ordinary two-output payment's fee does, 20,000 units, so a miner prefers a move to a payment. A miner
  moving their own notes for the pay is accepted: it takes part in the moves, which is the aim. A million notes
  at rest a period are 124 moves a block: 0.025 coin, 0.1 percent of a 25-coin subsidy and 8 percent of the
  floor's. No coin is made that the schedule did not already hold: the sum stays 21 million, and only the day a
  coin is paid changes, so it is Bitcoin's schedule to within that part. Why it should work: a waiting move
  arrives with its proof made, so including it is the cheapest way to earn the part. What it cannot stop: a
  miner with coins of their own can split them into notes and move those each period to earn the part when
  nobody else's moves wait. That costs the miner the proving and the chain the space, up to the block's
  number of paid moves; it makes no coins and crowds nobody out, since a real move pays the same and costs
  the miner less. The least value of a move bounds it.
- Open: whether the move is a rule (old pools refuse payments after two periods, as above) or only a wallet's
  habit; the least value of a free move; the length of the period; the part of the subsidy and the moves a
  block is paid for.

#### The hold, worked through (2026-12-09; the hold is the owner's idea, the points below are proposals, none built)

What the hold gives and does not. It keeps forged coins inside the pool they were made in: nothing leaves a
pool but through its close, so the supply outside is never inflated and a forgery shows within a week. It does
not stop a forger being paid. Payments inside a pool are not held, so a forger can sell forged coins there (a
swap for another chain's coin, a purchase) before the close; the loss then lies with whoever holds coins of
that pool at the close. So a coin received inside a pool is as a bank's uncollected funds: cleared once it has
passed a close. A seller who wants certainty waits for the close; most will not, as with any payment.

Choices made here, all provisional:

- When a close fails, nothing is paid by share. Paying each request in proportion would hand a forger who
  asks for a hundred times the pool nearly all of it. The pool is held, with one way out that needs no proof:
  a note that came into the pool by a public move or deposit and has not been spent since is claimed by
  opening it (its value, `rho`, `inner`, the owner's keys and `nk`) with a plain signature; nodes recompute
  the commitment and the nullifier and check both themselves. Such claims cannot exceed what the pool was
  paid in and are paid in full. So a holder whose coins only rested loses nothing to a forgery, whatever the
  proof's fault; what is left belongs to the notes made inside the pool that week, real and forged alike, and
  waits for a repair. The claim shows that note's keys and amount; it is for the day of a failure only.
- No allowance for leaving at once. Whatever leaves before the close is what a forger takes; a hub or a swap
  partner can pay a waiting request early for a fee and carry the risk, as a bank's float does.
- A move needs no signature. It pays the same owner tag the same value under the same lock, proves `nk`, and
  takes its new `r` from `nk` and the old nullifier, so nothing has to reach the owner. It cannot take a
  coin anywhere, so the computer that holds `nk` makes it and a hardware wallet need not be plugged in every
  week. It is also the payment circuit as built without the signature, a tenth of a payment's gates.
  Built in the binary prover (2026-12-09, `zero-knowledge-binary.md`, "A move"): `r = hash(moved, nk,
  nullifier)` under a name of its own, the output made by the circuit and not chosen; 2.9 million gates,
  0.31 s to prove, 15 ms to verify. Not built: the name in `crates/hash`, the transaction and the rule.
- Coins at rest are kept as banknotes. A move shows its amount, and the same odd amount moving every week
  marks a coin for as long as it rests. The wallet keeps resting coins in notes of 1, 2 or 5 times a power
  of ten, made as change in ordinary payments, so a moving note is one of many of its size. To keep
  the count down the wallet keeps only the two or three leading digits as banknotes (three to six notes) and
  the rest as one small note it pays from first, whose amount so changes with every payment; notes are
  joined by a payment to oneself, sixteen into one at the largest shape. Hiding the
  amounts of moves outright would need commitments that add (lattice-based), a new assumption; not proposed.
- The moves' share and the period. A quarter of a week's room after the merged proof is 1.9 million moves.
  Banknotes make a holder some five to fifteen notes, so a weekly period serves a few hundred thousand
  holders. Past that the period lengthens or the share grows: the period is a consensus number set from the
  count of notes moved the period before, not fixed at a week for ever.
- A miner is paid for a move only of a note of 0.01 coin or more (fifty times the pay); a smaller note
  pays the ordinary fee to move. Miners moving their own notes for the pay cannot be stopped; all the paid
  moves of a block are 0.19 coin, under 1 percent of a 25-coin subsidy, which bounds it.
- The move is a rule, not a habit: a pool two periods old refuses payments and only moves out.

One thing would do more than any of this: a second proof by a different prover on every move and exit, so
that a forgery needs a fault in both. The coin has two provers (prime field and binary). It covers a fault
in one prover's code or mathematics, not a fault in the statement both are built from. To be decided when
the binary prover is whole.

### Tracing counterfeit coins

Added 2026-12-08 at the owner's wish (read as counterfeit coins; a key cannot be counterfeited, see the last
point). Provisional. What can be traced depends on where the fault was:

- A fault in the verifier: it accepted proofs that the rules refuse. Every such proof is still on the chain, so
  the mended verifier run over the past names each forged transaction exactly (built 2026-12-08,
  `Forks::forged`). This is why archive nodes keep every proof, and why at least a few must always exist: a
  pruned node has dropped the old blocks and cannot trace.
- A fault in the circuit: a rule was missing, so the forged proofs are true proofs of too weak a statement and
  no verifier tells them apart. A trace is possible only where the trick leaves a mark in what is public
  (a nullifier, a commitment, a shape). Otherwise only the amount is known, the day the pool runs short.
- What a trace gives: the transactions, their heights and the commitments they made. Not who made them. And only
  the first step: once a forged note is spent, nothing on the chain says which notes came from it.
- What to do with a trace is open, for the owner. Refusing the forged notes that are still unspent would take a
  fork and a check in every spend that its note is not one of those listed (the machinery of proof of clean
  origin, see Disclosure). Notes that carried where their value entered would let all of it be followed, at the
  same large cost to the circuit. Without either, the remedy stays a new proof version and the turnstile.
- Forged signatures. A key cannot be copied without its secret; what a break of ML-DSA would allow is signing as
  someone else. In the transparent pool a thief with a break of ML-DSA-87 could spend from any address whose key
  a spend has shown, until the height from which both signatures are required; an address never spent from shows only
  a hash. A k-of-n address needs a break of both schemes at every height. In the shielded pool the owner
  tag commits to both keys for the same switch.

## Consensus

- RandomX with settings no other chain uses (`docs/randomx.md`), and no merge mining (the owner's decision, 2026-12-23,
  in place of exact RandomX merge-mined with Monero). Every block's work is RandomX over its own header's blob. Hash
  rate that is switched or sold by an algorithm's name does not work here; ordinary processors rented by the hour do,
  and no setting changes that. Exchanges and users are given confirmation counts that reflect the hash rate seen.
- The block ID is SHAKE256-512(header). RandomX is only the work function: it hashes the header's work blob. The ID has
  no network's name: it covers block 0, which differs by network. Whatever signs or shows an ID outside its chain hashes
  the network's name beside it.
- RandomX's key follows Monero's schedule (the owner's decision, 2026-12-07): it changes every 2,048 blocks, to the
  ID of a block 64 back, so miners can prepare for it: the block at height `h` is mined under the ID of its chain's
  block at `h - 65` rounded down to a multiple of 2,048, and under block 0's for heights up to 2,112. An ID is 64
  bytes and a key at most 60, so the key is the ID's first 32 bytes. The first block has none before it: its key
  is 32 zero bytes. The key is a block of the chain the block is on, so a fork is checked under its own.
- The active chain is the valid chain with the most work, the largest sum of `Header.difficulty`; of two with equal
  work, the one a node saw first. A node keeps a block off the active chain if it is within the size limit, has
  the height, difficulty and time its own chain requires, and shows the work for that difficulty; it checks the
  rest of the rules only when that chain becomes the heaviest (`crates/forks`).
- How far back a chain branches off is not a rule of the chain, but a node does not take by itself one that
  leaves its own more than 288 blocks (a day) back (`forks::DEEPEST`, release 9, provisional): a longer private
  chain is how a miner with most of the work rewrites payments (`docs/difficulty.md`). Its operator, who sees the
  other chain's tip, chooses, so two parts of the network split longer than a day rejoin by hand. Below that the
  most work wins. Pruning limits only what a node can do by itself. An archive node follows any such chain, applying it again from the first block when the fork is
  below its undo data. A pruned node can undo its last 2,016 blocks (a week of mined ones, 5.6 hours of the relays'); for a fork below them it fetches
  the heavier chain from an archive node and checks it from the first block (the fetching is peer-to-peer work,
  not built yet; until then it reports that it cannot follow). Blocks at the low difficulty of the chain's early
  days cannot be stored cheaply: a node asks for a block only once the headers of its chain have shown more work
  than the node's own ("Network").
- `Header.tree` must be the tree root after the block's matured rewards and its transactions' commitments are
  appended, so a header alone fixes the anchor a proof may use. `Header.state` must be the hash of the state the
  block is built on ("The state in every block").
- `Header.last` names the newest final block ("Final blocks") its miner knows: the ID of a block of its own chain
  below it, none lower than the block before named, or 64 zero bytes while none before it named one. Below the height
  relays vote from it is zeros. Whether the block named is final is no rule for the block that names it: a node that
  has not heard the votes yet would refuse what others take. So the field alone proves nothing to a wallet.
- Grover's algorithm gives quantum miners no practical advantage, and difficulty adjusts.

## Network

- Versions (2026-12-11, after the public test network split when one node was updated and another was not).
  Every node says the protocol it runs in its first message on a link (`Am`, after the signature; `peer::PROTOCOL`). The protocol counts every change to what nodes say
  or to the rules blocks are held to that an older node would not follow. A node keeps a link to a peer that runs
  `peer::OLDEST` or later and speaks to each peer in the forms it knows; it ends the link to an older one. Either
  way both ends say it once in their logs, plainly ("peer X runs protocol 17, this node runs 18: that node must be
  updated"), and a node that has met a newer one shows "out of date: update" on its status line until it is
  updated. A change to the rules takes effect at a height set ahead of the release (about an hour of blocks on the
  public test network), with `OLDEST` kept at the protocol before until then, so updating one node splits nothing
  and an older node learns from its peers that a change is coming. Nodes from before there was a number cannot be
  spoken to: they must be updated once more by hand.
- A node told of peers that has had none for 10 minutes (30 seconds on the 5-second network) stops mining and
  says why, and goes on when a peer is back: a chain mined alone is one the network would not take. A node told
  of none, the first node of a network, mines alone (provisional).
- Padding (2026-12-11, protocol 3; `link`): between nodes that both read it, each message is sealed with its
  length in front and zeros after, to 512 bytes times a power of two up to 1 MiB and whole MiB above, the top bit
  of the sealed length marking it. A wallet pads toward a node that reads it. Every padded link also carries an
  empty message at random, one second in ten (about 50 bytes a second), so a watcher sees cells whether or not
  anything is said. The few messages a node sends before it has heard the other's protocol go unpadded; they
  are the same for every node. Timing is left to Dandelion++'s waits (provisional).
- Peer links always encrypted (ML-KEM-1024 + AES-256-GCM). Without identities this stops passive observers only;
  a node can pin ML-DSA-87 identities for peers it chooses (its own nodes, friends) to stop active ones.
- The link (`crates/link`): the side that connects sends a fresh ML-KEM-1024 key (1,568 B), which the other side
  checks is one and answers with a secret sealed to it (1,568 B). `hash(link, secret, key, sealed secret)` is
  two AES-256 keys, one for each direction. A message is its sealed length as a `u32`, then the message under
  AES-256-GCM with the count of earlier messages as the nonce (16 B added), at most a block and one byte. A
  message changed, dropped, repeated, moved or sent back does not open, and the link is over. Pinned
  identities (2026-12-11): a node holds an ML-DSA-87 key, its name is the first half of that key's hash, and
  the first message on a link is the key and its signature over the link's name under the context
  `null0z-node`; a node told a peer's name with its place ends the link if what answers is not that node.
  Not built: padding (the lengths show).
- Misbehaving peers (2026-12-12, numbers provisional). What no honest node sends counts against the sender's
  address: a transaction with a proof or signature that does not hold, or no stamp, 100 points; a block or
  answer that breaks the chain's rules, 50. Below 100 points fall away at 10 a minute; at 100 the address is
  refused for a day. A node whose places for peers that came are full makes room instead of refusing: the last
  to come of the part of the network with most such peers goes, if it has brought no new block or transaction
  for 30 minutes and the newcomer is from another part.
- Where a payment came from, hidden in two layers that fail differently (2026-12-10).
  - **Dandelion++, built** (`Message::Stem`, `Node::stemmed`). A wallet's transaction goes to its node on a
    first leg; the node takes it into its mempool, tells no one it holds it, and hands it to one peer it
    chose itself, the same peer for an epoch of 10 minutes. One epoch in five a node instead tells all its
    peers. A node that hears nothing of a transaction it handed on tells all itself after 30 to 60 s. So the
    node everyone first hears a payment from is some hops from the one it entered at. Every hop is one of the
    coin's own ML-KEM links, so this layer does not rest on any elliptic curve. A node does not mine a
    transaction it holds on its first leg until it is told to all (2026-12-12): a block of its own carrying one
    no other node had would show where it entered. All numbers provisional.
    A payment that spends no note and comes out of a wallet's packet ends its leg there, and that node tells all
    (2026-12-16): the packet's path has hidden the wallet from it, and the relays sign a payment only once it is told.
    A node that holds a transaction on its first leg and hears of it from another asks for it, checks the copy that
    comes and then tells the others of it and serves it, all as one that did not hold it would. One whose leg comes
    back to a node that holds it waits there as before: told to all at once, it would show who is on the leg.
  - **Tor, first piece built** (`--tor`, `link::proxied`): the node and the wallet make every link by a SOCKS5
    proxy, names handed to it unresolved, so onion peers work; such a node names no place of its own and
    keeps none for a peer.
  - **Tor is not quantum-resistant (the owner's point, 2026-12-10).** Its circuits are keyed with X25519 and
    its relays and onion services are named by Ed25519 keys. Whoever records Tor traffic today can, with a
    quantum computer later, open the layers and read which address reached which node or onion service: the
    one thing Tor is used here to hide. The payment's content stays shut, since the ML-KEM link is inside.
    So Tor hides a node from today's observers and is an extra, never what the coin's privacy is said to
    rest on. (Tor has proposals for post-quantum handshakes; whether any is deployed was not checked.)
  - **What the first layer does not hide.** A watcher of many links sees a message of a payment's size move
    hop by hop, and when: no key is needed for that. Proposed, provisional, not built: every message padded
    to a few sizes and sent on a timer with empty ones between; and a first leg wrapped by the wallet for
    three nodes in turn under their ML-KEM keys, so no node on it sees both ends (this needs nodes to have
    keys they are known by, which are not built either).
  - Not built: I2P (classical as Tor is), onion addresses told from node to node, Tor run by the program
    itself.
  - **A practical use for the wrapped first leg (the owner's wish, 2026-12-10; proposed, provisional, not
    built).** The same wrapped, fixed-size messages could carry short private messages between addresses,
    which already hold ML-KEM keys: sealed to the receiver, routed through three nodes, stamped or paid so
    they cannot be sent in floods, and kept by nodes for a time for a receiver who is away. Slow and small,
    as a mixnet is, so for messages and not for web pages. It helps the coin too: more traffic of the same
    shape hides payments better. It cannot make Tor itself post-quantum: only what travels inside can be
    sealed from outside, never who Tor shows talking to whom.
  - **A general post-quantum network (the owner's direction, 2026-12-10; set aside 2026-12-19).** Circuits, streams,
    exits and services were built and are out of this code since 2026-12-19, kept apart: the network carries
    payments and wallets' questions as packets (`docs/network.md`). What follows is the direction as it was. The owner
    wants the routing to carry any traffic at useful speed, not only payments and short messages: the more
    traffic of every kind, the better payments hide in it, and what people send is not the network's
    business. Taken as the direction. What follows from it:
    - Everything moves as cells of one size over links kept at a steady rate, so a payment, a message and a
      stream cannot be told apart on a link. Payments are one kind of load, not the network's shape.
    - Two-way circuits through three nodes, each hop keyed with ML-KEM-1024, nodes known by ML-DSA-87 keys.
    - Services inside the network at addresses that are keys (as onion sites are), by rendezvous. Whether a
      node also carries traffic out to the ordinary internet is each operator's own choice, off by default.
    - Relays can be paid in the coin, which Tor cannot do: a reason to run one and to give it bandwidth.
    - Limits that no key fixes, stated so they are not found later: a watcher of both ends of a fast
      circuit can match them by timing, as with Tor, so a payment keeps its slow first leg and is not sent
      as a fast stream; and a new network hides little until many use it.
    - Order: the cells, the node keys and the keyed hops are built first and in this general form, for
      payments; circuits, services and paid relays after the coin works end to end.
    - **Why it matters to the coin (the owner, 2026-12-10).** A coin alone has no use of its own. A network
      people route through gives it one, and three kinds of people a reason to be there: miners, who secure
      the chain; relays, who carry traffic and are paid for it without mining; and users, who pay for
      privacy that still holds against a quantum computer. Tor has the last and neither of the others: its
      relays are volunteers.
    - **How a relay is paid: by the network, by the period (the owner's direction, 2026-12-10; the pool and an
      equal pay built 2026-12-12, protocol 7, provisional; the checks built in protocol 13).** Built: each block sets aside
      `money::relay_share` out of the miner's reward into the pool, 6.9% of the subsidy (3.1% before protocol 15) while the treasury takes its
      6.9% and 10% after, whether or not a relay is registered (the owner's rule, 2026-12-13; from block 360 on the
      public test network, whose chain set aside a relay's pay per registered relay before), a balance in the state
      (`state::State::relay_pool`); at the end of each period (`money::WEEK`: 2,016 blocks, 360 on the public test
      network) `coinbase::relay_pay` pays each relay registered as the block comes what it earned by the checks
      below of its pay, as a transparent coin that no transaction made, as the treasury's is. Since protocol 15
      relay `j`, of bond `b`, is paid the larger of: approved, `Y min(b, B) k`, with `Y` 0.07%
      a period (`money::YIELD`), `B` the period's bond and `k` scaling the total down to the payout `ρ Q`; and own,
      `min(ρ Q / max(n, T_n), Y b)`, `T_n` 600 through the launch year and rising to 6,000 over six years after it
      (`money::relays_least`). A period pays at most `2 ρ Q`, and no coin bonded earns more
      than `Y`, 3.65% a year. The bond `B` (`state::State::bond`) is paused at a fifth of the
      supply over 6,000 relays, one coin at least, through the 52 periods of the launch year, then set each period
      by the controller (`money::bond_step`): up `1 + (r − T)/(8T)` to 9/8, down to 15/16 at `T/2` and 7/8 at `T/4`,
      `r` the relays registered, each counting its bond over `B`, one at most, and `T` 6,000. A relay registers with
      a bond of `B` and stays registered while its outputs hold half a coin. Since protocol 13 the coin's id hashes the height, the bond,
      the value and the address: a reorganization that changes a relay's pay changes the id too, so a
      transaction whose proof was checked against the value cannot meet another value under the same id. From `money::HELD_FROM` (block 720 on the public test network, the start elsewhere)
      the pay is held at the bond's own address, its owner's only when the bond's term ends, and `relay-end`
      takes it back with the bond. Using the network costs a user no coins: people do not pay to go online,
      and a network that charges stays small, which is the one thing an anonymity network cannot afford.
      Relays are paid out of the block reward, a share of each block set aside as the treasury's is, and
      paid once a period, a week say, to the relays registered on the chain. Nothing is paid as traffic
      moves, so no payment sits beside a packet to name its sender.
      - *The hard part: paying for work done, not for being listed.* The chain cannot see traffic. Paid
        evenly or by bond, a relay earns the same carrying nothing: that is interest on a bond, and it
        buys a list of relays, not bandwidth. Paid by what a relay says it carried, every relay says the
        most, and can send itself traffic to show for it. No network has a measure here that needs no one
        trusted; Tor uses a few trusted measurers.
      - *What can be built:* pay by bond, and take the pay away from a relay that fails checks. Miners and
        other relays send test packets by random paths that look like any other; a relay that does not
        hand on loses the period's pay, and its bond if it keeps failing. This proves a relay is up and
        hands on, not how much it carries.
      - *Free must still be bounded.* What costs nothing is used up by whoever sends most. A packet
        carries a stamp of work, as a transaction does for relay (about a second of the sender's
        processor, no coins), or a ticket from an allowance a period, shown in zero knowledge.
      - **The share (the owner's decision, 2026-12-10; replaced 2026-12-11 by what the pay needs, below; not built).** 3.1% of each block's subsidy for the
        first four years, 0.775 coins a block, beside the treasury's 6.9%: a tenth set aside and nine
        tenths the miner's. From the first halving the treasury's share ends and the relays' is 5%, 0.625
        coins a block then: the miner has 95%. A larger share of a halved subsidy is fewer coins a block
        than before.
      - **The pool.** The share is not paid to an address and no one holds a key to it: it is a balance
        in the chain's state that every node adds to with each block, as public as the treasury's coins.
        Only the rules pay out of it. What a period does not pay stays for later periods, so coins saved
        while relays are few pay for them when they are many.
      - **What a relay is paid: the same small amount each week, up to a cap set by its bond (the owner's
        decisions of 2026-12-11: equal pay, very small, capped by the bond, and not paid daily; numbers
        provisional, not built).**
        - *Paid by the week.* The period is a week, 2,016 blocks. At the end of each week every registered
          relay is paid one equal amount `p` out of the pool, scaled by the share of its checks it passed
          (below). A larger bond is not paid more. A week and not a day: a seventh of the payouts on the
          chain, a seventh of the reports to count, and a bad day is averaged into a week instead of
          costing a whole period.
        - *Very small.* `p` is at most 0.7 NLZ a week (36.5 NLZ a year). If the pool cannot pay every relay
          that much, each is paid the same smaller amount.
        - *The bond caps it.* A relay is paid at most 7/10,000 of its bond a week (3.65% a year): the least
          bond, 1,000 NLZ, earns the whole 0.7; a larger one earns no more and only puts more at stake. So
          no coin bonded earns more than 3.65% a year however the bonds are split, and splitting one bond
          into many relays gains nothing but the cost of running them.
        - *Held to the end of the term (the owner's decision, 2026-12-12, in place of four weeks).* Each
          week's pay is credited at the week's end to the bond's own address and comes free with the bond when
          its term ends, so a relay has all it earned in the term at stake.
        - *How many relays the pay is for (2026-12-11; replaced 2026-12-12: every relay is paid in full up to
          the 0.5% limit, below, and `need` is a figure reported, not a rule).* The chain counts the payments
          of the last four weeks, so a week's need is
          `need = max(10, ceil(2 × 3 × payments a day × 400 kB / 15 GB))`:
          each payment is a packet of about 400 kB (a 2-in, 2-out transaction with its proof) that three
          relays each take in and send on, and a relay is given 15 GB a day, half of the terabyte a month
          of a small rented server. At the block limits, 98 payments a block and 28,224 a day, that is about
          34 GB of packets a day over all relays, so 5 relays carry it; the 10 is for privacy, not capacity:
          with `n` relays drawn evenly, one party with a share `f` of them holds both ends of a path about
          `f²` of the time, and ten relays run by ten parties is the least that means anything. The pool
          pays at most `2 × need × 0.7` NLZ a week: up to twice the need, every relay gets the full 0.7;
          beyond that the week's amount is split evenly. Relays are never turned away; what is not paid
          stays in the pool.
        - *A fixed share, saved while relays are few (the owner's decision, 2026-12-13, protocol 15, in place of
          the rule below).* Every block sets aside 6.9% of its subsidy (3.1% before protocol 15), whether or not a relay is registered, 10%
          from block 420,000 when the treasury's 6.9% ends (with the cap); the miner keeps 90%. Each period's end
          pays out at most a part of the pool that eases with the halvings (`money::payout`): 0.5% in the first
          period, falling in a straight line over each halving's 208 periods towards 0.1% plus half what it
          was above it, and 0.1% from period 2,289 (year 44), in parts per million
          `1,000 + (4,000 >> k) (416 - j) / 416` of period `w`, `k = w / 208`, `j = w % 208`. It is shared by
          the relays as said above, each paid by its checks; the rest stays. Pay follows the pool's inflow as it halves; nothing is stranded. Registration fees go into the same pool
          once the registry takes them. Superseded:
        - *The pool takes what the relays' pay needs, up to 0.5% (the owner's decision, 2026-12-12, in place
          of `2 × need`).* Each block sets aside `min(relays × 0.7 / 2016, 0.5% of its subsidy)` NLZ; the rest
          is the miner's. Every working relay is paid the full 0.7 until that limit, which at 25 NLZ a block is
          360 relays (252 NLZ a week); only beyond it is a week's amount split evenly. Ten relays take 7 NLZ a
          week, 0.0035 NLZ a block, 0.014% of the subsidy; a hundred take 70 NLZ a week, 0.14%. Privacy grows
          with the number of relays, and with fees at 0.00001 the pay is what makes a relay worth running.
      - **Up, down and what is lost (2026-12-11, provisional; in place of losing everything for a day down).**
        - *Pay follows the checks passed in the week.* 90% or more of a relay's checks passed: the full
          `p`. Between 50% and 90%: `p` in proportion. Under 50%: nothing that week, and the unpaid amount
          stays in the pool. A relay may be down about 16 hours a week at no cost, and about three and a
          half days before a week pays nothing.
        - *For its work as a relay the bond is never taken; the pay earned is (the owner's decision, 2026-12-12).* What
          a relay can lose for that is the pay held at its bond, for two things, neither a single bad week: two
          routing-key notices for the same time signed by the relay's lasting key, which anyone can put in
          a block and needs no vote; or four weeks in a row under 50%, while its term runs. Two votes on blocks
          that no honest relay signs both cost it a part of the bond itself ("Two votes" below). A relay that
          means to stop lets its term end and takes its bond and pay back. The bond itself is the relay's
          stake against many false relays and, since a relay always runs a hub, the hub's money.
        - *Terms.* One rule for every relay: at least 1,000 NLZ (200 on the public test network) locked at
          least 30 days (`money::TERM`). A longer term or a larger stake earns nothing more.
        - *The bond as the chain holds it (protocol 17; provisional).* In place of "One bond" below. A bond is an
          entry of the state (`coinbase::Bonds`), no output and no one's coin. A posting carries the relay's
          word, the owner's ML-DSA-87 key with what its address holds beside it, two returns and the owner's
          signature. The relay's word is its lasting key, a time and its signature, under the context
          `null0z-bond`, over the hash of the network's name, the owner's address and that time: the relay's name
          is worked out from that key, so nobody posts for a relay that did not name them. A posting or a renaming
          carrying the word goes in only while the median of the last eleven blocks' times is no later than the time
          and the time is no more than a week past it (`tx::Claim::fresh`; protocol 18, by the median since protocol
          20), so an owner a relay named once cannot take its name back whenever it is free, and a word that ran out
          is good at no later block. The median runs five or six blocks behind the clock, so a word ends that much
          later, about half an hour on the main network. `node --word` signs a time six days on. The owner's
          signature is over the transaction's ID, under the context `null0z-bond-owner`; the ID covers the whole posting but that signature, so a word or a posting read in
          the chain is of no use in another transaction. It is checked, and a block's header commits to it, as an
          input's signature is. The returns are notes sealed to the owner's wallet at the value posted, which
          the chain mints when the bond ends, at what it then holds: the bond first, and the pay of its last
          `money::HOLD` blocks that much later, less what a proved wrong took (all of it that much later, where a
          vote may still cost it: "Two votes" below). The owner's changes (no renewal at
          the term's end, another relay's word in the first one's place, the relay registered no longer) are
          transactions that spend a coin at the owner's address, whose signature is the owner's. A bond ends on a
          period's end, and is renewed for `money::TERM` unless its owner said otherwise, its value is under the
          bond in force, or as many reports as a quarter of its last period's stretches judged the relay and none said it
          passed, while another relay passed a check: a period in which none passed any shows the checks at fault, not a
          relay, and fewer reports say too little. A relay has one bond at a time.
        - *Short terms, on the public test network alone (provisional; `money::SHORT_FROM`: 5,388).* From that height a
          term is one period (`money::SHORT_TERM`) in place of 26, and two periods (`money::SHORT_HOLD`) stand wherever
          `money::HOLD` does below. A block is judged by its own height, never by that of a vote it shows. A bond keeps
          the end it has: one posted before is renewed there for the shorter term, and one returned before gets its
          second return when it was to. As the bond in force may rise from one period to the next, a renewal then asks
          for no more than the bond was posted or last renewed with. Two periods are less than a relay's word is good for
          there (`money::HELD`), so short terms may stand only while the network's votes are on trial. A vote's age counts
          from the final block it was given after: if nothing becomes final for longer than the two periods, two votes
          given in that decision can no longer be shown.
        - *One bond (protocol 11, the owner's decision, 2026-12-12).* The bond is the only money a relay puts
          up, and its hub works from it. The bond's address (`coinbase::home`: its owner's, from the end of
          its term) holds it, and every coin that comes to that address is the bond's: the relay's pay held
          there, and what the hub's channels bring back. Before the term ends the owner alone may spend the
          bond only to split a channel off it: the transaction's outputs at the bond's address and the
          channel it registers for the relay, to the bond's own term, hold what it took from the bond less
          the fee (`state`). So the bond shrinks by each channel and the total stays the same. When a channel
          closes the hub puts its rest, and what payers paid it, back at the bond's address. `relay-end`
          takes the whole of it back once the term ends: bond, pay and what came back. `wallet relays` shows
          each relay once: its total and how much of it is out in channels.
        - *Channels are not linked by address (the owner's wish, 2026-12-12).* `hub-want` asks for each
          channel to a fresh public address of the wallet's, the next unused, which its store remembers; the
          hub takes any address. A close or refund given the wallet's store waits for the transaction to be
          mined and shields what it paid into a note at the private address 0. A close is signed before it
          is made, so the transparent output comes first and the shielding follows in the next transaction.
        - *The relay design, line by line (the owner's statement, 2026-12-12).* Each release is checked
          against this list. Each line names the test that holds it; `cargo test relay_design` runs them all.
          1. A relay has one bond: 1,000 NLZ, 200 on the public test network (`money::BOND`), posted whole in
             one output. The bond is the relay's whole stake and its hub's money. It stays a relay while what
             it counts is at least half of what its registration had to post (`coinbase::kept`; release 9, the
             owner's decision that a bond used in channels is still bonded): every unspent output the registry
             holds for its name, those at the bond's address and the channels split off them, a channel whole
             while open. A channel a payer opened to it, a hold's locked output and what a close pays elsewhere
             than the bond's address never count, and a channel stops counting at its close, though the relay
             may hold the receiver's key and close it at once. Pay and the bond's controller use the least it
             counted as each block of the period came (`Checks::hold`), so coins brought in for a period's last
             block earn nothing. Tests: `state`
             `relay_design_1_2_a_bond_registers_the_relay_and_its_pay_accrues_into_it`,
             `relay_design_1_3_a_whole_bond_stays_a_relay_through_its_splits`,
             `a_channel_a_payer_opens_to_a_relay_is_no_part_of_its_bond` and
             `a_bond_raised_for_a_periods_last_block_earns_on_the_half_held_through_it`.
          2. The relay's pay accrues into the bond like interest: it is held at the bond's address and counts
             with it. Same test.
          3. The hub opens every channel out of the bond, and nothing leaves the bond by any other way while
             its term runs. The bond pays no fee for it (the owner's rule, 2026-12-12): whoever wants the
             channel pays its two fees to the bond's address first, the split's and the close's or refund's
             (`Message::Charge`, then `Charged` with that payment), and the hub opens the channel once the
             chain counts the payment with the bond, each payment for one channel. The channel names the bond's
             address as its home (`Channel::home`), so a close or refund puts its rest straight into the bond,
             with no second transaction to bring it there. The relay's pay is then what it earns, not what keeps
             its bond whole. What payers pay the hub reaches the bond in one sweep a channel, whose fee the hub's
             own fee on each payment covers (0.0001 on the test network, ten chain fees: the owner's, 2026-12-12). Tests: `state` `relay_design_3_the_hub_opens_each_channel_out_of_the_bond`;
             `wallet` `relay_design_3_the_one_who_wants_a_channel_pays_its_fee_and_not_the_bond`; `channel`
             `relay_design_3_what_a_channel_brings_back_goes_home_with_no_second_fee`; run live on the test
             network (2026-12-12): a bond of exactly 1 opened a channel of 0.4 and stayed whole, and a payment of
             0.1 through it closed with the rest in the bond and no sweep.
          4. What channels bring back goes to the bond with no step by the operator: the hub (`wallet hub`)
             sends what payers paid (and the rests of channels opened before they named a home) at the bond
             owner's address or a channel's receiver back
             to the bond's address as it follows the chain, once they come to ten fees. Test: `wallet`
             `relay_design_4_what_channels_bring_back_goes_to_the_bond_by_itself`.
          5. At the term's end `relay-end` takes the bond and everything it earned back as one shielded note.
             A channel the hub opened runs to the bond's term; one its receiver has not closed by then the
             hub takes back into the bond's address at that height by itself, and `relay-end` waits, saying
             so, until nothing of the relay is out in channels, so no coin reaches the bond's address after
             the bond is gone. Tests: `wallet`
             `relay_design_5_at_the_terms_end_the_bond_and_all_it_earned_come_back_together` and
             `relay_design_5_a_channel_its_receiver_never_closed_comes_back_into_the_bond`; run live on the
             test network (2026-12-12): a bond of 3 and a channel of 1 never closed came back as one note of
             4.78497, the channel's 0.99999 and 0.78499 of pay included.
          6. A relay shows as one thing everywhere: `wallet relays` gives it once with its total and how much
             of it is out in channels, and so does the explorer. Test: `wallet`
             `relay_design_6_a_relay_shows_as_one_thing`.
          7. Privacy: each channel goes to a fresh address of the wallet's, and closes and refunds given the
             store are shielded. Test: `wallet` `relay_design_7_each_channel_goes_to_a_fresh_address`; the
             shielding was run live on the test network (2026-12-12).
          8. Checks that a relay relays (protocol 13, 2026-12-12; below): a relay's pay of a period follows the
             checks of it that passed and the reports it owed that it made (`coinbase::checks`). Tests:
             `coinbase` `relay_design_8_each_relay_is_checked_by_another_drawn_by_lot` and
             `relay_design_8_pay_follows_the_checks_passed_and_the_reports_made`.
          9. Rekey and revocation (`docs/network.md`, section 7, release 9, provisional): the bond's owner, ML-DSA-87
             and SLH-DSA both, spends every coin at the bond's address into one bond under another name, the
             same owner and a term ending no sooner (`coinbase::carries`); the old name and its channels leave
             the registry from the next block, the new name keeps what the bond had to post and starts its
             term again. A revocation is a rekey to `coinbase::revoked`, a name no key holds. Tests: `state`
             `relay_design_h3_a_rekey_is_the_owner_s_alone_and_takes_the_whole_bond_on` and
             `relay_design_h3_the_owner_rekeys_or_revokes_a_relay_from_the_next_block`; `wallet`
             `relay_design_h3_a_rekey_moves_every_coin_of_the_bond_and_a_revoke_to_no_key_s_name`.
          Open for the owner: pay is the same for every relay, as *Terms* has it, so a bond that grew past
          `money::BOND` with its pay earns no more for it; and earned pay does not extend the term. Today a
          relay renews by `relay-end` and a new `relay-bond`, which may bond all it earned.
        - What is lost, the relay's pay still held, goes back to the relays' pool (`coinbase::wrong`, protocol
          15; the treasury's address before), so no one party gains by another's fall: it is paid out over the
          periods to every relay as the pool is.
        - *Two votes (built 2026-12-24, the owner's decision 2026-12-25).* A relay's vote on a block is a message of
          `crates/finality`, signed by its lasting key under the context `null0z-vote` over `hash(vote, network,
          height, ID, message)`, the height and ID being the last final block's as it was given. Two votes of one
          relay with the same last final block prove a wrong (`Message::against`) if they are of one kind and one
          round and differ, or if one is a second vote for a block and the other, of a later round, a first vote for
          another block that names no round since the first of the two. A first vote that names a round counts only
          with that round's two thirds for its block, so two blocks can be final after one block only if relays
          with more than a third of what is bonded gave two such votes. Anyone who has the two can put them in a block, as
          a second kind of `coinbase::Wrong`, within `money::HOLD` blocks of the block they name; whoever does gets nothing.
          - *What a node keeps of them.* A proof has the fewest signatures that are enough, those of the most coins
            first, and no more than the decision has relays: never more than the honest ones while they have two
            thirds, however many others there are and stay silent. One message carries 12,878; of a decision that
            needs more no block is final, and blocks go on. A node shows two votes of a relay that it holds while the
            decision runs. A proof that another block is final after the same one than the block it has final is kept
            beside its own, on the disk too, and both go to every peer: of one round, the two hold two second votes of
            every relay that signed both. Two nodes that were cut apart and both made more blocks final find the two
            where they parted: shown a proof named by a block that is not its own at that height, a node asks that
            peer for the proof of that block, and so back, one at a time, 288 at most and once an hour for a machine. A
            node keeps the proofs of its last 288 final blocks, 100 MB at most, on the disk too, those of relays'
            blocks 60 to a file: a relay adds each to it as it comes, any other node 60 at a time and the rest as it
            stops; and what it has to show of a relay. Of different rounds they show no wrong by themselves, and the
            first votes that would are not kept
            once a decision is over. Nor is a vote sure to be kept in a decision of more than ten rounds: what may be
            lost there is the cut of a bond, not a final block.
          - The bond that answers is the one whose relay had that name after the block named, whatever the name
            is now. An entry keeps the names it had for `money::HOLD` blocks, eight at most: a ninth renaming in that
            time is refused.
          - It loses three times the part that all bonds cut for votes within `money::HOLD` blocks make of
            what was bonded, of what it held, at least a hundredth and at most all. With each new proof the part is
            reckoned again for each of them, so the order of the proofs changes nothing. What is taken goes to the
            relays' pool, of the pay still held first.
          - The relay is off the registry from the next block. A bond that was cut is registered again only with
            another relay's word and at least half the bond in force left.
          - `money::VOTES_FROM` is the block relays' votes begin at: 4,300 on the public test network, not set on the
            main one. No block below it shows two votes of a relay; from it on one may, of the first decision too, which
            the block `money::BACK` below it names, and of none before that one. A bond that in the last `money::HOLD`
            blocks had a name later than that block comes back whole only `money::HOLD` blocks after its end, so that
            no bond leaves before a vote of it can be shown. A bond that was cut stays as long, whenever that was.
      - **Who judges a relay down: the network, and no one party (the owner's decision, 2026-12-10;
        built 2026-12-12 as protocol 13, `coinbase::checks`, numbers provisional).**
        - *Checkers draw by a secret lot.* A period is cut into 24 stretches (`money::STRETCH`: 84 blocks,
          seven hours; 15 on the public test network, 5 on the test network). A relay's word to hold its bond
          carries the top of a hash chain of 65,536 steps seeded by its lasting key and the word's time; each
          stretch it takes the next step down, and the step with the stretch's first block's ID draws one of
          the other registered relays for it to check. A relay cannot pick whom it checks or who checks it, and
          no one, a miner included, knows or grinds the pair before the report opens the step. The chain does
          not know where a relay is, so the lot does not keep checkers in different /16s (open).
        - *A check is a packet that asks for an answer* (`Message::Ask`, `crates/route`), wrapped for the
          checked relay's routing key from its notice and asking all that a wallet asks which reads the chain on,
          sent at a time drawn in the stretch's first half (or as soon after as the two are linked). Only the
          holder of the routing key can open it and seal the answer, so an answer shows the relay is up,
          holds the key it announced and answers packets. Built sent straight over the checker's link to the
          relay, not by a path of others: a relay that knows the other relays' links can tell a check from a
          wallet's question (open).
        - *Reports are signed and put in blocks,* so the count is on the chain for anyone to recount. When
          a stretch ends the checker signs, with its lasting key, its step, the relay it checked and whether
          the answer came, and tells every peer; a miner puts it in a block of the next stretch, in the block's
          reports, between the coinbase and the transactions. A block whose report's step does not hash up to
          the last its chain opened, within two periods' stretches, names a relay its lot did not draw in the
          stretch before, or is not signed by the checker, is refused (`Reject::Report`). A step opens once.
          About 7.3 kB a report; at 100 relays, 2,400 reports a week, about 9 kB a block.
        - *A checker that does not report is counted as failing a check of its own,* so checking is part of
          the work: a relay's count of a period is its checks passed and its reports made, out of the checks
          of it reported and the reports it owed, and its stretches registered among two or more out of 24. The
          pay is `p` times the three shares, each whole at 90% or more; what is not paid stays in the pool. A
          relay no report judged is paid nothing: drawn by none for a whole period of 24 stretches happens less
          than once in 10^10. The count starts again each period.
        - *Not built yet:* losing the pay held at the bond after four periods running under half, and a
          proved wrong (two notices for one time) put in a block.
      - **What is left weak, and how far each reaches.**
        - *Up, not how much.* The checks show a relay hands packets on at the rate the need asks, not the
          most it could carry. A relay that carries just enough is paid as one that carries much; the pay
          is too small (0.7 NLZ a week) to buy a farm of idle relays, and each costs a bond.
        - *Flooding a relay's line.* It now costs the relay the pay of the weeks it is kept down, a few
          tenths of a coin a week, and its bond only if the attacker keeps it down four weeks running.
        - *A majority of checkers lying.* They can only withhold pay, which goes back to the pool and not
          to them, and the bond only after four weeks running. The lot draws at most one checker from a
          /16, so a party on one host's addresses cannot fill a relay's checkers. Who holds most relays
          could already watch most paths; the rule adds little to that.
        - *A relay cut off from part of the network* looks down to checkers on the other side; the 50%
          line and the four weeks are what keep a split of an hour or a day from costing a bond.
      - Also open: the checks in detail, and whether pay can follow traffic at all without someone
        trusted to measure it.
    - **Built 2026-12-10: the one-way packet** (`crates/route`). A message wrapped for a path of nodes, a
      layer each: a secret sealed to the node's ML-KEM-1024 key, and under it the next node's name and the
      layer inside (AES-256-GCM, two keys a layer from the secret). A node opens its layer and hands on what
      was inside, filled to the size it came at with bytes drawn from its layer's secret: 8 kB, 64 kB or 1 MB
      (provisional), so a packet has one size along its path and no bytes in common from link to link. Every
      layer seals a body of one length, as Sphinx's do, the sender sealing each around the fillings it knows
      will come: a node learns the node before, the node after and whether it is the last, and nothing of how
      many layers lie before or after it.
    - **Built 2026-12-10: payments use it, by three nodes.** A node makes a routing key each time it starts.
      It tells every peer its key and its peers' keys (`Message::Routes`, at most 8 of them), again whenever
      they change, so a node knows whom each peer can hand a packet on to over a link that is up. A wallet
      asks its node for the ways on (`GetRoutes`, `Paths`), picks a peer and one of that peer's peers at
      random, wraps its payment for the three in turn and sends the packet. The first two open a layer each
      and hand on what they cannot read; the third reads a transaction it cannot tell from one a node made
      and takes it on its first leg (Dandelion++). The node that knows where the wallet is does not see the
      payment; the node that sees it knows neither the wallet nor the node the wallet uses. With one peer
      only the path is two nodes; with none the payment goes bare.
    - **A node opens at most 60 packets a minute for one peer** (provisional) and drops the rest: a packet
      costs its sender nothing that a node on the way can see, so until packets are paid for this is all
      that bounds the work a peer can ask of a node. It also slows an honest busy relay; payment is the cure.
      Questions about the chain are counted apart, 600 a minute (provisional): between two relays go the questions of
      every wallet whose path holds both, and a few that read the whole chain would else leave payments no room.
      A wallet past the count is told so, for a question too, and goes by another relay. A payment in a packet that
      shows no stamp is let go before any check, and one whose proof or signature is false counts as ten packets of the
      peer it came by.
    - **What is still wrong, plainly.**
      - *Lying about keys.* The wallet's own node can name keys it made itself and read the payment: the
        wallet is then where it was with no wrapping, no worse. The second node can do the same for the
        third and read a payment it knows only came by the first. Nothing built stops a party running many
        nodes; what limits it is the wallet using a node its owner runs, or asking several nodes. Lasting
        node keys would let a wallet keep to nodes it has seen before, and are not built.
      - *A payment can be dropped on its way,* and nothing tells the wallet. Built 2026-12-10: the wallet
        keeps each payment it sent, sealed beside its store, and on a later run sends again, by a new
        path, any that is unmined 2 blocks after (provisional), until it is mined or 24 blocks have passed
        and its notes are free. The wallet is a program run by hand, so this waits for its next run.
      - *Sizes and times show.* A payment is the one packet of 1 MB on its links at that moment.
      - Not built: lasting node keys, padding and timers, circuits that answer.
    - **The cure for lying about keys: relays registered on the chain (2026-12-10, after the owner called
      it a security issue, which it is; built 2026-12-11, provisional; the registration and the notice are
      below the list).** What a lying node gains is
      never coins: a payment is signed and proved, so it cannot be changed or taken. It gains what the
      routing exists to hide, which wallet address on the network sent which payment. The fault is that a
      wallet learns the keys from the node it must not trust with them. So the keys come from the chain,
      which a wallet already checks for itself by its proof of work, from several nodes if it likes:
      - A relay registers by a transparent transaction that locks a bond and names its lasting key
        (ML-DSA-87). The chain's state holds the relays registered. The bond comes back some time after
        the relay leaves.
      - A relay's routing key and its place change, so it signs them with its lasting key and nodes pass
        them on; anyone checks the signature against the chain.
      - A wallet picks all three nodes of a path at random from the registered relays, and joins the first
        itself. No node it talks to chooses for it, and a key not on the chain is no relay.
      - Running many relays then costs many bonds. Who holds a share `f` of the relays is both ends of a
        path about `f²` of the time, as with Tor, where the same is kept in check by a few trusted
        directory servers; here it is by cost, with no one trusted.
      - This is also where a relay's pay would attach: to a key the chain knows.
      - Not settled: the size of the bond, how long it stays locked, whether relays are picked evenly or by
        bond. A new kind of transaction and a new part of the state: a consensus change.
      - *As built (2026-12-11).* A transaction may end, after its proof, with a registration: the index of
        one of its transparent outputs (the bond), the relay's name (the hash of its identity key), the
        owner's transparent address and a height `until`; 170 bytes, in the ID when present. The bond's
        address is `t_shared(owner, relay_receiver(name), until)`, whose receiving leaf no key opens, so the
        owner alone spends it from `until` on. A block is refused if a bond holds nothing or `until` is less
        than `money::TERM` blocks past the block. Since protocol 8 (2026-12-12) a registration may instead
        name a receiver's address: the output is then a channel the relay's hub opened, at
        `t_shared(owner, receiver, until)`, 48 bytes more. A relay counts while its unspent outputs in term,
        bonds and channels, hold `money::BOND` together (`coinbase::registered`); it is paid once, by the
        output whose term ends last, and its notice also names its hub's port. The state keeps the registrations by the
        bond's outpoint until the bond is spent, and a relay counts while `until` is above the height. A
        notice is the identity key, the bond's outpoint, the place, the routing key, a time and an
        ML-DSA-87 signature under the context `null0z-relay` over the hash of the network's name and the
        rest; nodes keep the latest of each name that the chain stands behind, whose routing key is an
        ML-KEM-1024 key and which is under 30 minutes old, pass it on, give up to 64 to whoever asks, and
        forget a relay's notice when its link to them ends until a newer one comes. Relays sign one every
        ten minutes, at once on a new bond, and link to every other relay. Picked evenly. Bonds: 1,000 NLZ
        for 8,640 blocks (30 days) at least; 10 NLZ and 1,440 blocks on the public test network.
- A transaction is relayed only after its proof verifies. A claimed fee costs an attacker nothing, since an
  invalid transaction never pays it, so the defence is cost and budget, not fees: each relayed transaction carries a
  small proof of work (a SHAKE256 stamp, tuned so honest senders barely notice), the node has one global
  verification budget, it prefers outbound and long-lived peers, and a peer that sends an invalid proof is dropped.
- **The verification budget, built 2026-12-10.** A node checks at most 60 proofs a minute for relay
  (provisional: a block holds some 49 payments and comes every five minutes), whoever sends them. Peers that came
  to the node have half of that between them; peers the node chose can use all of it; the node's own payments are
  always checked. A transaction past the budget is let go unread and its sender kept: its wallet sends it again.
  Blocks are not under this budget.
- **Choosing among peers, built 2026-12-10.** Of a node's 32 places, 8 are kept for peers it chooses itself:
  peers that come have 24, and at most 4 of those (2 before 2026-12-12, too few for a home with three miners) from one part of the network (the first half of an IPv4
  address, the first quarter of an IPv6 one). A peer with no place is refused before the key exchange, so it
  costs the node nothing; a peer that holds a place keeps it, so the long-lived are preferred. The place a node
  joins next is drawn by lot from those it knows, one in a part of the network none of its peers is in if there
  is one. This is against one party surrounding a node. Not built: remembering which places proved good.
- **What merging and checking take in memory, measured 2026-12-10** (this PC, 31.7 GB; item 21 of the plan), six
  payments, two of each shape, so all three mergers are held.
  - *As first measured.* A node that only checks held 3.5 GB once its mergers were made (4.7 GB at its most) and
    took 50 s to make them. All of it was a merge's links, millions of them, each kept as a list of its own.
  - *Built the same day: the links kept as three plain arrays* (`vendor/plonky3/flock/src/wiring`), every word in
    32 bits. What they bind is unchanged: a merge made before the change checks after it.

    | | before | after |
    |---|---|---|
    | A checking node, mergers held | 3.5 GB | 1.3 GB |
    | A checking node, at its most | 4.7 GB | 2.2 GB |
    | Making the three mergers | 40 to 50 s | 30 s |
    | Checking the three merges | 3.2 s | 1.1 s |
    | Merging, at its most | 25.2 GB | 22.1 GB |
    | Merging six payments | 98 s | 80 s |

  - So a node needs about 2 GB to check merged blocks, and a machine that merges needs 32 GB. While a block that
    carries a merge is refused, a node makes no mergers and needs neither.
  - Not done: what merging itself holds (22 GB), which is the prover's working memory and not the links.
- **The verifiers tried on spoiled input, 2026-12-10.** 400 spoiled payment proofs and 100 spoiled merges, each
  refused and each check returned (37 s and 21 s): a byte changed anywhere, the first 512 bytes (where lengths
  are) set high, the proof cut short, bytes added. No panic was caught and no memory ran out. The tests run 8 of
  each kind by default and more with `FUZZ=<n>`. This is spoiling a good proof by lot, not a fuzzer led by
  which code it reaches: that, run for days, is still to do, and so is the same for blocks and messages.
- **Limits on the chain conversation, built 2026-12-10.** A peer whose chain changes while it is read is asked
  for it from the start, which has the node check headers anew: after 3 such starts with no block taken and no
  end reached, the peer is dropped. A peer that says other things and leaves a question about its chain
  unanswered for 600 seconds is dropped. Both provisional. A peer that says nothing at all is dropped as before.
- The waiting transactions (`crates/mempool`), checked cheapest rule first. The stamp: a nonce that gives
  `hash(stamp, hash(stamp, transaction bytes), nonce)` 20 leading zero bits, over the proof too, so one stamp
  cannot carry many forged proofs. The fee floor: 1,000 units (0.00001 coin; the owner's number, 2026-12-12, for
  miners and relays alike) for 2 outputs, twice that for 4, eight times for 16, the 2-output floor for a transaction
  with nothing shielded, and no less than 1,000 units for each 8,000 bytes begun of its transparent part
  (`tx::fee_floor`), so a payment of one coin in the open pays 1,000 and the room of a block 500,000. Of two transactions that
  spend the same thing the first seen stays; there is no replacing by fee. A node holds ten blocks' worth, and
  when full drops the transactions paying least per byte for one paying more. A block template takes the best
  paying per byte first. A wallet pays the floor while blocks are under half full and more as they fill, as
  Bitcoin's wallets estimate (2026-12-12, `wallet::Ledger::scale`): from the last 12 blocks it read, twice the
  floor for each eighth past half of about 96 payments a block, up to 16 times when full. No burned base fee as in
  Ethereum: burning would take from the fixed supply, and a base fee paid to miners is one a miner can raise by
  filling its own blocks. All of these numbers are provisional, and all are relay rules: consensus does not see
  them.
- Headers first (`crates/peer`). A node tells a peer where its chain is (its last block, then back by 1, 2, 4
  and so on, then the first) and gets the peer's headers from there, at most 2,000 a message. It checks each:
  parent, height, difficulty, time, proof of work. It keeps none, only the last ID of each full batch (64 B for
  2,000 headers that each cost work). If they add up to more work than its own chain, it asks for the batches
  again, takes one only if it links to the ID kept for it, and fetches that batch's blocks in order. So a block
  is asked for only when its chain has shown more work and its parent is already there, and a peer cannot fill
  memory or disk with headers or blocks that cost nothing to make. A new last block is announced by its header.
  Messages: one byte for the kind, then IDs, headers or one block; anything with a byte over or missing is
  refused. Built: this conversation. Not built: the encrypted link, timeouts, choosing among peers, the
  verification budget (headers are checked twice in a long catch-up, and a peer whose chain changes makes the
  node start again). A transaction travels as one message with its stamp: a node that takes it into its mempool
  tells every other peer it holds it, or hands it on alone if it came on its first leg (Dandelion++, above), and drops a sender only for no stamp, a proof
  that does not check or a transparent signature that is not the owner's, since a late or doubled transaction
  is no fault.
- Relay locks (protocol 16; `Message::Lock`, `crates/node/src/locks.rs`): the relays confirm a waiting public payment
  in the seconds before a block does. A relay signs the first payment it sees of a coin, and no other of that coin
  until its word has ended. A payment is locked once the relays that signed it hold more than two thirds of the coins
  bonded (`peer::enough`), all registered relays counted, whether up or not. A relay's count there is the lesser of what
  its bond was posted with and what the chain holds for it now (`coinbase::Bonds::counts`), so pay added to a bond
  weighs once it is renewed. No block is refused for a lock: it tells
  the one paid, and nodes and miners hold a locked payment over one that spends the same coin.
  - The word: the relay's name, the height it was said at, and for each of up to 256 payments its ID and the coins it
    spends, 1,024 coins in all, none named twice. The relay's lasting key signs the network, the height and the
    payments, under a context of its own. The coins are in it so that two words of one relay for one coin show
    themselves, without the payments. A node compares them with the payment it holds and drops a word that names others.
  - What a relay signs: a payment in its mempool, its proof or signatures checked, each coin six blocks deep or made
    by a payment that was itself locked, so that no coin leaves the chain with its block. A payment mined before its
    words were enough is still held while its block is among the five newest, and words that come for it then are
    taken and passed on as before: once they are enough it counts as locked, so a relay that heard of them late does
    not refuse what the payment made until it is six blocks deep. Only spends of ordinary and k-of-n addresses and of
    contracts' coins, whose validity cannot run out: not a swap's lock or a shared address, nor a transaction that
    spends notes, registers a relay, or calls a contract whose code read its block's height or a block's chance. Of those
    that wait it signs the best paying that fit two blocks, which bounds what a flood of cheap payments costs. All it
    has seen since its last word goes in one, at most one a second.
  - Kept before sent: the coins, the payment and the height are written to the file `locks` and synced before the
    word is signed, so a restart cannot make a relay sign a second payment of a coin. If the write fails it signs
    nothing. If the file cannot be read it relays as before and signs nothing for 294 blocks, counted from the height
    at which its chain has caught up.
  - A word holds for 288 blocks after its height, and is renewed for a payment that still waits at half of that. The
    relay signs another payment of the coin only six blocks after the word has ended, for readers a few blocks
    behind. So an old lock is gone before another can form, and no coin is held for good.
  - On the first leg (Dandelion++, above) a payment is not signed: the word would show where it came in. The relay
    where the first leg ends tells its peers, and signs once another relay's word has come, or after a time drawn
    between 1.5 and 3 seconds.
  - A node takes a word at a height at most six blocks ahead, of a registered relay whose notice it has had, 256 of
    one relay a minute. It passes on those that are new to it and within two blocks of its own height, 75 a minute
    for each relay. Two nodes that link send each other the words they hold, the newest 256. A node that has a relay's
    notice for the first time asks for the words again. It asks for all and never for one payment's, which would show
    whose payment it is. Only a word whose signature is not the relay's counts against the peer that brought it.
  - A locked payment a node does not hold is asked for, and takes the place of those that spend its coins once it has
    come and passed every check, never for the words alone. It makes way for a better-paying one when the pool is full,
    after all that are not locked; the words still hold its coins, and it is taken again when sent again.
  - A node that holds a payment on its first leg answers a word on it as one that does not: it passes the word on and
    asks for the payment. Else a relay further along that leg could tell who holds it, by a word that names other coins.
  - The wallet counts the words itself, against the bonds it reads from the chain, and shows a payment coming in by
    how many relays signed it: confirmed by the relays above two thirds, arriving below. Neither is called final. A
    lock stops a payer who sends two payments of one coin, not one who has a miner's help. With nearly all bonds under
    one owner, it is that owner's word.
- Final blocks (protocol 20; `crates/finality`, `crates/node/src/votes.rs` and `finals.rs`; from the height
  `money::VOTES_FROM`: 4,300 on the public test network, not set on the main one): the relays vote on mined blocks, and
  one voted final is never left, whatever work another chain has. Mining goes on as before; if relays with a third of
  the coins bonded are away, no block becomes final until they are back.
  - Decisions follow one another. Each is named by the last final block, its height and ID, which every vote signs
    with it; the first by the block 288 below the height votes begin at. The relays bonded after the block named, by
    bonds that stood 288 blocks before it, vote in it, each with the coins it counts there (`State::bonded_before`).
    The list is kept with the final block in the file `final`, however many blocks come before the next is final.
  - What is proposed is the highest block with another on it. A relay votes for a block it has checked whole, above the
    last final one, or for one that more than two thirds of a round's first votes stand behind, of which one at least is
    an honest relay's that checked it. The rounds, and why two blocks cannot both be final while relays with more than two thirds of the
    coins are honest, are in `crates/finality`. A round waits 4 seconds for a proposal and 2 for each vote, 2 more in
    each round, a minute at most (provisional). A node begins a decision once it has a block to propose, or one that it
    would vote for is proposed in the first two rounds by the relay with the turn, or relays with more than a third of
    the coins have signed in it; until then it keeps the votes that come. The relay whose turn it is waits for its own proposal no longer than
    the others do.
  - A vote: the relay's name, the decision, the message and the signature of its lasting key, 4.8 kB. It goes on to
    every other peer once. Of a relay's votes of one kind in a round the first two are taken, and a later one that makes
    two thirds for its block with the votes held, for others may be bound by those. As each round after the first
    begins, a node sends every peer again the votes its part rests on: one passed over before may count by then. Votes
    of the decisions to come are kept, 16 a relay. A vote or proof whose signature is not
    its relay's ends the link it came by; no other counts against a peer.
  - A proof that a block is final: the second votes for it of one round, by relays with more than two thirds of the
    coins. Whoever has the chain and the proof takes the block as final, whether or not it heard the votes. A node
    keeps the last 288 and gives the one after a block to whoever asks. Since protocol 21 it gives a wallet the
    newest (`GetNewest`), if an answer holds it. A node that was away takes them in order. It
    leaves decisions out only for a proof whose naming block is on its chain above its last final block, and whose
    relays have more than two thirds of the coins of that decision's list and of the list kept with its own last final
    block: one of them at least is honest, and none such votes in a decision before the block that names it is final.
  - Votes and proofs are taken only until 12 periods after the last final block, by the node's clock from that block's
    time and by the blocks since. A wrong vote on what comes after that block is punished for 13 (`money::HOLD`), and
    its proof needs time to reach a block: the two times together stay under those 13. The chain runs ahead of its
    schedule by some 36 blocks for each doubling of the work, some 360 for a thousand times as much, so a period is
    enough. After that a relay that left has nothing to lose, and its key could sign another chain. While final blocks
    are tried on the public test network the word is taken for 12 weeks there, so a wallet or node that was away trusts
    a proof from relays whose bonds are free after 3.5 days, and to forge one takes more than two thirds of the coins
    listed then (`money::TRIAL`: off on every other network). The node then
    stays at its last final block, says so, and goes on by the one a newer release names (`chain::CHECKPOINT`), from
    which a new node starts too. A chain with another block there is not taken.
  - A node keeps to a final block from then on, and saves it with its proof in the file `final`: once relays make the
    blocks, that file names the block alone, and the proof is in it only as the node stops. A relay has the proof on the
    disk before that file names the block and before it signs in the next decision: each once, at the end of the file of
    60, after its length and a hash and from a multiple of 4,096 bytes on, so that a power cut as one is written harms
    none before it. After a start the later of the two holds. If the proof of the last final block cannot be read, the
    block stays final and a relay asks its peers for the proof. If the block is on
    another chain, it changes to the heaviest one through it, fetched if need be though it has less work. Where that
    would take back more than 288 blocks it keeps its chain, says so with their number and votes no more: its operator
    decides (`docs/running.md`, "When the relays are on another chain").
  - Kept before sent: the decision a relay signs in and the votes it rests on there, its own among them, are in
    the file `votes` or `votes2`, synced before the vote leaves; its own have no signature there, for its key signs the same
    words again after a start. The two are written in turn, each with a count and a hash
    of what it says, and neither is renamed, for not every system puts a new name on the disk for sure before a power
    cut. The later whole one counts; with one of them gone there is none that can be read. After a start it goes on in that decision where it last signed, with
    what it had not yet signed there, bound by what bound it. The files are made with the relay's key. With none that can
    be read, or once a proof shows a later vote of its own than the file has, it votes only in a decision named by a
    block made after its start: one whose time is more than three targets later than each of these: its clock at the
    start; the latest time on its chain at the start, and again when the chain has first caught up; and its clock when it
    last took a block that came with others on it, or below the highest header any peer showed it with its work. A header
    too far ahead of its clock counts too, by up to a half-life of the difficulty, so a clock that far behind does not
    mislead it; one further ahead does not, for its work may be next to none. `node votes-new <folder>` writes them for a
    key from before there were votes, where neither is there. A key from before there were two files has one without a
    hash: a node that starts writes both in its place, if that one says that the relay never signed, on this chain or an
    earlier one, and nothing is there that only a later program makes. One node runs in a folder at a time.
  - An old copy: a relay's file may be one, put back after the relay signed more. In a decision named by a block it
    could have seen before its start, the one its file names included, a relay that starts listens for one
    round (8 s, provisional) before its first vote, and each peer it links to sends it the one of its own votes it has
    that is of the latest decision and round. One that its file does not have shows the file to be old: the relay is
    then as one with no file. If no peer has any, it can sign against what it signed: that costs its bond, and two
    different blocks stay out of reach while those at fault hold less than a third of the coins.
  - Two votes no honest relay signs both cost its bond (above, *Two votes*). A node that hears them keeps them for
    the next block it mines.
- Relays make the blocks (`crates/turns`, `crates/state/src/relayed.rs`, `crates/forks/src/beside.rs`,
  `crates/node/src/made.rs`; from the height `money::RELAYS_FROM`, `S` below: 8,100 on the public test network, and set
  on no other; every number provisional): the relays bonded make and vote on the blocks that carry payments, and mining
  goes on beside them and hands out coins. The *anchor* is the block at `S - 1`, the last mined one that carries
  payments as those before it do.
  - Three kinds of block from `S`:

    | | Mined, its reward alone | Mined, with payments | A relay's |
    |---|---|---|---|
    | `difficulty` | 1 or more | 1 or more | 0 |
    | told by | a time before the way back opens (below) by the block `last` names | that time or later, or names none | the difficulty |
    | `prev` | the mined block before it | the same | the final block it is built on |
    | `height` | its place on the mined chain | the same | the step of time it is in |
    | `last` | the newest final block its miner knows | the same | the newest mined block it takes in |
    | `nonce` | the miner's | the miner's | its number: how many blocks that run code came before it |
    | `tree`, `state` | zeros | as below `S` | as below `S` |

  - Two chains. The mined one is chosen by its work, as before, among those that go through every mined block a final
    one took in; its difficulty and RandomX key are its own. The other is that of the blocks that run code, each final
    before the next is built. A mined block names a final block that the node knows as final, or waits until it does,
    and none lower than the one before it does. It names none only as long as none before it has named one.
  - Taking in. A relay's block takes in the mined blocks above the one named before it, up to the one it names, 288 at
    most. Each pays exactly its reward, `rho` fixed by its own height on the mined chain, and the reward matures by steps
    from the one it is taken in at.
  - A *turn* is 10 seconds, cut from the clock alike for all. A relay's block has the time its turn begins at, later than
    that of the relays' block before. A voter takes one of the turn it is in or the one before, or of one that begins
    within 3 seconds, by its own clock alone. A relay whose clock the others' proposals show to be off, by more than that
    and by relays with more than a third of the coins that vote, says so to its operator and does nothing else by it. So
    does one whose last three blocks as many did not take, giving their first votes for none, for a clock that is ahead by
    less than two turns shows in nothing else.
  - A *step* is a target, 300 seconds, counted on from the anchor: it is the height of a relay's block, and never lower
    than the one before. The rules that wait for a height wait for a step. A step no block came in is passed all the
    same, with all that is due at it: a period's pay, the rewards that mature, the bonds that end.
  - What a block may hold, a step's in all, goes by the turns since the block before it: a thirtieth for each, the whole
    at most. A turn's holds the largest payment of the shielded pool. For what is larger, as a call of many steps or a
    spend of many coins in the open, the first turn of each step by the clock (`time` a multiple of the target) has the
    whole step's room, for one transaction alone. So a step carries twice its rate at most. A relay takes one that needs
    it there before any that do not. The calls of a relay's block take 100,000,000 steps together at most, as many as
    one may, however many turns it has: every voter does them before it votes. A block holds 5,000 transactions at most
    (`state::HELD`), more than have room in it, so that who reads their IDs knows how many there can be.
  - *Places.* The chance comes from the relays, one place a minute from the anchor on. Each place is one relay's: those
    of a week (10,080) are drawn by coins from the value and the list as they count when the week before begins, those
    of the first two from the anchor's list and its ID. Its relay shows the next link of a chain of hashes whose end the
    word for its bond carries (`tx::Claim`), and the value becomes `hash(value, link)`. A chain has 10,080,000 links
    (`turns::LINKS`, provisional), one for each place of 19 years, about as long as its chain of checks lasts: a bond
    renews itself, and only a word of its owner's brings another chain. A relay hashes its own once at each start and
    keeps every 4,096th in memory, wiped after use as its key is (`turns::Kept`). A word may carry one from
    `money::LINKS_FROM` on, a period before they make the blocks: by then every node has to be on a release that knows
    the height. `node --word` puts it in once the last final block in the relay's folder is of that height; any block
    takes a word without one. From `money::LINKS_FROM` on the state keeps the time of each name's last word for as long
    as a word of that time is good, and takes none that is not later, whichever bond it is for. A relay in the list
    without a chain has places as the others do, and they pass at once, by none. A block settles the first place that is
    due, by its link or by none; it settles one at most. So a relay can keep a link back, which costs it that place's
    pay, and can choose none. One choice is left: who mines the anchor may throw a block away whose ID deals the first
    two weeks' places badly for it, at a mined block's reward a try and at one height, known ahead.
  - *What a link costs who checks it.* As many hashes as places have passed since the last one its relay showed, and
    1,128,960 at most, two years of places (`turns::SILENT`, provisional): one further below that, or below the chain's
    end if it showed none, is no link of the chain, and its relay needs a new word. So long a silence comes to a relay
    with one place in 30,000 in 5 of 10^17 cases. A node does them once for each link, whether it comes from a peer before its place is open or in one
    block after another, and remembers what the last 64 came to. A peer that sends one which is not its place's is shut
    out as for a false vote.
  - *A link is bound before anyone can know the value it is mixed with.* The chain of a later word counts from the first
    place of the first week not drawn yet, and those before it stand until then: a whole week of links lies between a
    chain's end and its first place. A relay that has a chain takes no word without one, and a name given up, or taken
    for a wrong vote, is free once no week that is drawn has it, nor a list of those who vote.
  - *Who votes.* The relays of the list 60 places before, by the coins that counted then: coins moved, bonds posted or
    given up and cuts change nothing that is drawn already. Their order to propose is drawn from the value 30 places
    before. A relay's block names the round of the decision it was made for (`Block::round`), so that the chain can tell
    whose turn it was; the state takes any, since it cannot know it. A bond answers for its votes until the last list
    that has it is `money::HOLD` old, and what it holds waits as long. The lists go on only as places are settled, so on
    the way back below, which settles none, the bonds of relays that leave stay locked however long it lasts.
  - A decision is named by the last final block, whichever kind the next is, so there is one for both. It begins
    with each turn, whether a payment waits or not, or when a vote comes; while a place is open whose relay has not
    shown its link, only once it does or a whole turn has passed (a relay that has no link holds up nothing). What
    is voted on is a relay's block, or, for a voter by whose clock and last final block the way back is open (below), the
    highest mined block with another on it. A voter refuses a relay's block that
    - names another round than the one it is proposed in, unless two thirds of an earlier one stand behind it: proposed
      again on those it keeps its ID, and so its round;
    - settles a place by no link while this voter has the link, or before its relay had a whole turn to show it, less the 3
      seconds that the voter's clock may be behind its maker's;
    - names a mined block with fewer than six others on it here;
    - leaves out a transaction it should have: one that all were told of two turns before, that could still go in after the
      block, and that has room in it beside those that pay as much per byte. A transaction still on its first leg never
      counts, nor one that only a whole step's room takes; a block of one such alone leaves nothing out; and each is a
      reason in one decision only. Nor does a voter refuse for it once the decisions of the last ten minutes took 30
      seconds more than a round and a turn each, counted by the rounds their proofs name with their whole waits. A
      relay's block whose proof the voter does not have counts as those 30 seconds. The turn is taken off because a
      decision may begin before any block could be there: so one round lost in each, 8 seconds, is never counted, for it
      costs no turn. Once the 30 seconds are used up, a maker may leave payments out of its own block.
  - *The way back.* 15 minutes after the last final block, 10 on the public test network, mined blocks carry transactions
    again (`turns::opens`): as far as a block may be dated ahead of the clocks, and five minutes for the rounds that relays
    which are there may lose by chance. After a last final block that is a mined one, as at `S`, it is an hour, for two
    mined blocks may lie far apart by chance. They carry them as below `S`, each on the
    one before it that does or on the final block it names, and takes in the mined blocks between. They settle no place.
    Relays that are back make the highest of them with another on it final, and go on from there. A relay's block on the
    last final one, which a decision that began before that time can still make final, gives those mined blocks
    up. A node with more than 288 of them after that one keeps its chain, as with any final block, while one with fewer
    goes over: past a day without a final block the operators choose.
  - *No root is let go while mined blocks carry transactions.* A wallet's view stands at the last final block then, and
    what it pays names a root of that time. So a step that passes adds its roots to those a transaction may name and
    takes none away, whoever names which final block. A block lets roots go, last of all, once its transactions are in
    and its own roots are with those of its step: a relay's block of all but the last 200 steps, also where it gives the
    mined blocks up, and a mined one of the oldest steps past either bound. The bounds are 105,120 entries, one a step
    however many blocks are in it, and 420,480 roots in all of them (`state::ENTRIES`, `state::ROOTS`, both numbers of
    what is in the list and not a time; provisional), but the last 200 steps stay, however many roots they hold. A
    block's time is two targets ahead at most, so nobody adds entries faster than the clock, and a year fills the list:
    about 30 MB where two pools are paid into at every step, which is the size to expect. The whole list is in the
    state's hash. A sealed pool still takes its root of now and no other: where a mined block changed a pool before it
    was sealed, a wallet at the last final block does not know that root, and moves nothing out of the pool until the
    relays are back. And a wallet lets go of a payment for its age only after a relay's block, since a mined one may
    still take it.
  - Fees go to the relays' pool: half for voting, by the coins that counted least over the period and the part of its
    places a relay showed a link for, and half as the pool's pay is given for passing packets on.
  - The time code reads is the later of the one told before and the median of the last eleven blocks that run code, and the
    chance it reads for a step is the draw's value after the 30th place past the last one due before that step, or after
    the next place with a link.
  - The `txs` of a relay's block is a hash over a hash of each of its parts: the coinbase, the reports, the wrongs, what
    its calls came to, its link, and each transaction (`state::leaf`). A transaction's covers every byte it has on the
    wire: the proof by its own hash, each transparent input with its keys and signatures by its own (as a mined block's
    root takes them in, "Blocks"), and the rest as it stands. So the block goes from node to node as its header, its other
    parts, and the ID and that hash of each transaction (`Message::Made`), and those are checked against the ID a relay
    signed before any transaction is here. The IDs are hints the root does not cover: a false one costs the asking.
  - Who lacks a transaction asks a peer that has the block (`Message::GetPayments`), which always answers. It is taken
    only whole: one that brings a hash in place of its proof or its signatures has the same hash in the root, and is
    refused as a false one is. While some are to come twice as many more peers are asked each second, so that those
    which say they have a block and give nothing of it hold it up for a few seconds, however many they are; one that
    does not answer in 30, or leaves with an answer owed, is blamed. A node gives one address 600 megabytes of such
    blocks in a minute at most, and past that says that it has none. A block is passed on once a relay's signature
    proposes it, before the rules are checked.
  - A node takes a relay's block only if it is named: by the relay that has the turn in a round, by its first proposal in
    that round, and not before the decision is at that round or the one before; or by a proof that it is final. So a node
    comes to keep one block a round at most beside the final ones, and no relay keeps another's block out.
  - A node that comes back far behind asks for the headers from a block that a proof shows final back to one it has
    (`Message::GetRan`): each names the final block before it, so the one proof is enough for all, if relays with more
    than two thirds of the coins of the decision the node itself is at signed it. Whoever brings one, it is the right
    one or none. A peer is asked on for as long as it brings as many as a message holds, 2,000, within 30 seconds, and
    no others among them, and then the next one in turn. So the peer that leads a node back can be slow, down to 2,000
    headers in each 30 seconds, and no slower. The way is given up for a newer proof once nothing came of it for as long
    as all of them had.
  - The final block a release names may be one of the relays' (`chain::CHECKPOINT`: then its step, and its ID, which fixes
    the rest). A node whose last final block is of no later step goes to it as above, with no proof and however long it
    was away, and then on by votes; a wallet goes to it too, without the work of the mined blocks before `S`, and a new
    one begins at the state the release carries. Whoever makes a release has read the chain with its work up to `S`; the
    block it names is the last final one but one, whose relays signed the last, and the state there must read on to the
    same as the whole chain. On a chain without that block a node runs none of a later step (`Forks::names`), whoever
    signed or mined it: it says so, votes and mines no more there, and still goes to the release's block if it can.
  - A wallet's view takes these blocks as a node's state does (`crates/wallet/src/ran.rs`), and checks their tree. What it
    calls a height is a step from `S` on: what it waits for, an anchor, a lock, a reward, waits for steps. It hashes
    nothing for them: it asks for the proof of the newest final block (`Message::GetNewest`), which relays with more than
    two thirds of the coins that vote after its own last block must have signed, that block being no older than their word
    is good for ("Wallets"), and then the same of the decision's own list, once its view has it. The headers back from that
    block name each other, as above, and those of the mined blocks between are the mined chain's, each one higher than the
    one before. One that was closed before
    `S` reads across it by one such proof too: signed by enough of the relays it knew then, and of the anchor's, and of the
    decision's own, it stands for the mined blocks up to the anchor as well. If anything of that fails, those are hashed,
    and nothing of the relays' blocks is taken. A view ends at the final block the node shows, so a node that shows an
    older one keeps it there, as one that holds back mined blocks does below `S`; the next reading goes on from it. A node
    whose newest is up to 30 blocks before the view's last (`NEAR`, provisional) has nothing new for it, and one further
    back is behind it. A relay's check of another reads the mined chain, which goes on beside these blocks. Mined
    blocks that carry transactions while the relays are away are in a view once one of them or a block after them is
    final, since a relay's block can still give them up. A wallet whose relays
    have changed by more than a third since its last block, or that was away for longer, cannot go on so, nor can a new one
    once that is so of the anchor's: a release has to name a final block for them (not built).
- Releases are dual-signed.

## Wallets (most secure mode only)

- All proving and scanning happen locally. No third-party provers or scanners.
- Spending (built 2026-12-08): the wallet pays from notes it holds, sends what is left back to its own first
  address, and fills inputs and outputs with notes of value 0 up to the smallest standard shape. A filler input's
  `rho` and `r` are drawn under `nk` from the first thing the payment spends and the filler's place: made again from
  the same notes, a payment shows the same nullifiers, so two of them side by side do not tell which were real. It
  runs the statement in the open before it spends seconds on the proof. It keeps
  the path of each note it holds and brings it up to date as every commitment arrives (one sibling changes each
  time), so a path always leads to the newest root. It chooses the fewest notes, largest first, and pays the fee
  step of the shape they take. A payment carries a memo; transparent coins go in and transparent outputs come
  out of the same transaction.
- The wallet program and a node (built 2026-12-08, provisional): the wallet connects to a node over the encrypted
  link as a peer with no chain, fetches every block and follows the tree itself, so the node learns that someone
  reads the chain and when a transaction is sent, not which notes are whose. It asks one node, and checks what it
  is given as far as a wallet can: each header's parent, time, difficulty and proof of work, that the block is
  the one its header names, and that the tree is the header's. So a node that lies about the chain must do the
  chain's work; no transaction is checked, and no second node is asked whether a heavier chain exists. It keeps
  its view (the tree, the rewards still maturing, its notes and their paths) in one file, sealed with AES-256-GCM
  under a key from the seed, the file's kind, the store's version and the network bound to the seal (so no file of
  the wallet reads as another, nor one of another version or network: those are read again), saved as of the last block whose height is a multiple of 60 and at least 20 blocks
  before the chain's end, so that a change of the last blocks leaves it good and the saved root is one every wallet
  shares; if the node's chain left it deeper than that, the wallet reads from the first block again. A session's
  first payment, asked for before the chain is read on, is proven against that saved root (always a 60th block's,
  so it does not show when the wallet last read) if the node's chain is at most 160 blocks past it, so the root is
  still among the last 200 anchors when it is mined; it goes by the relays from the last run, or by a node on the
  same machine, never directly for want of a path. A refusal is shown and the payment is not made again on another
  root by itself. Every other payment is made at the chain's end: an open wallet reads the blocks since its last
  reading, which one under way stops for, and a command reads from the saved view on (2026-12-15, provisional). The
  notes of a payment it sent are left alone for as long as a block can take it: until it, or another that spends one
  of them, is mined, or its anchor has been too old for 20 blocks (`state::ANCHORS` after that pool's root is
  another), or its pool is too old for what it does. The transparent coins a payment in the open spends wait until a
  block spends them. Till then the wallet sends the payment again, at waits that grow with its age. No age ends a
  payment in the open, which names no anchor, so one no block can take would hold its coins for good: from two
  blocks after it was sent, and only when asked, the wallet cancels it by paying one of its coins back to itself,
  and sends that again in its place. Coins let go by the clock could pay twice (2026-12-21, provisional). It writes a
  payment down, synced to the disk, before it sends it.
  Through relays (protocol 5, 2026-12-12, provisional): the wallet keeps the relays' notices from its last run beside
  its store, and when the node it is told of is not on the same machine it links to one of those relays instead, takes
  its notices fresh (a relay's key for packets is new each time it starts) and draws two more. Each question goes
  wrapped for the three (`peer::Message::Ask`, at most 256 questions, 16 blocks a packet); the third answers from its own chain, in chunks that with what goes
  beside them fill a step of 64 KiB on a padded link, sealed under a key from its layer's secret, and each relay
  before it covers each chunk once more under its own on the way back (`Back`), keeping the way back two minutes, at
  most 256 for one peer, whose oldest goes for a new one. An answer takes eight chunks at most, or as many fewer as the
  question says, half of what a relay
  holds for a link that is slow to take it, and says how long the answers are in all: a wallet asks for the rest from
  the byte it has, and asks again by another middle and last when nothing comes for three seconds. When nothing comes
  for ten more, it goes on by the next first relay it keeps, round and round until no block came for a minute and a
  half. So the node that serves the blocks sees a relay, and the relay that sees the wallet sees only chunks of one
  size. Timing at the two ends still matches a read to a wallet, as on any fast circuit. A reading whose first relay
  goes away goes on by the next one the wallet keeps, from the last block it took. One that none of the kept relays
  answers, though it tried them once more after five seconds, goes by another, drawn as they were and apart from them,
  two such at most (`docs/network.md`, section 4). The first run, and any run that none of these answers, reads from
  the node itself and says so.
  After sending a transaction the wallet waits for the node's answer to one more question, so that the link is
  not closed under it.
- A phone hashes a part of the headers (2026-12-26, provisional; `wallet::Node::sparing`): its processor takes some 50 ms
  a hash, and hashes are most of what a reading costs it. It first has all the headers of an answer, up to 2,000, and
  checks every other rule on each. Then it hashes the newest 120, before it takes any block, and one in four of the
  rest, drawn by the operating system's randomness once the answer is there, so whoever gave it cannot know which. A
  chain with `j` headers without work under the newest 120 passes with chance `(3/4)^j`: 1 in 315 for 20. One header
  found without its work ends the reading, and a mark beside the store has every header hashed from then on, by
  whatever node, until the chain is read to an hour ago or less; that header is hashed first wherever it comes again.
  Nothing is saved on the way of a reading that spares work, only at its end. Every other wallet hashes every header.
- No header is hashed under a final block (protocol 21, 2026-12-26, provisional; `wallet::Node::finals`; only where relays
  vote, `money::VOTES_FROM`). A wallet that comes back asks one relay for the newest final block's proof (`GetNewest`)
  and the relays' keys, and reads up to that block without the headers' work if its own last block is no lower than the
  one that names the first decision (`money::BACK` below `VOTES_FROM`: a bond whose relay left before that one has gone
  back whole) and three things hold:
  1. The relays whose signatures hold have more than two thirds of the coins on the list the wallet's own view gives at
     its last block, by bonds that stood 288 blocks (`money::BACK`).
  2. That last block is not too old for their word: 12 of the relays' pay periods at most (`money::HELD`), by the
     wallet's clock from the block's time and by the blocks since, as nodes count it. While the public test network's
     votes are on trial nodes take it for longer than a bond there is locked; a wallet that can check the work instead
     does not, and hashes from a period before the first of those bonds may be free (`money::word`, `chain::unlocked`).
  3. The same signatures are enough by the list of the decision the block became final in. The wallet has that list
     once it has read to the block that names the decision.

  Every block is still read in order, and every rule but the work checked. Until the third is seen nothing is saved. If it
  fails, or the link ends before it, all those headers are hashed then. With no proof, too few signatures or headers that
  do not lead to the block, the wallet hashes as it does without votes. So a relay that lies or says nothing makes a
  reading slower and no more. What is trusted beside work is that relays with more than two thirds of the coins the wallet
  knew do not sign falsely, which nodes trust them for too.
- A silent peer (built 2026-12-08, provisional): a node drops a peer it hears nothing from for 20 minutes, and
  every node sends each peer an empty message every 5 minutes.
- The test network (built 2026-12-08): a build feature of the two programs, `test-network`, with blocks every 5
  seconds and rewards spendable after 2 blocks. Nothing else differs; the real network's nodes refuse its
  blocks by the difficulty rule. On it a payment was made between two running wallets through two running nodes.
- Hardware wallet flow: the host sends the recipient's address, the amounts and the fee. The device makes each
  output itself: it encapsulates to the recipient's ML-KEM key, derives the note, encrypts it and computes the
  commitment, so a hostile host cannot send coins to an owner tag with a ciphertext its owner cannot open. It shows
  amount, fee and recipient fingerprint, signs, and returns the outputs and signature. The host proves.
- Slow local proving: wipe secrets after proving, lock prover memory or require encrypted swap, accept anchors from
  the last 200 blocks (about 16.7 hours) and retry after a reorg, audit the prover, test that proving time does not
  depend on secrets,
  show progress so users do not turn to custodial shortcuts.

## Threat model priorities

1. Circuit soundness bug, so invisible inflation: formal verification of balance, range and nullifier constraints,
   two independent audits, an inflation bug bounty, public coinbase, turnstiles per proof version, no recursion
   at launch.
2. 51% attacks while hashrate is small: RandomX settings of its own, per-block difficulty, confirmation guidance.
   Processors rented for an attack are an accepted risk.
3. Quantum attacks (Shor, harvest-now-decrypt-later): no EC anywhere; dual-key owner tags with a ready SLH-DSA
   proof version; `nk` as a second, hash-based spend secret.
4. Chain analysis and network observers: full-chain membership (no decoys), standard shapes, unlinkable
   subaddresses, Dandelion++, Tor/I2P.
5. Adoption: slowness pushing users to custodial services or to the transparent pool shrinks the anonymity set.
   Wallets shield by default; shielded capacity (proof size, aggregation) stays the main engineering goal.

## Roadmap

1. External cryptographer review of the spec and threat model, including: whether ML-KEM-1024 as standardized in
   FIPS 203 hides which key a ciphertext was made for (key privacy, ANO-CCA), which the privacy of addresses rests
   on and which is only studied for the earlier Kyber; and what the proof's soundness (192 proven bits, classical; about 96 against quantum query attacks) is worth against a quantum prover.
2. Prover benchmarks on Plonky3, Binius and Stwo, including ML-DSA-87 verification and proof size.
3. Reference implementation: a new Rust node. RandomX is used through its reference library behind one small
   wrapper crate (the only crate allowed `unsafe`, for the foreign calls). Monero contributes designs (peer-to-peer
   layer, Dandelion++, database layout), not code, since its keys and transactions are elliptic-curve throughout.
4. Formal verification and two independent audits.
5. Public testnet for at least 6 months with an inflation bug bounty.
6. Mainnet with no pre-mine.

## Prior art

Abelian (lattice-based PoW privacy coin), QRL 2.0 (ML-DSA-87, proof of stake, no privacy), Monero (FCMP++,
elliptic-curve based), Zcash (post-quantum migration in progress; turnstiles).

## Decisions log

| Date | Decision | Why |
|---|---|---|
| 2026-12-06 | Rust, pinned, with cargo-deny and cargo-vet | Owner; the proof systems are Rust, C++ is less safe |
| 2026-12-06 | Hash = TupleHash256-512 with a tag per use | NIST-standard domain separation and length encoding |
| 2026-12-06 | Soundness 2^-256 per query, proven FRI bounds | Matches AES-256 key search, NIST's category 5 |
| 2026-12-06 | New Rust node; RandomX via one wrapper crate | Monero's code is elliptic-curve throughout |
| 2026-12-06 | Exact RandomX with merge mining | A changed RandomX keeps Monero's help away, not its miners |
| 2026-12-06 | Tree depth 40 | Depth 32 fills in about 49 years |
| 2026-12-06 | A pool and turnstile per proof version | Catches forged coins, which public coinbase cannot |
| 2026-12-06 | Hardware wallet makes the outputs itself | A host could otherwise send coins nobody can find |
| 2026-12-06 | ML-DSA-87 in the proof; SLH-DSA version ready before mainnet | Keeps spend keys offline; lattice hedge in hand |
| 2026-12-06 | One ML-KEM key per subaddress, limit set after benchmark | Unlinkable subaddresses |
| 2026-12-06 | Per-transaction proofs, no aggregation at launch | Less circuit to audit, no proving race in mining |
| 2026-12-06 | Relay: fee floor first, verification budget, ban on bad proof | Proof verification is a cheap attack otherwise |
| 2026-12-06 | Timestamp rules with the difficulty algorithm | Per-block difficulty is open to timestamp games |
| 2026-12-06 | Block limit in bytes, proofs included | There is no witness discount, so weight was bytes |
| 2026-12-06 | Encrypted links always; pinned identities optional | Identities link nodes; offered where wanted |
| 2026-12-06 | One AES-GCM key per note, nonce derived | GCM breaks if a key and nonce repeat |
| 2026-12-06 | Tail emission: 0.6 coin per 10 minutes, from about year 28 | Owner; fee-only security is unproven |
| 2026-12-06 | 120-second blocks; per-block values scaled 1/5 | Owner: faster confirmation; Bitcoin's curve kept in time |
| 2026-12-06 | Genesis pays no subsidy | No coins for anyone at launch, the launcher included |
| 2026-12-06 | Owner tag includes the address index | One shared tag would link every subaddress |
| 2026-12-06 | Tree nodes and nullifiers use one-permutation `pair` | TupleHash would double their cost in the proof |
| 2026-12-06 | libcrux for ML-KEM and ML-DSA; RustCrypto for SLH-DSA, AES-GCM | Formally verified where available |
| 2026-12-06 | No audited SLH-DSA exists: test against NIST ACVP, audit before use | Owner prefers audited sources |
| 2026-12-06 | Difficulty LWMA-1, 60 blocks, future limit 360 s (provisional) | Proven on 120 s Monero-family chains |
| 2026-12-06 | Work check `hash x difficulty < 2^256`, 64-bit difficulty | Monero's rule, ready for merge mining |
| 2026-12-06 | Shapes 2/2, 4/4, 16/16 with dummies (provisional) | A free shape leaks metadata (audit) |
| 2026-12-06 | Swaps: SHA-256 hash lock, height time lock, shared-`r` nullifier | Owner asked; Bitcoin checks SHA-256 |
| 2026-12-06 | Network name in the transaction ID; ML-DSA context "coin-tx" | No replay across forks; no signature reuse |
| 2026-12-06 | One nullifier set for all versions; pool balances in consensus | Audit: versions contradicted; turnstile had no rule |
| 2026-12-06 | Coinbase publishes value, `rho` and `inner`; enters tree at +500 | Audit: maturity and `rho` were unenforceable |
| 2026-12-06 | Relay defence: PoW stamp and budgets, not the fee | Audit: an invalid transaction's fee costs nothing |
| 2026-12-06 | Anchors: block-end roots of the last 500 blocks, wallets round to 10 | Audit: was wallet advice only, and leaked |
| 2026-12-06 | Overflow checks in release builds | Audit: nodes could wrap differently and split |
| 2026-12-07 | 300-second blocks, 20 MB, per-block values Bitcoin's halved (provisional) | Proofs of about 0.5 MB need room; owner chose |
| 2026-12-07 | Anchors and coinbase maturity both 200 blocks (16.7 hours) | Same time as before at the new block time |
| 2026-12-07 | Locks name their hash: SHA-256 or Keccak-256 | Swaps with Ethereum-style chains and QRL 2.0 |
| 2026-12-07 | Capacity by batching and later payment channels | One proof pays up to 15 people |
| 2026-12-07 | Governance off chain; miner signaling; private non-binding polls later | Safest for a coin whose top threat is inflation |
| 2026-12-07 | No development fund in consensus; donations and grants | Keeps Bitcoin's economics and no pre-mine |
| 2026-12-09 | A treasury share: 6.9% of the subsidy for the first four years, to a transparent address fixed in the rules (owner). Replaces the line above | The owner's decision. Taken from the subsidy, so the supply is unchanged; in the open, so anyone can audit what the treasury is paid |
| 2026-12-10 | A relay share: 3.1% of the subsidy for the first four years, 5% from the first halving, kept in a pool in the chain's state that only the rules pay from; a relay is paid by its bond; users pay nothing (owner). Not built | The owner's decision. An anonymity network needs many users, and a charge keeps them away; relays need a reason to run that volunteers do not have |
| 2026-12-07 | Optional privacy: a transparent pool beside the shielded one, as Zcash; shielded is the wallet default | Owner chose: with forced privacy the coin could not be listed. Costs a smaller anonymity set |
| 2026-12-07 | Coinbase shielded only; transparent bytes capped at a tenth of a block (provisional); no fee discount for transparent | Owner asked for privacy better than Zcash's: keeps the shielded pool the main one |
| 2026-12-06 | Proof system: Plonky3, Goldilocks degree-5 extension (provisional) | Only one of three that can reach 256 proven bits (`docs/benchmarks.md`) |
| 2026-12-06 | OPEN: per-transaction proofs are about 4 MB at the target; blocks are 800 KB | Owner to choose: recursion, bigger blocks, conjectured soundness, narrower circuit |
| 2026-12-06 | Recursion studied: does not fit the rules today (`docs/recursion.md`) | Tools lack SHAKE and 256-bit fields; narrow proofs still about 0.6 MB; in-proof Keccak too slow |
| 2026-12-06 | WHIR measured: about 0.35-0.65 MB at 256 proven bits, about 7x smaller than FRI (`docs/benchmarks.md`) | Commitment alone; a whole proof is unmeasured |
| 2026-12-06 | Whole proof over WHIR measured: about 1 MB at 256 proven bits (0.94 to 1.45 MB), 12 to 19 s to prove (`docs/benchmarks.md`) | Twice the estimate: a 20 MB block holds about 18 transactions, not 35 to 40. Not yet zero-knowledge; Keccak-only stand-in |
| 2026-12-06 | Zero knowledge measured on the commitment (hiding WHIR): adds 0.9 to 1.3 MB at 256 proven bits (`docs/benchmarks.md`) | A private proof is about 2 to 2.4 MB (estimate): a 20 MB block holds 8 to 10 transactions. Honest-verifier only; the library's hiding proof is unfinished |
| 2026-12-06 | Soundness target stated in two parts: algebraic terms at 257 bits or more, hash at 256 collision bits; digests stay 512 bits | The 255.6-bit report reading is an accounting artefact; SHAKE256's capacity caps any digest length at 256 bits (`docs/benchmarks.md`) |
| 2026-12-06 | OPEN: block limit against capacity now that proofs are about 1 MB | Owner to choose: keep 20 MB (about 18 transactions a block), raise it, or wait for the real circuit |
| 2026-12-07 | Nodes prune by default: the last 2,016 blocks kept, a snapshot every 288, archive as a setting (owner) | A block file that only grows reaches about 2.1 TB a year at full blocks. Not a consensus rule: the most work wins at any depth; a pruned node fetches a deeper fork from an archive node |
| 2026-12-07 | Owner: the 256-proven-bit rule stays, since this is a store of value and should have the security a state asks for its own secrets; transfers should still be almost instant | Proposed, not yet designed or decided: an unconfirmed payment seen in seconds is enough for small sums (first seen stays), and payment channels on the swap locks for the rest. Open: whether channels can live in the shielded pool |
| 2026-12-07 | Headers-first sync keeps no headers, only one ID per 2,000 checked | A year of free low-difficulty headers is about 24 MB per peer; the kept IDs are 3 KB and pin the same chain when it is asked for again |
| 2026-12-07 | A note of value 0 has its nullifier under its own tag (`dummy`) | Found writing the spend statement: a swap party could burn a locked note by spending a dummy with its nullifier |
| 2026-12-07 | One ML-DSA-87 signature per transaction, not per input (owner agreed) | The signature check is about two thirds of a 2-input proof; 16 inputs would pay it 16 times. All inputs must share one spend key |
| 2026-12-07 | Mempool built with provisional relay numbers: 20-bit stamp, fee floor 10,000 units a step, first seen stays | Needed before peer-to-peer; the fee steps wait for the real proof size |
| 2026-12-07 | Wallets shield received transparent coins by themselves, after a random wait, unless the setting is off (owner agreed); no chain rule forces it | Every coin is born shielded, so the pool starts as the whole supply; the wallet keeps it there without ending the optional pool |
| 2026-12-07 | Payments from one transparent address to another stay allowed; a ban was weighed and refused (owner decided) | A wallet must be able to do both: pay in the open and pay shielded. The cap, the fees and the wallet default keep the shielded pool the main one |
| 2026-12-07 | Unshielding at once or spread in uneven pieces over time: the user chooses, the wallet explains (owner decided) | Only the crossings are public, so the exit is where amounts and timing can be matched; hops inside the pool hide nothing more |
| 2026-12-07 | One schedule for spread unshielding and automatic shielding in every wallet: fixed piece sizes from 0.01 to 10,000, each piece its own transaction, random order, waits with a mean of 72 blocks redrawn over 576; one address a shielding (provisional; owner decided) | A wallet that improvises its sizes and waits can be told apart; wallets acting alike hide each other. Adapted from Zcash ZIP 318 and ZIP 315 after reading them |
| 2026-12-07 | Privacy stays: the public-only coin for AI agents, tried the same day, is dropped (owner decided) | Kept on the branch `public-coin`, out of this design |
| 2026-12-08 | As text an address is `s`, then the ML-KEM key, the owner tag and a 4-byte checksum in hex, the checksum as for a transparent address (provisional) | The miner has to be given an address; 3,273 characters are passed as a file or QR code, so hex costs nothing |
| 2026-12-08 | Against money laundering: public ways in and out, payment disclosure, view keys; no master key, no freeze (proposed at the owner's wish, provisional) | A chain with no owner has nobody to judge coins or people; it can make honesty provable. Proof of clean origin is open |
| 2026-12-08 | Protection for holders: no insurance fund in consensus; pool balances against forged coins, a backup wallet by time lock, a vault left open (proposed at the owner's wish, provisional) | A fund needs money that breaks the supply or the miners-only rule, and a judge of claims nobody can check |
| 2026-12-08 | A saved note opens to the backup wallet after 105,120 blocks and is saved again within 26,280 of that; the backup wallet learns of it by a note of value 0 whose memo opens it (provisional) | About a year and three months; the backup wallet then needs nothing but its words, and no rule changes |
| 2026-12-08 | A saving is one transaction whose first two outputs are the pointer and the saved note; the backup wallet counts a pointer only if the next output is the note it opens. On the test network the lock is 40 blocks, renewal due 10 before it (provisional, chosen without the owner) | A pointer to a note that is not on the chain would show coins that are not there. The short lock lets recovery be tried in minutes |
| 2026-12-08 | Tracing counterfeit coins: a mended verifier run over every stored proof names the forged transactions; archive nodes keep proofs for it (at the owner's wish, provisional) | It finds verifier faults exactly; a circuit fault leaves only the pool's shortfall. What to do with the forged notes is open |
| 2026-12-08 | Fee steps follow the outputs: 10,000 units for 2, 20,000 for 4, 80,000 for 16; wallets pay exactly the step (provisional, chosen without the owner) | Proofs measure about 1 MB at every shape, so scanning cost is what differs; one fee per shape leaks nothing |
| 2026-12-08 | Transactions are flooded to every peer; a sender is dropped only for no stamp, a bad proof or a bad transparent signature (provisional) | Late or doubled transactions are no fault; Dandelion++ replaces the flooding later |
| 2026-12-08 | The wallet program reads the chain from one node it trusts, as a peer over the encrypted link, and keeps no store yet (provisional) | The shortest way to a wallet that pays; a store and its own check of the work come next |
| 2026-12-08 | The wallet checks each header's work and rules itself; it still asks one node (provisional) | A lying node must then do the chain's work; asking several nodes waits for peer finding |
| 2026-12-08 | The wallet's store is one file sealed under a key from the seed, saved 20 blocks before the end; a sent payment's notes wait 24 blocks (provisional, chosen without the owner) | The file shows nothing without the words; short reorganizations cost nothing; a payment never mined frees its notes by itself |
| 2026-12-08 | A peer silent for 20 minutes is dropped; nodes send an empty message every 5 (provisional, chosen without the owner) | A silent peer holds one of 32 places; blocks alone can be an hour apart |
| 2026-12-08 | A test network is a build feature: 5-second blocks, maturity 2 (provisional, chosen without the owner) | A real reward matures after about 17 hours; two constants in a feature are the least code that lets a payment be tried in a minute |
| 2026-12-08 | Proof of work stays RandomX on one chain. A block DAG and other work functions were looked at and not taken; the owner wants mining not to be intensive (provisional) | No proof of work is light: the energy follows the coin's value. A DAG needs work that is cheap to check and new rules for notes spent in parallel blocks; merge mining with Monero is what adds almost no energy |
| 2026-12-08 | Zero knowledge built in the proof: random rows, two masked sumchecks, Plonky3's hiding WHIR (`zero-knowledge.md`). Designed here, not reviewed outside; outside review before mainnet | A coin whose proofs show the notes is not private. `p3-multi-stark` has no zero knowledge, so its part was written again and it is no longer used |
| 2026-12-08 | The hiding commitment's settings: unique decoding, level 272, fold 6, rate 1/4, mask rate 1/4 and length 4 (provisional, chosen without the owner) | The smallest proof measured at which upstream's own count reads 256 bits (4.39 MB); the Johnson bound never reaches it in this field |
| 2026-12-08 | The spend proof is proven to 192 bits (classical; about 96 against quantum query attacks), not 256: the Johnson bound, level 208, the rest as before (provisional, chosen without the owner, who asked for faster and lighter payments) | A payment is 1.87 MB where it was 4.39 MB, and a 20 MB block holds 10 where it held 4. The cost: forging coins is a category 3 problem, not category 5; keys, signatures, encryption and hashes stay at 5. Going back is `BITS` and one word in `crates/proof`. Proving time is the same at every level (about 5 s) |
| 2026-12-08 | The prover's randomness is 32 bytes from the operating system, drawn inside `proof::prove` (provisional, chosen without the owner) | Callers stay as they were; a caller cannot pass a weak or repeated seed |
| 2026-12-08 | OPEN: a private proof is 4.4 MB, so a 20 MB block holds 4 payments' transactions | Owner to choose: larger blocks, a lower proven level, or another proof system; nothing was changed |
| 2026-12-08 | A block's root takes each proof as its hash; blocks are fetched and stored without proofs; a pruned node keeps proofs one to two days (provisional, chosen without the owner, who asked for more payments without more storage) | A proof crossed the network twice and sat on disk a week. Now once, and a day or two: the same block size costs half the traffic and about a quarter of the disk. Cost: only archive nodes and nodes up to two days behind can hand a block to a node that must check it. The block size is unchanged, the owner's to set |
| 2026-12-08 | A waiting transaction is relayed by its ID and fetched once (`Have`, `GetTx`) (provisional, chosen without the owner) | Each of a node's peers sent it the whole transaction, 1.87 MB of proof each time: with 8 peers, up to 8 times the traffic. Cost: one more message each way before a payment moves on, and a peer that tells of one and never sends it holds it back from a node for 60 seconds |
| 2026-12-08 | The way to more payments in a block of the same size is one merged proof a block, made by the binary prover of `recursion.md` (provisional: the owner said to take the best option) | Measured: nothing else is left. A proof-friendly hash, a tighter encoding, shorter digests and a lower rate each take 5 to 25% off a proof (`benchmarks.md`); lattice proofs have no zero knowledge yet. Order of work: zero knowledge for the binary prover, the payment proof moved to it, the circuit that checks a proof, then the block rule. Each is new protocol code with no outside review; the block stays as it is until all four hold |
| 2026-12-08 | Zero knowledge for the binary prover is designed as a random pad in the commitment, random gates, a masked zerocheck and salted leaves (`zero-knowledge-binary.md`; provisional, chosen without the owner) | The owner needs hundreds of payments a block, which only the merged proof gives, and the merged proof needs the wallet's proof in this prover. All of the opening's messages are linear in the witness, so a pad hides them at the cost of one more variable. The rank it rests on is not proven: test it before building on it |
| 2026-12-08 | The owner tag holds `nk_cm = hash(nk_cm, nk)` where it held `nk`, and the anchor window stays 200 blocks (provisional, chosen without the owner, who asked for instant payments) | A channel's payer must check that the locked note's tag holds their key without being able to spend it. Cost: one more permutation in every proof's shared part (21 for 20), no change in proof size or shape; every earlier test chain is void |
| 2026-12-08 | Instant payments are channels in the transparent pool first: a shared address two keys sign for, or the payer alone from a height (provisional consensus rule; the owner's direction) | Opening and closing need no proof, about 130 closes fit a block where 10 shielded transactions do, a payment never runs out, and it is safe without the signature check the proof still lacks. Cost: the channel's size, timing and final split are public; a transparent input is one byte longer |
| 2026-12-09 | Insurance, if any, is a fund outside the coin run by an independent foundation (the owner's choice); a delay and throttle on leaving the pool, software that stops after about 90 days, and a new pool on a schedule are proposed, none built | The owner asked how a young proof system on a chain nobody commands gets fixed in time. Weekly forced updates are not proposed: no release can be reviewed in a week. The pool schedule waits on capacity: 20,000 payments a week today |
| 2026-12-09 | A third switch: a hash-only cold secret committed in every owner tag and transparent address (`enroll_cm`) lets a later proof version enroll a key of any scheme; a number at every place a primitive is used; release keys chained by hash. Provisional, not built | The owner: two switches are not enough if both break; a new one must be addable later wherever cryptography is used. Only what an owner tag holds cannot be added after genesis |
| 2026-12-09 | Crypto agility: every fallback is built beforehand and switched on by a height in a signed release; a second hash inside owner tags and nullifiers and a second key agreement are proposed, provisional, not built | The owner asked that the coin can adapt quickly to attacks nobody foresees. Keccak is under everything with nothing behind it, and the owner tag cannot gain a hedge after genesis |
| 2026-12-09 | An enroll secret in every owner tag and transparent address, built; the second hash is a shadow commitment beside `cm` under SHA-512, not a hash nested in the tag (corrected; designed and measured, not built) | The owner said to go ahead with the two parts that cannot be added after genesis. A nested second hash fails with the outer one; a second chain beside the first does not |
| 2026-12-09 | Tripwire coins under each primitive alone that switch the fallback on by themselves; an address needing both signatures; a second, separate public coin traded only by swap (the owner's decision; all provisional, not built) | The owner asked for every defence against attackers not yet known, and for a public coin that is its own coin |
| 2026-12-09 | The binary prover replaces the running one outright once it is in the node and wallet; the old prover is then removed (the owner's decision) | Two proof systems in consensus are twice the surface to attack and to audit, for no gain |
| 2026-12-09 | Merge mining: the header carries a reserved field from the first block, empty until a rule turns it on; whether to turn it on is decided later (the owner's decision; the field built, 4,096 bytes at most, provisional) | Reserving is cheap before genesis and a format change after. Against turning it on: where Tari merge-mined with Monero one pool soon held most of its RandomX hashrate (the owner's note, not checked here) |
| 2026-12-09 | The public coin, if built: one node program with a chain setting, mined together with this coin (the owner's decision) | One code base cannot drift; mining together does not split early hashrate |
| 2026-12-09 | The proof stays at 192 bits (classical; about 96 against quantum query attacks) and the 20 MB block limit stays provisional until the whole merge runs on real spends (the owner's decision) | Only measured merge times say what room 256 bits would have |
| 2026-12-09 | Before any public test network: the seed words encrypted at rest; yanked dependency pins moved at once (the owner's decision; `serde` moved to 1.0.230) | Hygiene before anyone else touches the wallet |
| 2026-12-09 | A pool schedule is sketched: a new pool every 4 weeks, three in use, payments land in the newest, notes at rest move alone at random times (provisional, proposed without the owner's word on any number) | The owner asked how to move pools in the best way. Coins in use move by being paid; only coins at rest need a move. It bounds how soon a forgery shows, not who loses |
| 2026-12-09 | The hold worked through: a failed close pays nothing by share and lets rested notes out by opening them; no allowance; moves need no signature; resting coins as banknotes; the period follows the number of notes (provisional) | Sharing a failed pool pays the forger most; an opened note needs no proof to check; a move that cannot change the owner needs no spend key and is a tenth of a payment; an odd amount moving weekly marks a coin; a week's moves are 1.9 million |
| 2026-12-09 | Pools turn over weekly and coins leave a pool only at its period's close, all requests settled together (the owner's idea; provisional) | A forgery then shows before any forged coin has left, instead of after the forger is paid. It tests a pool's sum, not a coin: a forgery up to the coins that did not move that week still fits |
| 2026-12-09 | Moves between pools pay no fee, and miners earn 20,000 units a move, twice an ordinary fee, out of the subsidy, inside the 21 million (the owner's decision; the moves a block is paid for not chosen) | A fee every period is a cost of holding; without pay a miner has no reason to merge a move. The part unearned carries forward, so supply is unchanged and only the timing of a small part moves. Miners can earn it with moves of their own coins: wasteful, bounded, not inflation |
| 2026-12-09 | The binary prover hides by a free random word beside every circuit word inside the witness, the side set by the word's top index bit, and a mask region of 2,048 words (`zero-knowledge-binary.md`; provisional, chosen without the owner) | A pad outside the circuit left the lincheck and the opened cells showing the witness. Measured on small instances: nothing outside in any section, under three conditions (first fold of 4 or more, instances of 8 leaves or more, three random words a mask word). Not proven, not reviewed. Cost: 75 to 80 KiB and twice the proving time |
| 2026-12-10 | The shadow commitment is in the coin's own crates: `owner2` in every address, `cm2` in every output, on the wire, in the ID, in the coinbase and in the proof's statement; a note whose `cm2` is not to the receiver's `owner2` is not received (provisional, chosen without the owner) | It cannot be added after genesis: a note made without `cm2` has no second chain. It voids every earlier address, transaction and test chain |
| 2026-12-10 | Proofs have a limit of their own beside the block, 128 MB, and no longer count in the 20 MB (provisional, chosen without the owner, who called 32 and then 16 merging computers for 300 payments a block unacceptable) | Checking 300 proofs takes one computer 19 s; merging them takes one computer 50 minutes. The merge is taken off the block's time and left to archive nodes |
| 2026-12-11 | From the switch height a transparent spend carries each key's SLH-DSA signature beside its ML-DSA one; no height is set (provisional) | The address has committed to the SLH-DSA key since genesis; the rule that reads it was not written. Both signatures, so that a switch made out of caution loses nothing |
| 2026-12-13 | Transparent spends are signed under ML-DSA-87 and SLH-DSA, both required, from the first block; a payment channel's cooperative close under ML-DSA-87 (protocol 14; owner's decision) | SLH-DSA takes 3.8 s to sign: on every channel payment it would end instant payments. Spends on chain can wait seconds |
| 2026-12-13 | Protocol 14's proof: 256 proven bits (the Johnson bound), each Merkle leaf salted with 1,024 bits from the operating system, the masks and pad from the operating system; the second hash BLAKE2b-512, not SHA-512 | The proof found at 2^-192 in the audit of 2026-12-12; at 256 a 2/2 proof is 568 kB, 5.4 s to prove and 0.31 s to check. Salts from the OS cost 1.3% of prove time against ChaCha12 from one seed, so hiding owes nothing to a generator. BLAKE2b is 61,018 products an output against SHA-512's 111,801, and of another family than SHAKE256 still |
| 2026-12-13 | ASERT anchored at block 288 after a climb with a four-target half-life (protocol 14; provisional) | Anchored at the first block, a chain ran `36 * log2(hashes a target)` targets ahead of its schedule for good; Bitcoin Cash anchored at a block whose difficulty the rule before had set |
| 2026-12-13 | An unlisted node listens on this computer alone; transparent parts hold a fifth of a node's pool; a pool's signatures are not verified again at each tip; a check not reported counts against its checker alone (protocol 14; provisional) | A node that took outside links could be learned from them; transparent payments at the floor pay more a byte than shielded ones and could fill the pool; SLH-DSA at every block for every waiting payment; a silent checker cut its relay's pay |
| 2026-12-13 | Difficulty by ASERT from the first block, half-life 36 targets (protocol 14; provisional) | ASERT relative to the parent stuck at 16 or below after a stall; from the first block nothing compounds. A miner coming in below the steady difficulty and out above it gains 12 to 20% a hash at one hour, 1 to 9.5% at three |
| 2026-12-13 | A relay's pay by the checks it passed in each stretch; a stretch with no check counts as none passed (protocol 14) | Silence was paid as if checked |
| 2026-12-13 | randomx-rs 1.6.0 vendored with its dataset made `Send` and `Sync` (two lines), so fast-mode threads share one 2 GB dataset (owner's decision) | Each thread held its own 2 GB: a machine could mine fast on one or two. Shared, 16 threads take 2.32 GB and hash 3,560 a second here. Our crates keep `forbid(unsafe_code)` |
| 2026-12-13 | A block's transparent room is 4 MB, a fifth of the 20 MB, not 2 MB (protocol 14; the owner's decision: "raise it to 4 MB") | Both signatures make a one-input payment 37,556 bytes: 2 MB held 53, 4 MB holds 106. Out of the 20 MB, so the total is unchanged; shielded payments are bounded by the proofs' 40 MB |
| 2026-12-13 | A close that carries a hold, and its claim, pay an 80th of what is held, not a 128th (protocol 14; provisional) | A claim with both signatures is about 37.7 kB, so 106 fill the 4 MB room: an 80th keeps one stuffed block dearer than the hold |
| 2026-12-11 | A hub closes a channel that paid it 24 blocks before the channel's height (provisional) | From that height the payer alone spends the channel's coins: a hub that only closed for a hold lost all it was paid in a channel that ran out |
| 2026-12-11 | The link to a machine that merges is the nodes' encrypted link with both ends shown; a merger may name the nodes it works for (provisional) | In the clear, whoever stood on the line could read the jobs, answer for the merger or make it work: mergers were confined to a miner's own network |
| 2026-12-11 | A node says who it is first on every link (`Message::Am`); a peer is pinned by naming it as `<address>=<name>` (provisional) | The spec's pinned identities, for an operator's own nodes and the first nodes a release names: without them one in the middle of a link reads and changes everything |
| 2026-12-11 | A link has a name, the hash of the key and the sealed secret that opened it; a hub and those it pays sign it with their channel keys under the context `coin-link` (provisional) | The link stopped one who listens, not one in the middle: anyone could wait at a hub on another's channel and take its holds, or stand in for the hub. A name signed by the address a channel names ends both |
| 2026-12-11 | A channel carries up to eight holds at once: a payer's word is the total and the list of holds (provisional, wallet rules) | One payment not answered took the whole channel until its height; now it takes one place of eight |
| 2026-12-11 | A close that carries a hold, and the claim of it, pay the fee floor and a 128th of what is held; the hub closes 6 blocks after a secret its payer does not answer; the one paid claims by itself (provisional, wallet rules, not the chain's) | A claim is good only below its height. Paying for its size more than a block's transparent room is worth makes each block of delay cost more than the hold; closing early leaves the whole hold to claim in |
| 2026-12-11 | A locked transparent output is its owner's with the secret only in a block below the lock's height (it was at any height); the refund's from that height, as before (provisional) | At no height can both spend it, so a hold that ran out is worth nothing to the one it was for, whenever the secret comes: a hub can forget it and its channels pass payments again. Before, one who asked for a payment and never answered cost a payer and a hub a channel each |
| 2026-12-10 | A hash-locked transparent address: the owner's with the secret, the refund's from a height (provisional) | The one rule a hub needed. The secret is in the input, not the transaction's `reveal`, so one transaction can take coins under several locks |
| 2026-12-10 | The proof limit is 40 MB, not 128 MB: about 98 payments a block with no merge (provisional; the owner asked whether hundreds a block are needed when channels carry fast payments) | The chain settles and opens and closes channels; a third of the traffic and disk, and a node that saw none of a block's payments takes it in about 7 s. Raising it later is one number |
| 2026-12-10 | A node checks at most 180 proofs a minute for relay (was 60), and a payment past that waits to be asked for instead of being let go (provisional) | A full block of 300 payments run between nodes lost most of them in relay: 60 a minute is a full block's own rate, and nothing asked again |
| 2026-12-10 | A transparent address is 128 bytes, a half under each hash, and a spend must open both (provisional, chosen without the owner; the spec had only named a `t_addr2` beside `t_addr`) | A public pool can check both hashes at every spend for 64 bytes more an input and an output, so a break of one hash alone takes no transparent coin, with no switch needed |
| 2026-12-10 | The coin is named Null0z, ticker NLZ (the owner) | The pages, the programs' names and the network's name still say "coin"; renaming the network's name changes every transaction ID, so it is done once, before any public network |
| 2026-12-11 | The public test network is a build of its own: 60-second blocks, rewards spendable after 20, savings locked a day, network name `coin testnet 1` (provisional, chosen without the owner) | Five-second blocks suit one computer; between computers a block must cross the network in a small part of the time between blocks. The name still says "coin": the rename is one change and comes before a network with value |
| 2026-12-11 | A released file carries both signatures of the release key over its hash, ML-DSA-87's and SLH-DSA's, and a check needs both (built: `wallet release-sign`, `release-check`) | A program put in a release's place is a danger whatever the coins are worth, so it is wanted before the first public download |
| 2026-12-11 | Relays are paid by the week (2,016 blocks), at most 0.7 NLZ, scaled by the share of checks passed (full at 90%, none under 50%); the bond is lost only for a proved wrong or four weeks running under 50%; one term rule for every bond; checkers at most one to a /16. Provisional, not built | The owner: pay should not be daily; and the weak points of losing everything for a day down (flooding, lying checkers, homes) |
| 2026-12-12 | A bond comes back to a transparent address of its own, one of a range the wallet uses for nothing else, and is taken back straight into a note; the bond output stays public. Wallet only | The owner: a bond to the wallet's address 0 tied every relay it bonds, and all its public payments, to one wallet |
| 2026-12-11 | Each network's release key is built into its `wallet`, and `release-check` takes no key from outside; the public test network's key is `release/testnet-1.key`, the main network's is made offline before launch. Provisional | The owner: an update anyone can sign is an update anyone can push; a key file beside a release could be swapped with it |
| 2026-12-11 | The rename is done (the owner): the network names are `null0z testnet 0` and `null0z testnet 1`, the signing contexts `null0z-tx`, `null0z-transparent`, `null0z-link`, `null0z-node` and `null0z-release`, the challenge field's name in the proof's transcript `null0z-binary-quintic-v0`; the programs say Null0z and NLZ | Every transaction ID, signature and proof from before no longer checks, so it was done before a public network: test chains start again. The circuit signs over an 11-byte prefix where it was 9, with the same number of gates. Earlier rows keep the names of their day |
| 2026-12-11 | A chain is measured from no block whatever a node holds: a second first block is a branch like any other, and the chain with the most work wins from the first block on (it was refused once a node held a first block) | Found on the public test network's first day: a node that mined before it reached the first node could never agree with it, each calling the other's chain invalid. There is no fixed first block. Blocks of a branch are still fetched only for a chain with more work, so first blocks at difficulty 1 cannot be stored in floods |
| 2026-12-11 | A node that opens a packet's last layer tells every peer of the transaction in it, the peer that handed the packet on included (it left that peer out, as it does the sender of a plain first-leg transaction) | Found on the public test network: a payment wrapped for the wallet's node and the first node was read by the first node, whose only peer was the node that had handed it on and mines; it was told nothing and the payment waited for ever. Who hands a packet on cannot read it, so it does not hold what is inside |
| 2026-12-11 | A node links to a place once, whether it was started with the place or heard of it; of two links made at once the one the smaller number made is kept only when both stand, and a link still being tried refuses no peer | Found on the public test network: a node behind a home router was hung up on for half a minute at a time, because the first node was trying the home's place, which takes no connection, and took that try for a link |
| 2026-12-11 | A request for proofs names each place once, in order. A peer has five seconds to take what is sent to it and a lock of its own. A header ahead of a node's clock ends the measuring of its chain there and is no fault of its sender; blocks read back at a start are not held against the clock. A block is kept under its header's ID only if it is the header's. One peer has an eighth of the transactions waiting to be asked for, of those asked for, and of the places in a node's book. A wrapped packet is opened once. | An attack on the code by several readers, each claim proven by a test: one message of 16 kB drew a reply of gigabytes, a peer that read nothing held a node up for 27 s, and a block stamped at the future limit split nodes a second apart. Provisional numbers. |
| 2026-12-11 | A shared transparent output is spent with both leaves only in a transaction whose `not_before` is below its height, and by the payer alone from the height on. | The ID covers no signature, so a spend both signed at or past the height could be rewritten as the payer's alone under the same ID. A chain rule. |
| 2026-12-11 | A relay is paid the same small amount as every other working relay, at most 0.1 NLZ a day and at most a ten-thousandth of its bond a day; each day's pay comes free 30 days later and is lost with the bond if the relay is judged down; the pool pays up to twice the relays the payments need, `max(10, ceil(6 × payments a day × 400 kB / 15 GB))`, and splits a day's amount evenly beyond that; each block sets aside only a 288th of the day's pay (at most 0.5% of its subsidy; 1 NLZ a day for ten relays). Nothing is paid until the checks that judge a relay up are built. | The owner's wish: everyone paid the same, very little, on a schedule, capped by the bond, with more at stake for a larger bond. Replaces the yield on a bond and the rate that followed usage (2026-12-10). Numbers provisional. |
| 2026-12-11 | Protocol 4: difficulty by ASERT, half-life 12 targets, relative to the parent, the parent's gap counted up to 6 targets; a block more than 6 targets after its parent needs half for every half-life past that; block times at most 2 targets ahead; from height 500 on the public test network and block 61 elsewhere (numbers provisional) | Asked by the owner after a review recalled CoiledCoin II, stalled by a large merge-miner leaving. Measured (`docs/difficulty.md`): recovery from a miner 10x the rest leaving in 4 h instead of 15.5 h; from 100x and 1000x in 7 and 10.5 h where LWMA-1 had not recovered in three days |
| 2026-12-11 | Protocol 3: link padding to size classes and random cover messages between nodes that read them | The review's seventh item; the lengths on a link showed what was said |
| 2026-12-12 | Protocol 6: each side of a link takes a new key, the hash of the last, every 65,536 messages or GiB, the first message under it marked in its length; toward peers from protocol 6 (provisional) | A key read from a node's memory then opens only what was sent since the last step |
| 2026-12-12 | Addresses as text: network prefix, 8-byte checksum, jumbled (provisional) | Lookalike addresses cost a search over whole addresses; the network shows at a glance |
| 2026-12-12 | Protocol 7: the relays' pool and pay built. Each block sets aside `min(relays × RELAY_PAY / WEEK, 0.5% of the subsidy)` from the miner's reward into a balance in the state; each period's end pays every relay registered as the block comes `RELAY_PAY` (0.7 coins) or an equal part of the pool, at its bond's owner address, as a coin no transaction made. The fee floor is 0.00001 coin (`tx::STEP` 1,000). Nodes speak no protocol older than 7, and the public test network starts again from its first block. | The owner's decisions of the day: relays paid in full up to the 0.5% limit (360 relays at 25 coins a block), and the fee at 0.00001 for miners and relays. A consensus change, hence the new chain. Every relay counts as up until the checks are built; the pay is not held four weeks yet; the numbers are provisional. |
| 2026-12-12 | Relay pay is held at the bond's own address from `money::HELD_FROM` (block 720 on the public test network, from the start elsewhere) and comes free with the bond when its term ends; what a relay can lose is that pay, never the bond. | The owner's decision: bonds are not taken, the rewards earned are, and they are not paid out until the bond's term ends. A height and not a new chain, as the first payout (block 360) was already due under the rule before. |
| 2026-12-12 | Protocol 11: one bond a relay. Its hub's channels split off the bond before its term, to the bond's own term, and what the split takes stays with the relay less the fee; every coin at the bond's address counts with it (relay pay, closes' rests, what payers paid the hub); `hub-want` asks to a fresh public address each time, and a close or refund given the store is shielded once mined. The public test network's bond is 200 NLZ. | The owner's design: the bond is the only funding step, the hub's money and the relay's stake one figure, and a receiver's channels not linked by address. Provisional: the split's fee comes out of the bond; the hub sweeps returned coins once they are worth ten fees; 256 fresh addresses a wallet. |
| 2026-12-12 | Protocol 8: a relay is its hub, with one stake. The channels its hub opens to receivers count with its bond toward `money::BOND`; it is registered and paid once by name; its notice names its hub, and wallets drop a relay whose notice names none; a receiver asks the hub for a channel (`wallet hub-want`) and the hub opens it from its own coins, one to each address, the chain's fee covered by the hub's fee on the first payment. | The owner's direction: relays and hubs are one service, and splitting their bonds was not what was asked. Provisional: one channel to each address, no cap on what one receiver may ask but the hub's free coins, and the channel's term the relay's least term and 10 blocks. |
| 2026-12-12 | Wallets pay above the fee floor when blocks are busy: the floor below half full, then twice it for each eighth fuller, up to 16 times (from the last 12 blocks read). | The owner's wish that fees follow congestion and size. Size was priced already (the floor by shape); the market (eviction and templates by fee per byte) was built, but wallets always paid the floor, so they would wait in a full chain. Bitcoin's way, a wallet rule, not the chain's; provisional. |
| 2026-12-12 | Protocol 9: k-of-n transparent addresses (`keys::t_multi`, input kind 5), at most 16 members, exactly k signing in the members' order, the ID naming the address and not the signers; from block 1,000 on the public test network; wallet commands `multi-address`, `-spend`, `-sign`, `-send`. Nodes speak no protocol older than 9. | The owner's wish: general multisig before genesis, for a treasury, cold storage, and a wrapped-coin vault later without a fork (the vault not built). The members' list in full rather than a tree of them: at 16 members it costs 2 kB, against 7.3 kB for each signer. Provisional: the cap of 16 and the wallet's fee per 8 kB. |
| 2026-12-11 | Protocol 2: a merged header's RandomX key must be its Monero epoch's, a new one only with a later epoch and as fast as time allows, from height 400 on the public test network (numbers provisional) | A review of the day ranked it second: without it a stranger could make a node build a RandomX machine, 0.31 s, for every header it sends. The first rule change made by a height set ahead, as the versions rule has it |
| 2026-12-11 | A protocol number in each node's first message; links to nodes older than `OLDEST` end with a plain message on both ends; rule changes at a height set ahead; mining stops after 10 minutes without a peer when peers were named (the owner's word on the split of that day: "This feels like a bad design and needs a fix"; numbers provisional) | Updating one node split the public test network: an old node read the new messages as bad data and dropped the link every 10 seconds without saying why, and mined on alone |
| 2026-12-11 | Merge mining with Monero turned on, from the first block, in `P2Pool`'s layout of chains under one tag, with `P2Pool`'s three calls in the node (the owner's word: "That needs to be finished"; the layout, the limits and the activation provisional) | `P2Pool` is how most Monero CPU miners mine; a chain it can merge-mine needs no pool of its own. A height to turn it on would wait for no one: nodes from before refuse merged headers either way, so every node is updated at once |
| 2026-12-11 | Relays are registered on the chain: a transaction may carry a registration naming one of its transparent outputs as the bond, a relay's name, the owner and a height; the bond is at least `money::BOND`, locked at least `money::TERM` blocks, and the owner's alone from the height. Relays sign notices of their place and routing key; nodes keep those the chain stands behind; a wallet draws its three relays from them, checking each bond against the chain it followed, and falls back to its node's peers with fewer than three. | The design of 2026-12-10 ("The cure for lying about keys"), built at the owner's wish. A consensus change: a node from before refuses a block that carries a registration. Numbers provisional. |
| 2026-12-11 | A wallet keeps a note under a lock only if the lock is its own saving of that note. A payer signs for a hub's fee only up to a fiftieth of the payment. The one paid shows its secret only while the channel's output is unspent on the chain and the hold ends before the channel. A release's signature is over the file's name and bytes. | The same attack: a locked note a stranger paid counted as balance though its payer could take it back; a hub could name any fee; a secret could be shown for a channel already taken back. Provisional numbers. |
| 2026-12-12 | Swap commands in the wallet: `swap-secret`, `swap-lock`, `swap-claim`, `swap-refund`, `swap-watch`, `swap-htlc` (Bitcoin, Litecoin, EVM). A note locked to a wallet by another is now kept and shown apart as "Swapped", never in the balance; a swap's payer keeps its note by a pointer to itself. The Bitcoin script checks the secret is 32 bytes. Provisional | The owner asked for swaps with Bitcoin, Litecoin and EVM chains such as Base on the existing hash locks. The rule of 2026-12-11 left a stranger's locked note out of the balance; it still is, but the payee must hold it to claim it |
| 2026-12-12 | Protocol 12: a relay starts from a whole bond in one output (a channel is registered only in a split) and stays registered while its outputs hold half a bond (`coinbase::KEPT`). Starts a new chain. Provisional | Under protocol 11 a relay needed a whole bond at every moment, so a bond of exactly 200 dropped out at its first split, by the fee, live on the public test network. Counting only the bond as first posted would let a hub pay its bond to itself through a channel and stay a relay with nothing locked; half a bond leaves room for what a working hub has out for a while |
| 2026-12-12 | Protocol 10: a transparent address is 48 bytes, the first 24 under each hash, written in Bech32m with the network's prefix (`nlz`, `tnlz`, `rnlz`): 88 characters on the main network. Starts a new chain. Provisional | The owner asked for an address that fits an exchange's form and catches typos, settled before the main network. 48 bytes is the most that stays within Bech32m's 90 characters; it lowers collision resistance from category 5 to 4 (2^192), which only addresses made by several parties rely on |
| 2026-12-13 | Two independent designs for every class of primitive, and a suite number on every key, address, signature, note ciphertext and proof, with a consensus table of when each suite is accepted for new outputs and when it may only be spent into another (provisional plan). Protocol 14: the suite numbers, and transparent spends signed under ML-DSA-87 and SLH-DSA-SHAKE-256s, both required, from its first block (`tx::SWITCH`). Protocol 15: BLAKE2b-512 replaces SHA-512 as the second hash (`second`, `owner2`, `cm2`, `inner2`, the second half of a transparent address), after its circuit cost is measured, with a suite retired on the test network first. Protocol 16, with the owner's word to fetch code: hybrid KEMs, ML-KEM-1024 with HQC-256 for notes and with Classic McEliece for links (HQC-256 rather than sntrup1277: sntrup1277 is a lattice too, and hedges only against structure). Later: SLH-DSA inside the shielded proof. SHAKE256, AES-256, ML-DSA and ML-KEM stay, hedged rather than dropped | The owner, 2026-12-12: cryptography whose design rests on one standards body is not to be relied on alone, and the network must be able to change a primitive without a redesign. A weakness in one design, a standards body's influence included, must not be enough to break the coin |
| 2026-12-13 | The anonymity network is the coin's purpose; after protocol 14 the onion findings come right after the header-DoS root, then the wallet's security fixes, then cells of one size at a steady rate and two-way circuits through three hops | The owner, 2026-12-12 |
| 2026-12-13 | Protocol 16 (provisional): notes sealed under ML-KEM-1024 and HQC-256 together, one key derivation over both shared secrets and both ciphertexts; links later under ML-KEM-1024 and Classic McEliece with pinned relay keys. Waits on the owner's word to fetch an implementation and on HQC's standard text. BLAKE2b-512 replaces SHA-512 as the second hash in protocol 14, not 15 | November 2026's lattice papers make the first asymptotic progress aimed at ML-KEM's ring, though nothing at the coin's parameters; HQC rests outside lattices. BLAKE2b costs fewer gates than SHA-512 in the circuit, and protocol 14 voids every address anyway |
| 2026-12-13 | A block's own work is RandomX over an 80-byte blob, not the header's encoding (protocol 15, `chain::blob`): the first 39 bytes of `head` (TupleHash256 under the tag `head` of every header field but the nonce and `aux`), the 8-byte nonce, the other 25 bytes of `head`, the difficulty. The nonce sits at byte 39, as in Monero's blob, its low 4 bytes the miner's and its high 4 a pool's; the header and its ID are unchanged | Standard Monero miners (XMRig, Stratum pools) write a 4-byte nonce at byte 39 of a job's blob; the header's byte 39 is inside `prev`. Riding protocol 15's reset avoids a fork later. Merge-mined blocks are unchanged |
| 2026-12-13 | A miner may take its reward in the open, to a transparent address, in place of a note (the owner: "it should default to private, but it should give them the choice to change it"; protocol 15). It amends 2026-12-07's "every coin is born shielded" | Privacy is the default but not forced; pools and exchanges need rewards they can show. The coin matures as a note does, so the rule for spending a reward stays one |
| 2026-12-13 | The relays' pool (the owner's decision, protocol 15): every block sets aside 3.1% of its subsidy into `relay_pool`, whatever the relay count, and 5% from block 420,000, when the treasury's share ends; each period's end pays `min(0.5% of the pool, relays × RELAY_PAY)`, an equal part to each relay by its checks, at most 0.7 and 7/10,000 of its bond, the rest staying; registration fees join it. Replaces the 2026-12-12 rule (`min(relays × 0.7 / 2016, 0.5% of the subsidy)`). Built on branch `protocol-15` (`money::relay_share`, `money::PAYOUT`, `coinbase::relay_pay`). |
| 2026-12-13 | Relays against hijacking and paid by standing (the owner: "All of your ideas are approved"; "Normal relays and guards maybe longer term relays are rewarded with higher nlz payouts from the network and again this needs to work based on how valuable the coin is"; "we need to have a fix for hijacked relays"). `docs/network.md` section 19: P1, the registry's Merkle root in each header; P3, a relay's weight min(throughput, k × bond); H1, an exit's places set by a transaction the bond's owner signs, H2, a day's delay on a change and no unauthenticated ports; H3, `relay-revoke` and `relay-rekey`; pay weighted by the pool's controller (P = 0.0007 B; weight min(1, bond/B_ref) × term (1 to 2) × position (1.5 for a guard once its check exists); total min(0.5% of the pool, Σ weights × P)), replacing the 2026-12-11 rule that a longer term earns nothing more; H4's count of exit reports in consensus. Protocol 15 or later; scheduled with G2 to G5. |
| 2026-12-13 | A 21 million cap: the subsidy halves to nothing, 2,099,997,495,380,000 units in all, the last in era 32; the relays' share 10% from block 420,000; the pool's payout easing from 0.5% a period to 0.1% (protocol 15) | In place of the tail of 0.3 decided 2026-12-07, under the owner's delegation to the economics lane ("Whatever is proven as sound by the economist"), its proofs checked the same day: a bounded supply, relays paid more in present value though less in the first nine years, the pool never negative and never paying more than it holds in integers to year 150 at 0 to 100,000 relays. Fee-only security is untested; that risk is about 60 years off and a tail can be added by upgrade |
| 2026-12-13 | The treasury's coin of block h is its own at block `max(h + MATURITY, 2h)`: all of it by year 8 (protocol 15) | The economics lane's independence rule, under the owner's delegation: the treasury cannot spend its four years' share at once, so no one buying its coins early can steer the work, and it vests no faster than it was paid |
| 2026-12-14 | The relays' share beside the treasury is 6.9% of the subsidy in era 1 (`money::RELAYS`, 69 per mille; 3.1% before), so miners keep 86.2% to block 420,000; 10% after, unchanged (protocol 15) | The owner: "Whichever is recommended", the recommendation being 6.9% for scarcity; the live test network keeps 3.1% until protocol 15's reset |
| 2026-12-14 | A fixed block 0 (the owner: "we need a genesis block"): its header is built from constants (`state::genesis`: `chain::GENESIS_TIME`, `GENESIS_PREV`, difficulty `START`, a coinbase that pays nothing) and its ID is `chain::GENESIS_ID`; a header at height 0 joins a chain only if its ID is that one, and every node's directory starts with it. On the main network `GENESIS_PREV` will hold the ID of a Monero block at the launch, in the ID because `aux` is not; until then it is zeros. Each public test network reset writes its own time and ID (the planner, provisional) | Without it anyone could mine a chain from block 0 in private before the launch, at difficulty 1 with times in the past, and bring it out with more work; and a launch or a reset waited on one node mining alone |
| 2026-12-14 | Padding on by default: the network's padding machines ship turned on from release 11, and links at a steady rate from a later protocol; NLZ Router's and the node's defaults follow `docs/network.md` | The owner: "yes padding on by default" |
| 2026-12-14 | A tail: from block 2,940,000 (year 28), where the halving first falls below it, the subsidy is 0.3 coins a block for ever, half to the relays' pool and half to the miner (`money::TAIL`, `TAILS`); 20,835,912.5 coins before it, 21 million at block 3,486,958. It replaces the cap of 2026-12-13 for the main network's first block; the test networks never reach it | The owner: "not having it is a bad idea": under a cap the relays' pay and the miners' subsidy both go to zero, and users never pay for privacy |
| 2026-12-15 | A public payment carries one signature, ML-DSA-87's, from protocol 18; the address's SLH-DSA key is kept for a switch at `tx::BOTH_FROM`, a height a release names if ML-DSA is in doubt, and none is named; a k-of-n address signs with both still | The owner's decision. It replaces protocol 14's two signatures on every spend: a payment of one coin is 7,577 bytes in place of 37,556, so the 4 MB of transparent room held 537 of them and the 12 MB since protocol 19 hold about 1,611 |
| 2026-12-16 | Relay locks, first stage (protocol 16): relays sign the first public payment they see of a coin; signed for more than two thirds of the coins bonded, it is locked and held over a rival; no block is refused | The owner: public payments confirmed by the relays in seconds, as Dash has them, in place of payment channels |
| 2026-12-16 | From protocol 18 the chain holds a relay's bond as an entry of its state, not as an output; the relay signs which address may own its bond (context `null0z-bond`), and the owner signs the posting over the transaction's ID (context `null0z-bond-owner`); payment channels are gone with the bond's outputs (provisional) | No fee or coin joins a bond from outside and no rule needs an address of its own for it. Without the relay's word anyone could take a relay's name; without the owner's signature whoever read that word in the chain could post with it, the returns sealed to themselves |
| 2026-12-18 | The treasury's share of block h is two coins: half its own at h + MATURITY, the rest at h + `YEAR` (`money::YEAR`, `HALVING / 4`, 105,000 blocks), all by year 5. It replaces `max(h + MATURITY, 2h)` and year 8 (protocol 15, the launch release) | The owner: "8 years just seem long, i have no issue with 1 year for half of it", and yes to the rule |
| 2026-12-22 | An output in the open holds 1,000 units (0.00001 coin) at least, a rule of the chain (`tx::LEAST`; provisional) | Every node keeps each one until it is spent; one worth less than the least fee could not pay for that |
| 2026-12-22 | A merged block may name any RandomX key, from the next reset; a header is judged by the fields its ID covers and by its own work alone (provisional) | One rule for every header; a merged block's own words are taken nowhere |
| 2026-12-23 | A contract's code reads a block's chance, the hash of its ID under the tag `chance`, not the ID (`BLOCK`, `contract::chance`), from the next reset (provisional) | Code can never be changed; what a draw rests on can be |
| 2026-12-23 | Full contracts: programs in WebAssembly with a store of their own, read by an interpreter (`wasmi`), called with public coins; the call names beforehand what it reads and writes, its steps and the least that must come back (owner; the numbers provisional) | A contract that says yes or no to one transaction cannot keep a pool, a market's list or a count. An interpreter gives one answer on every computer; what is named beforehand bounds a block's work before any of it is done, and what a call can cost whoever signs it |
| 2026-12-23 | No merge mining, from the first block of the next reset: a header has no `aux`, and the proof of work is RandomX 2.0.1 with settings of the chain's own (the owner: "Yes, own settings"; the settings are in `docs/randomx.md`, provisional) | Merge mining let any large Monero pool turn its work on the chain at no cost, and left the chain's pace to pools that come and go; settings of its own keep out hash rate that is switched by an algorithm's name |
| 2026-12-24 | Each header names the hash of the state its block is built on, and has the place of the newest final block (provisional) | A wallet or a new node checks what it is told of the chain's state against the headers' work; relays' votes then need no new header |
| 2026-12-24 | Two votes on blocks that no honest relay signs both cost the bond that had the name a part of itself: a hundredth at least, three times the part of all bonded coins that did so in 13 weeks, at most all (provisional) | One relay with a stolen key loses little; a third together, the least that can make two blocks final, lose everything. Taken from the bond, for the pay alone is less than a double spend can bring |
| 2026-12-24 | Relays' votes make mined blocks final, from a height a release sets (protocol 20, provisional) | A payment in a final block cannot be taken back by any amount of work; mining still says which blocks there are, so relays that are away cost finality and not payments |
| 2026-12-24 | A payment's prover holds what it commits to and not the table made of it: a sixteenth of the table at a time is made, hashed and let go, and the sixteenths the proof opens are made again; the first seven rounds of the lincheck are worked without tables. The proof is the same, byte for byte (the owner's decision) | A payment took too much memory for a phone. One of 2 notes takes 0.99 GB at its most, not 2.60; one of 4 takes 1.93 GB, not 5.03; one of 16, 1.94 GB, not 5.07; the time is about the same |
| 2026-12-24 | The salts of a payment's large trees are drawn from a seed of 512 bits, by cSHAKE256 under a name of its own (`null0z-salt`, the prover's own beside its transcript, outside the tag table of `crates/hash`); each seed is the operating system's, for one tree. The masks and the pad stay the operating system's own (provisional) | Held, the salts were a third of what a payment takes. One of 2 notes takes 0.74 GB at its most, one of 4 1.43 GB, one of 16 1.44 GB. A proof hides against a bounded number of queries, as the commitments beside it do, and no longer against any number (`zero-knowledge-binary.md`) |
| 2026-12-24 | A note may be put up for sale under a lock that names the note it is sold for, and is bought in one private payment (provisional) | A trade by two locks to one secret needs both sides at hand, takes four transactions and shows the item's path; one lock that names the seller's own note needs neither side to wait for the other |
| 2026-12-25 | A relay's bond is cut for two votes on blocks that no honest relay signs both: the rule of 2026-12-24, no longer provisional | The owner's decision. It changes that of 2026-12-12 in this one case: for its work as a relay the bond is still never taken, only the pay earned |
| 2026-12-25 | The cache of the vendored randomx-rs is made `Send` and `Sync` as well (two lines), so threads that check work share one 256 MB table; a machine whose memory cannot be had is an error and no longer a null pointer | The owner's decision. A cache is written once, before any thread has it. A wallet checks the work of the headers it reads on up to four threads, a phone on one, for 256 MB and not 256 MB each |
| 2026-12-26 | Relays with a bond make the blocks that carry payments, and mining goes on beside them for its reward alone, from a height no network has yet (`money::RELAYS_FROM`; every number provisional) | A payment waits for a turn of 10 seconds and the votes on it, not for a mined block with another on it; coins are handed out by work as before; and if relays stop, mined blocks carry payments again after an hour |
| 2026-12-28 | Relays make a block in every turn of 10 seconds, whether a payment waits or not; a turn may pass without one: while the relay drawn for a place does not show its link, while proposers are silent, and while fewer than two thirds vote | One a minute while nothing waited was provisional and is gone: a block comes at the same time for everybody, however many pay |
