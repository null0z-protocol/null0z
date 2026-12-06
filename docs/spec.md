# Spec: post-quantum private proof-of-work coin

The owner's design as given on 2026-12-06, with the decisions taken on `review.md` written in (logged at the end).
Where the owner left a choice open, the rule "most secure option, even if slower" decided it.

## Goal

A proof-of-work cryptocurrency with:

- Bitcoin's economics.
- Monero-grade, always-on privacy: sender, receiver and amount hidden in every transaction.
- NIST category 5 post-quantum security (the level of ML-DSA-87) everywhere consensus or long-term privacy depends
  on it.
- No elliptic-curve cryptography in any consensus or privacy component.

Guiding principle: always choose the most secure option, even if it is slower. All proving is done locally on the
user's own device. There is no delegated or third-party proving.

## Monetary policy

- 300-second block target (provisional: chosen so blocks can carry proofs of about 0.5 MB; see Capacity).
  Bitcoin's schedule is kept in time, not in blocks: everything per block is Bitcoin's halved. 25-coin initial
  subsidy, halving every 420,000 blocks (about 4 years), 10^-8 smallest unit, 200-block coinbase maturity (about
  16.7 hours, as Bitcoin's 100 blocks).
  Total supply curve, eras and dates are Bitcoin's.
- No pre-mine.
- Difficulty recalculated every block (weighted moving average), so a small new chain cannot stall. Timestamps
  must be later than the median of the previous 11 blocks and no further ahead of a node's clock than a future
  limit; the averaging window and the limit are set together by simulating timestamp attacks before testnet.
- Coinbase amounts are public, so miner issuance can be audited. Coins forged inside the shielded pool are caught
  by turnstiles (see Proof versions).
- Tail emission (the owner's decision): the subsidy never falls below 0.3 coin per block. That floor takes over at
  block 2,940,000 (era 8, about 28 years after launch, when supply is 20,835,912.5, the 25 coins genesis does not
  pay left out) and adds 31,536 coins a year
  (~0.15% and falling). Chosen over a strict cap because fee-only security is unproven and fees cannot be seen on
  a privacy chain.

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
| Proof of work | Monero's RandomX, SHAKE256-512 block ID | n/a |

- Why 512-bit digests: STARK soundness rests on collision resistance. NIST rates collisions on a 256-bit hash at
  category 2 and on a 384-bit hash at category 4, so only 512-bit outputs match category 5.
- Proof soundness target: a cheating prover succeeds with probability at most 2^-256 per hash query (256-bit
  soundness), from proven (not conjectured) FRI bounds. Forging a proof is then a search of the same size as
  AES-256 key search, so NIST's category 5 accounting applies to it as to AES-256: quantum cost counted in gates
  under a limit on circuit depth (about 2^298 / MAXDEPTH gates in NIST's call for proposals), not the naive 2^128
  Grover steps. Proven quantum bounds for Fiat-Shamir (quantum random oracle model) currently lose a square
  root, so the proven floor is 128-bit query security; that the depth-limited cost matches AES-256 rests on
  Grover being the best attack, which the external cryptographers must confirm.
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
- Owner tag = hash(owner, ML-DSA public key, SLH-DSA public key, nk, address index). Committing to both keys from
  genesis lets a later proof version authorize with SLH-DSA even if ML-DSA is broken, with no new keys or addresses
  (the coins still pass the turnstile into the new version's pool; see Proof versions). The index gives each
  address its own tag; without it every subaddress would carry the same tag and be linkable. The SLH-DSA set is
  SLH-DSA-SHAKE-256s (smaller signatures than 256f, for the circuit).
- Spend public keys never appear on chain, only inside hashes.
- Address = ML-KEM encapsulation key (1,568 B) + owner tag (64 B) + checksum, about 1.6 KB, exchanged by QR code
  or payment link, with a 32-byte fingerprint shown for confirmation.

Payment:

1. The sender encapsulates to the recipient's view key, producing a 1,568-byte ciphertext and a shared secret.
2. The encryption key, nonce and note randomness `r` are derived from the shared secret.
3. The note (value, rho, 512-byte memo) is encrypted with AES-256-GCM.
4. The commitment is `cm = hash(cm, value, owner tag, rho, r)`.

Receiving: decapsulate every output and try to decrypt it. View tags do not help, because computing the tag
already needs the shared secret. Cost: one decapsulation per output per active address.

## Transaction and spend circuit

Public fields: version (2 B), anchor (64 B), `not_before` (8 B, see Swaps), reveal (32 B, see Swaps), nullifiers
(64 B each), output commitments (64 B each), output ciphertexts (2,273 B each: ML-KEM 1,568 + sealed note 705),
fee (8 B, public), proof. The signature is a private witness and is never published. The transaction ID hashes every
field but the proof, together with the network name, so a transaction is valid on one chain only. ML-DSA signs the
ID with the fixed context string "coin-tx", so a spend key's signature can never be taken for anything else.

The anchor must be the tree root (`Header.tree`) at the end of one of the last 200 blocks of the active chain (about 16.7 hours): a
consensus rule. Wallets pick the newest such height divisible by 10, so the anchor does not reveal when the wallet
last synced or how slow its computer proves.

The STARK proves, for each input:

1. The commitment is a leaf under the anchor (binary Merkle tree, depth 40: 2^40 leaves, room for thousands of
   years of full blocks).
2. The commitment opening is correct: `cm = hash(cm, value, rho, inner)`, `inner = hash(inner, owner tag, r, lock)`.
3. The owner tag is correct.
4. A valid ML-DSA-87 signature over the transaction ID.
5. `nf = pair(nf, nk, rho)` for a plain note, `pair(nf, r, rho)` for a locked one (see Swaps).
6. The lock, if any: either the owner spends and the lock's hash function (SHA-256 or Keccak-256) of `reveal` is
   the lock's hash, or the refund owner spends
   (steps 3 and 4 against the refund owner tag) and `not_before` is at least the lock's height.

A dummy input of value 0 skips the membership check, as in Zcash's Sapling, so wallets can pad to a standard shape.
The circuit computes `cm` from the note's opening; it never takes `cm` as a free input, so the all-zero empty leaf
can never be spent. Positions are range-checked below 2^40.

And for the whole transaction:

- Each output value is in [0, 2^64).
- Inputs = outputs + fee, checked as integers with explicit carries (no field wraparound).
- Each output's `rho = hash(rho, first nullifier, output index)`, so nullifiers are unique.
- Standard shapes only: 2 inputs and 2 outputs, 4 and 4, or 16 and 16 (provisional, set with benchmarks), padded
  with dummy inputs and zero-value outputs, so the shape says little.
- Standard fee steps by transaction size, so a 16-output transaction pays for the scanning it costs every wallet.
  The steps are a relay rule, set with benchmarks.

ML-DSA-87 stays inside the proof because it lets the spend key live on a hardware wallet while the computer proves.
Spending needs both the signature and `nk`, so breaking lattices alone does not let anyone spend; breaking
lattices and stealing a computer's `nk` does. The SLH-DSA proof version is therefore built, audited and tested
before mainnet, ready to switch to, not left as a plan.

Open decision: the proof field (ML-DSA needs arithmetic mod 8,380,417, Keccak suits binary fields). Benchmark
Plonky3, Binius and Stwo; choose the fastest that meets the soundness target.

## Proof versions

- Each proof version has its own commitment tree and pool. All versions share one nullifier set, and `nf` is
  computed the same way in every version, so a note can never be spent once in each.
- Coins move to a newer version by a migration transaction, proven under the new version against the old tree,
  which reveals the amount moved.
- Consensus keeps a public balance per pool: coinbase paid in, plus migrations in, minus fees and migrations out.
  A block that would drive any pool below zero is invalid. Coins forged in a pool by a soundness bug can therefore
  never leave it, and the attempt shows.
- After a break of a version's cryptography (for example ML-DSA), a consensus height is set after which that
  version's spends are refused; its remaining coins can only migrate, authorized by SLH-DSA under the new version.
- This costs some privacy at migration, accepted for inflation detection.

## Coinbase

- A coinbase output publishes its value, its `rho` and `inner = hash(inner, owner tag, r, lock)`, and its
  commitment is `cm = hash(cm, value, rho, inner)`. Every note commits the same way, so coinbase notes are like
  any other once in the tree, and anyone can check that a coinbase pays exactly the subsidy plus the fees, no more
  and no less, in at most 16 outputs (so a pool can pay several miners). Implemented in `crates/coinbase`.
- `rho = hash(rho, "coinbase", height, index)`: fixed by the chain, so a miner cannot choose a `rho` that
  collides with someone else's note.
- Coinbase commitments enter the tree only at height + 200, which enforces maturity even though spends are private.

## Blocks

- `Header.txs` commits to the full wire bytes of every transaction, proofs included, so a block with a corrupted
  proof has a different ID from the honest one and cannot get the honest block refused.
- 20,000,000 bytes per block, proofs included (provisional): 10 times Bitcoin's data rate, about 67 KB/s per peer,
  2.1 TB a year with every proof kept. Set again once a whole proof is measured.
- A block must verify (every proof in it) in a small fraction of the 300 seconds, or slow verification raises the
  orphan rate and favours large miners. Block size is lowered if measured verification time requires it.
- At launch every transaction keeps its own proof in the block and nodes verify each one. There is no recursive
  aggregation: it would add a recursion circuit to audit (threat 1) and put a proving race on the mining path.
  Throughput is set by the measured proof size; aggregation can come later as its own audited proof version.
- Nodes check nullifiers against the spent set and append commitments.
- Without its proof a 2-input, 2-output transaction is 4,918 B; with a proof of about 0.5 MB (WHIR, `benchmarks.md`),
  a block holds about 35 to 40 transactions. The number is known once proofs are measured.
- The nullifier set grows at most ~5.6 GB per year and is never pruned.
- Validating nodes keep the tree frontier, nullifier set and headers. Archive nodes keep ciphertexts for scanning.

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
- The circuit checks both hash functions for every input, locked or not, so that which inputs are locked stays hidden. This
  adds to proving time: benchmark it.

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

## Capacity

Each proof costs about the same whether its transaction pays one person or fifteen, so capacity is counted in
payments, not transactions.

- Wallets batch: an exchange, pool or merchant paying many people uses one 16-output transaction. At about 0.5 MB a
  proof and 20 MB blocks, five payments per transaction on average would mean roughly 50,000 payments a day.
- Payment channels (later, its own design): two parties lock coins once with the existing hash and time locks, pay
  each other off chain as often as they like, and settle once.
- The proof-version upgrade path lets a smaller proof system replace this one later without a reset.

## Governance and funding

- Rules change the way Bitcoin's and Monero's do: people choose to run new software. Miners signal readiness for an
  upgrade in block headers (version bits), so an activation height is set only once most hashrate is ready.
- Holder polls, later, as a wallet feature: private and non-binding. A voter proves ownership of unspent value at a
  snapshot anchor without revealing which notes, with a nullifier per poll so each note votes once; ballots stay
  encrypted until the poll closes.
- No development fund in consensus: no share of the subsidy goes to anyone but miners, which keeps Bitcoin's economics
  and the no-pre-mine promise. Audits, bounties and wallets are funded by donations and grants.
- No on-chain governance: votes never change the rules by themselves. It would put more code where a bug means
  inflation, and let whoever holds or buys the most coins change the supply.

## Consensus

- Monero's RandomX, unchanged, with merge mining. Any CPU miner can point at a CPU proof of work whatever its
  hash, so a changed RandomX would not keep Monero's miners away; it would only keep their help away. Merge
  mining brings honest hashrate from launch. The risk that stays: a large Monero pool can attack at little cost.
  Exchanges and users are given confirmation counts that reflect the merged hashrate actually seen.
- The block ID is SHAKE256-512(header). RandomX is only the work function.
- Grover's algorithm gives quantum miners no practical advantage, and difficulty adjusts.

## Network

- Peer links always encrypted (ML-KEM-1024 + AES-256-GCM). Without identities this stops passive observers only;
  a node can pin ML-DSA-87 identities for peers it chooses (its own nodes, friends) to stop active ones.
- Dandelion++ relay, native Tor and I2P (classical crypto; the inner ML-KEM layer protects content).
- A transaction is relayed only after its proof verifies. A claimed fee costs an attacker nothing, since an
  invalid transaction never pays it, so the defence is cost and budget, not fees: each relayed transaction carries a
  small proof of work (a SHAKE256 stamp, tuned so honest senders barely notice), the node has one global
  verification budget, it prefers outbound and long-lived peers, and a peer that sends an invalid proof is dropped.
- Releases are dual-signed.

## Wallets (most secure mode only)

- All proving and scanning happen locally. No third-party provers or scanners.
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
2. 51% attacks while hashrate is small: merge mining, per-block difficulty, confirmation guidance. A large Monero
   pool attacking cheaply is an accepted risk.
3. Quantum attacks (Shor, harvest-now-decrypt-later): no EC anywhere; dual-key owner tags with a ready SLH-DSA
   proof version; `nk` as a second, hash-based spend secret.
4. Chain analysis and network observers: full-chain membership (no decoys), standard shapes, unlinkable
   subaddresses, Dandelion++, Tor/I2P.
5. Adoption: slowness pushing users to custodial services shrinks the anonymity set.

## Roadmap

1. External cryptographer review of the spec and threat model, including: whether ML-KEM-1024 as standardized in
   FIPS 203 hides which key a ciphertext was made for (key privacy, ANO-CCA), which the privacy of addresses rests
   on and which is only studied for the earlier Kyber; and the category 5 claim for the proof's soundness.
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
| 2026-12-06 | Proof system: Plonky3, Goldilocks degree-5 extension (provisional) | Only one of three that can reach 256 proven bits (`docs/benchmarks.md`) |
| 2026-12-06 | OPEN: per-transaction proofs are about 4 MB at the target; blocks are 800 KB | Owner to choose: recursion, bigger blocks, conjectured soundness, narrower circuit |
| 2026-12-06 | Recursion studied: does not fit the rules today (`docs/recursion.md`) | Tools lack SHAKE and 256-bit fields; narrow proofs still about 0.6 MB; in-proof Keccak too slow |
| 2026-12-06 | WHIR measured: about 0.35-0.65 MB at 256 proven bits, about 7x smaller than FRI (`docs/benchmarks.md`) | Commitment alone; a whole proof is unmeasured |
