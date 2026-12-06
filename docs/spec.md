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

- 120-second block target (the owner's choice, for faster confirmation). Bitcoin's schedule is kept in time, not
  in blocks: everything per block is scaled by 1/5. 10-coin initial subsidy, halving every 1,050,000 blocks
  (about 4 years), 10^-8 smallest unit, 500-block coinbase maturity (about 16.7 hours, as Bitcoin's 100 blocks).
  Total supply curve, eras and dates are Bitcoin's.
- No pre-mine.
- Difficulty recalculated every block (weighted moving average), so a small new chain cannot stall. Timestamps
  must be later than the median of the previous 11 blocks and no further ahead of a node's clock than a future
  limit; the averaging window and the limit are set together by simulating timestamp attacks before testnet.
- Coinbase amounts are public, so miner issuance can be audited. Coins forged inside the shielded pool are caught
  by turnstiles (see Proof versions).
- Tail emission (the owner's decision): the subsidy never falls below 0.12 coin per block. That floor takes over at
  block 7,350,000 (era 8, about 28 years after launch, when supply is 20,835,937.5) and adds 31,536 coins a year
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
  genesis lets a later proof version switch authorization to SLH-DSA without migrating coins. The index gives each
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

Public fields: version (2 B), anchor (a recent commitment-tree root, 64 B), nullifiers (64 B each), output
commitments (64 B each), output ciphertexts (~2.2 KB each), fee (8 B, public), proof. The signature is a private
witness and is never published.

The STARK proves, for each input:

1. The commitment is a leaf under the anchor (binary Merkle tree, depth 40: 2^40 leaves, room for thousands of
   years of full blocks).
2. The commitment opening is correct.
3. The owner tag is correct.
4. A valid ML-DSA-87 signature over the transaction hash.
5. `nf = pair(nf, nk, rho)`.

And for the whole transaction:

- Each output value is in [0, 2^64).
- Inputs = outputs + fee, checked as integers with explicit carries (no field wraparound).
- Each output's `rho = hash(rho, first nullifier, output index)`, so nullifiers are unique.
- At least 2 outputs and standardized fee steps, to reduce metadata.

ML-DSA-87 stays inside the proof because it lets the spend key live on a hardware wallet while the computer proves.
Spending needs both the signature and `nk`, so breaking lattices alone does not let anyone spend; breaking
lattices and stealing a computer's `nk` does. The SLH-DSA proof version is therefore built, audited and tested
before mainnet, ready to switch to, not left as a plan.

Open decision: the proof field (ML-DSA needs arithmetic mod 8,380,417, Keccak suits binary fields). Benchmark
Plonky3, Binius and Stwo; choose the fastest that meets the soundness target.

## Proof versions

Each proof version keeps its own shielded pool. Moving coins from an old pool to a new one reveals the amount moved,
so the total that ever leaves a pool is public. If a soundness bug ever forged coins in a pool, more would leave it
than went in, and it shows. This costs some privacy at migration, accepted for inflation detection.

## Blocks

- 800,000 bytes per block, proofs included: Bitcoin's 4,000,000 bytes per 10 minutes, so node bandwidth and storage
  per day stay the same as at a 600-second target.
- A block must verify (every proof in it) in a small fraction of the 120 seconds, or slow verification raises the
  orphan rate and favours large miners. Block size is lowered if measured verification time requires it.
- At launch every transaction keeps its own proof in the block and nodes verify each one. There is no recursive
  aggregation: it would add a recursion circuit to audit (threat 1) and put a proving race on the mining path.
  Throughput is set by the measured proof size; aggregation can come later as its own audited proof version.
- Nodes check nullifiers against the spent set and append commitments.
- Without proofs a 2-input, 2-output transaction is about 4,730 B; with its proof it is larger, so fewer than 169
  fit a block (840 per 10 minutes). The number is known once proofs are measured.
- The nullifier set grows at most ~5.6 GB per year and is never pruned.
- Validating nodes keep the tree frontier, nullifier set and headers. Archive nodes keep ciphertexts for scanning.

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
- A transaction is relayed only after its proof verifies. Before verifying: the fee must meet the floor. A peer
  that sends an invalid proof is disconnected and banned for a time; each peer has a verification budget.
- Releases are dual-signed.

## Wallets (most secure mode only)

- All proving and scanning happen locally. No third-party provers or scanners.
- Hardware wallet flow: the host sends the recipient's address, the amounts and the fee. The device makes each
  output itself: it encapsulates to the recipient's ML-KEM key, derives the note, encrypts it and computes the
  commitment, so a hostile host cannot send coins to an owner tag with a ciphertext its owner cannot open. It shows
  amount, fee and recipient fingerprint, signs, and returns the outputs and signature. The host proves.
- Slow local proving: wipe secrets after proving, lock prover memory or require encrypted swap, accept anchors from
  the last ~500 blocks (about 16.7 hours) and retry after a reorg, audit the prover, test that proving time does not depend on secrets,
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

1. External cryptographer review of the spec and threat model.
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
| 2026-12-06 | 1-16 inputs, 2-16 outputs (provisional) | Bounded shapes; set with proof benchmarks |
