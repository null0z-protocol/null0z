# Spec: post-quantum private proof-of-work coin

The owner's design as given on 2026-12-06. Problems found in it are in `review.md`; decisions taken on them are
recorded here when the owner makes them.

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

- 600-second block target, 50-coin initial subsidy, halving every 210,000 blocks, 10^-8 smallest unit, 100-block
  coinbase maturity.
- No pre-mine.
- Difficulty recalculated every block (weighted moving average), so a small new chain cannot stall.
- Coinbase amounts are public, so total issuance can be audited.
- Open decision: a strict ~21M cap, or a tail emission of 0.6 coin per block from block 1,470,000 (era 8, about 28
  years after launch, when supply is 20,835,937.5). The tail adds 31,536 coins a year (~0.15% and falling).
  Recommended: tail emission, because fee-only security is unproven and fees cannot be seen on a privacy chain.

## Cryptographic stack

| Function | Primitive | Standard |
|---|---|---|
| Commitments, Merkle tree, nullifiers, block IDs | SHAKE256, 512-bit output | FIPS 202 |
| Stealth payments | ML-KEM-1024 | FIPS 203 |
| Spend authorization | ML-DSA-87, verified inside the proof | FIPS 204 |
| Backup authorization | SLH-DSA-SHAKE-256 | FIPS 205 |
| Note encryption | AES-256-GCM, key derived with SHAKE256 | FIPS 197, SP 800-38D |
| Validity proofs | STARK (FRI) built only on SHAKE256 | no NIST ZK standard exists |
| Node transport | ML-KEM-1024 + AES-256-GCM | FIPS 203 |
| Release signing | ML-DSA-87 plus SLH-DSA dual signature | FIPS 204, 205 |
| Proof of work | RandomX-style, SHAKE256-512 block ID | n/a |

- Why 512-bit digests: STARK soundness rests on collision resistance. NIST rates collisions on a 256-bit hash at
  category 2 and on a 384-bit hash at category 4, so only 512-bit outputs match category 5.
- Proof soundness target: 128 bits against quantum provers, using proven (not conjectured) FRI bounds.
- Domain separation: every SHAKE256 call starts with a fixed tag (cm, nf, owner, node, enc, ...).
  Implemented as TupleHash256 (SP 800-185) with the tag as customization string: `crates/hash`.

## Keys and addresses

- One 256-bit seed (24-word mnemonic) derives everything with SHAKE256:
  - Spend keys: an ML-DSA-87 key pair and an SLH-DSA key pair, kept on a hardware wallet or offline device.
  - Nullifier key `nk`: 64 bytes.
  - View key: an ML-KEM-1024 key pair, with more pairs for subaddresses.
- Owner tag = SHAKE256(owner, ML-DSA public key, SLH-DSA public key, nk). Committing to both keys from genesis lets
  a later proof-format version switch authorization to SLH-DSA without migrating coins.
- Spend public keys never appear on chain, only inside hashes.
- Address = ML-KEM encapsulation key (1,568 B) + owner tag (64 B) + checksum, about 1.6 KB, exchanged by QR code
  or payment link, with a 32-byte fingerprint shown for confirmation.

Payment:

1. The sender encapsulates to the recipient's view key, producing a 1,568-byte ciphertext and a shared secret.
2. The encryption key and note randomness `r` are derived from the shared secret.
3. The note (value, rho, 512-byte memo) is encrypted with AES-256-GCM.
4. The commitment is `cm = SHAKE256-512(cm, value, owner tag, rho, r)`.

Receiving: decapsulate every output and try to decrypt it. Monero-style view tags do not help, because computing
the tag already needs the shared secret, which costs a full decapsulation. Cost: one decapsulation per output per
active view key.

## Transaction and spend circuit

Public fields: version (2 B), anchor (a recent commitment-tree root, 64 B), nullifiers (64 B each), output
commitments (64 B each), output ciphertexts (~2.2 KB each), fee (8 B, public), proof (relayed with the
transaction, dropped after block aggregation). The signature is a private witness and is never published.

The STARK proves, for each input:

1. The commitment is a leaf under the anchor (binary Merkle tree, depth 32).
2. The commitment opening is correct.
3. The owner tag is correct.
4. A valid ML-DSA-87 signature over the transaction hash.
5. `nf = SHAKE256-512(nf, nk, rho)`.

And for the whole transaction:

- Each output value is in [0, 2^64).
- Inputs = outputs + fee, checked as integers with explicit carries (no field wraparound).
- Each output's `rho = H(first nullifier, output index)`, so nullifiers are unique.
- At least 2 outputs and standardized fee steps, to reduce metadata.

Open decisions: the proof field (ML-DSA needs arithmetic mod 8,380,417, Keccak suits binary fields; benchmark
Plonky3, Binius, Stwo), and the authorization inside the proof (ML-DSA-87 or SLH-DSA).

## Blocks

- Bitcoin's 4,000,000 weight-unit limit.
- The miner recursively aggregates all transaction proofs into one block proof (estimated 100-300 KB, to be
  benchmarked; counts toward weight).
- Nodes verify one proof per block, check nullifiers against the spent set and append commitments.
- A 2-input, 2-output transaction stores about 4,750 B, so ~840 transactions per block (~1.4 tx/s).
- The nullifier set grows ~5.6 GB per year at full blocks and is never pruned.
- Validating nodes keep the tree frontier, nullifier set and headers. Archive nodes keep ciphertexts for scanning.

## Consensus

- RandomX-style CPU proof of work; the block ID is SHAKE256-512(header).
- Grover's algorithm gives quantum miners no practical advantage, and difficulty adjusts.
- Open decision: exact Monero RandomX (merge mining with Monero, strong 51% resistance from launch; recommended),
  or a SHAKE256-modified RandomX (fully NIST-hashed, but starts with a tiny hashrate).

## Network

ML-KEM-1024 encrypted peer links, optional ML-DSA-87 node identities, Dandelion++ relay, native Tor and I2P (their
crypto is classical; the inner ML-KEM layer protects content), proofs verified before relaying, dual-signed releases.

## Wallets (most secure mode only)

- All proving and scanning happen locally. No third-party provers or scanners.
- Hardware wallet flow: the host sends the output openings and fee; the device recomputes the commitments and the
  transaction hash itself (no blind signing), shows amount, fee and recipient fingerprint, and signs. The host then
  proves with the signature as a private witness.
- Slow local proving: wipe secrets after proving, lock prover memory or require encrypted swap, accept anchors from
  the last ~100 blocks and retry after a reorg, audit the prover, test that proving time does not depend on secrets,
  show progress so users do not turn to custodial shortcuts.

## Threat model priorities

1. Circuit soundness bug, so invisible inflation: formal verification of balance, range and nullifier constraints,
   two independent audits, an inflation bug bounty, public coinbase.
2. 51% attacks while hashrate is small: merge mining, per-block difficulty, confirmation guidance.
3. Quantum attacks (Shor, harvest-now-decrypt-later): no EC anywhere, dual-key owner tags as a lattice hedge.
4. Chain analysis and network observers: full-chain membership (no decoys), standard shapes, Dandelion++, Tor/I2P.
5. Adoption: slowness pushing users to custodial services shrinks the anonymity set.

## Roadmap

1. External cryptographer review of the spec and threat model.
2. Prover benchmarks on 2-3 proof systems.
3. Reference implementation starting from Monero's codebase, with all EC replaced.
4. Formal verification and two independent audits.
5. Public testnet for at least 6 months with an inflation bug bounty.
6. Mainnet with no pre-mine.

## Prior art

Abelian (lattice-based PoW privacy coin), QRL 2.0 (ML-DSA-87, proof of stake, no privacy), Monero (FCMP++,
elliptic-curve based), Zcash (post-quantum migration in progress).
