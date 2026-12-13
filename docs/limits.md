# Limits, trust and claims

What a user of Null0z has to trust, what is still classical, what is not finished, and which claims are settled
and which are provisional. Written 2026-12-12 against the code at that date; `docs/state.md` has the detail.

## Who holds which keys

| Key | Held by | What it can do |
|---|---|---|
| Release key of the public test network (`release/testnet-1.key`, ML-DSA-87 and SLH-DSA, both needed) | The project, its words kept offline | Sign programs that `wallet release-check` accepts. It cannot touch coins or the chain. |
| Release key of the main network | Not made | Made offline before launch, its words never on a networked machine. |
| Treasury address (6.9% of the subsidy for four years, `money::treasury`) | A placeholder | Nothing yet. A real address is set before any network with value. |
| Node identity keys (ML-DSA-87, file `identity`) | Each node's operator | Prove a node is the one a peer named (`release/peers` pins three). A key lost lets one impersonate that node to peers that pin it, nothing more. |
| Relay bonds (`wallet relay-bond`) | Each relay's operator | Register a relay on the chain for paths; the bond returns at its term. |
| Spend keys, view keys, `nk` | Each wallet, from its 24 words | Everything over that wallet's coins. There is no master view key, no freeze, no key escrow. |

## Servers the project runs

Three nodes of the public test network, all named with their identity in `release/peers`:

| Place | Role |
|---|---|
| `5.180.151.214:18445` | Archive node and relay. Does not mine. |
| `77.216.251.212:18445` | Archive node and relay. Does not mine. |
| `68.164.5.219:18445` | Relay. Does not mine. |

Also `null0z.org` (the site) and `explorer.null0z.org` (the explorer, fed by a reader that follows one node as a
peer; it is no part of the protocol). A node or wallet needs none of these: any node can be named instead, and
the chain is checked by work and rules, not by who served it.

## What is still classical, and what is not

Nothing in the coin's own protocol uses an elliptic curve or RSA: addresses, notes and links use ML-KEM-1024;
signatures use ML-DSA-87, with SLH-DSA beside it for releases and, from a height not yet set, transparent
spends; hashing is SHAKE256 (TupleHash) with SHA-512 for the second commitment; encryption is AES-256-GCM. The
proof is hash-based (WHIR over binary fields, Keccak Merkle trees).

Classical, and outside the coin's guarantees:

- **Tor** (`--tor`, optional). Its circuits are keyed with X25519: recorded traffic can later show who reached
  whom. The coin's own three-relay paths, on ML-KEM links, are what the privacy of payments and reads rests on.
- **Monero, when merge mining.** A merge-mined block carries a Monero block whose work counts; the node checks
  that block's hash and the Keccak commitment in its coinbase, and no Monero signature. A break of Monero's
  curves does not reach Null0z's coins.
- **The site and the downloads** go over TLS as browsers make it. The programs' signatures, checked with
  `release-check`, do not rest on it.

## The security figure and its assumption

A payment's proof has a soundness error of at most **2^-192.5 classically**, in the Johnson-bound regime, and
**about 2^-96 against quantum query attacks** (t^2 * eps in the quantum random-oracle model; `proof::BITS` is
192). Protocol 14 raises it to 2^-256 and about 2^-128. The setting was chosen for size and speed against the
spec's 256 and is the owner's to confirm. That figure is:

- **Proven, not conjectured.** The proximity regime is list decoding up to the Johnson bound
  (`BinaryWhirProfile::proven_list_decoding`), where mutual correlated agreement is a theorem. The capacity
  regime, which rests on a conjecture refuted for binary domains, is not used.
- **Settings**: code rate 1/16 (`RATE` 4), first fold 5, 14 to 15 bits of grinding before each query phase (15, 15, 14, 15 in the prover's report),
  challenges in GF(2^320), Merkle trees of Keccak-f[1600] with 512-bit digests, the transcript hashed with
  SHAKE256.
- **The bound and the decoding list.** The figure is the commitment's opening with every error term its
  schedule charges. The initial commitment takes no out-of-domain samples (`commitment_ood` off), so the protocol
  around it pays the size of the decoding list (ePrint 2026/1329, Appendix C, Remark 11): at rate 1/16 and the
  Johnson regime's proximity that list is at most 1/(2η√ρ) ≈ 160, 7.3 bits. The code already charges the list
  on every term where a member of it matters; only the proximity (query) terms are left uncharged, and they do
  not depend on the list. So the figure holds as 2^-192.5; an earlier reading took the list off the whole term
  and gave 2^-184.7. As built, the out-of-domain sample would be drawn in `open`, after the other challenges,
  and would bind nothing; it is left off.
- **The merge.** A merge checks payment proofs inside a circuit and runs Fiat-Shamir there; its in-circuit
  hashes are treated as the random oracle, the standard heuristic for recursive proofs.
- **Against a quantum prover.** The proof is made non-interactive by Fiat-Shamir over SHAKE256. In the quantum
  random-oracle model a prover searching for a transcript that passes gains a quadratic speedup (Grover), so
  the bits of soundness roughly halve, and the bits bought by grinding halve with them: 2^-192.5 classically is
  about 2^-96 against quantum query attacks. NIST's category 3 is only a comparison here: AES-192, its
  reference, also falls to about 2^96 work under Grover, so the figure matches category 3 and is no claim of
  category 5's strength. At `BITS` 256 the quantum figure would be about 2^-128.
- **Hiding** (zero knowledge) rests on masks in rows and columns the constraints do not read, and on a fold and
  part size the prover refuses to go below; those minimums were found by a rank test (`zk_rank`), measured,
  not proven.

## Claims, settled and provisional

| Claim | Status |
|---|---|
| Money supply: Bitcoin's curve at 300 s blocks, tail 0.3, genesis pays nothing | Settled |
| Treasury 6.9% for four years | Settled in rule; the address is a placeholder |
| No elliptic curves in the protocol | Settled |
| Shielded pool by default, optional transparent pool | Settled (2026-12-07) |
| Proof soundness error at most 2^-192.5 classically, about 2^-96 against quantum query attacks (see above) | Provisional; 2^-256 and about 2^-128 from protocol 14 |
| Block limits: 20 MB without proofs, 40 MB of proofs | Provisional |
| Merged proofs in place of a block's payments' proofs (`docs/block.md`) | Built and run between nodes; provisional |
| Fee floor (1,000 units, 0.00001 coin, for 2 outputs, steps for 4 and 16) | Provisional |
| Difficulty: ASERT, one-hour half-life, falling within a long wait | Built (protocol 4); numbers provisional |
| Proof of work: RandomX in light mode, Monero's key schedule; merge mining with Monero | Built; a run with a real `P2Pool` not done |
| Dandelion++ first leg, three-relay paths for payments and for reads | Built (protocols 3 to 5); numbers provisional |
| Relays registered by bond | Built; the relays' pool and an equal weekly pay built (protocol 7), the checks that take pay away not built |
| Transparent spends signed under SLH-DSA too, from a height | Built; no height set |
| Savings a backup wallet can recover (a year's lock) | Built; numbers provisional |
| Payment channels and hubs in the transparent pool | Built and run on the test network; provisional |
| Reproducible release builds (`release/make.cmd`, `BUILDINFO.txt`) | Built 2026-12-12: the same commit built in two directories gave the same bytes; another machine not yet compared |

## Not finished

From `docs/state.md`, "The whole plan: what is not built", the parts that bear on trust:

- The nullifier set kept on disk: it is in memory, and full blocks outgrow a 4 GB node in one to two years.
- The checks behind relay pay; paying a relay privately; circuits that stay up; send-time padding.
- The SLH-DSA proof version for the shielded pool, and a rehearsal of the whole switch.
- A second key agreement (HQC) beside ML-KEM.
- The main network's release key and the treasury's real address.
- A desktop app; swaps; a hardware-wallet protocol.
- A coverage-led fuzzer run for days against the verifiers, blocks and messages.
- Outside review of the circuit and the prover, formal verification of the circuit's balance, range and
  nullifier rules, and a long public test network.
