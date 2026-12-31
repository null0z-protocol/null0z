# Limits, trust and claims

What a user of Null0z has to trust, what is still classical, and what each claim rests on, as of release 31 (protocol
23). Planned work is on the [roadmap](https://null0z.org/technology#roadmap).

## Who holds which keys

| Key | Held by | What it can do |
|---|---|---|
| Release key of the public test network (`release/testnet-1.key`, ML-DSA-87 and SLH-DSA, both needed) | The project; its words lie on the computer that makes the releases | Sign programs that `wallet release-check` accepts, from release 26b on; the key before it signed those up to 26. It cannot touch coins or the chain. |
| Release key of the main network | Not made | A build for that network refuses every release check. |
| Treasury address (6.9% of the subsidy for four years, `money::treasury`) | A placeholder whose seed is public (`coinbase::TREASURY`) | Anyone can spend what it is paid, once it matures. The test networks' coins have no value. |
| Node identity keys (ML-DSA-87, file `identity`) | Each node's operator | Prove that a node is the one a peer named (`release/peers` names three), and sign as the relay it is, its votes on blocks and the blocks it makes included. Whoever has one can pose as that node and, for a relay, cost it the pay still held and, by two votes against each other, part of its bond or all of it. |
| Relay bonds (`wallet relay-bond`) | Each relay's owner, in a wallet | Register a relay on the chain. The chain holds the bond for a term of 26 periods, on the public test network from block 5,388 of one period, and renews it, unless its owner ends it, it holds too little, or checks were reported for a quarter of the relay's last period or more and it passed none while another relay passed one. Too little is less than the bond then asked; with terms of one period, less than that and less than it was posted or last renewed with. Two votes against each other cost it at least a hundredth of the bond, and all of it if relays with a third of the bonded coins did the same. |
| Spend keys, view keys, `nk` | Each wallet, from its 24 words | Everything over that wallet's coins. There is no master view key, no freeze of NLZ and no key escrow. |

A token's marks are fixed when it is made: Public only, which keeps it out of the private balance, or Freezable, which
is public only as well. No rule of this release lets an issuer freeze or take back a coin.

## Servers the project runs

`release/peers` names three nodes of the public test network that the project runs, each with its identity:

| Place | Role |
|---|---|
| `5.180.151.214:18445` | Archive node and relay. Does not mine. |
| `77.216.251.212:18445` | Archive node and relay. Does not mine. |
| `68.164.5.219:18445` | Relay. Does not mine. |

Also `null0z.org` (the site) and `explorer.null0z.org` (the explorer, fed by a reader that follows one node as a peer;
it is no part of the protocol). A node or wallet needs none of these: any node can be named instead, and the chain is
checked by work, the relays' votes and the rules, not by who served it. A path takes three relays. A party with a share
f of the relays holds both ends of about f² of all paths. A wallet keeps three first relays for 60 days, so for one
whose first relay in use is that party's it is about f. On the public test network one operator runs every relay.

## Who makes a block, and who makes it final

On the public test network the relays make the blocks that carry payments from block 8,100, one every 10 seconds. Each
is built on the final block before it. Miners' blocks run beside them, chosen by their work, and pay the miners' rewards
once a relay's block takes them in. Before that block, and in the other two builds, miners make every block.

More than two thirds of the bonded coins that count make a block final. So relays with a third of them or more can keep
blocks from becoming final, by staying silent. Where miners make every block, blocks then go on by work. Where relays
make them, none of theirs comes until enough are back. Mined blocks carry payments again after 15 minutes without a
final block, 10 on the public test network, or after an hour if the last final block was a mined one. Two blocks can be
final after the same one only if relays with more than a third signed votes against each other. Whoever holds two such
votes of a relay can have its bond cut.

On the public test network votes are on trial. A relay there votes beside relays its operator has not named (the file
`ours`) only while their coins change no count of votes. It takes no block that one of those proposes: that relay's turn
passes. With more than that among them it gives no vote. One operator runs every relay: it makes the blocks, and its
votes decide what is final.

## What is still classical, and what is not

Nothing in the protocol uses an elliptic curve or RSA. Private addresses, notes, links and packets use ML-KEM-1024,
alone. Signatures use ML-DSA-87, with SLH-DSA beside it for releases and for addresses that k of n keys sign for. Every
address of a wallet also commits to an SLH-DSA key, which spends of public coins show as well from a height a release
names (`tx::BOTH_FROM`; none is named). A private payment rests on ML-DSA-87 alone. Hashing is SHAKE256 (TupleHash256),
with BLAKE2b-512 as the second hash of commitments and addresses. Encryption is AES-256-GCM. The proof is hash-based
(WHIR over binary fields, Keccak Merkle trees).

Classical, and outside the protocol's guarantees:

- **Tor** (`--tor`, optional). Its circuits are keyed with X25519: recorded traffic can later show who reached whom. The
  privacy of payments and reads rests on paths of three relays over ML-KEM-1024 links.
- **The site, the downloads and sites a wallet signs in to** go over ordinary TLS, whose certificates are classical. The
  signatures of the Windows and Linux programs, checked with `release-check`, do not rest on it.
- **The Android package** is signed as Android asks, by a certificate.
- **The other chain of a swap** keeps its own signatures.

## The security figure and its assumption

Forging a payment's proof takes about **2^256 hash queries classically** and about **2^129 quantum queries**. The
soundness error is at most 2^-256, in the Johnson-bound regime (`proof::BITS`).

- **Proven, not conjectured.** The proximity regime is list decoding up to the Johnson bound
  (`BinaryWhirProfile::proven_list_decoding`). The capacity regime, which rests on a conjecture refuted for binary
  domains, is not used.
- **Settings.** Code rate 1/16 (`RATE`), first fold 5 (`FOLD`), challenges in GF(2^320), Merkle trees of Keccak-f[1600]
  with 512-bit digests, the transcript hashed with SHAKE256.
- **Against a quantum prover.** The proof is made non-interactive by Fiat-Shamir. In the quantum random-oracle model a
  search for a transcript that passes gains a quadratic speedup (Chiesa, Manohar and Spooner 2019, Theorem 8.6), so the
  bits roughly halve. The theorem counts the worst single round, whose error is 2^-258.1 here, which gives about 2^129
  quantum queries. The 2^-256 above bounds all rounds together.
- **Hiding** (zero knowledge) rests on masks, random gates and salted leaves, all drawn from the operating system or
  from seeds it gives. [zero-knowledge-binary.md](zero-knowledge-binary.md) gives the construction, what is proven of it
  and what is measured.
- **Review.** The circuit and the prover have had no outside review, and the circuit's balance, range and nullifier
  rules no formal verification.

## What each claim rests on

| Claim | Status |
|---|---|
| Supply in the code: Bitcoin's curve at 300-second blocks, then a tail of 0.3; the main network's is in the [README](../README.md#main-network) | Runs |
| No premine: block 0 pays nothing, and every coin is issued by a block (`money::subsidy`) | Settled |
| Treasury in the code: 6.9% of the subsidy for four years, 724,498 NLZ in all (`money::treasury`) | Runs |
| No elliptic curves in the protocol | Settled |
| Private balance by default, a public one beside it | Settled |
| Proof: 2^256 hash queries classically, about 2^129 quantum | Runs |
| Block limits: 20 MB without proofs, 12 MB of it for what is public; 40 MB of proofs | Runs; provisional |
| Each payment carries its own proof; a block that carries a merge is refused (`docs/block.md`) | Runs |
| Least fee nodes relay: 0.00001 NLZ for 2 private outputs, more for 4 and 16 and for a public payment's size | Runs; provisional |
| Difficulty: ASERT, a half-life of 36 targets (4 up to block 288), falling within a long wait | Runs; numbers provisional |
| Mining: RandomX 2.0.1 with settings of its own, light or fast mode (`docs/randomx.md`) | Runs; settings provisional |
| Paths of three relays for payments and reads; Dandelion++ for a payment handed straight to a node | Runs; numbers provisional |
| Relays registered by bond, checked by each other and paid by those checks | Runs; numbers provisional |
| Tokens, NFTs and contracts, public and private | Runs |
| Atomic swaps with Bitcoin, Litecoin and EVM chains, and escrow | In the `wallet` program |
| Relays make the blocks, one every 10 seconds, each final before the next is built (`money::RELAYS_FROM`) | On from block 8,100 of the public test network, on trial; off in the other two builds; numbers provisional |
| Mined blocks: the valid chain with the most work holds, but none that leaves a final block; a node goes back more than 288 blocks only for twice the work | Runs |
| Final blocks by the votes of bonded relays (`money::VOTES_FROM`) | On from block 4,300 of the public test network, on trial, and from block 60 in the 5-second build; off in the standard one |
| Savings a backup wallet can recover after a lock: a year, a day on the public test network | In the command-line wallet; numbers provisional |
| Desktop app for Windows, an app for Android, and the wallet and node for Windows and Linux | Released, signed |
| Release builds that anyone can make again (`release/make.cmd`, `tools/linux-release.sh`, `BUILDINFO.txt`) | GitHub's builds of release 28's programs are the same to the byte |

## What a node and a wallet hold

- **A node** keeps the set of nullifiers in memory, and it grows with every private payment.
- **A wallet** checks headers' rules and work itself (a phone, on its first reading, the newest ones and a drawn quarter
  of the rest) and does not check payments' proofs. It cannot know of a chain it is not shown. On its first reading it
  depends on the nodes it names, of which one honest one is enough. After that it reads through three relays while they
  answer, and the last of them answers its questions. If none does, it reads from the node itself, except for a payment,
  which waits. A node on the same computer is asked directly. Where relays vote, a wallet that comes back takes the word
  of relays with more than two thirds of the bonded coins, by its own list of them, in place of the work of the blocks
  up to the newest final one. It still reads those blocks and checks every other rule, and it does so only if its own
  last block is at most twelve of the relays' pay periods old; on the public test network, while votes are on trial,
  twelve weeks.
- **Keys** are held by the wallet's program. It speaks to no hardware wallet.
- **The 24 words** are the wallet. Whoever has them has the coins, and nothing else recovers them but savings made for a
  backup wallet.
