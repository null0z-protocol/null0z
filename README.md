# Null0z

Null0z: a private, post-quantum payment and routing protocol.

Payments are routed in layers through three relays, which the chain pays from each block's reward. They are private by
default, with a public balance beside them. No elliptic curves are used. This repository holds the node, the miner, the
command-line wallet, the contracts' kit and the protocol specification, written in Rust. The desktop and Android apps
are in [null0z-apps](https://github.com/null0z-protocol/null0z-apps).

Website: [null0z.org](https://null0z.org). Explorer: [explorer.null0z.org](https://explorer.null0z.org). X:
[@Null0z](https://x.com/Null0z). Discord: [discord.gg/T7kuRMAeT7](https://discord.gg/T7kuRMAeT7). Telegram:
[t.me/null0z_protocol](https://t.me/null0z_protocol)

## Design

- **Signatures:** ML-DSA-87 (FIPS 204). Every address also commits to an SLH-DSA (FIPS 205) key, the fallback if ML-DSA
  is broken.
- **Encryption to a receiver:** ML-KEM-1024 (FIPS 203), then AES-256-GCM.
- **Hashing:** SHAKE256 as TupleHash256 with a tag for each use. Every output carries a second commitment under
  BLAKE2b-512, the fallback if SHAKE256 is broken.
- **Shielded payments:** a payment publishes nullifiers, commitments, ciphertexts and one proof. The proof shows that
  the notes spent exist and belong to the spender, that the amounts balance, and that the spender's ML-DSA-87 signature
  over the transaction verifies. It is hash-based: forging one takes about 2^256 hash queries classically and about
  2^129 quantum queries. For two notes in and two out it is about 645 kB, takes 5.3 to 5.5 s and 0.75 GB of memory to
  make on a 16-thread desktop processor, and 0.3 s to verify.
- **Transparent pool:** optional public addresses and coins, with shielding and unshielding between the pools, and
  addresses that any k of n keys sign for.
- **Tokens and NFTs:** issued on the chain, held in the open or, unless marked public only, in a private note, and
  given, offered and sold from the wallet.
- **Contracts:** in the open, short programs that allow or refuse a transaction, and WebAssembly programs with a store
  of their own. In private, a rule of up to 4,096 steps that owns notes: only those who hold the contract see its rule
  and its state, or that it was called. What a note of it holds is seen by them and by the person that note goes back
  to.
- **Swaps:** a note locked to a secret, for atomic swaps with Bitcoin, Litecoin and EVM chains, and for escrow.
- **Consensus:** relays bonded on the chain make the blocks, one every 10 seconds, and vote them final. Miners' blocks
  run beside them and pay the miners' rewards. A block is final once relays
  with more than two thirds of the bonded coins that count have voted for it, and it is never left, whatever work
  another chain has. A relay that signs two votes against each other loses part of its bond or all of it. Votes begin at
  a height a release sets: block 4,300 on the public test network, block 60 in the 5-second build, none set in the
  standard one. Relays make the blocks from block 8,100 on the public test network.
- **Block size:** 20 MB without proofs and 40 MB of proofs, about 62 private payments of two notes. Public payments have
  up to 12 MB of the 20, about 1,611 of one coin each. Nodes relay from a fee of 0.00001 NLZ, more for larger
  transactions.
- **Wallet:** a 24-word backup, memos, savings that a second wallet can recover after a lock, disclosure of single
  payments to a third party, and signing in to a site with an address of its own for each.
- **Network:** every link is encrypted with ML-KEM-1024 and AES-256-GCM. A wallet sends a payment in a wrapped packet
  through three relays registered on the chain by a bond, unless told to hand it straight to a node (`--direct`). With a
  node on another machine it also reads the chain through them, after its first run and while they answer, so the node
  does not see the wallet's network address. A payment with a private part waits a random time at each relay. A public
  one does not. The last relay tells either kind to all its peers. A payment handed straight to a node spreads by
  Dandelion++.
- **Proxies:** nodes and wallets can connect through a SOCKS5 proxy such as Tor's.

The full design is in [docs/spec.md](docs/spec.md).

## Main network

The main network starts with the coin described here. The code and [docs/spec.md](docs/spec.md) hold the schedule before
it, and the test network has rewards of its own.

- **Relays:** every relay is a validator. Staking means running a relay with coins of one's own. It votes blocks final
  and, where others can reach it, carries payments, and it is paid in new coins. A relay answers with its own coins
  alone: it loses part of them or all if it signs two votes against each other, and being off costs it pay and no coins.
- **Bond:** one coin at first, about 11 after a year, 16 after two and 23 after ten.
- **Mining:** no premine; every coin is issued by a block. Once it has risen over the first weeks, 3,000 new coins a day
  are for miners and relays: 30% go to the miner and 70% to the relay the miner names. What no relay is named for is
  kept for relays later. Mining runs on ordinary processors, under RandomX with settings of its own. It is planned for
  a year at most; then the miners' part ends.
- **First relays:** the foundation runs most of them, with bonds from the treasury that are locked for four years.
- **Blocks:** one every 10 seconds, with payments or without.
- **Treasury:** 6.9% of all new coins, for four years.
- **Supply:** 21 million, the treasury's coins among them, then a tail of 31,500 coins a year.

## Status

A public test network runs; its coins have no value.

It runs protocol 23. Its relays make a block every 10 seconds from block 8,100 and vote it final; mining goes on beside
them, with rewards of its own: see [docs/spec.md](docs/spec.md). Signed releases have the desktop app for Windows, the
command-line programs for Windows and Linux, and the wallet for Android. Planned work is on the
[roadmap](https://null0z.org/technology#roadmap).

The public test network's first nodes, each also a relay on the same port, are
`5.180.151.214:18445=9d8623d35a3aed44bb54378f34a5e84fc16ceae79493b3d0ecbbbc8ab75769e3`,
`77.216.251.212:18445=1f054ba6578664a6ce990f6e838b4fa08568ead6eefc97f11ed18c2242070029` and
`68.164.5.219:18445=9488cda017da1892e635a222aae5f7530e86e25dd82743f212171dcac37b4c79` (address, then the node's name).
[docs/running.md](docs/running.md) says how to join it. A server joins as node and relay with one script,
[null0z.org/setup-server.sh](https://null0z.org/setup-server.sh) (steps: [Run a
server](https://null0z.org/docs#server)). Signed programs are on [Downloads](https://null0z.org/downloads).

## Building

Requirements:

- Rust, at the version pinned in `rust-toolchain.toml`
- a C++ compiler (MinGW-w64 on Windows) and CMake, which build RandomX
- an x86-64 processor with AVX2, PCLMULQDQ and AES

The programs build on Windows (`x86_64-pc-windows-gnu`) and on Linux (Ubuntu 24.04). Each push to `main` is built on
both, and on Linux it is tested, a node mines and a wallet reads its chain (`.github/workflows`).

```
git clone https://github.com/null0z-protocol/null0z
cd null0z
cargo build --release --features test-network -p node -p wallet --target-dir target/test-network
```

This gives `node` and `wallet` in `target/test-network/release`. Replace `test-network` with `public-test-network` for
the public test network's build, or leave the feature out for the standard parameters. The three builds use different
consensus parameters and cannot share a chain.

On Windows, once that build has fetched the crates, `tools\start.cmd` builds the test programs and opens a wallet, from
which a node can be started, mining or not.

## Running

```
wallet new > my.words
wallet address 0 < my.words > my.addr
node chain 127.0.0.1:18444 --mine my.addr
wallet balance my.store 127.0.0.1:18444 < my.words
```

`my.words` holds the 24 words that control the wallet. [docs/running.md](docs/running.md) describes every option of the
node and every wallet command.

## Tests

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
cargo vet
```

The contracts' kit is a workspace of its own, built for the chain's machine:

```
cd kit
rustup target add wasm32-unknown-unknown
cargo test -p tests
```

The hashes and key generation are tested against NIST and RFC vectors, RandomX against its reference interpreter.
[CONTRIBUTING.md](CONTRIBUTING.md) says what a pull request needs.

## Repository layout

| Path | Contents |
|---|---|
| `crates/hash`, `keys`, `note`, `tree` | Hashing, keys and addresses, notes and commitments, the commitment tree |
| `crates/tx`, `spend`, `proof` | Transactions, the statement a payment proves, and its proof |
| `crates/contract`, `machine`, `calls`, `rule`, `nft` | Contracts that allow or refuse, the machine full contracts run on and what their calls do, private contracts, the form of an NFT |
| `crates/money`, `coinbase`, `chain`, `state`, `forks`, `store` | Issuance, mining rewards and relays' pay, headers and difficulty, block rules, chain selection, storage |
| `crates/finality` | Blocks made final by relays' votes: on from block 4,300 of the public test network and block 60 in the 5-second build, off in the standard one |
| `crates/mempool`, `link`, `peer`, `route`, `randomx` | Waiting transactions, the encrypted link, messages between nodes, wrapped packets, RandomX |
| `crates/rpc`, `login` | JSON-RPC in Bitcoin Core's form, and signing in to a site |
| `crates/node`, `wallet`, `start`, `explorer` | The programs |
| `kit` | What full contracts are written with, and four of them: a token, a pool, a market and a draw |
| `vendor` | The fork of Plonky3 that the proof is built on, and RandomX with the chain's settings |
| `docs` | The specification, measurements and how to run the programs |
| `release` | The public test network's release for Windows: `Console.cmd` (wallet, node and miner), `Node.cmd`, `Miner.cmd`, `Wallet.cmd`, the first peers, the current chain, the release key, the apps' commit, a note, and `make.cmd`, which builds and packs it |
| `tools` | For developers: `start.cmd` and `start-public.cmd` (one click: build and run on the 5-second or the public test network), `fuzz` (fuzzing targets, `cargo fuzz`), `supply-chain` (dependency audits, `cargo vet`), `linux-release.sh` (the Linux release), and the scripts that keep a machine on the released version |
| `.cargo`, `.github`, `.rustfmt.toml`, `.clippy.toml`, `.deny.toml` | Build settings, the builds and tests, code layout, lints, the dependency policy (`cargo deny`) |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` | The workspace, its exact dependencies, the compiler version |

## Documentation

- [docs/spec.md](docs/spec.md): the protocol specification
- [docs/running.md](docs/running.md): running a node, mining and the wallet
- [docs/benchmarks.md](docs/benchmarks.md): measurements of earlier proof systems
- [docs/block.md](docs/block.md): what a block holds, its limits and the order it is checked in
- [docs/difficulty.md](docs/difficulty.md): difficulty when a large miner comes and goes
- [docs/network.md](docs/network.md): relays, packets, checks and pay
- [docs/contracts.md](docs/contracts.md): contracts that allow or refuse a transaction, and those ready to use
- [docs/full-contracts.md](docs/full-contracts.md): contracts with a store of their own
- [docs/nfts.md](docs/nfts.md): making NFTs that every wallet shows
- [docs/exchanges.md](docs/exchanges.md): deposits and withdrawals for an exchange
- [docs/randomx.md](docs/randomx.md): RandomX's settings
- [docs/limits.md](docs/limits.md): what a user has to trust, and what is still classical
- [docs/zero-knowledge-binary.md](docs/zero-knowledge-binary.md): how the proof hides the spender's secrets
- [null0z.org/technology](https://null0z.org/technology): an overview of the protocol

## Security

Report a fault privately, through this repository's Security tab ("Report a vulnerability"), not in an issue. Say the
commit, what an attacker gains, and how to show it.

## License

MIT: see [LICENSE](LICENSE). `vendor/plonky3` and the RandomX library keep their own licences.
