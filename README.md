# Null0z

Null0z: a private, post-quantum payment and routing protocol.

Payments are routed in layers through three paid relays. They are private by default, with a public balance
beside them, mined by proof of work, and pay the relays. No elliptic curves. This repository holds the node, the
miner, the command-line wallet and the protocol specification, written in Rust.

Website: [null0z.org](https://null0z.org). Explorer: [explorer.null0z.org](https://explorer.null0z.org). X: [@Null0z](https://x.com/Null0z). Discord: [discord.gg/T7kuRMAeT7](https://discord.gg/T7kuRMAeT7). Telegram: [t.me/null0z_protocol](https://t.me/null0z_protocol)

## Design

- **Signatures:** ML-DSA-87 (FIPS 204). Every address also commits to an SLH-DSA (FIPS 205) key, the fallback
  if ML-DSA is broken.
- **Encryption to a receiver:** ML-KEM-1024 (FIPS 203), then AES-256-GCM.
- **Hashing:** SHAKE256 as TupleHash256 with a tag for each use. Every output carries a second commitment
  under BLAKE2b-512, the fallback if SHAKE256 is broken.
- **Shielded payments:** a payment publishes nullifiers, commitments, ciphertexts and one proof. The proof
  shows that the notes spent exist and belong to the spender, that the amounts balance, and that the spender's
  ML-DSA-87 signature over the transaction verifies. It is hash-based: forging one takes about 2^256 hash queries
  classically and about 2^129 quantum queries. For two notes in and two out it is about 645 kB, takes 8 to 9 s to make on
  a 16-thread desktop processor and 0.3 s to verify.
- **Transparent pool:** optional public addresses and coins, with shielding and unshielding between the pools.
- **Proof of work:** RandomX with settings of its own, 300-second blocks, ASERT difficulty from the first block.
- **Supply:** Bitcoin's issuance schedule at 300-second blocks, 20,835,912.5 NLZ, followed by a tail of
  0.3 NLZ a block. No coins exist before the first mined block. For blocks 1 to 419,999, 6.9% of the subsidy
  is paid to a treasury address and 6.9% to the relays' pool, then 10% to the pool.
- **Block size:** 20 MB without proofs and 40 MB of proofs, which hold 62 shielded payments. Public payments have
  4 MB of the 20, room for 537.
- **Wallet:** a 24-word backup, memos, savings that a second wallet can recover after a lock, and disclosure
  of single payments to a third party.
- **Network:** links between nodes are encrypted with ML-KEM-1024 and AES-256-GCM. A wallet sends each payment
  through three relays, registered on the chain by a bond, in a wrapped packet, and, when its node is on
  another machine, reads the chain through them, so the node that serves it does not learn which wallet it is. A private payment waits a random time
  at each relay; a public one then spreads by Dandelion++.
  Nodes and wallets can connect through a SOCKS5 proxy such as Tor's.

The full design is in [docs/spec.md](docs/spec.md).

## Status

A public test network runs; its coins have no value.

What runs: the node, the miner, the wallet, shielded and transparent payments, the relays and their pay,
the desktop app for Windows, and two test builds (5-second blocks for local testing; 60-second blocks for the public test
network). Planned work is on the [roadmap](https://null0z.org/technology#roadmap).

The public test network's first nodes, each also a relay on the same port, are
`5.180.151.214:18445=9d8623d35a3aed44bb54378f34a5e84fc16ceae79493b3d0ecbbbc8ab75769e3`,
`77.216.251.212:18445=1f054ba6578664a6ce990f6e838b4fa08568ead6eefc97f11ed18c2242070029` and
`68.164.5.219:18445=9488cda017da1892e635a222aae5f7530e86e25dd82743f212171dcac37b4c79`
(address, then the node's name).
[docs/running.md](docs/running.md) says how to join it. A server joins as node and relay with one script,
[null0z.org/setup-server.sh](https://null0z.org/setup-server.sh) (steps: [Run a server](https://null0z.org/docs#server)). Signed programs are on
[Downloads](https://null0z.org/downloads).

## Building

Requirements:

- Rust, at the version pinned in `rust-toolchain.toml`
- a C++ compiler and CMake, which build RandomX
- an x86-64 processor with AVX2, PCLMULQDQ and AES (2013 or later)

The programs are built and run on Windows (`x86_64-pc-windows-gnu`) and on Linux (Ubuntu 24.04, x86-64). Each
push is built on Linux, where a node then mines and a wallet reads its chain
(`.github/workflows/linux.yml`); the server setup script is run on a fresh Ubuntu machine on request
(`.github/workflows/server.yml`).

```
git clone https://github.com/null0z-protocol/null0z
cd null0z
cargo build --release --features test-network -p node -p wallet --target-dir target/test-network
```

This gives `node` and `wallet` in `target/test-network/release`. Replace `test-network` with
`public-test-network` for the 60-second build, or leave the feature out for the standard parameters. The three
builds use different consensus parameters and cannot share a chain.

On Windows, `tools\start.cmd` builds the test programs each time it runs (cargo redoes only what changed), makes a wallet and starts a node that mines to
it.

## Running

```
wallet new > my.words
wallet address 0 < my.words > my.addr
node chain 127.0.0.1:18444 --mine my.addr
wallet balance my.store 127.0.0.1:18444 < my.words
```

`my.words` holds the 24 words that control the wallet. [docs/running.md](docs/running.md) describes every
option of the node and every wallet command.

## Tests

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
cargo vet
```

Each primitive is tested against official vectors. The proof tests take several seconds each.

## Repository layout

| Path | Contents |
|---|---|
| `crates/hash`, `keys`, `note`, `tree` | Hashing, keys and addresses, notes and commitments, the commitment tree |
| `crates/tx`, `spend`, `proof` | Transactions, the statement a payment proves, and its proof |
| `crates/money`, `coinbase`, `chain`, `state`, `forks`, `store` | Issuance, mining rewards, headers and difficulty, block rules, chain selection, storage |
| `crates/mempool`, `link`, `peer`, `route`, `randomx` | Waiting transactions, the encrypted link, messages between nodes, wrapped packets, proof of work |
| `crates/node`, `wallet`, `start`, `explorer` | The programs |
| `vendor/plonky3` | The fork of Plonky3 that the proof is built on |
| `docs` | The specification, measurements and how to run the programs |
| `release` | The public test network's release for Windows: `Console.cmd` (wallet, node and miner), `Node.cmd`, `Miner.cmd`, `Wallet.cmd`, the first peers, the release key, a note, and `make.cmd`, which builds and packs it |
| `tools` | For developers: `start.cmd` and `start-public.cmd` (one click: build and run on the 5-second or the public test network), `fuzz` (fuzzing targets, `cargo fuzz`), `supply-chain` (dependency audits, `cargo vet`) |
| `.cargo`, `.github`, `.rustfmt.toml`, `.clippy.toml`, `.deny.toml` | Build settings, the Linux build and tests, code layout, lints, the dependency policy (`cargo deny`) |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` | The workspace, its exact dependencies, the compiler version |

## Documentation

- [docs/spec.md](docs/spec.md): the protocol specification
- [docs/running.md](docs/running.md): running a node, mining and the wallet
- [docs/benchmarks.md](docs/benchmarks.md): measured sizes and times
- [docs/block.md](docs/block.md): what a block holds, its limits and the order it is checked in
- [docs/difficulty.md](docs/difficulty.md): difficulty when a large miner comes and goes
- [docs/nfts.md](docs/nfts.md): making NFTs that every wallet shows
- [docs/limits.md](docs/limits.md): what a user has to trust, what is still classical, what is not finished
- [docs/zero-knowledge-binary.md](docs/zero-knowledge-binary.md): how the proof hides the spender's secrets
- [null0z.org/technology](https://null0z.org/technology): an overview of the protocol

## Security

Report a fault privately, through this repository's Security tab ("Report a vulnerability"), not in an issue. Say the
commit, what an attacker gains, and how to show it.

## License

MIT: see [LICENSE](LICENSE). `vendor/plonky3` and the RandomX library keep their own licences.
