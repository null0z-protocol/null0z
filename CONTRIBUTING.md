# Contributing to Null0z

Null0z (NLZ): a private, post-quantum payment and routing protocol, written in Rust. The design is
`docs/spec.md`; read it before changing consensus code.

## Building

You need Rust (the version is pinned in `rust-toolchain.toml` and rustup installs it), a C and C++ compiler, and
CMake: RandomX is C++.

- **Linux:** `sudo apt install -y build-essential cmake git curl`, then rustup.
- **Windows:** the GNU host (`x86_64-pc-windows-gnu`) with MinGW-w64 and CMake on `PATH`. `.cargo/config.toml`
  links the C++ runtime in.

The processor needs AVX2, AES and PCLMULQDQ (every x86-64 processor since 2013). Without them the prover is
eight times slower.

```
cargo build --release --locked --features public-test-network -p node -p wallet --target-dir target/public-test
```

`docs/running.md` explains how to run a node, mine and use the wallet. The `test-network` feature gives
5-second blocks for testing on your own machine.

## Before a pull request

Every one of these must pass. CI runs them on Ubuntu 24.04.

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --no-fail-fast
cargo deny check
cargo vet --locked
```

The servers' build is not part of the default build, so check it too:

```
cargo clippy -p node -p router --all-targets --features node/circuits,node/public-test-network,router/public-test-network -- -D warnings
cargo test -p node -p router --features node/circuits,node/public-test-network,router/public-test-network -- --test-threads=1
```

The proof's crates take about 10 GB to compile and the full tests need more than 16 GB in parallel. On a
smaller machine, use `-j 2` and `--test-threads=1`.

## How the code is written

1. **One style.** `rustfmt` with `.rustfmt.toml` (120 columns) decides layout, and clippy is clean with
   `-D warnings`. The one exception is a table of data, aligned in columns under `#[rustfmt::skip]`.
2. **The fewest lines that stay clear.** No code that nothing uses yet, no abstraction for a second case that does
   not exist, no macro where a function will do, no wrapper type without a rule it enforces. Prefer the standard
   library.
3. **One crate per concern** under `crates/`, named for what it is. Each file opens with a `//!` comment saying
   what it does and which section of `docs/spec.md` it implements.
4. **Documented.** Every public item has a `///` comment (`#![deny(missing_docs)]`). Comments say why, not what.
   Names come from the spec (`cm`, `nf`, `owner_tag`, `anchor`) and are the same in code, tests and docs.
5. **Plain.** Short functions, plain names, no banner comments, no "helper", "manager" or "utils". Public items
   come first.

Security rules:

- `#![forbid(unsafe_code)]` in every crate under `crates/`. The vendored code under `vendor/` is kept as close to
  upstream as possible.
- Secrets: constant-time code, wiped after use, never logged, never in `Debug` output.
- Untrusted input never panics: parse it into types and return `Result`.
- Every SHAKE256 call goes through `crates/hash`, with a tag from its one tag table.
- Dependencies come from crates.io at exact versions, with a comment in `Cargo.toml` saying why each is needed.
  A new dependency needs a reason in the pull request.
- Every primitive is tested against official vectors.

A change to consensus (anything `state::apply`, `chain` or the proof checks) needs a protocol number and a reset of
the public test network. Say so in the pull request.

## Pull requests

Open them against `main`. The published history is a rewrite of the development branch, so the maintainer,
L. E., applies the change there rather than merging on GitHub. Your name is kept in the commit message as
`Contributed-by: <name>`. Keep a pull request to one change, with the tests that show it.

## Reporting a security problem

Don't open a public issue. Report it privately through the repository's Security tab ("Report a
vulnerability"). Include the commit, what an attacker gains, and the steps or a test that shows it. You will get
an answer, and a fix will be published before the finding is.
