# Plonky3 benchmarks

Programs behind `docs/benchmarks.md`. They live inside a Plonky3 checkout to use its crates:

- `coin_soundness.rs` -> `Plonky3/security/examples/`; run `cargo run --release -p p3-security --example coin_soundness`.
- `coin_keccak.rs` -> `Plonky3/keccak-air/examples/`; add `postcard = { workspace = true, features = ["alloc"] }` to
  `keccak-air`'s dev-dependencies; build with `RUSTFLAGS="-C target-cpu=native" cargo build --release -p p3-keccak-air
  --example coin_keccak`; run with `EXT=5 DIGEST=8 BLOWUP=3 QUERIES=161 POW=16 HASHES=1365`.

- `coin_narrow.rs` -> `Plonky3/keccak-air/examples/` (same dev-dependency); env `COLS ROWS BLOWUP QUERIES ARITY CAP POW`.

- `coin_whir.rs` -> `Plonky3/whir/examples/`; add `p3-goldilocks`, `p3-symmetric`, `p3-merkle-tree` (paths) to `whir`'s
  dev-dependencies; env `VARS LEVEL SEC RATE FOLD POW`.

- `coin_proof.rs` -> `Plonky3/multi-stark/examples/`; add `p3-goldilocks = { path = "../goldilocks" }` to
  `multi-stark`'s dev-dependencies; build with `--features parallel`; env `HASHES LEVEL SEC RATE FOLD POW TARGET`.

- `coin_wide.rs` -> `Plonky3/multi-stark/examples/`: `coin_proof.rs` with 576-bit digests and capacity (rate 16 words,
  digest 9), for the wider-Keccak study in `docs/benchmarks.md`. Same env.
- `coin_zk.rs` -> `Plonky3/whir/examples/` (same dev-dependencies as `coin_whir.rs`); build with `--features parallel`;
  env `VARS LEVEL SEC RATE FOLD POW MASK MASK_RATE REPORT`.
- `coin_count.rs` -> `Plonky3/multi-stark/examples/`: `coin_proof.rs` that also counts the verifier's Keccak
  permutations, for the aggregation study in `docs/recursion.md`. Same env. The binary-field figure there is Plonky3's
  own `flock/examples/prove_hash.rs`, built with `RUSTFLAGS="-C target-cpu=native"`.
- `binary256/`: the 256-bit binary commitment (`docs/recursion.md`, "A 256-bit binary prover"). `poly320.rs` ->
  `Plonky3/binary-field/src/`, `coin_binary256.rs` -> `Plonky3/binary-pcs/examples/`, then `git apply plonky3.patch`.
  Build with `RUSTFLAGS="-C target-feature=+pclmulqdq"`. Env: VARS, LEVEL, RATE, FOLD, POW, FIELD (192 or 320).
  `packed_poly320.rs` -> `Plonky3/binary-field/src/packed/poly320.rs`. The patch also moves `flock` and its
  AVX-512 kernels to the 320-bit field: build `prove_hash` with `RUSTFLAGS="-C target-cpu=native"` and
  `--features parallel` (without it the prover uses one core), run `LEVEL=256 prove_hash keccak 13`.
  `mul320.rs` -> `Plonky3/flock/src/gadgets/`: one GF(2^320) multiplication as a circuit (`prove_hash mul320 13`).
  `wiring.rs` -> `Plonky3/flock/src/wiring/mod.rs`, `wiring_tests.rs` -> `Plonky3/flock/src/wiring/tests.rs`,
  wires between the instances of a batch, checked inside the lincheck (`docs/recursion.md`, "Wires between
  instances" and "Wires inside the lincheck"; the lincheck's changes are in the patch).
  `BLOCK=3 LEVEL=256 prove_hash chainkeccak 16` and `chain320 14` time a chained batch beside the plain one.
  `keccak_rounds.rs` and `mul64.rs` -> `Plonky3/flock/src/gadgets/`: three Keccak rounds and one GF(2^64) product as
  instances (`docs/recursion.md`, "Small instances for the verifier"): `BLOCK=3 prove_hash chainrounds 19`,
  `BLOCK=6 prove_hash chain64 18`.
  `composite.rs` -> `Plonky3/flock/src/circuit/`: several kinds of instance in one circuit, sharing a constant
  (`docs/recursion.md`, "Two kinds of instance in one proof"): `prove_hash mixed 11`, `MULS` sets the
  multiplications per block as a power of two (at most 2).
  `zk_rank.rs` -> `Plonky3/flock/src/`: the hiding test of `docs/zero-knowledge-binary.md` (the patch adds the
  `blind` feature it needs, which fixes the transcript's challenges, and `salt`, the hiding tree with 256 random
  bits a leaf). `cargo test --release -p p3-flock --features blind zk_rank -- --nocapture`; env `PAD GATES LOGN
  SEC FOLD`, and `ONLY`, a bit mask of the view's sections, which keeps a run to minutes. Salted sizes:
  `--features parallel,salt` on `prove_hash`.
  `blind.rs`, `balance.rs`, `merkle.rs` -> `Plonky3/flock/src/gadgets/`: (`balance.rs`: a payment's balance as integers) the part of random gates and words a hidden circuit
  carries, and the tree path that hashes from any start state (the coin's `pair` from the state after its name).
  `hidden.rs` -> `Plonky3/flock/src/`: the proof with a masked zerocheck (the same document, point 3); the patch
  adds `zerocheck::prove_masked` and `verify_masked` under it. `cargo test --release -p p3-flock hidden`; sizes
  with `HIDDEN=1` on `prove_hash keccak` and `prove_hash merkle`. The rank test proves through it.
  `--features parallel,count` on `prove_hash` and on `coin_count` also prints the verifier's permutations and field
  multiplications (the patch adds the counters to `keccak`, `binary-field` and `field`).

Measured at Plonky3 commit 0d803737b681774186cd283b1fd2d8e493655c82 (checkout in `C:\coin-bench`, not in this repo).
