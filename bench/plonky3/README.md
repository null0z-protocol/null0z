# Plonky3 benchmarks

Programs behind `docs/benchmarks.md`. They live inside a Plonky3 checkout to use its crates:

- `coin_soundness.rs` -> `Plonky3/security/examples/`; run `cargo run --release -p p3-security --example coin_soundness`.
- `coin_keccak.rs` -> `Plonky3/keccak-air/examples/`; add `postcard = { workspace = true, features = ["alloc"] }` to
  `keccak-air`'s dev-dependencies; build with `RUSTFLAGS="-C target-cpu=native" cargo build --release -p p3-keccak-air
  --example coin_keccak`; run with `EXT=5 DIGEST=8 BLOWUP=3 QUERIES=161 POW=16 HASHES=1365`.

- `coin_narrow.rs` -> `Plonky3/keccak-air/examples/` (same dev-dependency); env `COLS ROWS BLOWUP QUERIES ARITY CAP POW`.

- `coin_whir.rs` -> `Plonky3/whir/examples/`; add `p3-goldilocks`, `p3-symmetric`, `p3-merkle-tree` (paths) to `whir`'s
  dev-dependencies; env `VARS LEVEL SEC RATE FOLD POW`.

Measured at Plonky3 commit 0d803737b681774186cd283b1fd2d8e493655c82 (checkout in `C:\coin-bench`, not in this repo).
