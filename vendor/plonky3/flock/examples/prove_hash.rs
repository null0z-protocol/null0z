//! Prove a batch of hash compressions end to end and print per-phase times.
//!
//! With `--public` every input and output word is public, so the proof attests to these hashes.
//!
//! Without it the proof binds no input or output: a throughput benchmark that attests to no particular hash.
//!
//! Usage: `prove_hash <blake3|blake2s|sha256|keccak> <log_instances> [runs] [--public]`.

use std::time::{Duration, Instant};

use p3_binary_field::Poly64;
use p3_flock::gadgets::blake2s::Blake2sCompress;
use p3_flock::gadgets::blake3::Blake3Compress;
use p3_flock::gadgets::keccak::KeccakF1600;
use p3_flock::gadgets::keccak_rounds::{KeccakRounds, ROUNDS};
use p3_flock::gadgets::merkle::{self, MerklePath};
use p3_flock::gadgets::mul64::{Mul64, SLOTS};
use p3_flock::gadgets::mul320::Mul320;
use p3_flock::gadgets::sha256::Sha256Compress;
use p3_flock::{
    Batch, Circuit, FlockChallenger, FlockConfig, Gadget, Link, Port, PublicPorts, Wiring, Witness,
    hidden, prove, prove_wired, verify, verify_wired,
};
use p3_keccak::Shake256Hash;
use rand::rngs::SmallRng;
use rand::{Rng, RngExt, SeedableRng};
use tracing_forest::ForestLayer;
use tracing_forest::util::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Registry};

#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// jemalloc's configuration, read before the first allocation.
#[cfg(target_os = "linux")]
#[allow(non_upper_case_globals)]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static malloc_conf: &[u8] = b"dirty_decay_ms:-1,thp:always,metadata_thp:always\0";

/// A fresh sponge.
fn sponge() -> FlockChallenger {
    FlockChallenger::from_hasher(b"flock-bench".to_vec(), Shake256Hash)
}

/// Median of a run.
fn median(mut xs: Vec<Duration>) -> Duration {
    xs.sort();
    xs[xs.len() / 2]
}

/// Time witness, prove and verify of one gadget over `runs` runs.
fn run<G: Gadget + Sync>(
    name: &str,
    log_n: usize,
    runs: usize,
    public: bool,
    random: impl Fn(&mut SmallRng) -> G,
) {
    let mut rng = SmallRng::seed_from_u64(0xF10C);
    let rows: Vec<G> = (0..1usize << log_n).map(|_| random(&mut rng)).collect();
    let circuit = G::circuit();
    let batch = Batch::new(&circuit, log_n).expect("a batch the zerocheck takes");
    let mut config = FlockConfig::default();
    config.pcs.security_bits = std::env::var("LEVEL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256);
    println!("security level {}", config.pcs.security_bits);
    let (mut wit, mut pro, mut ver) = (vec![], vec![], vec![]);
    let mut size = 0;
    let mut statement = PublicPorts::default();
    let mut build = Duration::ZERO;
    for _ in 0..runs {
        let t = Instant::now();
        let witness = G::witness(&circuit, log_n, &rows, &rows[0]);
        wit.push(t.elapsed());

        // Every input and output word, the outputs read from the witness.
        if public && statement.is_empty() {
            let words = (1 << circuit.k_log()) / 64;
            let ports: Vec<Port> = (0..)
                .map(Port::Input)
                .take_while(|&p| circuit.port(p).is_some())
                .chain(
                    (0..)
                        .map(Port::Output)
                        .take_while(|&p| circuit.port(p).is_some()),
                )
                .collect();
            let t = Instant::now();
            statement = PublicPorts::new(&batch, &ports, |i, out| {
                let len = out.len();
                out.copy_from_slice(&witness.z()[i * words..][..len]);
            });
            build = t.elapsed();
        }

        // HIDDEN=1: the hidden proof of `hidden`, on the padded circuit, with fresh random words a run.
        if std::env::var("HIDDEN").is_ok() {
            let log_bits = hidden::kind_log_bits(&config);
            let padded = circuit.padded(log_bits);
            let batch = Batch::new(&padded, log_n).expect("a batch the zerocheck takes");
            let none = PublicPorts::default();
            let t = Instant::now();
            let witness = witness.padded(&circuit, log_bits, || rng.next_u64());
            let proof = hidden::prove(
                &config,
                &batch,
                &none,
                &Wiring::default(),
                witness,
                &mut sponge(),
            )
            .expect("prove");
            pro.push(t.elapsed());
            let t = Instant::now();
            hidden::verify(
                &config,
                &batch,
                &none,
                &Wiring::default(),
                &proof,
                &mut sponge(),
            )
            .expect("verify");
            ver.push(t.elapsed());
            size = postcard::to_allocvec(&proof).expect("serialize").len();
            continue;
        }
        let t = Instant::now();
        let proof = prove(&config, &batch, &statement, witness, &mut sponge()).expect("prove");
        pro.push(t.elapsed());

        #[cfg(feature = "count")]
        let before = counts();
        let t = Instant::now();
        verify(&config, &batch, &statement, &proof, &mut sponge()).expect("verify");
        ver.push(t.elapsed());
        #[cfg(feature = "count")]
        {
            let after = counts();
            println!(
                "verifier: {} permutations, {} field multiplications, {} by a 64-bit element",
                after[0] - before[0],
                after[1] - before[1],
                after[2] - before[2]
            );
        }
        size = postcard_len(&proof);
    }
    let (w, p, v) = (median(wit), median(pro), median(ver));
    let n = (1usize << log_n) as f64;
    println!(
        "{name}{} 2^{log_n} (k_log {}, {} ANDs): witness {w:?}, prove {p:?}, total {:?}, {:.0} k/s, verify {v:?}, proof {} KiB",
        if public {
            format!(" public (statement {build:?})")
        } else {
            String::new()
        },
        circuit.k_log(),
        circuit.num_ands(),
        w + p,
        n / (w + p).as_secs_f64() / 1000.0,
        size / 1024,
    );
}

/// Time a batch whose blocks are chains: each instance's first output port wired to the next one's first input port.
///
/// Prints the unwired proof of the same witness beside it. `BLOCK` sets the instances per block as a power of two.
fn run_chain<G: Gadget + Sync>(
    name: &str,
    log_n: usize,
    runs: usize,
    random: impl Fn(&mut SmallRng) -> G,
    next: impl Fn(G::Output, usize, &mut SmallRng) -> G,
    pin: impl Fn(usize) -> Option<u64>,
) {
    let log_block: usize = std::env::var("BLOCK")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let mut rng = SmallRng::seed_from_u64(0xF10C);
    let circuit = G::circuit();
    let mut rows: Vec<G> = Vec::with_capacity(1 << log_n);
    for i in 0..1usize << log_n {
        let row = match rows.last() {
            Some(last) if i % (1 << log_block) != 0 => {
                let one = G::witness(&circuit, 0, core::slice::from_ref(last), last);
                next(
                    G::decode_output(circuit.output_words(one.z())),
                    i % (1 << log_block),
                    &mut rng,
                )
            }
            _ => random(&mut rng),
        };
        rows.push(row);
    }
    let (from, to) = (
        circuit.port(Port::Output(0)).unwrap(),
        circuit.port(Port::Input(0)).unwrap(),
    );
    let mut links: Vec<Link> = (0..(1 << log_block) - 1)
        .flat_map(|slot| (0..to.len()).map(move |i| (slot, i)))
        .map(|(slot, i)| Link::equal((slot, from.start + i), (slot + 1, to.start + i)))
        .collect();
    // The second input port's word pinned per slot, where the gadget asks for it.
    links.extend((0..1 << log_block).filter_map(|slot| {
        Some(Link::fixed(
            (slot, circuit.port(Port::Input(1))?.start),
            pin(slot)?,
        ))
    }));
    measure(
        name,
        log_n,
        log_block,
        runs,
        &circuit,
        || G::witness(&circuit, log_n, &rows, &rows[0]),
        links,
    );
}

/// Time blocks of two kinds: one permutation in eight pieces, then `2^MULS` chained multiplications of thirteen
/// products, the first one's first factor being the permutation's first lanes.
fn mixed(log_blocks: usize, runs: usize) {
    let log_muls: usize = std::env::var("MULS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let (rounds, mul) = (KeccakRounds::circuit(), Mul64::circuit());
    let circuit = Circuit::composite(vec![(rounds.clone(), 3), (mul.clone(), 4 + log_muls)]);
    let (pieces, products) = (&circuit.parts()[0], &circuit.parts()[1]);
    let mut rng = SmallRng::seed_from_u64(0xF10C);

    let mut hash_rows: Vec<KeccakRounds> = Vec::new();
    let mut mul_rows: Vec<Mul64> = Vec::new();
    for _ in 0..1usize << log_blocks {
        let mut state: [u64; 25] = core::array::from_fn(|_| rng.next_u64());
        for piece in 0..8 {
            let row = KeccakRounds {
                state,
                constants: KeccakRounds::constants(ROUNDS * piece),
            };
            let one = KeccakRounds::witness(&rounds, 0, &[row], &row);
            state = KeccakRounds::decode_output(rounds.output_words(one.z()));
            hash_rows.push(row);
        }
        let mut a: [u64; 5] = core::array::from_fn(|i| state[i]);
        for _ in 0..1 << log_muls {
            let instances = Mul64::instances(a, rng.random());
            let made: Vec<u64> = instances
                .iter()
                .map(|m| (Poly64::new(m.0) * Poly64::new(m.1)).to_bits())
                .collect();
            a = Mul64::product(&made);
            mul_rows.extend(instances);
        }
    }

    let word = |c: &Circuit, port| c.port(port).unwrap().start;
    let (state_in, constants, state_out) = (
        word(&rounds, Port::Input(0)),
        word(&rounds, Port::Input(1)),
        word(&rounds, Port::Output(0)),
    );
    let mut links: Vec<Link> = Vec::new();
    for piece in 0..8 {
        links.push(Link::fixed(
            (0, pieces.word(piece, constants)),
            KeccakRounds::constants(ROUNDS * piece),
        ));
        if piece > 0 {
            links.extend((0..25).map(|i| {
                Link::equal(
                    (0, pieces.word(piece - 1, state_out + i)),
                    (0, pieces.word(piece, state_in + i)),
                )
            }));
        }
    }
    for m in 0..1usize << log_muls {
        let inside = Mul64::links(&mul, SLOTS * m, m.checked_sub(1).map(|p| SLOTS * p));
        links.extend(inside.into_iter().map(|link| {
            Link {
                words: link
                    .words
                    .iter()
                    .map(|&(copy, word)| (0, products.word(copy, word)))
                    .collect(),
                constant: 0,
            }
        }));
    }
    links.extend((0..5).map(|i| {
        Link::equal(
            (0, pieces.word(7, state_out + i)),
            (
                0,
                products.word(Mul64::coordinate(i), word(&mul, Port::Input(0))),
            ),
        )
    }));
    let witness = || {
        Witness::composite(
            &circuit,
            &[
                KeccakRounds::witness(&rounds, log_blocks + 3, &hash_rows, &hash_rows[0]),
                Mul64::witness(&mul, log_blocks + 4 + log_muls, &mul_rows, &mul_rows[0]),
            ],
        )
    };
    measure("mixed", log_blocks, 0, runs, &circuit, witness, links);
}

/// Time Merkle paths of `2^LEVELS` levels of the commitment's tree, one path an instance, on random siblings.
fn paths(log_paths: usize, runs: usize) {
    let log_levels: usize = std::env::var("LEVELS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);
    let circuit = merkle::circuit(log_levels);
    let mut rng = SmallRng::seed_from_u64(0xF10C);
    let made: Vec<MerklePath> = (0..1usize << log_paths)
        .map(|_| MerklePath {
            leaf: rng.random(),
            index: rng.next_u64() as usize,
            siblings: (0..1 << log_levels).map(|_| rng.random()).collect(),
        })
        .collect();
    let links = merkle::links(&circuit, 0, &merkle::PLAIN);
    measure(
        "merkle paths",
        log_paths,
        0,
        runs,
        &circuit,
        || merkle::witness(&circuit, &made, &merkle::PLAIN),
        links,
    );
}

/// Time the plain and the wired proof of a witness in blocks of `2^log_block` under `links`.
fn measure(
    name: &str,
    log_n: usize,
    log_block: usize,
    runs: usize,
    circuit: &Circuit,
    witness: impl Fn() -> Witness,
    links: Vec<Link>,
) {
    let n_links = links.len();
    let wiring = Wiring::new(log_block, links);
    let batch = Batch::new(circuit, log_n).expect("a batch the zerocheck takes");
    let mut config = FlockConfig::default();
    config.pcs.security_bits = std::env::var("LEVEL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256);
    let statement = PublicPorts::default();
    let (mut plain, mut wired, mut ver, mut wit) = (vec![], vec![], vec![], vec![]);
    let mut size = [0; 2];
    for _ in 0..runs {
        let made = witness();
        let t = Instant::now();
        let proof = prove(&config, &batch, &statement, made, &mut sponge()).expect("prove");
        plain.push(t.elapsed());
        size[0] = postcard_len(&proof);
        #[cfg(feature = "count")]
        let before = counts();
        verify(&config, &batch, &statement, &proof, &mut sponge()).expect("verify");
        #[cfg(feature = "count")]
        report("plain", before);

        let t = Instant::now();
        let made = witness();
        wit.push(t.elapsed());
        let t = Instant::now();
        let proof = prove_wired(&config, &batch, &statement, &wiring, made, &mut sponge())
            .expect("prove wired");
        wired.push(t.elapsed());
        size[1] = postcard::to_allocvec(&proof).expect("serialize").len();
        #[cfg(feature = "count")]
        let before = counts();
        let t = Instant::now();
        verify_wired(&config, &batch, &statement, &wiring, &proof, &mut sponge())
            .expect("verify wired");
        ver.push(t.elapsed());
        #[cfg(feature = "count")]
        report("wired", before);
    }
    println!(
        "{name} chain 2^{log_n}, blocks of 2^{log_block}, {n_links} links, k_log {}, {} ANDs (level {}): witness {:?}, prove {:?} plain, {:?} wired; verify wired {:?}; proof {} KiB plain, {} KiB wired",
        circuit.k_log(),
        circuit.num_ands(),
        config.pcs.security_bits,
        median(wit),
        median(plain),
        median(wired),
        median(ver),
        size[0] / 1024,
        size[1] / 1024,
    );
}

/// Print what the verifier did since `before`.
#[cfg(feature = "count")]
fn report(what: &str, before: [u64; 3]) {
    let after = counts();
    println!(
        "{what} verifier: {} permutations, {} field multiplications, {} by a 64-bit element",
        after[0] - before[0],
        after[1] - before[1],
        after[2] - before[2]
    );
}

/// Scalar permutations and field multiplications so far.
#[cfg(feature = "count")]
fn counts() -> [u64; 3] {
    use std::sync::atomic::Ordering::Relaxed;
    [
        p3_keccak::PERMUTATIONS.load(Relaxed),
        p3_binary_field::POLY320_MULS[0].load(Relaxed),
        p3_binary_field::POLY320_MULS[1].load(Relaxed),
    ]
}

/// Serialized proof size in bytes.
fn postcard_len(proof: &p3_flock::FlockProof) -> usize {
    postcard::to_allocvec(proof).expect("serialize").len()
}

fn main() {
    // Spans print only when RUST_LOG asks for them.
    Registry::default()
        .with(
            EnvFilter::builder()
                .with_default_directive(LevelFilter::OFF.into())
                .from_env_lossy(),
        )
        .with(ForestLayer::default())
        .init();
    let args: Vec<String> = std::env::args().collect();
    let hash = args.get(1).map_or("blake3", String::as_str);
    let log_n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(16);
    let runs: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
    let public = args.iter().any(|a| a == "--public");
    match hash {
        "blake3" => run("blake3", log_n, runs, public, |rng| Blake3Compress {
            cv: rng.random(),
            block: rng.random(),
            counter: rng.next_u64(),
            block_len: 64,
            flags: 11,
        }),
        "blake2s" => run("blake2s", log_n, runs, public, |rng| Blake2sCompress {
            h: rng.random(),
            m: rng.random(),
            t: rng.next_u64(),
            f0: u32::MAX,
        }),
        "sha256" => run("sha256", log_n, runs, public, |rng| Sha256Compress {
            state: rng.random(),
            block: rng.random(),
        }),
        "keccak" => run("keccak", log_n, runs, public, |rng| {
            KeccakF1600(core::array::from_fn(|_| rng.next_u64()))
        }),
        "mul320" => run("mul320", log_n, runs, public, |rng| {
            Mul320(rng.random(), rng.random())
        }),
        "chain320" => run_chain(
            "mul320",
            log_n,
            runs,
            |rng| Mul320(rng.random(), rng.random()),
            |product, _, rng| Mul320(product, rng.random()),
            |_| None,
        ),
        "chain64" => {
            let log_block: usize = std::env::var("BLOCK")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(6);
            let circuit = Mul64::circuit();
            let mut rng = SmallRng::seed_from_u64(0xF10C);
            let per_block = (1usize << log_block) / SLOTS;
            let mut rows = Vec::with_capacity(1 << log_n);
            let mut a: [u64; 5] = rng.random();
            for i in 0..(1usize << log_n) / SLOTS {
                if i % per_block == 0 {
                    a = rng.random();
                }
                let instances = Mul64::instances(a, rng.random());
                let products: Vec<u64> = instances
                    .iter()
                    .map(|m| (Poly64::new(m.0) * Poly64::new(m.1)).to_bits())
                    .collect();
                a = Mul64::product(&products);
                rows.extend(instances);
            }
            let links = (0..per_block)
                .flat_map(|m| {
                    Mul64::links(&circuit, SLOTS * m, m.checked_sub(1).map(|p| SLOTS * p))
                })
                .collect();
            measure(
                "mul64",
                log_n,
                log_block,
                runs,
                &circuit,
                || Mul64::witness(&circuit, log_n, &rows, &rows[0]),
                links,
            );
        }
        "mixed" => mixed(log_n, runs),
        "merkle" => paths(log_n, runs),
        "chainkeccak" => run_chain(
            "keccak",
            log_n,
            runs,
            |rng| KeccakF1600(core::array::from_fn(|_| rng.next_u64())),
            |state, _, _| KeccakF1600(state),
            |_| None,
        ),
        "chainrounds" => run_chain(
            "keccak rounds",
            log_n,
            runs,
            |rng| KeccakRounds {
                state: core::array::from_fn(|_| rng.next_u64()),
                constants: KeccakRounds::constants(0),
            },
            |state, slot, _| KeccakRounds {
                state,
                constants: KeccakRounds::constants(ROUNDS * slot),
            },
            |slot| Some(KeccakRounds::constants(ROUNDS * slot)),
        ),
        other => panic!("unknown hash {other}"),
    }
}
