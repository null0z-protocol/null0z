//! For the coin's spec: proven (not conjectured) soundness of FRI-based STARKs per field size, blowup and query
//! count, using Plonky3's own soundness analysis. Prints the fewest queries that reach 128 and 256 proven bits.

use p3_security::fri::FriRegime;
use p3_security::stark::proven_security_report;
use p3_security::{GrindingSites, InstanceShape, LowDegreeTest, StarkAirParams};

fn main() {
    // A spend circuit is far larger than any example AIR; these are placeholders until it exists.
    let air = StarkAirParams {
        num_constraints: 4_000,
        max_constraint_degree: 3,
        num_quotient_chunks: 2,
        max_combo: 2,
    };
    let fields = [
        ("BabyBear/KoalaBear degree-4 extension", 124),
        ("Goldilocks degree-2 extension", 128),
        ("Mersenne31 degree-4 (Stwo QM31)", 124),
        ("Goldilocks degree-5 extension", 320),
        ("BabyBear degree-8 extension", 248),
        ("a 512-bit field", 512),
    ];
    let grinding = GrindingSites {
        out_of_domain: 0,
        batch_combination: 0,
        lookup_challenge: 0,
    };
    println!(
        "field | bits | log_blowup | queries for 128 proven | queries for 256 proven | conjectured at that count"
    );
    for (name, modulus_bits) in fields {
        for log_blowup in [1, 2, 3, 4] {
            let shape = InstanceShape {
                log_trace_length: 20,
                modulus_bits,
                collision_resistance: 256,
                num_batched_functions: 200,
            };
            let reach = |target: f64| {
                (1..=1_000).find_map(|queries| {
                    let fri = FriRegime {
                        log_blowup,
                        num_queries: queries,
                        log_final_poly_len: 0,
                        max_log_arity: std::env::var("ARITY")
                            .ok()
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(1),
                        commit_pow_bits: 0,
                        query_pow_bits: 16,
                    };
                    let proven =
                        proven_security_report(&fri, &air, &shape, &[], &grinding).security_bits();
                    (proven >= target).then(|| (queries, fri.conjectured_error(&shape).0))
                })
            };
            let show = |r: Option<(usize, f64)>| {
                r.map_or("never".to_string(), |(q, c)| format!("{q} (conj. {c:.0})"))
            };
            println!(
                "{name} | {modulus_bits} | {log_blowup} | {} | {}",
                show(reach(128.0)),
                show(reach(256.0))
            );
        }
    }
}
