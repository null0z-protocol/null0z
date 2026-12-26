//! Hash gadget tests: official vectors, outputs against reference implementations, witness generators against each other, and the rows of the relation.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Debug;

use blake2::digest::consts::U32;
use blake2::{Blake2s, Digest};
use p3_keccak::Shake256Hash;
use proptest::prelude::*;
use rand::rngs::SmallRng;
use rand::{Rng, RngExt, SeedableRng};

use super::Gadget;

/// The preset's tree without salts, for the gadgets' own tests whatever the features: what a salt changes is the
/// row the circuit opens, tested on its own (`a_salted_leaf_reopened_by_the_circuit_is_under_the_trees_root`).
type Plain = p3_merkle_tree::MerkleTreeMmcs<
    p3_binary_field::Poly64,
    u64,
    p3_symmetric::SerializingHasher<p3_binary_pcs::whir::preset::keccak320::Sponge>,
    p3_symmetric::CompressionFunctionFromHasher<
        p3_binary_pcs::whir::preset::keccak320::Sponge,
        2,
        8,
    >,
    2,
    8,
>;
use super::arx::{G_LANES, IV};
use super::blake2b;
use super::blake2s::{Blake2sCompress, SIGMA};
use super::blake3::{Blake3Compress, MSG_PERMUTATION};
use super::keccak::KeccakF1600;
use super::keccak_rounds::{KeccakRounds, ROUNDS};
use super::merkle::{self, MerkleNode, MerklePath};
use super::mul64::Mul64;
use super::mul320::Mul320;
use super::payment;
use super::sha256::Sha256Compress;
use super::shadow::{self, Shadow};
use crate::circuit::Gate;
use crate::gadgets::rule::Starts as RuleStarts;
use crate::tests::satisfies;
use crate::zerocheck::MIN_LOG_N;
use crate::{
    Batch, Builder, Circuit, FlockChallenger, FlockConfig, Port, PublicPorts, Witness, prove,
    verify,
};

mod rule;

/// Instances per batch: two full 64-lane walks.
const LOG_N: usize = 7;

/// One instance's output, by the one-instance walk.
fn run<G: Gadget>(circuit: &Circuit, input: &G) -> G::Output {
    let words = (1 << circuit.k_log()) / 64;
    let (mut z, mut az, mut bz) = (vec![0; words], vec![0; words], vec![0; words]);
    circuit.witness_instance(&input.input_words(), &mut z, &mut az, &mut bz);
    G::decode_output(circuit.output_words(&z))
}

/// Check a batch against a reference: every output, and the two witness generators against each other.
fn check_batch<G>(rows: &[G], padding: &G, reference: impl Fn(&G) -> G::Output)
where
    G: Gadget + Sync,
    G::Output: PartialEq + Debug,
{
    let circuit = G::circuit();
    let words = (1 << circuit.k_log()) / 64;
    let w = Witness::generate(&circuit, LOG_N, rows, padding, G::write_input);
    assert!(
        G::witness(&circuit, LOG_N, rows, padding) == w,
        "the gadget's witness is the walk's"
    );
    for i in 0..1 << LOG_N {
        let row = rows.get(i).unwrap_or(padding);
        let range = i * words..(i + 1) * words;
        let out = G::decode_output(circuit.output_words(&w.z()[range.clone()]));
        assert_eq!(out, reference(row), "instance {i}");

        // The one-instance walk on lanes at both ends of each 64-lane group.
        if i % 64 == 0 || i % 64 == 63 {
            let (mut z, mut az, mut bz) = (vec![0; words], vec![0; words], vec![0; words]);
            circuit.witness_instance(&row.input_words(), &mut z, &mut az, &mut bz);
            assert_eq!(z, w.z()[range.clone()], "z of instance {i}");
            assert_eq!(az, w.az()[range.clone()], "az of instance {i}");
            assert_eq!(bz, w.bz()[range], "bz of instance {i}");
        }
    }
}

/// The rows of two instances accept their honest witness and reject every single-bit tamper tried.
fn check_rows<G: Gadget + Sync>(rows: &[G; 2]) {
    let circuit = G::circuit();
    let k = 1 << circuit.k_log();
    let (input_slot, output_slot) = (5, 64 * circuit.n_input_words() + 3);
    let (const_pos, last) = (circuit.const_pos(), circuit.useful_bits() - 1);
    let w = Witness::generate(&circuit, 1, rows, &rows[0], G::write_input);
    assert!(satisfies(&circuit, w.z()));

    // Flip the first and the last product, an output bit, an input bit, the constant, a padding bit.
    for slot in [
        const_pos + 1,
        last,
        output_slot,
        input_slot,
        const_pos,
        k - 1,
    ] {
        for instance in 0..2 {
            let mut bad = w.z().to_vec();
            let bit = instance * k + slot;
            bad[bit / 64] ^= 1 << (bit % 64);
            assert!(
                !satisfies(&circuit, &bad),
                "slot {slot} of instance {instance}"
            );
        }
    }
}

/// Little-endian words of a zero-padded block of at most 64 bytes.
fn le_block(bytes: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; 64];
    padded[..bytes.len()].copy_from_slice(bytes);
    core::array::from_fn(|i| u32::from_le_bytes(padded[4 * i..4 * i + 4].try_into().unwrap()))
}

/// A fixed number of bytes from a hexadecimal string.
fn hex_array<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

/// Bytes from a hexadecimal string.
fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Native BLAKE3 compression.
fn blake3_reference(x: &Blake3Compress) -> [u32; 16] {
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(&x.cv);
    v[8..12].copy_from_slice(&IV[..4]);
    v[12..].copy_from_slice(&[
        x.counter as u32,
        (x.counter >> 32) as u32,
        x.block_len,
        x.flags,
    ]);
    let mut m = x.block;
    for _ in 0..7 {
        for (i, &lanes) in G_LANES.iter().enumerate() {
            g_reference(&mut v, lanes, m[2 * i], m[2 * i + 1]);
        }
        m = core::array::from_fn(|i| m[MSG_PERMUTATION[i]]);
    }
    core::array::from_fn(|i| {
        if i < 8 {
            v[i] ^ v[i + 8]
        } else {
            v[i] ^ x.cv[i - 8]
        }
    })
}

/// Native BLAKE2s compression.
fn blake2s_reference(x: &Blake2sCompress) -> [u32; 8] {
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(&x.h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= x.t as u32;
    v[13] ^= (x.t >> 32) as u32;
    v[14] ^= x.f0;
    for sigma in &SIGMA {
        for (i, &lanes) in G_LANES.iter().enumerate() {
            g_reference(&mut v, lanes, x.m[sigma[2 * i]], x.m[sigma[2 * i + 1]]);
        }
    }
    core::array::from_fn(|i| x.h[i] ^ v[i] ^ v[i + 8])
}

/// The G shared by BLAKE2s and BLAKE3.
fn g_reference(v: &mut [u32; 16], [a, b, c, d]: [usize; 4], x: u32, y: u32) {
    for (m, r1, r2) in [(x, 16, 12), (y, 8, 7)] {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(m);
        v[d] = (v[d] ^ v[a]).rotate_right(r1);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(r2);
    }
}

/// SHA-256 compression by the `sha2` crate.
fn sha256_reference(x: &Sha256Compress) -> [u32; 8] {
    let mut state = x.state;
    let mut block = [0u8; 64];
    for (bytes, word) in block.as_chunks_mut::<4>().0.iter_mut().zip(x.block) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    sha2::block_api::compress256(&mut state, &[block]);
    state
}

/// Keccak-f\[1600\] by `tiny-keccak`.
fn keccak_reference(x: &KeccakF1600) -> [u64; 25] {
    let mut state = x.0;
    tiny_keccak::keccakf(&mut state);
    state
}

/// Random BLAKE3 inputs, some with edge counters and flags.
fn random_blake3(rng: &mut SmallRng) -> Blake3Compress {
    Blake3Compress {
        cv: rng.random(),
        block: rng.random(),
        counter: [0, u64::MAX, rng.next_u64()][rng.random_range(0..3)],
        block_len: [0, 64, rng.next_u32()][rng.random_range(0..3)],
        flags: [11, u32::MAX, rng.next_u32()][rng.random_range(0..3)],
    }
}

/// Random BLAKE2s inputs, some with edge counters and both finalization words.
fn random_blake2s(rng: &mut SmallRng) -> Blake2sCompress {
    Blake2sCompress {
        h: rng.random(),
        m: rng.random(),
        t: [0, u64::MAX, rng.next_u64()][rng.random_range(0..3)],
        f0: [0, u32::MAX, rng.next_u32()][rng.random_range(0..3)],
    }
}

/// Random SHA-256 inputs.
fn random_sha256(rng: &mut SmallRng) -> Sha256Compress {
    Sha256Compress {
        state: rng.random(),
        block: [[0; 16], [u32::MAX; 16], rng.random()][rng.random_range(0..3)],
    }
}

/// Random Keccak states.
fn random_keccak(rng: &mut SmallRng) -> KeccakF1600 {
    KeccakF1600(core::array::from_fn(|_| rng.next_u64()))
}

#[test]
fn blake3_matches_the_reference_on_a_batch() {
    // Fixture state: 128 instances, the last 28 taking the padding row.
    let mut rng = SmallRng::seed_from_u64(0xB3);
    let rows: Vec<_> = (0..100).map(|_| random_blake3(&mut rng)).collect();
    check_batch(&rows, &random_blake3(&mut rng), blake3_reference);
}

#[test]
fn blake2s_matches_the_reference_on_a_batch() {
    let mut rng = SmallRng::seed_from_u64(0xB2);
    let rows: Vec<_> = (0..100).map(|_| random_blake2s(&mut rng)).collect();
    check_batch(&rows, &random_blake2s(&mut rng), blake2s_reference);
}

#[test]
fn sha256_matches_the_reference_on_a_batch() {
    let mut rng = SmallRng::seed_from_u64(0x256);
    let rows: Vec<_> = (0..100).map(|_| random_sha256(&mut rng)).collect();
    check_batch(&rows, &random_sha256(&mut rng), sha256_reference);
}

/// The states a contract's rule starts from, where the test calls none.
fn rule_starts() -> RuleStarts {
    RuleStarts {
        hashes: [[0; 25]; 3],
        told: [0; 25],
        pads: [[0; 25]; 2],
        owner2: [0; 8],
    }
}

/// BLAKE2b's state after the block that holds `name`: what a second commitment starts from.
fn shadow_start(name: &[u8]) -> [u64; 8] {
    let mut block = [0u8; shadow::NAMED];
    block[..name.len()].copy_from_slice(name);
    let words = core::array::from_fn(|i| u64::from_le_bytes(block.as_chunks::<8>().0[i]));
    let mut start = blake2b::IV;
    start[0] ^= 0x0101_0040;
    blake2b::native(&start, &words, 128, false)
}

#[test]
fn blake2b_is_rfc_7693() {
    // Appendix A: BLAKE2b-512 of "abc", one block and the last.
    let mut start = blake2b::IV;
    start[0] ^= 0x0101_0040;
    let mut m = [0u64; 16];
    m[0] = u64::from_le_bytes(*b"abc\0\0\0\0\0");
    let out: Vec<u8> = blake2b::native(&start, &m, 3, true)
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    assert_eq!(out, blake2::Blake2b512::digest(b"abc")[..]);
    assert_eq!(out[..4], [0xba, 0x80, 0xa5, 0x3f]);
}

#[test]
fn a_second_commitment_is_blake2b_of_the_note_under_its_name() {
    use blake2::Digest;
    let mut rng = SmallRng::seed_from_u64(0x5ad0);
    let lanes = |bytes: &[u8]| -> [u64; 8] {
        core::array::from_fn(|lane| u64::from_le_bytes(bytes[8 * lane..][..8].try_into().unwrap()))
    };
    let circuit = Shadow::circuit();
    for _ in 0..4 {
        let (value, amount): (u64, u64) = (rng.random(), rng.random());
        let (asset, rho, inner): ([u8; 64], [u8; 64], [u8; 64]) =
            (rng.random(), rng.random(), rng.random());
        let mut hashed = blake2::Blake2b512::new();
        let mut name = [0u8; shadow::NAMED];
        name[..3].copy_from_slice(b"cm2");
        hashed.update(name);
        hashed.update([value.to_le_bytes(), amount.to_le_bytes()].concat());
        hashed.update([asset, rho, inner].concat());
        let of = Shadow {
            start: shadow_start(b"cm2"),
            value,
            amount,
            asset: lanes(&asset),
            rho: lanes(&rho),
            inner: lanes(&inner),
        };
        assert_eq!(run(&circuit, &of), lanes(&hashed.finalize()));
    }
    // Two compressions of BLAKE2b an output, against SHA-512's 111,801 products.
    assert_eq!(circuit.num_ands(), 67_714);
}

#[test]
fn an_inner2_is_blake2b_of_the_second_owner_tag_r_and_the_lock() {
    use blake2::Digest;
    let mut rng = SmallRng::seed_from_u64(0x1442);
    let lanes = |bytes: &[u8]| -> [u64; 8] {
        core::array::from_fn(|lane| u64::from_le_bytes(bytes[8 * lane..][..8].try_into().unwrap()))
    };
    let circuit = shadow::Inner::circuit();
    for _ in 0..4 {
        let (owner, r): ([u8; 64], [u8; 64]) = (rng.random(), rng.random());
        let lock: [u8; 105] = rng.random();
        let mut name = [0u8; shadow::NAMED];
        name[..6].copy_from_slice(b"inner2");
        let hashed = blake2::Blake2b512::digest([&name[..], &owner, &r, &lock].concat());
        let of = shadow::Inner {
            start: shadow_start(b"inner2"),
            owner: lanes(&owner),
            r: lanes(&r),
            lock,
        };
        assert_eq!(run(&circuit, &of), lanes(&hashed));
        assert_eq!(of.native(), lanes(&hashed));
    }
}

#[test]
fn keccak_matches_the_reference_on_a_batch() {
    let mut rng = SmallRng::seed_from_u64(0x1600);
    let rows: Vec<_> = (0..100).map(|_| random_keccak(&mut rng)).collect();
    check_batch(&rows, &KeccakF1600::default(), keccak_reference);
}

/// BLAKE3 domain flags (BLAKE3 specification, Table 3).
const CHUNK_START: u32 = 1;
/// End of a chunk.
const CHUNK_END: u32 = 2;
/// A parent node.
const PARENT: u32 = 4;
/// The root node.
const ROOT: u32 = 8;

/// Bytes of a BLAKE3 chunk.
const CHUNK_LEN: usize = 1024;

/// Big-endian words of one 64-byte block.
fn be_block(bytes: &[u8]) -> [u32; 16] {
    core::array::from_fn(|i| u32::from_be_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()))
}

/// BLAKE2s with an optional key and an output of `outlen` bytes (RFC 7693, Section 3.3), one compression per block.
fn blake2s_hash(c: &Circuit, key: &[u8], msg: &[u8], outlen: usize) -> Vec<u8> {
    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ outlen as u32;
    // A key is padded to a whole block in front of the message.
    let mut data = Vec::new();
    if !key.is_empty() {
        data.extend_from_slice(key);
        data.resize(64, 0);
    }
    data.extend_from_slice(msg);
    let blocks = data.len().div_ceil(64).max(1);
    for i in 0..blocks {
        let last = i + 1 == blocks;
        let block = &data[(64 * i).min(data.len())..(64 * i + 64).min(data.len())];
        let x = Blake2sCompress {
            h,
            m: le_block(block),
            t: if last { data.len() } else { 64 * (i + 1) } as u64,
            f0: if last { u32::MAX } else { 0 },
        };
        h = run(c, &x);
    }
    h.iter()
        .flat_map(|w| w.to_le_bytes())
        .take(outlen)
        .collect()
}

/// The deterministic test sequence of RFC 7693, Appendix E.
fn selftest_seq(len: usize, seed: u32) -> Vec<u8> {
    let (mut a, mut b) = (0xDEAD_4BAD_u32.wrapping_mul(seed), 1u32);
    (0..len)
        .map(|_| {
            let t = a.wrapping_add(b);
            (a, b) = (b, t);
            (t >> 24) as u8
        })
        .collect()
}

/// The chaining value, or the root output, of one BLAKE3 chunk (BLAKE3 specification, Section 2.4).
fn blake3_chunk(c: &Circuit, chunk: &[u8], counter: u64, root: bool) -> [u32; 16] {
    let blocks: Vec<&[u8]> = if chunk.is_empty() {
        vec![chunk]
    } else {
        chunk.chunks(64).collect()
    };
    let mut cv = IV;
    let mut out = [0; 16];
    for (j, block) in blocks.iter().enumerate() {
        let last = j + 1 == blocks.len();
        let flags = if j == 0 { CHUNK_START } else { 0 }
            | if last { CHUNK_END } else { 0 }
            | if last && root { ROOT } else { 0 };
        out = run(
            c,
            &Blake3Compress {
                cv,
                block: le_block(block),
                counter,
                block_len: block.len() as u32,
                flags,
            },
        );
        cv.copy_from_slice(&out[..8]);
    }
    out
}

/// BLAKE3 of at most two chunks: one chunk is the root, two meet in a root parent (Section 2.5).
fn blake3_hash(c: &Circuit, msg: &[u8]) -> Vec<u8> {
    assert!(msg.len() <= 2 * CHUNK_LEN, "at most two chunks");
    let out = if msg.len() <= CHUNK_LEN {
        blake3_chunk(c, msg, 0, true)
    } else {
        let left = blake3_chunk(c, &msg[..CHUNK_LEN], 0, false);
        let right = blake3_chunk(c, &msg[CHUNK_LEN..], 1, false);
        let mut block = [0; 16];
        block[..8].copy_from_slice(&left[..8]);
        block[8..].copy_from_slice(&right[..8]);
        run(
            c,
            &Blake3Compress {
                cv: IV,
                block,
                counter: 0,
                block_len: 64,
                flags: PARENT | ROOT,
            },
        )
    };
    out[..8].iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// SHA-256 by chained compressions of the padded message (FIPS 180-4, Sections 5.1.1 and 6.2), from the IV of Section 5.3.3.
fn sha256_hash(c: &Circuit, msg: &[u8]) -> Vec<u8> {
    let mut padded = msg.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&(8 * msg.len() as u64).to_be_bytes());
    let mut state = IV;
    for block in padded.chunks(64) {
        state = run(
            c,
            &Sha256Compress {
                state,
                block: be_block(block),
            },
        );
    }
    state.iter().flat_map(|w| w.to_be_bytes()).collect()
}

#[test]
fn blake2s_matches_rfc_7693() {
    let c = Blake2sCompress::circuit();

    // RFC 7693, Appendix B: BLAKE2s-256("abc").
    assert_eq!(
        blake2s_hash(&c, &[], b"abc", 32),
        hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
    );

    // RFC 7693, Appendix E: the self-test's hash of keyed and unkeyed hashes of every parameter set.
    let mut hashes = Vec::new();
    for outlen in [16, 20, 28, 32] {
        for inlen in [0, 3, 64, 65, 255, 1024] {
            let msg = selftest_seq(inlen, inlen as u32);
            hashes.extend(blake2s_hash(&c, &[], &msg, outlen));
            let key = selftest_seq(outlen, outlen as u32);
            hashes.extend(blake2s_hash(&c, &key, &msg, outlen));
        }
    }
    assert_eq!(
        blake2s_hash(&c, &[], &hashes, 32),
        hex("6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe")
    );

    // One and two blocks, against the crate.
    let mut rng = SmallRng::seed_from_u64(0xB2B2);
    for len in [1, 63, 64, 65, 100, 128] {
        let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        let expected = Blake2s::<U32>::digest(&msg);
        assert_eq!(
            blake2s_hash(&c, &[], &msg, 32),
            expected.as_slice(),
            "length {len}"
        );
    }
}

#[test]
fn blake3_matches_the_official_test_vectors() {
    // BLAKE3 repository, test_vectors/test_vectors.json: the first 32 bytes of `hash`, input byte i being i mod 251.
    let vectors = [
        (
            0,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        ),
        (
            1,
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        ),
        (
            63,
            "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
        ),
        (
            64,
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
        ),
        (
            65,
            "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
        ),
        (
            1023,
            "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
        ),
        (
            1024,
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        ),
        (
            1025,
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        ),
        (
            2048,
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        ),
    ];
    let c = Blake3Compress::circuit();
    for (len, digest) in vectors {
        let msg: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        assert_eq!(blake3_hash(&c, &msg), hex(digest), "length {len}");
    }

    // Every length of one block, against the crate.
    let mut rng = SmallRng::seed_from_u64(0xB3B3);
    for len in 0..=64 {
        let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        assert_eq!(
            blake3_hash(&c, &msg),
            blake3::hash(&msg).as_bytes(),
            "length {len}"
        );
    }
}

#[test]
fn sha256_matches_fips_180_4_and_cavp() {
    let c = Sha256Compress::circuit();
    let vectors: [(&[u8], &str); 8] = [
        // FIPS 180-4 examples (NIST CSRC, SHA256.pdf): one block, then two blocks.
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        // NIST CAVP SHA256ShortMsg.rsp, Len = 0, 8, 24, 440, 448 and 512 bits.
        (
            &[],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            &[0xd3],
            "28969cdfa74a12c82f3bad960b0b000aca2ac329deea5c2328ebc6f2ba9802c1",
        ),
        (
            &[0xb4, 0x19, 0x0e],
            "dff2e73091f6c05e528896c4c831b9448653dc2ff043528f6769437bc7b975c2",
        ),
        (
            &hex_array::<55>(
                "3ebfb06db8c38d5ba037f1363e118550aad94606e26835a01af05078533cc25f2f39573c04b632f62f68c294ab31f2a3e2a1a0d8c2be51",
            ),
            "6595a2ef537a69ba8583dfbf7f5bec0ab1f93ce4c8ee1916eff44a93af5749c4",
        ),
        (
            &hex_array::<56>(
                "2d52447d1244d2ebc28650e7b05654bad35b3a68eedc7f8515306b496d75f3e73385dd1b002625024b81a02f2fd6dffb6e6d561cb7d0bd7a",
            ),
            "cfb88d6faf2de3a69d36195acec2e255e2af2b7d933997f348e09f6ce5758360",
        ),
        (
            &hex_array::<64>(
                "5a86b737eaea8ee976a0a24da63e7ed7eefad18a101c1211e2b3650c5187c2a8a650547208251f6d4237e661c7bf4c77f335390394c37fa1a9f9be836ac28509",
            ),
            "42e61e174fbb3897d6dd6cef3dd2802fe67b331953b06114a65c772859dfc1aa",
        ),
    ];
    for (msg, digest) in vectors {
        assert_eq!(sha256_hash(&c, msg), hex(digest), "message {msg:02x?}");
    }
}

/// Keccak-f\[1600\] of the zero state: XKCP, KeccakF-1600-IntermediateValues.txt, first example.
const KECCAK_OF_ZERO: [u64; 25] = [
    0xF125_8F79_40E1_DDE7,
    0x84D5_CCF9_33C0_478A,
    0xD598_261E_A65A_A9EE,
    0xBD15_4730_6F80_494D,
    0x8B28_4E05_6253_D057,
    0xFF97_A42D_7F8E_6FD4,
    0x90FE_E5A0_A446_47C4,
    0x8C5B_DA0C_D619_2E76,
    0xAD30_A6F7_1B19_059C,
    0x3093_5AB7_D08F_FC64,
    0xEB5A_A93F_2317_D635,
    0xA9A6_E626_0D71_2103,
    0x81A5_7C16_DBCF_555F,
    0x43B8_31CD_0347_C826,
    0x01F2_2F1A_11A5_569F,
    0x05E5_635A_21D9_AE61,
    0x64BE_FEF2_8CC9_70F2,
    0x6136_7095_7BC4_6611,
    0xB87C_5A55_4FD0_0ECB,
    0x8C3E_E88A_1CCF_32C8,
    0x940C_7922_AE3A_2614,
    0x1841_F924_A2C5_09E4,
    0x16F5_3526_E704_65C2,
    0x75F6_44E9_7F30_A13B,
    0xEAF1_FF7B_5CEC_A249,
];

/// Keccak-f\[1600\] applied twice to the zero state: the same file's second example.
const KECCAK_OF_KECCAK_OF_ZERO: [u64; 25] = [
    0x2D5C_954D_F96E_CB3C,
    0x6A33_2CD0_7057_B56D,
    0x093D_8D12_70D7_6B6C,
    0x8A20_D9B2_5569_D094,
    0x4F9C_4F99_E5E7_F156,
    0xF957_B9A2_DA65_FB38,
    0x8577_3DAE_1275_AF0D,
    0xFAF4_F247_C3D8_10F7,
    0x1F1B_9EE6_F79A_8759,
    0xE4FE_CC0F_EE98_B425,
    0x68CE_61B6_B9CE_68A1,
    0xDEEA_66C4_BA8F_974F,
    0x33C4_3D83_6EAF_B1F5,
    0xE006_5404_2719_DBD9,
    0x7CF8_A9F0_0983_1265,
    0xFD54_49A6_BF17_4743,
    0x97DD_AD33_D899_4B40,
    0x48EA_D5FC_5D0B_E774,
    0xE3B8_C8EE_55B7_B03C,
    0x91A0_226E_649E_42E9,
    0x900E_3129_E7BA_DD7B,
    0x202A_9EC5_FAA3_CCE8,
    0x5B34_0246_4E1C_3DB6,
    0x609F_4E62_A44C_1059,
    0x20D0_6CD2_6A8F_BF5C,
];

#[test]
fn keccak_matches_the_xkcp_intermediate_values() {
    // FIPS 202 Keccak-f[1600], lane x + 5 y at index x + 5 y as in the file.
    let c = KeccakF1600::circuit();
    let once = run(&c, &KeccakF1600::default());
    assert_eq!(once, KECCAK_OF_ZERO);
    assert_eq!(run(&c, &KeccakF1600(once)), KECCAK_OF_KECCAK_OF_ZERO);
}

/// A fresh sponge.
fn sponge() -> FlockChallenger {
    FlockChallenger::from_hasher(Vec::new(), Shake256Hash)
}

/// Every port of a gadget's circuit, inputs then outputs.
fn all_ports(circuit: &Circuit) -> Vec<Port> {
    let inputs = (0..).map(Port::Input);
    let outputs = (0..).map(Port::Output);
    inputs
        .take_while(|&p| circuit.port(p).is_some())
        .chain(outputs.take_while(|&p| circuit.port(p).is_some()))
        .collect()
}

/// A statement whose instances' input and output words come from the gadget's encoders.
fn statement<G>(batch: &Batch<'_>, rows: &[(G, G::Output)]) -> PublicPorts
where
    G: Gadget + Sync,
    G::Output: Sync,
{
    let n_in = G::INPUT_WORDS;
    PublicPorts::new(batch, &all_ports(batch.circuit()), |i, words| {
        let (row, output) = &rows[i % rows.len()];
        row.write_input(&mut words[..n_in]);
        G::write_output(output, &mut words[n_in..]);
    })
}

/// Prove and verify `rows`, repeated to `2^log_instances` instances, with every input and output public.
fn prove_public<G>(log_instances: usize, rows: &[(G, G::Output)])
where
    G: Gadget + Sync,
    G::Output: Sync,
{
    let circuit = G::circuit();
    let inputs: Vec<&G> = (0..1 << log_instances)
        .map(|i| &rows[i % rows.len()].0)
        .collect();
    let w = Witness::generate(&circuit, log_instances, &inputs, &inputs[0], |g, words| {
        g.write_input(words);
    });
    let batch = Batch::new(&circuit, log_instances).unwrap();
    let public = statement(&batch, rows);
    let config = FlockConfig::default();
    let proof = prove(&config, &batch, &public, w, &mut sponge()).unwrap();
    verify(&config, &batch, &public, &proof, &mut sponge()).unwrap();
}

/// Prove and verify the smallest batch holding one vector instance, its input and expected output public.
fn prove_vector<G>(instance: G, expected: G::Output)
where
    G: Gadget + Sync,
    G::Output: Sync,
{
    let log_instances = MIN_LOG_N.saturating_sub(G::circuit().k_log());
    prove_public(log_instances, &[(instance, expected)]);
}

#[test]
fn every_gadget_proves_an_official_vector_end_to_end() {
    // RFC 7693, Appendix B: the one compression of BLAKE2s-256("abc").
    let mut h = IV;
    h[0] ^= 0x0101_0020;
    let abc = Blake2sCompress {
        h,
        m: le_block(b"abc"),
        t: 3,
        f0: u32::MAX,
    };
    let digest = hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
    prove_vector(
        abc,
        core::array::from_fn(|i| u32::from_le_bytes(digest[4 * i..4 * i + 4].try_into().unwrap())),
    );

    // The BLAKE3 test vector of length 64: one root compression.
    let msg: Vec<u8> = (0..64).map(|i| i as u8).collect();
    let block = Blake3Compress {
        cv: IV,
        block: le_block(&msg),
        counter: 0,
        block_len: 64,
        flags: CHUNK_START | CHUNK_END | ROOT,
    };
    let digest = hex("4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98");
    let out = blake3_reference(&block);
    let cv: [u32; 8] =
        core::array::from_fn(|i| u32::from_le_bytes(digest[4 * i..4 * i + 4].try_into().unwrap()));
    assert_eq!(out[..8], cv);
    prove_vector(block, out);

    // FIPS 180-4: the one compression of SHA-256("abc").
    let mut abc = [0u32; 16];
    abc[0] = 0x6162_6380;
    abc[15] = 24;
    let digest = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    prove_vector(
        Sha256Compress {
            state: IV,
            block: abc,
        },
        core::array::from_fn(|i| u32::from_be_bytes(digest[4 * i..4 * i + 4].try_into().unwrap())),
    );

    // XKCP: Keccak-f[1600] of the zero state.
    prove_vector(KeccakF1600::default(), KECCAK_OF_ZERO);
}

#[test]
fn input_words_match_the_circuits() {
    // Invariant: each gadget's packing fills exactly its circuit's input words.
    assert_eq!(
        Blake3Compress::INPUT_WORDS,
        Blake3Compress::circuit().n_input_words()
    );
    assert_eq!(
        Blake2sCompress::INPUT_WORDS,
        Blake2sCompress::circuit().n_input_words()
    );
    assert_eq!(
        Sha256Compress::INPUT_WORDS,
        Sha256Compress::circuit().n_input_words()
    );
    assert_eq!(
        KeccakF1600::INPUT_WORDS,
        KeccakF1600::circuit().n_input_words()
    );
}

#[test]
fn every_gadget_accepts_honest_witnesses_and_rejects_flipped_bits() {
    let mut rng = SmallRng::seed_from_u64(0xCC5);
    check_rows(&[random_blake3(&mut rng), random_blake3(&mut rng)]);
    check_rows(&[random_blake2s(&mut rng), random_blake2s(&mut rng)]);
    check_rows(&[random_sha256(&mut rng), random_sha256(&mut rng)]);
    check_rows(&[random_keccak(&mut rng), random_keccak(&mut rng)]);
}

#[test]
fn product_counts_and_instance_sizes_are_pinned() {
    // The products each circuit commits, and the log of its bits per instance.
    let shape = |c: Circuit| (c.num_ands(), c.k_log());
    let blake3 = shape(Blake3Compress::circuit());
    assert!(
        blake3.0 <= 10_416,
        "BLAKE3 must beat six two-operand sums per G"
    );
    // 184 per G, less six saved by the IV operands of round 0.
    assert_eq!(blake3, (10_298, 14));
    assert_eq!(shape(Blake2sCompress::circuit()), (14_714, 14));
    assert_eq!(shape(Sha256Compress::circuit()), (22_271, 15));
    assert_eq!(shape(KeccakF1600::circuit()), (24 * 1600, 16));
}

#[test]
fn batches_of_compressions_prove_their_public_inputs_and_outputs() {
    // The statement: these inputs compress to these outputs, the outputs computed natively, not read from the witness.
    let mut rng = SmallRng::seed_from_u64(0x9B);
    let sha: Vec<_> = (0..12)
        .map(|_| {
            let x = random_sha256(&mut rng);
            (x, sha256_reference(&x))
        })
        .collect();
    prove_public(4, &sha);
    let blake3: Vec<_> = (0..12)
        .map(|_| {
            let x = random_blake3(&mut rng);
            (x, blake3_reference(&x))
        })
        .collect();
    prove_public(4, &blake3);

    // Mutation: one claimed SHA-256 output word is wrong, so the honest prover refuses it.
    let circuit = Sha256Compress::circuit();
    let batch = Batch::new(&circuit, 4).unwrap();
    let mut wrong = sha.clone();
    wrong[7].1[3] ^= 1;
    let inputs: Vec<_> = (0..16).map(|i| sha[i % sha.len()].0).collect();
    let w = Witness::generate(
        &circuit,
        4,
        &inputs,
        &inputs[0],
        Sha256Compress::write_input,
    );
    let config = FlockConfig::default();
    assert!(
        prove(
            &config,
            &batch,
            &statement(&batch, &wrong),
            w.clone(),
            &mut sponge()
        )
        .is_err()
    );

    // Mutation: an honest proof checked against the wrong outputs.
    let proof = prove(&config, &batch, &statement(&batch, &sha), w, &mut sponge()).unwrap();
    assert!(
        verify(
            &config,
            &batch,
            &statement(&batch, &wrong),
            &proof,
            &mut sponge()
        )
        .is_err()
    );
}

#[test]
fn writing_an_output_inverts_decoding_it() {
    let mut rng = SmallRng::seed_from_u64(0x0D);
    let words: Vec<u64> = (0..25).map(|_| rng.next_u64()).collect();
    let mut out = vec![0; 25];
    KeccakF1600::write_output(&KeccakF1600::decode_output(&words), &mut out);
    assert_eq!(out, words);
    Blake3Compress::write_output(&Blake3Compress::decode_output(&words[..8]), &mut out[..8]);
    assert_eq!(out[..8], words[..8]);
    Sha256Compress::write_output(&Sha256Compress::decode_output(&words[..4]), &mut out[..4]);
    assert_eq!(out[..4], words[..4]);
    Blake2sCompress::write_output(&Blake2sCompress::decode_output(&words[..4]), &mut out[..4]);
    assert_eq!(out[..4], words[..4]);
}

/// The gadget's witness against the gate walk, bit for bit, on random rows and padding.
fn check_generator<G: Gadget + Sync>(
    circuit: &Circuit,
    seed: u64,
    log_n: usize,
    n_rows: usize,
    random: impl Fn(&mut SmallRng) -> G,
) {
    let mut rng = SmallRng::seed_from_u64(seed);
    let rows: Vec<G> = (0..n_rows).map(|_| random(&mut rng)).collect();
    let padding = random(&mut rng);
    let fast = G::witness(circuit, log_n, &rows, &padding);
    let walk = Witness::generate(circuit, log_n, &rows, &padding, G::write_input);
    assert!(
        fast == walk,
        "generator and walk differ: seed {seed}, 2^{log_n}, {n_rows} rows"
    );
}

/// Every gadget's witness against the walk at one size.
fn check_generators(seed: u64, log_n: usize, n_rows: usize) {
    static CIRCUITS: std::sync::OnceLock<[Circuit; 4]> = std::sync::OnceLock::new();
    let [b3, b2, sha, keccak] = CIRCUITS.get_or_init(|| {
        [
            Blake3Compress::circuit(),
            Blake2sCompress::circuit(),
            Sha256Compress::circuit(),
            KeccakF1600::circuit(),
        ]
    });
    check_generator(b3, seed, log_n, n_rows, random_blake3);
    check_generator(b2, seed, log_n, n_rows, random_blake2s);
    check_generator(sha, seed, log_n, n_rows, random_sha256);
    check_generator(keccak, seed, log_n, n_rows, random_keccak);
}

#[test]
fn generators_match_the_walk_at_every_size() {
    // Fixed seeds: full batches and batches mostly padding, 2^3 to 2^8 instances.
    for log_n in 3..=8 {
        for (seed, n_rows) in [(1, 1 << log_n), (2, 1), (3, (1 << log_n) - 3)] {
            check_generators(seed, log_n, n_rows);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn generators_match_the_walk_on_random_batches(seed: u64, log_n in 3usize..=8, fill in 0.0f64..=1.0) {
        // Invariant: the word-level generators commit exactly the walk's z, A z and B z.
        let n_rows = ((1usize << log_n) as f64 * fill) as usize;
        check_generators(seed, log_n, n_rows);
    }
}

/// A circuit with `G`'s shape but unrelated gates: one chain of products.
fn impostor<G: Gadget>() -> Circuit {
    let canonical = G::circuit();
    let outputs = canonical.const_pos() / 64 - canonical.n_input_words();
    let products = canonical.useful_bits() - canonical.const_pos() - 1;
    let mut c = Builder::new(&vec![64; G::INPUT_WORDS], &vec![64; outputs]);
    let x = c.input(0).to_vec();
    let mut acc = x[0];
    for i in 0..products {
        acc = c.and(acc, x[1 + i % 63]);
    }
    c.output(0, 0, acc);
    let impostor = c.finish();
    // The impostor passes every dimension check, only its gates differ.
    assert_eq!(
        (
            impostor.k_log(),
            impostor.const_pos(),
            impostor.useful_bits()
        ),
        (
            canonical.k_log(),
            canonical.const_pos(),
            canonical.useful_bits()
        )
    );
    assert_ne!(impostor.digest(), canonical.digest());
    impostor
}

#[test]
#[should_panic(expected = "the circuit is not this gadget's")]
fn the_blake3_generator_refuses_a_same_shape_circuit() {
    Blake3Compress::witness(
        &impostor::<Blake3Compress>(),
        LOG_N,
        &[],
        &Blake3Compress::default(),
    );
}

#[test]
#[should_panic(expected = "the circuit is not this gadget's")]
fn the_blake2s_generator_refuses_a_same_shape_circuit() {
    Blake2sCompress::witness(
        &impostor::<Blake2sCompress>(),
        LOG_N,
        &[],
        &Blake2sCompress::default(),
    );
}

#[test]
#[should_panic(expected = "the circuit is not this gadget's")]
fn the_keccak_generator_refuses_a_same_shape_circuit() {
    KeccakF1600::witness(
        &impostor::<KeccakF1600>(),
        LOG_N,
        &[],
        &KeccakF1600::default(),
    );
}

/// A product by the field's own multiplication.
fn mul320_reference(m: &Mul320) -> [u64; 5] {
    use p3_binary_field::{Poly64, Poly320};
    (Poly320::new(m.0.map(Poly64::new)) * Poly320::new(m.1.map(Poly64::new)))
        .coefficients()
        .map(Poly64::to_bits)
}

#[test]
fn mul320_matches_the_field_on_a_batch() {
    let mut rng = SmallRng::seed_from_u64(0x320);
    let mut rows: Vec<_> = (0..100)
        .map(|_| Mul320(rng.random(), rng.random()))
        .collect();
    // The ends of the reductions: every bit set, and a lone top bit.
    rows.push(Mul320([u64::MAX; 5], [u64::MAX; 5]));
    rows.push(Mul320([0, 0, 0, 0, 1 << 63], [0, 0, 0, 0, 1 << 63]));
    check_batch(&rows, &Mul320::default(), mul320_reference);
    assert_eq!(Mul320::circuit().num_ands(), 17 * 729);
}

#[test]
fn mul320_rows_reject_tampering() {
    let mut rng = SmallRng::seed_from_u64(0x321);
    check_rows(&[
        Mul320(rng.random(), rng.random()),
        Mul320(rng.random(), rng.random()),
    ]);
}

#[test]
fn eight_instances_of_three_rounds_are_the_permutation() {
    let circuit = KeccakRounds::circuit();
    assert_eq!((circuit.k_log(), circuit.num_ands()), (13, 1600 * ROUNDS));
    let mut rng = SmallRng::seed_from_u64(0x3A);
    for start in [KeccakF1600::default(), random_keccak(&mut rng)] {
        let state = (0..24 / ROUNDS).fold(start.0, |state, i| {
            run(
                &circuit,
                &KeccakRounds {
                    state,
                    constants: KeccakRounds::constants(ROUNDS * i),
                },
            )
        });
        assert_eq!(state, keccak_reference(&start));
    }
}

#[test]
fn thirteen_products_are_the_320_bit_product() {
    let circuit = Mul64::circuit();
    assert_eq!((circuit.k_log(), circuit.num_ands()), (10, 729));
    let mut rng = SmallRng::seed_from_u64(0x64);
    let mut rows: Vec<Mul320> = (0..20)
        .map(|_| Mul320(rng.random(), rng.random()))
        .collect();
    rows.push(Mul320([u64::MAX; 5], [u64::MAX; 5]));
    rows.push(Mul320([0, 0, 0, 0, 1 << 63], [0, 0, 0, 0, 1 << 63]));
    for m in rows {
        let products = Mul64::instances(m.0, m.1).map(|instance| run(&circuit, &instance));
        assert_eq!(products[13..], [0; 3]);
        assert_eq!(Mul64::product(&products), mul320_reference(&m));
    }
}

#[test]
fn paths_of_the_commitment_tree_prove_and_end_at_its_root() {
    use p3_binary_field::Poly64;
    use p3_binary_pcs::whir::preset::keccak320;
    use p3_commit::Mmcs;
    use p3_keccak::KeccakF;
    use p3_matrix::dense::RowMajorMatrix;
    use p3_symmetric::{CompressionFunctionFromHasher, Permutation, SerializingHasher};

    use crate::{Wiring, prove_wired, verify_wired};

    const LOG_LEVELS: usize = 2;
    let node = MerkleNode::circuit();
    assert_eq!(node.num_ands(), 512);

    // The tree the witness commitment builds, over sixteen leaves of three words.
    let sponge = keccak320::Sponge::new(KeccakF {});
    let mmcs = Plain::new(
        SerializingHasher::new(sponge),
        CompressionFunctionFromHasher::new(sponge),
        0,
    );
    let mut rng = SmallRng::seed_from_u64(0x3E);
    let leaves: Vec<Poly64> = (0..3 << (1 << LOG_LEVELS))
        .map(|_| Poly64::new(rng.next_u64()))
        .collect();
    let (commitment, data) = mmcs.commit_matrix(RowMajorMatrix::new(leaves, 3));
    let root = commitment.roots()[0];
    let mut paths: Vec<MerklePath> = [0, 5, 10, 15]
        .into_iter()
        .map(|index| {
            let opening = mmcs.open_batch(index, &data);
            // A leaf of at most seventeen words is hashed by one permutation over them and zeros.
            let mut state = [0u64; 25];
            for (lane, value) in state.iter_mut().zip(&opening.opened_values[0]) {
                *lane = value.to_bits();
            }
            KeccakF {}.permute_mut(&mut state);
            MerklePath {
                leaf: core::array::from_fn(|i| state[i]),
                index,
                siblings: opening.opening_proof,
            }
        })
        .collect();

    let circuit = merkle::circuit(LOG_LEVELS);
    let words = (1 << circuit.k_log()) / 64;
    let roots = |witness: &Witness| -> Vec<Vec<u64>> {
        witness
            .z()
            .chunks(words)
            .map(|path| path[merkle::root_words(&circuit)].to_vec())
            .collect()
    };
    let witness = merkle::witness(&circuit, &paths, &merkle::PLAIN);
    assert!(roots(&witness).iter().all(|r| r[..] == root));

    let batch = Batch::new(&circuit, 2).unwrap();
    let wiring = Wiring::new(0, merkle::links(&circuit, 0, &merkle::PLAIN));
    let (config, public) = (FlockConfig::default(), PublicPorts::default());
    let sponge = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
    let proof = prove_wired(&config, &batch, &public, &wiring, witness, &mut sponge()).unwrap();
    verify_wired(&config, &batch, &public, &wiring, &proof, &mut sponge()).unwrap();

    // An index bit turned after the fact leaves the children out of order: refused.
    let mut forged = merkle::witness(&circuit, &paths, &merkle::PLAIN);
    let bit = node.port(Port::Input(2)).unwrap().start;
    forged.tables_mut()[0][circuit.parts()[1].word(1, bit)] ^= 1;
    let refused = prove_wired(&config, &batch, &public, &wiring, forged, &mut sponge())
        .map_or(true, |proof| {
            verify_wired(&config, &batch, &public, &wiring, &proof, &mut sponge()).is_err()
        });
    assert!(refused);

    // Another sibling, or the other side, ends at another root.
    paths[1].siblings[2][0] ^= 1;
    paths[2].index ^= 4;
    let other = roots(&merkle::witness(&circuit, &paths, &merkle::PLAIN));
    assert!(other[0][..] == root && other[1][..] != root && other[2][..] != root);
}

/// The coin's `pair` under the name "node" (`crates/hash`): cSHAKE256 of two digests, one permutation from the
/// state after the name. The vector is that crate's, for the bytes 0 to 63 and 64 to 127.
#[test]
fn a_path_from_a_named_start_is_the_coins_pair_hash() {
    use crate::{Wiring, prove_wired, verify_wired};

    #[rustfmt::skip]
    let mut start: [u64; 25] = [
        0xe46d8d1e717c1135, 0x0f3490d80dce5275, 0x3de67d721b8bd5a4, 0x19bc9e9120893153, 0x409e84088c72c9c7,
        0x69a04a0fe7458e5b, 0x51cae9239bb13ad6, 0xd7c2801f9e222a24, 0x54372cb2a4886053, 0xaa1257f7218faa3b,
        0xb3717d798368d7da, 0xaf14eecf2fc65260, 0x5fff1b683f7cf4f0, 0x0bc7a7ec5822530a, 0xa03109f31ba2dedf,
        0xd1fac030f896f50c, 0x9ee8853be1cb15e3, 0x5d7ab4c4587dc115, 0x672800a11364d10c, 0xf64e287bff5cc102,
        0x888ffdf7be79715b, 0x59b7dd6dccd9171b, 0xd7b55c46b5787f0d, 0x9a07040bc3b9d2ed, 0x3f1f371bfcd61c11,
    ];
    // The padding of a message that ends 8 bytes before the rate does: cSHAKE's suffix, then the last bit.
    start[16] ^= 0x8000_0000_0000_0004;
    #[rustfmt::skip]
    let hashed: [u64; 8] = [
        0x72f09aa36fff4b1b, 0x5909a1be429dd2af, 0x8cf5ebce9ba4ee05, 0xc9ba0449d24fb382,
        0x8ae47a403ca89bf5, 0x17ee1d97e23bd06f, 0xc4e1bb17e488ff26, 0x7234f9427cd69932,
    ];
    let digest = |from: u8| -> [u64; 8] {
        core::array::from_fn(|lane| {
            u64::from_le_bytes(core::array::from_fn(|byte| from + (8 * lane + byte) as u8))
        })
    };
    let path = MerklePath {
        leaf: digest(0),
        index: 0,
        siblings: vec![digest(64)],
    };
    let circuit = merkle::circuit(0);
    let witness = merkle::witness(&circuit, core::slice::from_ref(&path), &start);
    assert_eq!(witness.z()[merkle::root_words(&circuit)], hashed);

    let batch = Batch::new(&circuit, 0).unwrap();
    let wiring = Wiring::new(0, merkle::links(&circuit, 0, &start));
    let (config, public) = (FlockConfig::default(), PublicPorts::default());
    let sponge = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
    let proof = prove_wired(&config, &batch, &public, &wiring, witness, &mut sponge()).unwrap();
    verify_wired(&config, &batch, &public, &wiring, &proof, &mut sponge()).unwrap();
}

/// The coin's `hash` under the names "cm", "inner", "owner" and "rho" (`crates/hash`): a note's two commitments
/// of two blocks each, an owner tag of 21 and an output's `rho` of one. The vectors are that crate's, each
/// part's bytes counting up from the number beside its length.
#[test]
fn a_hash_of_parts_is_the_coins_tuple_hash() {
    use super::sponge;
    use crate::{Wiring, prove_wired, verify_wired};

    #[rustfmt::skip]
    let cases: [(&[(u8, usize)], [u64; 25], [u64; 8]); 4] = [
        (&[(200, 8), (0, 64), (64, 64)], [
            0x3ee64781b0854ec2, 0xef0b0561ac26d53a, 0xd59a59cb39434012, 0xfaa2f9e6340d36e4, 0xfea5464849605849,
            0x142edf3fb71aa4d3, 0x2ac4f8e56d69be05, 0xedcf260dd4c5f9bf, 0x8d00fbd1df86dfeb, 0xb8a19d6a08b63358,
            0xebfc8a4d6e4c1fdf, 0xcfb742009e16d68b, 0x82722f36de848eec, 0xc624172c5b5c49eb, 0x90d04e371b897e43,
            0x43d16177af17364b, 0x6a9386bdf58bf08a, 0x7990b761af9107fd, 0x4826b93abb8022ff, 0x99db620d94a19d18,
            0xdf8e07997e552cc7, 0xfb9ec66e8368d32a, 0x8050548cd36ceb81, 0x2c24cdd19ae16b9c, 0x908387df30fb5334,
        ], [
            0xacf2c70300c7a5cf, 0x47883785fc0a127b, 0x1481dd0750668016, 0x4e49dbc1d058d336,
            0x1eb0b544f0567186, 0xb7f1f912e3de642d, 0xefc9995b31026926, 0x8dad1cf8280eec10,
        ]),
        (&[(0, 64), (64, 64), (128, 105)], [
            0x2b7d46d9847fd42e, 0x4cea150125d0800a, 0xcdf0e17de0a00fd7, 0x6daf8d991bbce52d, 0xa28852666865051a,
            0xf6374ab72905bfd9, 0xf78ea8397482e4bb, 0x6822398ec61f3fa0, 0x95d095dbb33e60ca, 0xb06e64807e49e40b,
            0x91e737a35ae13370, 0xca7af815bae1b448, 0x418b0344e73d739a, 0x8d9afa686ddefb9d, 0xbe00802c3c6da446,
            0x002492464a6bd531, 0xf7ed747933b750b0, 0x77fd5733b57080c1, 0x4a7d04dd429c69b7, 0x0e575acfc4421fb9,
            0xedd21702ff934db8, 0xc5249894cbf5bf61, 0xdb8386d759a6189e, 0xb066d8d396bd2280, 0x88ff22ddcbf56821,
        ], [
            0x43ce39badc6b7dfd, 0xe1fd5d506542f0f1, 0xf096d4dd33c230a4, 0x40e16392db067eff,
            0xae3634783981c594, 0x63299fa7062a1f11, 0x0c98fe94172fe93c, 0x81e08161a6d97ff2,
        ]),
        (&[(3, 2592), (5, 64), (7, 64), (9, 4)], [
            0x409300dad8cddb2f, 0xe80b914aa8f009b2, 0x11abbfd36dbdb525, 0xc88da70ca9b110c1, 0x88586da0ffc563d7,
            0x23d80ebffc48f14b, 0x18b5b469605b83d1, 0x86cb66ffce6e5e5d, 0xcdc3d79e96493871, 0x0824bb1148987c98,
            0x1271bdf719404cb7, 0x78eff25d65399c5a, 0xb6fa8ddcbfd62725, 0xfffc5c4ab0d36b9a, 0xbb46fd1ef55004f4,
            0x1d7e6f566ce8459e, 0x4604d7f259c0960b, 0xcec8681f0ae3c5f8, 0x8d62d40554c0cbd8, 0xe8c070fe8015e074,
            0xe2c49306d50daa4d, 0x87d97fd808bf07ec, 0x43055b536c7ef86c, 0x496d065957d98108, 0x0f2b89928e1d7893,
        ], [
            0x84803c85eebd26b2, 0x563f6d32bfb14762, 0x2ab800d2ae5d0e94, 0x66b260003416cb4c,
            0x34ba3079177b5bb8, 0x303c02fa811a42a4, 0x02fb42d302371ca7, 0xa25c062b02657322,
        ]),
        (&[(0, 64), (64, 4)], [
            0x24dbebd4c02424f9, 0xedc19bf18ee1c831, 0xe98baf44ec9c5110, 0x4131df80a4a7784b, 0x53ed8bf75c3d25fa,
            0xd1ca18a571c5d5c0, 0xdb9d6f150210346f, 0x9193ad97ef717c30, 0xfdd0ff34e4b8a3e2, 0x93a02b96eacb649c,
            0x451ca505589c149f, 0x80fa31073bb70641, 0xedf45992d31ce687, 0x92de13fa27a3b2b3, 0xf45a88c162bb8542,
            0x9be064bf1cb485ec, 0xcc1e9dad3af9bbc5, 0x6dd05dd6f10d34d3, 0x4e2c8d8f3a545c8b, 0x149af534f0fb02f4,
            0x55f081b7c7f4e159, 0xc59c5306912eb23d, 0xf85d9a5a9d24c56b, 0x3fbf257c76ab1c5f, 0x3978e3fe9c9e2788,
        ], [
            0x16b40621fdd2be0d, 0xbde3acf20599f411, 0x87d977933011ece8, 0x0538bc7ae72a6d88,
            0x3b9a6af68bd25a2f, 0x55fb6b1f9fc518ec, 0xd5b7344720df5752, 0x9fd266b6e951401a,
        ]),
    ];
    for (shape, start, hashed) in cases {
        let parts: Vec<usize> = shape.iter().map(|&(_, len)| len).collect();
        let message: Vec<Vec<u8>> = shape
            .iter()
            .map(|&(from, len)| (0..len).map(|i| from.wrapping_add(i as u8)).collect())
            .collect();
        let circuit = sponge::circuit(&parts, Vec::new());
        let made = || {
            sponge::witness(
                &circuit,
                &parts,
                core::slice::from_ref(&message),
                &start,
                Vec::new(),
            )
        };
        assert_eq!(made().z()[sponge::digest_words(&circuit, &parts)], hashed);

        let batch = Batch::new(&circuit, 0).unwrap();
        let wiring = Wiring::new(0, sponge::links(&circuit, &parts, 0, &start));
        let (config, public) = (FlockConfig::default(), PublicPorts::default());
        let sponge = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
        let proof = prove_wired(&config, &batch, &public, &wiring, made(), &mut sponge()).unwrap();
        verify_wired(&config, &batch, &public, &wiring, &proof, &mut sponge()).unwrap();

        // Invariant: the witness of one start does not pass the links of another.
        let other = Wiring::new(0, sponge::links(&circuit, &parts, 0, &[0; 25]));
        assert!(prove_wired(&config, &batch, &public, &other, made(), &mut sponge()).is_err());
    }
}

/// The words a part takes in that each word it gives out is worked out from, by its gates.
fn reads(kind: &Circuit) -> BTreeMap<usize, Vec<usize>> {
    // For each gate, then each word given out, a bit for each word taken in.
    let mut wires: Vec<Vec<u64>> = Vec::new();
    let ports = (0..).map_while(|port| kind.port(Port::Output(port)));
    let none = vec![0; kind.n_input_words().div_ceil(64)];
    let mut given: BTreeMap<_, _> = ports.flatten().map(|word| (word, none.clone())).collect();
    let either = |a: &[u64], b: &[u64]| a.iter().zip(b).map(|(a, b)| a | b).collect::<Vec<_>>();
    for gate in kind.gates().iter() {
        let (wire, slot) = match *gate {
            Gate::Free(slot) => {
                let (mut wire, word) = (none.clone(), slot as usize / 64);
                if slot as usize != kind.const_pos() {
                    wire[word / 64] |= 1 << (word % 64);
                }
                (wire, Some(slot))
            }
            Gate::Xor(x, y) => (either(&wires[x as usize], &wires[y as usize]), None),
            Gate::And(x, y, slot) => (either(&wires[x as usize], &wires[y as usize]), Some(slot)),
            Gate::Copy(x, slot) => (wires[x as usize].clone(), Some(slot)),
        };
        if let Some(word) = slot.and_then(|slot| given.get_mut(&(slot as usize / 64))) {
            *word = either(word, &wire);
        }
        wires.push(wire);
    }
    let named = |bits: Vec<u64>| {
        let all = 0..kind.n_input_words();
        all.filter(|word| bits[word / 64] >> (word % 64) & 1 == 1)
            .collect()
    };
    given
        .into_iter()
        .map(|(word, bits)| (word, named(bits)))
        .collect()
}

/// Follows `links` from the words `known`: a link of which one word is left, and that one a part takes in, settles it,
/// and a word a part gives out is known once those it is worked out from are. The words taken in that stay open, and
/// the links that settled none.
///
/// # Panics
///
/// A link names a word no part takes in or gives out.
fn settled(
    circuit: &Circuit,
    links: &[crate::Link],
    known: &BTreeSet<usize>,
) -> (BTreeSet<usize>, Vec<Vec<usize>>) {
    let (mut taken, mut given) = (BTreeSet::new(), BTreeMap::new());
    for part in circuit.parts() {
        let reads = Rc::new(reads(part.kind()));
        for copy in 0..1 << part.log_copies() {
            taken.extend(payment::inputs(part, copy).flatten());
            let words = reads.keys().map(|&word| (part.word(copy, word), word));
            given.extend(words.map(|(at, word)| (at, (part.word(copy, 0), word, reads.clone()))));
        }
    }
    let mut open: BTreeSet<usize> = taken.difference(known).copied().collect();
    let words = |link: &crate::Link| link.words.iter().map(|&(_, word)| word).collect();
    let mut left: Vec<Vec<usize>> = links.iter().map(words).collect();
    let port = |word: &usize| taken.contains(word) || given.contains_key(word);
    assert!(
        left.iter().flatten().all(port),
        "a link names a word of no port"
    );
    loop {
        let before = left.len();
        left.retain(|words| {
            let unknown = |word: &&usize| match given.get(word) {
                Some((first, word, reads)) => reads[word]
                    .iter()
                    .any(|read| open.contains(&(first + read))),
                None => open.contains(word),
            };
            let mut unknown = words.iter().filter(unknown);
            let (Some(&word), None) = (unknown.next(), unknown.next()) else {
                return true;
            };
            !open.remove(&word)
        });
        if left.len() == before {
            return (open, left);
        }
    }
}

/// Invariant: a payment's links settle every word its parts take in, in some order, from the statement and what its
/// payer chooses; and a link settles one such word or is written down as one that refuses. So the whole witness
/// follows from what is stated and chosen, and no link can be lost unseen: the word it settled would stay open, or the
/// link would be missed among those that refuse.
///
/// A link is a sum of words over GF(2), each once, so one with a single word left has one answer. A part's free
/// gates are the words it takes in and the constant one, so all it gives out follows from those.
#[test]
fn a_payments_links_leave_nothing_open_but_what_its_payer_chooses() {
    fn holds<const N: usize>(circuit: &Circuit) {
        for part in circuit.parts() {
            let (kind, words) = (part.kind(), 64 * part.kind().n_input_words());
            let taken = |gate: &Gate| match gate {
                Gate::Free(slot) => (*slot as usize) < words || *slot as usize == kind.const_pos(),
                _ => true,
            };
            assert!(kind.gates().iter().all(taken));
            assert_eq!(64 * payment::inputs(part, 0).flatten().count(), words);
        }
        let starts = payment::Starts {
            node: [0; 25],
            leaf: [0; 25],
            nf: [0; 25],
            dummy: [0; 25],
            hashes: [[0; 25]; 5],
            shadow: [0; 8],
            inner2: [0; 8],
            sale: [0; 25],
            moved: [0; 25],
            rule: rule_starts(),
        };
        let links = payment::links::<N>(circuit, 0, &starts);
        let mut named = BTreeSet::new();
        for link in &links {
            let words: BTreeSet<_> = link.words.iter().copied().collect();
            assert!(words.len() == link.words.len() && words.iter().all(|word| word.0 == 0));
            named.extend(words.into_iter().map(|(_, word)| word));
        }
        // No word is both shown and chosen, or named twice.
        let stated = payment::statement::<N>(circuit);
        let known: Vec<usize> = stated
            .words()
            .chain(payment::chosen::<N>(circuit))
            .collect();
        let once: BTreeSet<usize> = known.iter().copied().collect();
        assert_eq!(once.len(), known.len());

        // The copies of a part that are not in use stay open, whole, and no link names a word of them.
        let mut idle = BTreeSet::new();
        for (part, used) in circuit.parts().iter().zip(payment::used::<N>(circuit)) {
            for copy in used..1 << part.log_copies() {
                idle.extend(payment::inputs(part, copy).flatten());
                let words =
                    part.word(copy, 0)..part.word(copy, 0) + (1 << (part.kind().k_log() - 6));
                assert!(named.range(words).next().is_none());
            }
        }
        let (open, mut left) = settled(circuit, &links, &once);
        assert!(
            open == idle,
            "{} words open, {} not in use",
            open.len(),
            idle.len()
        );
        let mut refusals = payment::refusals::<N>(circuit);
        left.sort();
        refusals.sort();
        assert!(
            left == refusals,
            "{} links settle none, {} refuse",
            left.len(),
            refusals.len()
        );
    }
    holds::<2>(&payment::circuit::<2>());
    holds::<4>(&payment::circuit::<4>());
    holds::<1>(&payment::moved());
    holds::<2>(&payment::signed::<2>());
    holds::<4>(&payment::signed::<4>());
    holds::<16>(&payment::signed::<16>());
}

/// A payment of two notes in and two out, against the coin's own hashes (`crates/hash`, as `crates/keys` and
/// `crates/note` use it): keys of bytes counting up from 3 and 5, `nk` from 7; notes of addresses 9 and 10,
/// `r` from 11 and 12, values 1,000,000 and 234,567, `rho` from 13 and 14, side by side at 0x5a5a5a5a5a under
/// siblings counting up from 100 and the level; outputs to owner tags from 40 and 41, `r` from 50 and 51,
/// values 700,000 and 500,000; fee 34,567. The second note holds 5 of the asset from 80 too, which go 3 and 2 to
/// the outputs. The values are those of an independent implementation.
#[test]
fn a_payment_has_the_coins_root_nullifiers_and_commitments() {
    use super::blind::{self, Blind};
    use super::payment::{self, Input, Output, Payment, Starts};
    use crate::{Wiring, prove_wired, verify_wired};

    let count = |from: u8, len: usize| -> Vec<u8> {
        (0..len).map(|i| from.wrapping_add(i as u8)).collect()
    };
    let digest = |from: u8| -> [u8; 64] { core::array::from_fn(|i| from.wrapping_add(i as u8)) };
    #[rustfmt::skip]
    let mut starts = Starts {
        node: [
            0xe46d8d1e717c1135, 0x0f3490d80dce5275, 0x3de67d721b8bd5a4, 0x19bc9e9120893153, 0x409e84088c72c9c7,
            0x69a04a0fe7458e5b, 0x51cae9239bb13ad6, 0xd7c2801f9e222a24, 0x54372cb2a4886053, 0xaa1257f7218faa3b,
            0xb3717d798368d7da, 0xaf14eecf2fc65260, 0x5fff1b683f7cf4f0, 0x0bc7a7ec5822530a, 0xa03109f31ba2dedf,
            0xd1fac030f896f50c, 0x9ee8853be1cb15e3, 0x5d7ab4c4587dc115, 0x672800a11364d10c, 0xf64e287bff5cc102,
            0x888ffdf7be79715b, 0x59b7dd6dccd9171b, 0xd7b55c46b5787f0d, 0x9a07040bc3b9d2ed, 0x3f1f371bfcd61c11,
        ],
        leaf: [
            0xb8e4efbc5a2930af, 0xd775ab7f0b2ef70f, 0xdfa24997b90dcd33, 0x078e1a4d8d1e2694, 0x33bb8e3af31808e2,
            0xaf9fac8011c3a707, 0xda13486d107220c9, 0x24848851d6e2ba89, 0x21df61d53e9e1db1, 0xd4613b7a6b2ae199,
            0x52f572f341693a64, 0xae80e4230027b141, 0x5edaafced5f3bcdc, 0x6a922d9d9494789f, 0x9a69097b996e40dc,
            0x74830e4e62462b6a, 0xd6f48759c31dd86f, 0xf7e7820ded9f3055, 0xdad248901830f71c, 0x13866231311bf8fa,
            0xada29f8a0ad7b25b, 0x7df2c47b039e9e42, 0xd9216aa7892db226, 0xeae3d68b1b0e63d8, 0x07daf665e6c3843f,
        ],
        nf: [
            0x74277302b6eaf76f, 0x6883e2186a246bd2, 0xa9625b54e3d4b3e2, 0x6a8eda2d2349e5b9, 0x421fbd129a4c2d4d,
            0x94560781c19700ac, 0x3d5c4b3d4fcc5207, 0xc648382c16ad015e, 0x89923713a201e303, 0xc0faccabf41d65e5,
            0xe521be7d1410c961, 0x26836b88ebf289a9, 0x9bfb35d1caa69592, 0xb811a1ad49700093, 0x002cf318ed20040d,
            0x9e8a60d19129534e, 0xbf025f2be6a24f84, 0x994d5d295f182227, 0x34aa508434e0c609, 0x0585d5c7631dca1c,
            0x7c3f36e6c88c21b5, 0x0d37e69c82f5ea30, 0x610d9dc6f615d9e2, 0xe053f517998ca4dc, 0xac7e0ac8422895d7,
        ],
        dummy: [
            0xcbdb9a9ed1e980b2, 0x6f56b660e13b497f, 0x3799a187ea80316e, 0x00a359a5465346ab, 0xf5190cfeefb64c55,
            0x390c90fb0119e619, 0xeeb9f03aa38ed425, 0xb092e2da537e7417, 0x3679608a311e5451, 0x4aeb71fbaeebc294,
            0x5877875ecc0ff2d3, 0x4c436fe31349db6a, 0x73cf2585bba4ae51, 0x49e07900f824fc94, 0x2e73b8d4d4f561d6,
            0x90c08ff6e7ff34af, 0x4d553f4ce77344e9, 0x5da37f5597a0b8de, 0x02bef2a0674b0267, 0x82483654766b9caa,
            0xa5e2266b90ee53bc, 0x5b3002e41a713c4d, 0x48a28da8b48af720, 0x2e9fe140c2474bfa, 0x6e801ea92bd1859e,
        ],
        hashes: [
        [
            0xf14b4c02e5ef787a, 0x0718a5bca9d46acb, 0x7ea9a656a449c5d4, 0x609287f95fce5dfd, 0xf24ff2a6cb21bd6f,
            0x9ffa0e5da8900b0e, 0xbbcc90780d409e5e, 0x1c36abe5382824dc, 0x4f5c3462b4f8389f, 0xcce90bc11df4f755,
            0x56cb5608e5969993, 0x33f7fdb8c72660ae, 0x690dc4814ebb1d94, 0x1ab58920a658386d, 0x1fccd9b419681e9b,
            0x81f10546414b030d, 0x6141bb138f4e6b14, 0xc1f084a18e38d337, 0xebc36f738a0df598, 0x4583dae762ba4dc3,
            0xb62fd16cc0dab0de, 0x8d72759d6fef4880, 0xb27cee2e5eef222c, 0x26bef56f134ad1a5, 0x1f6789975b26f877,
        ],
        [
            0x409300dad8cddb2f, 0xe80b914aa8f009b2, 0x11abbfd36dbdb525, 0xc88da70ca9b110c1, 0x88586da0ffc563d7,
            0x23d80ebffc48f14b, 0x18b5b469605b83d1, 0x86cb66ffce6e5e5d, 0xcdc3d79e96493871, 0x0824bb1148987c98,
            0x1271bdf719404cb7, 0x78eff25d65399c5a, 0xb6fa8ddcbfd62725, 0xfffc5c4ab0d36b9a, 0xbb46fd1ef55004f4,
            0x1d7e6f566ce8459e, 0x4604d7f259c0960b, 0xcec8681f0ae3c5f8, 0x8d62d40554c0cbd8, 0xe8c070fe8015e074,
            0xe2c49306d50daa4d, 0x87d97fd808bf07ec, 0x43055b536c7ef86c, 0x496d065957d98108, 0x0f2b89928e1d7893,
        ],
        [
            0x2b7d46d9847fd42e, 0x4cea150125d0800a, 0xcdf0e17de0a00fd7, 0x6daf8d991bbce52d, 0xa28852666865051a,
            0xf6374ab72905bfd9, 0xf78ea8397482e4bb, 0x6822398ec61f3fa0, 0x95d095dbb33e60ca, 0xb06e64807e49e40b,
            0x91e737a35ae13370, 0xca7af815bae1b448, 0x418b0344e73d739a, 0x8d9afa686ddefb9d, 0xbe00802c3c6da446,
            0x002492464a6bd531, 0xf7ed747933b750b0, 0x77fd5733b57080c1, 0x4a7d04dd429c69b7, 0x0e575acfc4421fb9,
            0xedd21702ff934db8, 0xc5249894cbf5bf61, 0xdb8386d759a6189e, 0xb066d8d396bd2280, 0x88ff22ddcbf56821,
        ],
        [
            0x3ee64781b0854ec2, 0xef0b0561ac26d53a, 0xd59a59cb39434012, 0xfaa2f9e6340d36e4, 0xfea5464849605849,
            0x142edf3fb71aa4d3, 0x2ac4f8e56d69be05, 0xedcf260dd4c5f9bf, 0x8d00fbd1df86dfeb, 0xb8a19d6a08b63358,
            0xebfc8a4d6e4c1fdf, 0xcfb742009e16d68b, 0x82722f36de848eec, 0xc624172c5b5c49eb, 0x90d04e371b897e43,
            0x43d16177af17364b, 0x6a9386bdf58bf08a, 0x7990b761af9107fd, 0x4826b93abb8022ff, 0x99db620d94a19d18,
            0xdf8e07997e552cc7, 0xfb9ec66e8368d32a, 0x8050548cd36ceb81, 0x2c24cdd19ae16b9c, 0x908387df30fb5334,
        ],
        [
            0x24dbebd4c02424f9, 0xedc19bf18ee1c831, 0xe98baf44ec9c5110, 0x4131df80a4a7784b, 0x53ed8bf75c3d25fa,
            0xd1ca18a571c5d5c0, 0xdb9d6f150210346f, 0x9193ad97ef717c30, 0xfdd0ff34e4b8a3e2, 0x93a02b96eacb649c,
            0x451ca505589c149f, 0x80fa31073bb70641, 0xedf45992d31ce687, 0x92de13fa27a3b2b3, 0xf45a88c162bb8542,
            0x9be064bf1cb485ec, 0xcc1e9dad3af9bbc5, 0x6dd05dd6f10d34d3, 0x4e2c8d8f3a545c8b, 0x149af534f0fb02f4,
            0x55f081b7c7f4e159, 0xc59c5306912eb23d, 0xf85d9a5a9d24c56b, 0x3fbf257c76ab1c5f, 0x3978e3fe9c9e2788,
        ],
        ],
        sale: [
            0x600fa139615f596d, 0xa597a3afc377039f, 0x8b804d6ecb977db7, 0xe064f8a3f16de134, 0x85c6c1855b62fc2b,
            0x08e2a0604cc71208, 0x6f0fc50712df8d7a, 0x2185f809efbaec60, 0xa5648437caac6284, 0xb21f04a843a1a933,
            0xb5af9091fb756c6d, 0x5e7042e534688f25, 0x96291c9e6a6f3b8b, 0x4627ec84265f6035, 0x83e82574362bf914,
            0x34510682d3c8098c, 0x9bbac97724369de8, 0xda5bd688b4b33c88, 0xe03b4776886bbcf6, 0x7c962abf0b5e90de,
            0x372e82143faf4e1c, 0x0f0fc33975012c0d, 0x30d39ebe31d2e69e, 0x1a445d44269bab20, 0xb32bd86318111576,
        ],
        moved: [0; 25],
        shadow: shadow_start(b"cm2"),
        inner2: shadow_start(b"inner2"),
        rule: rule_starts(),
    };
    // The coin has not named the hash of a moved note's `r` yet: any start of its own stands for it here.
    starts.moved = starts.hashes[4].map(|lane| lane.rotate_left(1));
    // The padding of a pair: cSHAKE's suffix, then the last bit.
    starts.node[16] ^= 0x8000_0000_0000_0004;
    starts.leaf[16] ^= 0x8000_0000_0000_0004;
    starts.nf[16] ^= 0x8000_0000_0000_0004;
    starts.dummy[16] ^= 0x8000_0000_0000_0004;
    #[rustfmt::skip]
    let root: [u64; 8] = [
        0x02d99dd10c37f493, 0xa13633650d529828, 0x66900674be47e4d2, 0x08a04b06230f6435,
        0x9d39a1e71a74bf7c, 0x19135dc0dd31041a, 0x5758712298527e28, 0xe5c3b8017768ce88,
    ];
    #[rustfmt::skip]
    let nullifiers: [[u64; 8]; 2] = [[
        0xf332ce7e6f18839b, 0x231cccf1781819c9, 0x207deac7a09dc18a, 0xed14a6d2c417e491,
        0x1d66d1babeb08e82, 0x23682efd943efe55, 0x02a5a062a92e510f, 0x6d8bbccc6ed1b8e4,
    ], [
        0x427d5b82c08f561e, 0xd734bd5f32f8a7fd, 0x8d6b386b69e4685e, 0xd8b3c8351fe78adb,
        0x0caf5c710a79770a, 0x5685b60358667655, 0x0ab61be7b8dab24a, 0x16ce9fc7029a51be,
    ]];
    #[rustfmt::skip]
    let olds: [[u64; 8]; 2] = [[
        0xd889baabbc89e7a0, 0x307df81328e23555, 0x0fddf19c01c9fc55, 0xae519a53f4df04f0,
        0x75bd6ffbd473883a, 0xf3d05e75ac2df116, 0x46dcf0ac6abad33a, 0xbd0f8c1a47e55c3a,
    ], [
        0xa839ee1f1489a8aa, 0x40742c5f80d4957f, 0xb5c711cfa9bc00bc, 0xff1631a6a7cc6c02,
        0x7f03158f979aae5b, 0x674ac25ee1dfcc90, 0x4f6157115359b6f6, 0xefa3a8d225258e25,
    ]];
    // The second commitments beside them, of second owner tags from 90 and 91, and the pairs of the two.
    #[rustfmt::skip]
    let seconds: [[u64; 8]; 2] = [[
        0x77b8a2c6df270319, 0x0d2afde34c8ca67b, 0x722cea2c76a546ac, 0xec23a5491fde7c2c,
        0x842e99d7de5a7488, 0x1e21ceb0880a0e59, 0x66be3d46518929d5, 0x6e6b86b2d3add61f,
    ], [
        0xc50c1b4e287cc969, 0x5c10b52e930d6c3b, 0x131c0abe2d32239b, 0xb636ff75cd956b33,
        0x2899a679a74a2cf5, 0xe19c74527881d41e, 0x55e5f30d33632a48, 0xe5b75567fffdd0a2,
    ]];
    #[rustfmt::skip]
    let leaves: [[u64; 8]; 2] = [[
        0xd16aa84571b2202a, 0x4f7603b54e941592, 0xbd99bb72faddc8d9, 0x670720373196d690,
        0x3c5402d9c524134d, 0x1248586cc0f88daf, 0x13fe562e572aeec6, 0x4f89a21fc076f89f,
    ], [
        0x45a3de382b52b643, 0x7487e6272694fb5e, 0x693861cf313990ae, 0xf7ff130cd40a6aa3,
        0x0ce60a258d1022bb, 0x911e988f163249c9, 0x2abf112be21add1f, 0x314996463fe9aee3,
    ]];
    #[rustfmt::skip]
    let commitments: [[u64; 8]; 2] = [[
        0xd577fc73cf3357d1, 0x8219aea1629c2d2f, 0x0fd4a0b9b8bb8d30, 0x0345518e6055bba9,
        0x7ada4eef61c7f3a1, 0xd1d816abce4b39a0, 0x3f040c3a6de865eb, 0x2ecae011f03f1dc6,
    ], [
        0x128e96a04e869cb2, 0x40ad10d27487f288, 0xe59247a78c7b034c, 0x832f4aa3a5066f21,
        0xdc9cdb06a684745a, 0x13694a4f71a5ef53, 0xc5191bba23d750e6, 0x7a6f1f34f765cd37,
    ]];
    let lanes = |bytes: [u8; 64]| -> [u64; 8] {
        core::array::from_fn(|lane| {
            u64::from_le_bytes(core::array::from_fn(|byte| bytes[8 * lane + byte]))
        })
    };
    let note = |at: usize| Input {
        ml_dsa: count(3, 2592),
        slh_dsa: count(5, 64),
        enroll_cm: digest(17),
        move_cm: digest(18),
        index: 9 + at as u32,
        nk: digest(7),
        r: digest(11 + at as u8),
        value: [1_000_000, 234_567][at],
        amount: [0, 5][at],
        asset: [[0; 64], digest(80)][at],
        rho: digest(13 + at as u8),
        owner: None,
        lock: [0; 105],
        cm2: seconds[at],
        owner2: digest(90 + at as u8),
        position: 0x5a_5a5a_5a5a + at as u64,
        siblings: (0..payment::DEPTH)
            .map(|level| {
                if level == 0 {
                    leaves[1 - at]
                } else {
                    lanes(digest(100 + level as u8))
                }
            })
            .collect(),
    };
    // The outputs' `inner`, for owner tags from 40 and 41 and `r` from 50 and 51, no lock.
    #[rustfmt::skip]
    let inners: [[u64; 8]; 2] = [[
        0x913a3de5220bd40e, 0xd8866bdb91680554, 0x3a9c4d2507cf8605, 0x8d86934b4b885995,
        0x30626643475a333d, 0x05c216fec6be9e8a, 0xd8ad8b31349d0320, 0xe7749f2cd7907d37,
    ], [
        0xa72b855df2196b80, 0xa406805b8eaa9f07, 0x46f309914c75fa0e, 0x8a14a7ac5b9dda36,
        0xcfcea1bdf736357b, 0x0cad2366a32a7ea4, 0x4198cef2da00d8e5, 0xaad72b2cf7452485,
    ]];
    let output = |at: usize| Output {
        inner: core::array::from_fn(|byte| inners[at][byte / 8].to_le_bytes()[byte % 8]),
        inner2: digest(21 + at as u8),
        value: [700_000, 500_000][at],
        amount: [3, 2][at],
        asset: digest(80),
    };
    let paid = Payment::<2> {
        inputs: [note(0), note(1)],
        anchor: root,
        outputs: [output(0), output(1)],
        t_in: 0,
        t_out: 0,
        fee: 34_567,
        crosses: [0; 2],
        crossing: [0; 64],
        reveal: [[0; 4]; 2],
        not_before: 0,
        call: None,
        seals: [[0; 80]; 2],
    };
    let mut rng = SmallRng::seed_from_u64(0x9a7);
    let blinds: Vec<Blind> = (0..1 << blind::LOG_COPIES)
        .map(|_| Blind {
            left: rng.random(),
            right: rng.random(),
            pad: rng.random(),
        })
        .collect();
    let circuit = payment::circuit::<2>();
    let made = |paid: &Payment<2>| {
        payment::witness(&circuit, core::slice::from_ref(paid), &blinds, &starts)
    };
    let at = payment::statement::<2>(&circuit);
    let witness = made(&paid);
    assert_eq!(witness.z()[at.root.clone()], root);
    for note in 0..2 {
        // The root the path gives, not the anchor the payment was handed.
        assert_eq!(witness.z()[payment::root::<2>(&circuit, note)], root);
        assert_eq!(witness.z()[at.nullifiers[note].clone()], nullifiers[note]);
        assert_eq!(witness.z()[at.commitments[note].clone()], commitments[note]);
    }
    assert_eq!(
        at.amounts.map(|word| witness.z()[word]),
        [0, 0, 34_567, 0, 0]
    );
    assert_eq!(witness.z()[at.crossing.clone()], [0; 8]);

    // The statement is public: its words are fixed by links, which the proof binds.
    let batch = Batch::new(&circuit, 0).unwrap();
    let mut stated: Vec<u64> = at.words().map(|word| witness.z()[word]).collect();
    let wired = |stated: &[u64]| {
        let mut links = payment::links::<2>(&circuit, 0, &starts);
        links.extend(at.public(0, stated));
        Wiring::new(0, links)
    };
    let wiring = wired(&stated);
    let (config, public) = (FlockConfig::default(), PublicPorts::default());
    let sponge = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
    let proof = prove_wired(&config, &batch, &public, &wiring, witness, &mut sponge()).unwrap();
    verify_wired(&config, &batch, &public, &wiring, &proof, &mut sponge()).unwrap();

    // Invariant: the proof is of this statement and no other. Another fee, or another nullifier, is refused.
    for word in [stated.len() - 1, 8] {
        stated[word] ^= 1;
        assert!(
            verify_wired(
                &config,
                &batch,
                &public,
                &wired(&stated),
                &proof,
                &mut sponge()
            )
            .is_err()
        );
        stated[word] ^= 1;
    }

    // Invariant: coins are neither made nor lost. Each payment is stated as it is, its commitments
    // too, so nothing but the sums can refuse it, and each of the amounts counts on its side.
    let proves = |change: &dyn Fn(&mut Payment<2>)| {
        let mut of = paid.clone();
        change(&mut of);
        let witness = made(&of);
        let stated: Vec<u64> = at.words().map(|word| witness.z()[word]).collect();
        let (wiring, mut sponge) = (wired(&stated), sponge());
        prove_wired(&config, &batch, &public, &wiring, witness, &mut sponge).is_ok()
    };
    assert!(!proves(&|of| of.outputs[1].value += 1));
    assert!(!proves(&|of| of.fee += 1));
    assert!(!proves(&|of| of.t_out += 1));
    assert!(!proves(&|of| of.t_in += 1));
    assert!(proves(&|of| (of.t_in, of.outputs[1].value) = (1, 500_001)));
    // The same of the thing beside them.
    assert!(!proves(&|of| of.outputs[1].amount += 1));
    assert!(!proves(
        &|of| (of.crosses, of.crossing) = ([1, 0], digest(80))
    ));
    assert!(!proves(
        &|of| (of.crosses, of.crossing) = ([0, 1], digest(80))
    ));
    assert!(proves(&|of| {
        (of.crosses, of.crossing) = ([1, 0], digest(80));
        of.outputs[1].amount += 1;
    }));

    // Invariant: a note that is not under the other's root breaks the roots' link, and so does one named with another
    // second commitment than its leaf holds.
    let (mut elsewhere, mut second) = (paid.clone(), paid.clone());
    elsewhere.inputs[1].siblings[7][0] ^= 1;
    second.inputs[1].cm2[0] ^= 1;
    for other in [elsewhere, second] {
        assert!(
            prove_wired(
                &config,
                &batch,
                &public,
                &wiring,
                made(&other),
                &mut sponge()
            )
            .is_err()
        );
    }

    // Invariant: one spend key signs for the whole payment, so a note of another key is not spent with it,
    // though it is in the tree: the first note's sibling is that note's leaf.
    let mut other = paid.clone();
    other.inputs[1].ml_dsa[0] ^= 1;
    let leaf = made(&other).z()[payment::leaf::<2>(&circuit, 1)]
        .try_into()
        .unwrap();
    other.inputs[0].siblings[0] = leaf;
    other.anchor = made(&other).z()[payment::root::<2>(&circuit, 0)]
        .try_into()
        .unwrap();
    let stated: Vec<u64> = at.words().map(|word| made(&other).z()[word]).collect();
    assert!(
        prove_wired(
            &config,
            &batch,
            &public,
            &wired(&stated),
            made(&other),
            &mut sponge()
        )
        .is_err()
    );
    other.inputs[0].ml_dsa[0] ^= 1;
    let leaf = made(&other).z()[payment::leaf::<2>(&circuit, 0)]
        .try_into()
        .unwrap();
    other.inputs[1].siblings[0] = leaf;
    other.anchor = made(&other).z()[payment::root::<2>(&circuit, 0)]
        .try_into()
        .unwrap();
    let stated: Vec<u64> = at.words().map(|word| made(&other).z()[word]).collect();
    prove_wired(
        &config,
        &batch,
        &public,
        &wired(&stated),
        made(&other),
        &mut sponge(),
    )
    .unwrap();

    // A note that holds nothing pads the payment: it is in no tree, and its nullifier has the name of its own
    // (`pair(dummy, nk, rho)`, as `crates/hash` gives it for the second note's `rho`).
    #[rustfmt::skip]
    let (dummy, change): ([u64; 8], [u64; 8]) = ([
        0xc4b261d0bc89925d, 0x4ce60782ff4c6ba6, 0x3501a6f4ebfc88d3, 0xf77303d50b48473f,
        0x47d2fb980caea645, 0x67b0f9897853ae35, 0xf660545d830d0034, 0x81128bc881bc9b65,
    ], [
        0x88a465023928259b, 0x4c9b2967da33708f, 0x7c4ce3a712248fa8, 0xa599041586117ee7,
        0x566c34e7b92befbc, 0xf8fa78b9d86ac9d8, 0xd36aef6cde672c07, 0x3d292e911c42af8f,
    ]);
    let mut padded = paid.clone();
    (padded.inputs[1].value, padded.inputs[1].amount) = (0, 0);
    padded.inputs[1].asset = [0; 64];
    for output in &mut padded.outputs {
        (output.amount, output.asset) = (0, [0; 64]);
    }
    padded.inputs[1].siblings = vec![[7; 8]; payment::DEPTH];
    padded.outputs[1].value = 265_433;
    let witness = made(&padded);
    assert_eq!(witness.z()[at.root.clone()], root);
    assert_eq!(witness.z()[at.nullifiers[0].clone()], nullifiers[0]);
    assert_eq!(witness.z()[at.nullifiers[1].clone()], dummy);
    assert_eq!(witness.z()[at.commitments[1].clone()], change);
    let stated: Vec<u64> = at.words().map(|word| witness.z()[word]).collect();
    let proof = prove_wired(
        &config,
        &batch,
        &public,
        &wired(&stated),
        witness,
        &mut sponge(),
    )
    .unwrap();
    verify_wired(
        &config,
        &batch,
        &public,
        &wired(&stated),
        &proof,
        &mut sponge(),
    )
    .unwrap();

    // Invariant: a dummy given a value must be in the tree, and a note of value cannot hide behind a dummy's
    // name: which name a nullifier has is the value's doing.
    padded.inputs[1].value = 1;
    padded.outputs[1].value += 1;
    let stated: Vec<u64> = at.words().map(|word| made(&padded).z()[word]).collect();
    assert!(
        prove_wired(
            &config,
            &batch,
            &public,
            &wired(&stated),
            made(&padded),
            &mut sponge()
        )
        .is_err()
    );

    // A locked note (spec: "Swaps"), the second note under a lock on SHA-256 of 32 bytes of 7, height 500. The
    // commitments and the nullifier `pair(nf, r, rho)` are `crates/note`'s; the spender's tag is `crates/keys`'s.
    #[rustfmt::skip]
    let (sha, keccak): ([u64; 4], [u64; 4]) = ([
        0x15773a4e8e6fb04b, 0x3742aad073d501d2, 0x022c1ad6ab5de562, 0xe094d2c66ca58f27,
    ], [
        0x57975a096420067b, 0x1f32dd35f50c0f8a, 0xa18c7ac8eb02f148, 0xa84d6cfcc5b4d46d,
    ]);
    #[rustfmt::skip]
    let (tag, under_r): ([u64; 8], [u64; 8]) = ([
        0xbe4315523c617d41, 0x2e759aeb1d91bfb5, 0x4f701d123effb40d, 0xa0af4cf79ce51ebb,
        0x071ed1aff5d10b93, 0xc13d813cdd8c86d3, 0x93ecb48e289888ee, 0x3ef4ec546a7d7539,
    ], [
        0x70500f3ba3e1539c, 0xb4db78910999e3da, 0xb3eb7756f20c4c04, 0x191a70a2d0944c20,
        0x2f8a48fdf8f841cd, 0x4ba491f10e221e5d, 0xcd940a84c55ace1f, 0x95810f54d2716121,
    ]);
    #[rustfmt::skip]
    let locked: [[u64; 8]; 3] = [[
        0x844d5102c8d9a27d, 0x08c359b60e4ffdc6, 0xf0b73a9997f15d1f, 0x1c8bcf47d69f5a32,
        0x15cb48bf8ec67339, 0x077b4d873c241cab, 0x2df2560bec692df0, 0xc344061944c9294d,
    ], [
        0x354067b31acff940, 0xca9ac1698b0358b3, 0x495254952dab6947, 0x40b82d4b12151bb2,
        0xe2e473f8a7899ec1, 0x1a51d2ea1c3cc407, 0x0d9f8de2e361ff57, 0xb36c07a3b71f53dd,
    ], [
        0xf2a723945ee21f54, 0xc1242e86b08a3bd4, 0xed75925f568573b8, 0xaff88a17abc2c23d,
        0x435988ef86f0bb3c, 0xd599138084e12bad, 0x58a46d1317606901, 0x6f06c25090dd264a,
    ]];
    let bytes =
        |lanes: &[u64]| -> Vec<u8> { lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect() };
    let lock = |hash: &[u64; 4], refund: &[u8], with: u8| -> [u8; 105] {
        let lock = [&bytes(hash)[..], &500u64.to_le_bytes(), refund, &[with]].concat();
        lock.try_into().unwrap()
    };
    // The payment with its second note so locked, in a tree of the two notes, and its statement.
    let spent =
        |lock: [u8; 105], owner: Option<[u8; 64]>, reveal: [[u64; 4]; 2], not_before: u64| {
            let mut swap = paid.clone();
            (swap.inputs[1].lock, swap.inputs[1].owner) = (lock, owner);
            (swap.reveal, swap.not_before) = (reveal, not_before);
            let leaf: [u64; 8] = made(&swap).z()[payment::leaf::<2>(&circuit, 1)]
                .try_into()
                .unwrap();
            swap.inputs[0].siblings[0] = leaf;
            swap.anchor = made(&swap).z()[payment::root::<2>(&circuit, 0)]
                .try_into()
                .unwrap();
            let witness = made(&swap);
            let stated: Vec<u64> = at.words().map(|word| witness.z()[word]).collect();
            (
                leaf,
                prove_wired(
                    &config,
                    &batch,
                    &public,
                    &wired(&stated),
                    witness,
                    &mut sponge(),
                ),
                stated,
            )
        };
    // The owner claims with the secret, under either hash function; the nullifier is under `r`.
    let (leaf, proof, stated) = spent(lock(&sha, &digest(60), 0), None, [sha, keccak], 0);
    assert_eq!(leaf, locked[0]);
    assert_eq!(stated[16..24], under_r);
    verify_wired(
        &config,
        &batch,
        &public,
        &wired(&stated),
        &proof.unwrap(),
        &mut sponge(),
    )
    .unwrap();
    let (leaf, proof, _) = spent(lock(&keccak, &digest(60), 1), None, [sha, keccak], 0);
    assert_eq!(leaf, locked[1]);
    proof.unwrap();
    // Invariant: without the secret the owner does not spend, nor under the other function's hash of it, nor
    // under a function that is neither.
    let mut wrong = sha;
    wrong[0] ^= 1;
    assert!(
        spent(lock(&sha, &digest(60), 0), None, [wrong, keccak], 0)
            .1
            .is_err()
    );
    assert!(
        spent(lock(&sha, &digest(60), 1), None, [sha, keccak], 0)
            .1
            .is_err()
    );
    for neither in [3, 4, 5, 6] {
        let proof = spent(lock(&sha, &digest(60), neither), None, [sha, sha], 0).1;
        assert!(proof.is_err(), "kind {neither}");
    }
    // The refund owner spends a note paid to another once `not_before` has reached the height, with no secret.
    let (theirs, mine): ([u8; 64], Vec<u8>) = (digest(70), bytes(&tag));
    let (leaf, proof, _) = spent(lock(&sha, &mine, 0), Some(theirs), [[0; 4]; 2], 500);
    assert_eq!(leaf, locked[2]);
    proof.unwrap();
    // Invariant: not a block before, and not a note whose owner and refund owner are both someone else.
    assert!(
        spent(lock(&sha, &mine, 0), Some(theirs), [[0; 4]; 2], 499)
            .1
            .is_err()
    );
    assert!(
        spent(lock(&sha, &digest(60), 0), Some(theirs), [sha, keccak], 500)
            .1
            .is_err()
    );
    // Whom it goes back to under the other function's lock and under a contract's too, and under no other kind.
    for kind in [1, 3] {
        let proof = spent(lock(&sha, &mine, kind), Some(theirs), [[0; 4]; 2], 500).1;
        assert!(proof.is_ok(), "kind {kind}");
    }
    for kind in [2, 4, 5, 6, 7, 130] {
        let proof = spent(lock(&sha, &mine, kind), Some(theirs), [[0; 4]; 2], 500).1;
        assert!(proof.is_err(), "kind {kind}");
    }
    // Invariant: a note with no lock is its owner's alone.
    assert!(spent([0; 105], Some(theirs), [sha, keccak], 500).1.is_err());

    // A note for sale (spec: "Private sales"): the second note again, sold for the first the payment makes. The
    // hash of that note, and the leaves of the note for sale, are those of an independent implementation.
    #[rustfmt::skip]
    let [first, second, sold, kept]: [[u64; 8]; 4] = [[
        0xd26fb2b62c3411aa, 0x41f02ff5ec6b1b89, 0xa210a6ba004fc55a, 0xa8bd574f6280ff8a,
        0xf9dcfef35f9b5d3f, 0x47a5e2b32b3d18b6, 0x730abc7654c084ed, 0x02232a0252ce90f0,
    ], [
        0xa01119c9588d06ef, 0x9438c4b970e988ef, 0xeaacadd1263b6381, 0xdbec0924c3e30b7f,
        0x534cee4372654ff1, 0x01e1bcbd986083bc, 0x8dc61756c60f3519, 0x3d923489c83c2b57,
    ], [
        0x0863467e0616a7ef, 0xe4ea82891a0f3200, 0x08155b66515dc766, 0xe095186acd26322e,
        0x83061b7370118af8, 0x69725a54248efae3, 0x9ba4015294f7121e, 0x9e86e683cc774203,
    ], [
        0x5f7fc066f0ec1600, 0x53888214fd69d031, 0x291538fe216abb77, 0x83b6c227a4ff5da5,
        0xe6aa19b6da77be97, 0xb14bca393187a86f, 0xe79f3a5780b1287c, 0x320fc80110c96c89,
    ]];
    let sale = |note: &[u64; 8], kind: u8| -> [u8; 105] {
        [&[0; 40][..], &bytes(note), &[kind]]
            .concat()
            .try_into()
            .unwrap()
    };
    // Whoever makes the note it is sold for spends it, and its owner does whatever they make; the nullifier is under
    // `r` for both, so one of the two can happen.
    for (lock, owner, leaf) in [
        (sale(&first, 2), Some(theirs), sold),
        (sale(&first, 2), None, kept),
    ] {
        let (made, proof, stated) = spent(lock, owner, [[0; 4]; 2], 0);
        assert_eq!((made, &stated[16..24]), (leaf, &under_r[..]));
        verify_wired(
            &config,
            &batch,
            &public,
            &wired(&stated),
            &proof.unwrap(),
            &mut sponge(),
        )
        .unwrap();
    }
    assert!(spent(sale(&second, 2), None, [[0; 4]; 2], 0).1.is_ok());
    // Invariant: nobody else's payment does: one that makes that note second, or none like it by any one thing the
    // note is, however high the payment's height. And no other kind of lock is opened so.
    assert!(
        spent(sale(&second, 2), Some(theirs), [sha, keccak], u64::MAX)
            .1
            .is_err()
    );
    for word in 0..8 {
        let mut other = first;
        other[word] ^= 1 << (9 * word);
        assert!(
            spent(sale(&other, 2), Some(theirs), [[0; 4]; 2], 0)
                .1
                .is_err()
        );
    }
    for kind in [0, 1, 3, 4, 6, 10, 130] {
        let proof = spent(sale(&first, kind), Some(theirs), [sha, keccak], 0).1;
        // Of a swap's lock, that owner tag is its refund owner's, and no key's.
        assert!(proof.is_err(), "kind {kind}");
    }

    // What a payment moves beside its coins. The links alone are looked at from here to the hidden proof, since no proof
    // is made of a broken one (above). `seated` puts a payment's two notes in a tree; `holds` states what crosses as the
    // payment has it, and the rest as the witness does.
    let seated = |mut of: Payment<2>| {
        let words = |of: &Payment<2>, at: core::ops::Range<usize>| -> [u64; 8] {
            made(of).z()[at].try_into().unwrap()
        };
        let leaves = [0, 1].map(|note| words(&of, payment::leaf::<2>(&circuit, note)));
        (of.inputs[0].siblings[0], of.inputs[1].siblings[0]) = (leaves[1], leaves[0]);
        of.anchor = words(&of, payment::root::<2>(&circuit, 0));
        of
    };
    let crossing = at
        .words()
        .position(|word| word == at.crossing.start)
        .unwrap();
    let states = |of: &Payment<2>, z: &[u64]| -> Vec<u64> {
        let mut stated: Vec<u64> = at.words().map(|word| z[word]).collect();
        stated[crossing..][..8].copy_from_slice(&lanes(of.crossing));
        stated
    };
    let holds = |of: &Payment<2>| {
        let witness = made(of);
        let wiring = wired(&states(of, witness.z()));
        wiring.broken(&batch, witness.z()).is_none()
    };
    assert!(holds(&paid));
    // Invariant: the note a sale names is the first made, by its value, what else it holds, `inner` and `inner2`.
    let bought = |change: &dyn Fn(&mut Payment<2>)| {
        let mut of = paid.clone();
        (of.inputs[1].lock, of.inputs[1].owner) = (sale(&first, 2), Some(theirs));
        change(&mut of);
        holds(&seated(of))
    };
    assert!(bought(&|_| ()));
    // Invariant: a sale's lock has zeros for the hash and the height, or nobody spends the note, its owner neither.
    for byte in [0, 31, 32, 39] {
        assert!(!bought(&|of| of.inputs[1].lock[byte] = 1), "byte {byte}");
        assert!(!bought(&|of| {
            of.inputs[1].lock[byte] = 1;
            of.inputs[1].owner = None;
        }));
    }
    assert!(bought(
        &|of| (of.outputs[1].inner, of.outputs[1].inner2) = (digest(1), digest(2))
    ));
    assert!(!bought(
        &|of| (of.outputs[0].value, of.outputs[1].value) = (700_001, 499_999)
    ));
    assert!(!bought(&|of| (
        of.outputs[0].amount,
        of.outputs[1].amount
    ) = (2, 3)));
    assert!(!bought(&|of| of.outputs.swap(0, 1)));
    assert!(!bought(&|of| of.outputs[0].inner[0] ^= 1));
    assert!(!bought(&|of| of.outputs[0].inner2[63] ^= 128));
    assert!(!bought(&|of| {
        of.inputs[1].asset = digest(81);
        of.outputs
            .iter_mut()
            .for_each(|output| output.asset = digest(81));
    }));
    let changed = |change: &dyn Fn(&mut Payment<2>)| {
        let mut of = paid.clone();
        change(&mut of);
        holds(&seated(of))
    };
    // Invariant: as much of it goes in as comes out, as integers.
    assert!(changed(&|of| (
        of.outputs[0].amount,
        of.outputs[1].amount
    ) = (1, 4)));
    assert!(!changed(&|of| of.outputs[0].amount = 4));
    assert!(!changed(&|of| of.outputs[0].amount = 2));
    assert!(!changed(&|of| of.inputs[1].amount = 6));
    assert!(!changed(&|of| (
        of.outputs[0].amount,
        of.outputs[1].amount
    ) = (u64::MAX, 6)));
    // Invariant: every note with an amount of a thing holds the one thing, and a note with none names none.
    let other = |of: &mut Payment<2>, note: usize, amount: u64| {
        let (input, output) = (&mut of.inputs[note % 2], &mut of.outputs[note % 2]);
        let (held, asset) = if note < 2 {
            (&mut input.amount, &mut input.asset)
        } else {
            (&mut output.amount, &mut output.asset)
        };
        (*held, *asset) = (amount, digest(81));
    };
    let half = |of: &mut Payment<2>| {
        (of.inputs[0].amount, of.inputs[0].asset) = (2, digest(80));
        of.inputs[1].amount = 3;
    };
    assert!(changed(&half), "of two notes");
    for note in 0..4 {
        let amount = [2, 3, 3, 2][note];
        let wrong = |of: &mut Payment<2>| {
            half(of);
            other(of, note, amount);
        };
        assert!(!changed(&wrong), "note {note} of another thing");
    }
    let split = |of: &mut Payment<2>| {
        (of.inputs[0].amount, of.inputs[0].asset) = (3, digest(81));
        (of.inputs[1].amount, of.outputs[0].asset) = (2, digest(81));
    };
    assert!(!changed(&split), "two things, though each has its sum");
    for note in 0..4 {
        let named = |of: &mut Payment<2>| {
            for input in &mut of.inputs {
                (input.amount, input.asset) = (0, [0; 64]);
            }
            for output in &mut of.outputs {
                (output.amount, output.asset) = (0, [0; 64]);
            }
            other(of, note, 0);
        };
        assert!(!changed(&named), "note {note} names what it has none of");
    }
    // What enters from the open and what leaves to it, of the thing the statement says and of no other.
    let enters = |of: &mut Payment<2>| {
        (of.crosses, of.crossing) = ([4, 0], digest(80));
        of.outputs[1].amount = 6;
    };
    let leaves_pool = |of: &mut Payment<2>| {
        (of.crosses, of.crossing) = ([0, 4], digest(80));
        (of.outputs[0].amount, of.outputs[1].amount) = (0, 1);
        of.outputs[0].asset = [0; 64];
    };
    for crosses in [&enters as &dyn Fn(&mut Payment<2>), &leaves_pool] {
        assert!(changed(crosses));
        let more = |of: &mut Payment<2>| {
            crosses(of);
            of.crosses = of.crosses.map(|crosses| crosses + u64::from(crosses > 0));
        };
        let renamed = |of: &mut Payment<2>| {
            crosses(of);
            of.crossing = digest(81);
        };
        assert!(!changed(&more) && !changed(&renamed));
        // Each word of what the statement says of it.
        let mut of = paid.clone();
        crosses(&mut of);
        let (of, first) = (seated(of), crossing - 2);
        let witness = made(&of);
        for word in first..first + 10 {
            let mut stated = states(&of, witness.z());
            stated[word] ^= 1;
            assert!(wired(&stated).broken(&batch, witness.z()).is_some());
        }
    }
    // From the open alone, all to a note, with nothing of it spent.
    let first = |of: &mut Payment<2>| {
        (of.crosses, of.crossing) = ([5, 0], digest(80));
        (of.inputs[1].amount, of.inputs[1].asset) = (0, [0; 64]);
    };
    assert!(changed(&first));
    // Invariant: a note of 5 and no coins is no empty one: it has a real note's nullifier and is in the tree, and
    // locked it has one nullifier, under `r`, for its owner's claim and for the refund.
    let bare = |of: &mut Payment<2>| {
        (of.inputs[1].value, of.outputs[1].value) = (0, 265_433);
    };
    let nullifier = |of: &Payment<2>| -> [u64; 8] {
        made(of).z()[at.nullifiers[1].clone()].try_into().unwrap()
    };
    let mut token = paid.clone();
    bare(&mut token);
    let mut token = seated(token);
    assert!(holds(&token));
    assert_eq!(nullifier(&token), nullifiers[1]);
    token.inputs[1].siblings[9][0] ^= 1;
    assert!(!holds(&token), "it is in no tree");
    let (mut claim, mut refund) = (paid.clone(), paid.clone());
    bare(&mut claim);
    bare(&mut refund);
    (claim.inputs[1].lock, claim.reveal) = (lock(&sha, &digest(60), 0), [sha, keccak]);
    (refund.inputs[1].lock, refund.inputs[1].owner) = (lock(&sha, &mine, 0), Some(theirs));
    refund.not_before = 500;
    for of in [claim, refund].map(&seated) {
        assert!(holds(&of));
        assert_eq!(nullifier(&of), under_r);
    }
    // Invariant: what the other parts are told of a note is what its commitment holds, and the second commitment is of
    // the note the first is: each such word is tied.
    let witness = made(&paid);
    let wiring_of = wired(&states(&paid, witness.z()));
    for word in payment::tied::<2>(&circuit) {
        let mut z = witness.z().to_vec();
        z[word] ^= 1;
        assert!(wiring_of.broken(&batch, &z).is_some(), "word {word}");
    }

    // The same statement hidden: every word beside a random one, the wiring carried over. A first fold of 5
    // keeps the pieces, 128 words each, at 8 leaves once padded; at 6 they would be widened to twice that.
    let mut hiding = FlockConfig::default();
    hiding.pcs.first_folding = 5;
    let log_bits = crate::hidden::kind_log_bits(&hiding);
    assert_eq!(
        log_bits,
        payment::HIDDEN,
        "the size the payment's kinds are ordered for"
    );
    let padded = circuit.padded(log_bits);
    let hidden_batch = Batch::new(&padded, 0).unwrap();
    let hidden_witness = made(&paid).padded(&circuit, log_bits, || rng.next_u64());
    let hidden_wiring = wiring.padded(&circuit, log_bits);
    let proof = crate::hidden::prove(
        &hiding,
        &hidden_batch,
        &public,
        &hidden_wiring,
        hidden_witness,
        &mut sponge(),
        || 7,
    )
    .unwrap();
    crate::hidden::verify(
        &hiding,
        &hidden_batch,
        &public,
        &hidden_wiring,
        &proof,
        &mut sponge(),
    )
    .unwrap();
    // What a spend proves: the same payment under a key of the coin's, with that key's signature over the
    // transaction's id checked. Each input's leaf is under the other's sibling, and the root is theirs.
    let mut vector = include_str!("vectors/ml_dsa.txt").lines().map(|line| {
        (0..line.len() / 2)
            .map(|at| u8::from_str_radix(&line[2 * at..2 * at + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    });
    let (key, id, signature) = (
        vector.next().unwrap(),
        vector.next().unwrap(),
        vector.next().unwrap(),
    );
    let (id, signature): ([u8; 64], [u8; 4627]) =
        (id.try_into().unwrap(), signature.try_into().unwrap());
    let mut spent = paid.clone();
    spent
        .inputs
        .iter_mut()
        .for_each(|input| input.ml_dsa.clone_from(&key));
    let words = |paid: &Payment<2>, at: core::ops::Range<usize>| -> [u64; 8] {
        made(paid).z()[at].try_into().unwrap()
    };
    let leaves = [0, 1].map(|note| words(&spent, payment::leaf::<2>(&circuit, note)));
    spent
        .inputs
        .iter_mut()
        .zip([leaves[1], leaves[0]])
        .for_each(|(input, leaf)| input.siblings[0] = leaf);
    spent.anchor = words(&spent, payment::root::<2>(&circuit, 0));

    let signed = payment::signed::<2>();
    // Each output's shadow commitment under BLAKE2b-512 since protocol 14: 50,783 fewer ANDs than SHA-512's.
    // The move key's part of the owner tag is one more permutation an input: 38,400 ANDs each.
    // The random gates are 256 parts an instance, 768 ANDs a part: 196,608 in all.
    // What a note holds beside its coins, in the shadow commitments and the balance: 16,843.
    // The leaf is the pair of the two commitments: a permutation more an input, 38,400 ANDs each.
    // The hash of the note one for sale is sold for is two permutations, 76,800, and the lock and the links are 1,042.
    // That a contract's rule takes a note, in a payment that can call one, is 3 an input, and that a refund is of a kind
    // of lock that has one is 1. That a sale names a note, and has no hash or height, is 2 an input.
    assert_eq!((signed.k_log(), signed.num_ands()), (27, 75_784_601));
    let at = payment::statement::<2>(&signed);
    let sign = |paid: &Payment<2>, id: &[u8; 64], signature: &[u8; 4627]| {
        payment::signed_witness(&signed, paid, &blinds, &starts, id, signature)
    };
    let witness = sign(&spent, &id, &signature);
    let stated: Vec<u64> = at.words().map(|word| witness.z()[word]).collect();
    assert_eq!(
        stated[stated.len() - 8..],
        lanes(id),
        "the id is the statement's last words"
    );
    let mut links = payment::links::<2>(&signed, 0, &starts);
    links.extend(at.public(0, &stated));
    let (signed_batch, wiring) = (Batch::new(&signed, 0).unwrap(), Wiring::new(0, links));
    assert!(
        wiring.broken(&signed_batch, witness.z()).is_none(),
        "the spend holds"
    );
    // Invariant: a spend is its key's alone, over this id alone: a signature over another id, a changed
    // signature, or notes of another key leave a link broken.
    let mut other = id;
    other[0] ^= 1;
    assert!(
        wiring
            .broken(&signed_batch, sign(&spent, &other, &signature).z())
            .is_some()
    );
    let mut other = signature;
    other[100] ^= 1;
    assert!(
        wiring
            .broken(&signed_batch, sign(&spent, &id, &other).z())
            .is_some()
    );
    let mut theirs = paid.clone();
    theirs.anchor = spent.anchor;
    assert!(
        wiring
            .broken(&signed_batch, sign(&theirs, &id, &signature).z())
            .is_some()
    );

    let padded = signed.padded(log_bits);
    assert_eq!(padded.k_log(), 28);
    let hidden_batch = Batch::new(&padded, 0).unwrap();
    let hidden_witness = witness.padded(&signed, log_bits, || rng.next_u64());
    let hidden_wiring = wiring.clone().padded(&signed, log_bits);
    // The levels of a tree of merges over signed payments, from the circuits and the parameters alone: each
    // level merges this many of the level under it (only when asked: each level is gigabytes).
    if let Ok(arity) = std::env::var("FLOCK_LEVELS") {
        use super::tree::Level;
        let mut coin = hiding.clone();
        (coin.pcs.security_bits, coin.pcs.log_inv_rate) = (192, 4);
        let log_bits = crate::hidden::kind_log_bits(&coin);
        let (padded, arity) = (signed.padded(log_bits), arity.parse().unwrap());
        let mut links = payment::links::<2>(&signed, 0, &starts);
        links.extend(at.public(0, &alloc::vec![0; stated.len()]));
        let shape = Wiring::new(0, links).padded(&signed, log_bits);
        let batch = Batch::new(&padded, 0).unwrap();
        let clock = std::time::Instant::now();
        let mut level = Level::new(&coin, &batch, &shape, true, arity, 9).expect("a level");
        for depth in 1..=4 {
            std::eprintln!(
                "LEVEL {depth}: 2^{} instances of 2^{} bits, {} links, made in {:?}",
                level.dealt.log_block(),
                level.dealt.circuit().k_log(),
                level.unpinned.links().len(),
                clock.elapsed()
            );
            let clock = std::time::Instant::now();
            let next = Level::new(&coin, &level.batch(), &level.unpinned, false, arity, 9)
                .expect("a level");
            let same = next.merge == level.merge && next.dealt.circuit() == level.dealt.circuit();
            std::eprintln!(
                "LEVEL {}: the same merge as level {depth}: {same}; the same links: {}; made in {:?}",
                depth + 1,
                same && next.unpinned.links() == level.unpinned.links(),
                clock.elapsed()
            );
            level = next;
        }
        return;
    }
    // A signed payment's proof checked by the verifier's circuit, dealt over a block of this many instances
    // and proved: a merge of a real payment (some seconds and gigabytes, so only when asked).
    if let Ok(block) = std::env::var("FLOCK_MERGE") {
        // The coin's settings: 192 bits at a rate of a sixteenth.
        let mut coin = hiding.clone();
        (coin.pcs.security_bits, coin.pcs.log_inv_rate) = (192, 4);
        let log_bits = crate::hidden::kind_log_bits(&coin);
        let padded = signed.padded(log_bits);
        let merged = sign(&spent, &id, &signature).padded(&signed, log_bits, || rng.next_u64());
        let (batch, block) = (
            Batch::new(&padded, 0).unwrap(),
            Some(block.parse().unwrap()),
        );
        // The payment's links, then a pin of zero for each word stated: the shape of every payment of two
        // notes, pinned by what this one states.
        let mut links = payment::links::<2>(&signed, 0, &starts);
        links.extend(at.public(0, &alloc::vec![0; stated.len()]));
        let shape = Wiring::new(0, links).padded(&signed, log_bits);
        crate::hidden::tests::verifier_checks(&coin, &batch, (&shape, &stated), merged, block);
    }
    let proof = crate::hidden::prove(
        &hiding,
        &hidden_batch,
        &public,
        &hidden_wiring,
        hidden_witness,
        &mut sponge(),
        || 7,
    )
    .unwrap();
    crate::hidden::verify(
        &hiding,
        &hidden_batch,
        &public,
        &hidden_wiring,
        &proof,
        &mut sponge(),
    )
    .unwrap();

    use p3_field::PrimeCharacteristicRing;

    use crate::Challenge;

    // The check in two: the proof's own part with the circuit unread, which a merge would hold, and what is
    // left to who has the circuit. Told nothing of the links' constants the first part still runs, and what
    // it leaves does not hold; told them, it does.
    let reduce = |target: Challenge| {
        let told = |_: &[Challenge], _: &[Challenge], _: Challenge| target;
        crate::hidden::reduce(
            &hiding,
            &hidden_batch,
            &public,
            &hidden_wiring,
            &proof,
            &mut sponge(),
            told,
        )
        .unwrap()
    };
    let untold = reduce(Challenge::ZERO);
    assert!(!untold.holds(&hidden_batch, &public, &hidden_wiring));
    let target = untold
        .target(&hidden_batch, &public, &hidden_wiring)
        .unwrap();
    let settling = reduce(target);
    assert!(settling.holds(&hidden_batch, &public, &hidden_wiring));
    let mut wrong = settling.clone();
    wrong.slices[5] += Challenge::ONE;
    assert!(!wrong.holds(&hidden_batch, &public, &hidden_wiring));

    // A move: the second note alone to a new pool, with no signature. The circuit makes the note again, the
    // same owner tag, value, amount, asset and lock under `r = hash(moved, nk, nullifier)`; the prover chooses
    // nothing of it.
    let moving = payment::moved();
    // Two second commitments, the old note's opened and the new one's, and an `inner2` for each; and a lock's part of
    // a sale, 521, of a rule, 3, and of a refund's kind, 1;
    // that a sale names a note, and has no hash or height, 2.
    assert_eq!((moving.k_log(), moving.num_ands()), (23, 3_432_546));
    let moved = Payment::<1> {
        inputs: [note(1)],
        anchor: root,
        outputs: [Output {
            inner: [0; 64],
            inner2: [0; 64],
            value: 234_567,
            amount: 5,
            asset: digest(80),
        }],
        t_in: 0,
        t_out: 0,
        fee: 0,
        crosses: [0; 2],
        crossing: [0; 64],
        reveal: [[0; 4]; 2],
        not_before: 0,
        call: None,
        seals: [[0; 80]; 2],
    };
    let remake = |moved: &Payment<1>, starts: &Starts| {
        payment::witness(&moving, core::slice::from_ref(moved), &blinds, starts)
    };
    let (witness, at) = (remake(&moved, &starts), payment::statement::<1>(&moving));
    assert_eq!(witness.z()[at.root.clone()], root);
    assert_eq!(witness.z()[at.nullifiers[0].clone()], nullifiers[1]);
    let shown: Vec<u64> = at.moved.iter().map(|&word| witness.z()[word]).collect();
    assert_eq!(shown, [&[234_567, 5][..], &lanes(digest(80))].concat());
    assert_ne!(witness.z()[at.commitments[0].clone()], olds[1]);
    let stated: Vec<u64> = at.words().map(|word| witness.z()[word]).collect();
    let mut links = payment::links::<1>(&moving, 0, &starts);
    links.extend(at.public(0, &stated));
    let (batch, wiring) = (Batch::new(&moving, 0).unwrap(), Wiring::new(0, links));
    assert!(
        wiring.broken(&batch, witness.z()).is_none(),
        "the move holds"
    );
    let proof = prove_wired(&config, &batch, &public, &wiring, witness, &mut sponge()).unwrap();
    verify_wired(&config, &batch, &public, &wiring, &proof, &mut sponge()).unwrap();
    // Invariant: a move makes the note it spent and no other. Another value, amount or thing out, another `nk`,
    // or an `r` of another hash is a broken link, and so is the old note of another lock or owner under this statement.
    let mut more = moved.clone();
    more.outputs[0].value += 1;
    let mut bigger = moved.clone();
    bigger.outputs[0].amount += 1;
    let mut turned = moved.clone();
    turned.outputs[0].asset[0] ^= 1;
    let mut keyed = moved.clone();
    keyed.inputs[0].nk[0] ^= 1;
    let mut locked = moved.clone();
    locked.inputs[0].r[0] ^= 1;
    // Nor may the mover name another second owner tag than the one the old note was paid to.
    let mut owned = moved.clone();
    owned.inputs[0].owner2[0] ^= 1;
    for other in [more, bigger, turned, keyed, locked, owned] {
        assert!(wiring.broken(&batch, remake(&other, &starts).z()).is_some());
    }
    let mut renamed = starts.clone();
    renamed.moved[0] ^= 1;
    assert!(
        wiring
            .broken(&batch, remake(&moved, &renamed).z())
            .is_some()
    );

    // Invariant: nor does what comes in from the open make the note larger, though the sums agree then and
    // the move is stated as it is.
    let stands = |change: &dyn Fn(&mut Payment<1>)| {
        let mut of = moved.clone();
        change(&mut of);
        let witness = remake(&of, &starts);
        let stated: Vec<u64> = at.words().map(|word| witness.z()[word]).collect();
        let mut links = payment::links::<1>(&moving, 0, &starts);
        links.extend(at.public(0, &stated));
        Wiring::new(0, links).broken(&batch, witness.z()).is_none()
    };
    assert!(stands(&|_| ()));
    assert!(!stands(&|of| {
        of.t_in += 1;
        of.outputs[0].value += 1;
    }));
    assert!(!stands(&|of| {
        (of.crosses, of.crossing) = ([1, 0], digest(80));
        of.outputs[0].amount += 1;
    }));
    // Invariant: a note for sale is moved by its owner alone, since nobody pays for it in a move.
    let offered = |named: u64, owner| {
        stands(&|of| {
            (of.inputs[0].lock, of.inputs[0].owner) = (sale(&[named; 8], 2), owner);
            of.inputs[0].cm2 = remake(of, &starts).z()[payment::opened(&moving)]
                .try_into()
                .unwrap();
            of.anchor = remake(of, &starts).z()[payment::root::<1>(&moving, 0)]
                .try_into()
                .unwrap();
        })
    };
    assert!(offered(7, None) && !offered(7, Some(digest(70))));
    // Nor is one whose lock names no note anybody's, though a move is given zeros for the note its payment makes.
    assert!(offered(0, None) && !offered(0, Some(digest(70))));
    for word in payment::sold_for(&moving) {
        let mut named = remake(&moved, &starts).z().to_vec();
        named[word] = 7;
        assert!(wiring.broken(&batch, &named).is_some(), "nor names a price");
    }

    // Hidden, a move's table has too little room past its parts for the block that holds the mask's region:
    // the prover refuses it, as it refuses every shape the block does not fit.
    let padded = moving.padded(log_bits);
    // It fills 98.6% of this table: the next rule in a move doubles it, which is to be seen here, and timed anew.
    assert_eq!(padded.k_log(), 24, "a move outgrew its table");
    let hidden_batch = Batch::new(&padded, 0).unwrap();
    let hidden_witness = remake(&moved, &starts).padded(&moving, log_bits, || rng.next_u64());
    let hidden_wiring = wiring.padded(&moving, log_bits);
    let refused = crate::hidden::prove(
        &hiding,
        &hidden_batch,
        &public,
        &hidden_wiring,
        hidden_witness,
        &mut sponge(),
        || 7,
    );
    assert!(matches!(
        refused,
        Err(crate::ProvingError::NoRoom { low: 16, .. })
    ));
}

/// A payment balances only as integers: a sum that wraps 64 bits is not a balance.
#[test]
fn a_balance_is_zero_only_when_both_sides_sum_alike() {
    use super::balance::Balance;

    let circuit = Balance::<2>::circuit();
    let given = |b: Balance<2>| {
        let witness = Balance::witness(&circuit, 0, &[b], &b);
        Balance::<2>::decode_output(circuit.output_words(witness.z())).differs
    };
    let differs = |b: Balance<2>| given(b) != [[0; 2]; 2];
    let fair = Balance {
        notes_in: [700, 50],
        t_in: 9,
        notes_out: [u64::from(u32::MAX), 0],
        t_out: 3,
        fee: 0,
        amounts_in: [0; 2],
        enters: 0,
        amounts_out: [0; 2],
        leaves: 0,
        asset: [7; 8],
    };
    let fair = Balance {
        notes_in: [u64::from(u32::MAX), 5],
        ..fair
    };
    assert!(differs(fair));
    assert!(!differs(Balance {
        notes_in: [u64::from(u32::MAX) - 6, 0],
        ..fair
    }));
    assert!(!differs(Balance {
        notes_in: [u64::MAX, u64::MAX],
        t_in: 2,
        notes_out: [u64::MAX, u64::MAX],
        t_out: 1,
        fee: 1,
        ..fair
    }));
    // Two to the 64th and one on one side, one on the other: alike in 64 bits, not as integers.
    assert!(differs(Balance {
        notes_in: [u64::MAX, 2],
        t_in: 0,
        notes_out: [1, 0],
        t_out: 0,
        fee: 0,
        ..fair
    }));
    // The amounts by themselves, and what holds some of the thing is given it.
    let fair = Balance {
        notes_in: [3, 0],
        t_in: 0,
        notes_out: [0, 3],
        t_out: 0,
        ..fair
    };
    let moves = |amounts_in, enters, amounts_out, leaves| Balance {
        amounts_in,
        enters,
        amounts_out,
        leaves,
        ..fair
    };
    assert!(!differs(moves([0, 5], 0, [2, 3], 0)));
    assert!(!differs(moves([1, 5], 0, [2, 0], 4)));
    assert!(!differs(moves([0, 0], 9, [9, 0], 0)));
    assert!(!differs(moves(
        [u64::MAX, u64::MAX],
        2,
        [u64::MAX, u64::MAX],
        2
    )));
    assert!(differs(moves([0, 5], 0, [2, 4], 0)));
    assert!(
        differs(moves([u64::MAX, 2], 0, [1, 0], 0)),
        "not modulo 2^64"
    );
    assert!(
        given(moves([3, 0], 0, [0, 0], 0))[0] == [0; 2],
        "not with the coins"
    );
    let row = moves([0, 1 << 63], 0, [1 << 40, 0], 0);
    let witness = Balance::witness(&circuit, 0, &[row], &row);
    let things = Balance::<2>::decode_output(circuit.output_words(witness.z()));
    assert_eq!(things.assets_in, [[0; 8], [7; 8]]);
    assert_eq!(things.assets_out, [[7; 8], [0; 8]]);
    assert_eq!(things.crossing, [0; 8]);
    for row in [moves([0; 2], 1, [0; 2], 0), moves([0; 2], 0, [0; 2], 1)] {
        let witness = Balance::witness(&circuit, 0, &[row], &row);
        let things = Balance::<2>::decode_output(circuit.output_words(witness.z()));
        assert_eq!((things.crossing, things.assets_in), ([7; 8], [[0; 8]; 2]));
        assert_eq!(things.moves, [0; 8], "no rule reads it");
    }

    // In a payment that can call, the thing it moves at all, wherever the one amount is.
    let circuit = Balance::<4>::circuit();
    let moves = |at: usize| {
        let amount = |from: usize| core::array::from_fn(|note| u64::from(from + note == at) << 63);
        let one = |from| u64::from(from == at);
        let row = Balance::<4> {
            notes_in: [1; 4],
            t_in: 1,
            notes_out: [1; 4],
            t_out: 1,
            fee: 1,
            amounts_in: amount(0),
            enters: one(4),
            amounts_out: amount(5),
            leaves: one(9),
            asset: [7; 8],
        };
        let witness = Balance::witness(&circuit, 0, &[row], &row);
        Balance::<4>::decode_output(circuit.output_words(witness.z())).moves
    };
    assert!((0..10).all(|at| moves(at) == [7; 8]));
    assert_eq!(moves(10), [0; 8], "coins alone");
}

/// Numbers modulo ML-DSA's prime: the four operations against the integers, at the edges and at random.
#[test]
fn numbers_modulo_q_add_subtract_and_multiply() {
    use super::modq::{Pair, Q};

    let circuit = Pair::circuit();
    let mut rng = SmallRng::seed_from_u64(0x9);
    let mut pairs = vec![
        Pair(0, 0),
        Pair(Q - 1, Q - 1),
        Pair(Q - 1, 1),
        Pair(0, Q - 1),
        Pair(1, 0),
        Pair(4_190_208, 4_190_209),
    ];
    pairs.extend((0..2000).map(|_| Pair(rng.next_u64() % Q, rng.next_u64() % Q)));
    for pair in pairs {
        let Pair(x, y) = pair;
        assert_eq!(
            run(&circuit, &pair),
            [(x + y) % Q, (x + Q - y) % Q, x * y % Q, x * 1753 % Q],
            "{pair:?}"
        );
    }
}

/// The transform against its definition: coefficient `i` of the output is the polynomial at
/// `1753^(2 brv(i) + 1)` (FIPS 204, section 7.5).
#[test]
fn the_transform_is_the_polynomial_at_the_roots() {
    use super::modq::{
        Back, Fore, HALVED, N, Q, ROOTED, Rooted, STEPS, Steps, butterflies, butterfly, place,
    };

    // The butterflies in their order are the transform: the polynomial at the roots, and back again.
    let power = |base: u64, exponent: u64| (0..exponent).fold(1, |power, _| power * base % Q);
    let mut rng = SmallRng::seed_from_u64(0x17);
    let mut polys = vec![[Q - 1; N], core::array::from_fn(|at| u64::from(at == 1))];
    polys.push(core::array::from_fn(|_| rng.next_u64() % Q));
    let through = |back: bool, mut poly: [u64; N]| {
        for (x, y, by) in butterflies(back) {
            [poly[x], poly[y]] = butterfly(back, [poly[x], poly[y], by]);
        }
        poly
    };
    for poly in polys {
        let out = through(false, poly);
        assert_eq!(
            through(true, out).map(|number| number * HALVED % Q),
            poly,
            "the transform taken back"
        );
        for at in (0..N).step_by(17) {
            let root = power(1753, 2 * u64::from((at as u8).reverse_bits()) + 1);
            let value = poly
                .iter()
                .rev()
                .fold(0, |value, &coefficient| (value * root + coefficient) % Q);
            assert_eq!(out[at], value, "coefficient {at}");
        }
    }

    // Each butterfly has one place in one copy, and a rooted copy's roots are every copy's.
    for back in [false, true] {
        let mut seen = std::collections::BTreeMap::new();
        for (step, (x, y, by)) in butterflies(back).into_iter().enumerate() {
            let (rooted, copy, at) = place(back, step, x, y);
            assert!(seen.insert((rooted, copy, at), by).is_none(), "{step}");
            assert!(
                copy < if rooted { N / 16 } else { N / 4 }
                    && at < if rooted { ROOTED } else { STEPS }
            );
            if rooted {
                assert_eq!(
                    *seen.entry((true, usize::MAX, at)).or_insert(by),
                    by,
                    "{step}"
                );
            }
        }
    }
    let (set, unset) = (Rooted::<false>::circuit(), Rooted::<true>::circuit());
    assert_eq!((set.num_ands(), set.k_log()), (17_800, 15));
    assert_eq!((unset.num_ands(), unset.k_log()), (17_583, 15));
    for _ in 0..50 {
        let (mut some, mut most) = ([[0; 2]; ROOTED], [[0; 2]; ROOTED]);
        let numbers: [[u64; 2]; ROOTED] =
            core::array::from_fn(|_| core::array::from_fn(|_| rng.next_u64() % Q));
        for back in [false, true] {
            for (step, (x, y, by)) in butterflies(back).into_iter().enumerate() {
                if let (true, 0, at) = place(back, step, x, y) {
                    let made = butterfly(back, [numbers[at][0], numbers[at][1], by]);
                    if back {
                        most[at] = made
                    } else {
                        some[at] = made
                    }
                }
            }
        }
        assert_eq!(run(&set, &Rooted::<false>(numbers)), some);
        assert_eq!(run(&unset, &Rooted::<true>(numbers)), most);
    }

    // And the circuits are the butterflies.
    let (fore, back) = (Fore::circuit(), Back::circuit());
    // A butterfly whose root is an input: a product of 23 bits by 23, a sum and a difference, 1,417 gates.
    assert_eq!((fore.num_ands(), fore.k_log()), (11_336, 14));
    assert_eq!((back.num_ands(), back.k_log()), (11_336, 14));
    for round in 0..200 {
        let steps: [[u64; 3]; STEPS] = core::array::from_fn(|_| {
            core::array::from_fn(|_| {
                [0, 1, Q - 1, rng.next_u64() % Q][if round < 3 { round } else { 3 }]
            })
        });
        assert_eq!(
            run(&fore, &Steps::<false>(steps)),
            steps.map(|step| butterfly(false, step))
        );
        assert_eq!(
            run(&back, &Steps::<true>(steps)),
            steps.map(|step| butterfly(true, step))
        );
    }
}

/// One coefficient of `A z - c t`, against the integers.
#[test]
fn a_row_of_the_matrix_times_the_response_less_the_challenge_times_the_key() {
    use super::modq::{HALVED, L, Q, Row};

    let circuit = Row::circuit();
    // Eight products of 23 bits by 23, summed before one reduction, and the transform's `256^-1`.
    assert_eq!((circuit.num_ands(), circuit.k_log()), (9_183, 14));
    let mut rng = SmallRng::seed_from_u64(0x87);
    let mut rows = vec![
        Row {
            a: [Q - 1; L],
            z: [Q - 1; L],
            c: 0,
            t: Q - 1,
        },
        Row {
            a: [0; L],
            z: [Q - 1; L],
            c: Q - 1,
            t: Q - 1,
        },
        Row {
            a: [Q - 1; L],
            z: [Q - 1; L],
            c: Q - 1,
            t: Q - 1,
        },
    ];
    let mut number = || rng.next_u64() % Q;
    rows.extend((0..500).map(|_| Row {
        a: core::array::from_fn(|_| number()),
        z: core::array::from_fn(|_| number()),
        c: number(),
        t: number(),
    }));
    for row in rows {
        let plus: u64 = (0..L).map(|at| row.a[at] * row.z[at] % Q).sum();
        assert_eq!(
            run(&circuit, &row),
            (plus + Q - row.c * row.t % Q) % Q * HALVED % Q,
            "{row:?}"
        );
    }
}

/// An entry of ML-DSA's matrix against SHAKE128 run on the permutation and the sampling written out (FIPS
/// 204, algorithms 14 and 30), and proved from its seed.
#[test]
fn an_entry_of_the_matrix_is_sampled_from_the_seed() {
    use p3_keccak::KeccakF;
    use p3_symmetric::Permutation;

    use super::expand::{self, Sample, TRIES};
    use super::modq::{N, Q};
    use crate::{Wiring, prove_wired, verify_wired};

    let sampler = Sample::circuit();
    assert_eq!((sampler.num_ands(), sampler.k_log()), (4_729, 13));
    // A copy sixteen numbers, each told what those before passed over; short if any copy says so.
    let through = |stream: &[u64; 105]| -> (Vec<u64>, u64) {
        let (mut numbers, mut short) = (Vec::new(), 0);
        for (copy, row) in expand::samples(stream).into_iter().enumerate() {
            let (given, after, wrong) = run(&sampler, &row);
            numbers.extend(given);
            short |= wrong;
            if let Some(next) = expand::samples(stream).get(copy + 1) {
                assert!(wrong == 1 || after == next.skip, "copy {copy}");
            }
        }
        (numbers, short)
    };
    // The first 256 numbers below `q` of a stream of bytes, three bytes a number.
    let sampled = |bytes: &[u8]| -> Vec<u64> {
        let number =
            |b: &[u8]| u64::from(b[0]) | u64::from(b[1]) << 8 | u64::from(b[2] & 0x7f) << 16;
        bytes
            .chunks_exact(3)
            .map(number)
            .filter(|&number| number < Q)
            .take(N)
            .collect()
    };
    let lanes = |bytes: &[u8]| -> [u64; 105] {
        core::array::from_fn(|lane| u64::from_le_bytes(bytes[8 * lane..][..8].try_into().unwrap()))
    };

    // Numbers passed over at the start, in the middle and at the last place read: 0x7fe001 is `q`.
    let mut rng = SmallRng::seed_from_u64(0xA);
    let mut bytes: Vec<u8> = (0..840).map(|_| rng.random()).collect();
    for at in [0, 1, 100, 101, 102, 200, N + TRIES - 1] {
        bytes[3 * at..][..3].copy_from_slice(&[0x01, 0xe0, 0xff]);
    }
    let passed = bytes
        .chunks_exact(3)
        .take(N + TRIES)
        .filter(|b| sampled(b).is_empty())
        .count();
    assert!(
        (7..=TRIES).contains(&passed),
        "the stream passes over {passed}"
    );
    assert_eq!(through(&lanes(&bytes)), (sampled(&bytes), 0));
    // Invariant: an entry that would pass over more than the circuit can is not sampled wrongly but refused.
    for at in 0..TRIES + 1 - passed {
        bytes[3 * (10 + at)..][..3].copy_from_slice(&[0xff, 0xff, 0xff]);
    }
    assert_eq!(through(&lanes(&bytes)).1, 1);

    // The entry of row 5, column 3 under a seed, and its proof with the seed public.
    let seed: [u64; 4] = rng.random();
    let mut state = [0u64; 25];
    state[..4].copy_from_slice(&seed);
    (state[4], state[20]) = (3 | 5 << 8 | 0x1f << 16, 0x80 << 56);
    let mut stream = Vec::new();
    for _ in 0..5 {
        KeccakF {}.permute_mut(&mut state);
        stream.extend(state[..21].iter().flat_map(|lane| lane.to_le_bytes()));
    }
    let circuit = expand::circuit();
    let witness = expand::witness(&circuit, seed, 5, 3);
    let (at_seed, at_numbers) = expand::words(&circuit);
    let read: Vec<u64> = at_numbers.iter().map(|&word| witness.z()[word]).collect();
    assert_eq!(read, sampled(&stream));
    let mut links = expand::links(&circuit, 0, 5, 3);
    links.extend(
        at_seed
            .zip(seed)
            .map(|(word, lane)| crate::wiring::Link::fixed((0, word), lane)),
    );
    let (batch, wiring) = (Batch::new(&circuit, 0).unwrap(), Wiring::new(0, links));
    let (config, public) = (FlockConfig::default(), PublicPorts::default());
    let sponge = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
    let proof = prove_wired(&config, &batch, &public, &wiring, witness, &mut sponge()).unwrap();
    verify_wired(&config, &batch, &public, &wiring, &proof, &mut sponge()).unwrap();
    // Invariant: the entry is its own row's and column's: another's links do not hold.
    let other = Wiring::new(0, expand::links(&circuit, 0, 3, 5));
    let witness = expand::witness(&circuit, seed, 5, 3);
    assert!(prove_wired(&config, &batch, &public, &other, witness, &mut sponge()).is_err());
}

/// The parts of ML-DSA-87's check between the hashes and the transform, each against FIPS 204's algorithm
/// written out.
#[test]
fn the_signatures_response_hints_and_challenge_are_unpacked_as_fips_204_has_them() {
    use super::mldsa::{Ball, PICKED, PICKS, PLACES, Picks, Places, Response, UseHint};
    use super::modq::{N, Q};

    let mut rng = SmallRng::seed_from_u64(0x204);
    let shape = |c: &Circuit| (c.num_ands(), c.k_log());

    // The response (algorithm 27): `2^19` less each 20 bits, in bounds from 121 to `2^20 - 121`.
    let response = Response::circuit();
    assert_eq!(shape(&response), (1_615, 12));
    let packed = |numbers: [u64; 16]| -> Response {
        let mut words = [0u64; 5];
        for (at, number) in numbers.into_iter().enumerate() {
            for bit in (0..20).filter(|bit| number >> bit & 1 == 1) {
                words[(20 * at + bit) / 64] |= 1 << ((20 * at + bit) % 64);
            }
        }
        Response(words)
    };
    for edge in [
        None,
        Some(120),
        Some(121),
        Some((1 << 20) - 121),
        Some((1 << 20) - 120),
        Some(0),
        Some((1 << 20) - 1),
    ] {
        let mut numbers: [u64; 16] =
            core::array::from_fn(|_| 121 + rng.next_u64() % ((1 << 20) - 241));
        if let Some(edge) = edge {
            numbers[rng.next_u64() as usize % 16] = edge;
        }
        let bad = numbers
            .iter()
            .any(|&number| !(121..=(1 << 20) - 121).contains(&number));
        let (out, flag) = run(&response, &packed(numbers));
        assert_eq!(
            (out, flag),
            (
                numbers.map(|number| (Q + (1 << 19) - number) % Q),
                u64::from(bad)
            ),
            "{edge:?}"
        );
    }

    // The hints (algorithm 21).
    let places = Places::circuit();
    assert_eq!(shape(&places), (20_090, 15));
    // A copy a word of the packing, each with the rows of the one before; malformed if any copy says so.
    let hinted = |y: &[u8; 83]| -> ([[u64; 4]; 8], u64) {
        let packed: Vec<u64> = y
            .chunks(8)
            .map(|bytes| {
                bytes
                    .iter()
                    .rev()
                    .fold(0, |word, &byte| word << 8 | u64::from(byte))
            })
            .collect();
        (0..PLACES).fold(([[0; 4]; 8], 0), |(rows, bad), copy| {
            let step = Places {
                rows,
                word: [
                    packed[copy],
                    copy.checked_sub(1).map_or(0, |before| packed[before]),
                ],
                counts: [packed[PLACES - 1], packed[PLACES]],
                copy: copy as u64,
            };
            let (rows, wrong) = run(&places, &step);
            (rows, bad | wrong)
        })
    };
    let unpacked = |y: &[u8; 83]| -> Option<[[u64; 4]; 8]> {
        let (mut h, mut index) = ([[0u64; 4]; 8], 0usize);
        for row in 0..8 {
            let end = usize::from(y[75 + row]);
            if end < index || end > 75 {
                return None;
            }
            let first = index;
            while index < end {
                if index > first && y[index - 1] >= y[index] {
                    return None;
                }
                h[row][usize::from(y[index]) / 64] |= 1 << (y[index] % 64);
                index += 1;
            }
        }
        y[index..75].iter().all(|&byte| byte == 0).then_some(h)
    };
    let mut made = |counts: [usize; 8]| -> [u8; 83] {
        let (mut y, mut at) = ([0u8; 83], 0);
        for (row, count) in counts.into_iter().enumerate() {
            let mut places: Vec<u8> = (0..=255).collect();
            for k in 0..count {
                let pick = k + rng.next_u64() as usize % (256 - k);
                places.swap(k, pick);
            }
            places.truncate(count);
            places.sort_unstable();
            y[at..at + count].copy_from_slice(&places);
            at += count;
            y[75 + row] = at as u8;
        }
        y
    };
    let good = [
        made([9, 0, 12, 7, 1, 0, 20, 5]),
        made([0; 8]),
        made([75, 0, 0, 0, 0, 0, 0, 0]),
        made([0, 0, 0, 0, 0, 0, 0, 75]),
    ];
    for y in good {
        let h = unpacked(&y).expect("well formed");
        assert_eq!(hinted(&y), (h, 0));
    }
    // Invariant: a packing FIPS 204 refuses is refused: places that do not rise, a count that falls, a count
    // past the places, a place set past the last count.
    let base = made([9, 0, 12, 7, 1, 0, 20, 5]);
    let wrong: [fn(&mut [u8; 83]); 5] = [
        |y| y.swap(3, 4),
        |y| y[4] = y[3],
        |y| y[76] = 8,
        |y| y[82] = 76,
        |y| y[60] = 1,
    ];
    for change in wrong {
        let mut y = base;
        change(&mut y);
        assert!(unpacked(&y).is_none());
        assert_eq!(hinted(&y).1, 1);
    }

    // The hints used (algorithms 36 and 40) and `w1` packed four bits a coefficient.
    let use_hint = UseHint::circuit();
    assert_eq!(shape(&use_hint), (11_396, 14));
    let gamma2 = (Q as i64 - 1) / 32;
    let high = |r: u64, hint: bool| -> u64 {
        let r = r as i64;
        let mut r0 = r % (2 * gamma2);
        if r0 > gamma2 {
            r0 -= 2 * gamma2;
        }
        let (r1, r0) = if r - r0 == Q as i64 - 1 {
            (0, r0 - 1)
        } else {
            ((r - r0) / (2 * gamma2), r0)
        };
        (match (hint, r0 > 0) {
            (false, _) => r1,
            (true, true) => (r1 + 1) % 16,
            (true, false) => (r1 + 15) % 16,
        }) as u64
    };
    let g = gamma2 as u64;
    let edges = [
        0,
        1,
        g - 1,
        g,
        g + 1,
        2 * g,
        2 * g + 1,
        3 * g,
        3 * g + 1,
        31 * g,
        31 * g + 1,
        Q - 2,
        Q - 1,
    ];
    for round in 0..40 {
        let w: [u64; 64] = core::array::from_fn(|at| {
            if round < 2 {
                edges[at % edges.len()]
            } else {
                rng.next_u64() % Q
            }
        });
        let hints = [0, u64::MAX, rng.next_u64()][round % 3];
        let mut expected = [0u64; 4];
        for at in 0..64 {
            expected[at / 16] |= high(w[at], hints >> at & 1 == 1) << (4 * (at % 16));
        }
        for (quarter, expected) in expected.into_iter().enumerate() {
            let step = UseHint {
                w: core::array::from_fn(|at| w[16 * quarter + at]),
                hints,
                quarter: quarter as u64,
            };
            assert_eq!(run(&use_hint, &step), expected);
        }
    }

    // The challenge (algorithm 29) from the block's signs and places.
    let (picks, ball) = (Picks::circuit(), Ball::circuit());
    assert_eq!((shape(&picks), shape(&ball)), ((15_560, 15), (0, 15)));
    // A copy a word of the block's places; the step it ends at says whether all sixty were filled.
    let picked = |block: &[u64; 17]| -> ([u64; N], bool) {
        let (filled, step) = (0..PICKS).fold(([[0; 4]; 2], PICKED[0]), |(filled, step), copy| {
            let step = Picks {
                filled,
                step,
                signs: block[0],
                places: block[1 + copy],
            };
            run(&picks, &step)
        });
        (run(&ball, &Ball(filled)), step == PICKED[1])
    };
    let sampled = |block: &[u64; 17]| -> Option<[u64; N]> {
        let bytes: Vec<u8> = block[1..]
            .iter()
            .flat_map(|lane| lane.to_le_bytes())
            .collect();
        let (mut c, mut bytes) = ([0u64; N], bytes.into_iter());
        for i in 196..256 {
            let j = loop {
                let j = usize::from(bytes.next()?);
                if j <= i {
                    break j;
                }
            };
            c[i] = c[j];
            c[j] = if block[0] >> (i - 196) & 1 == 1 {
                Q - 1
            } else {
                1
            };
        }
        Some(c)
    };
    for _ in 0..20 {
        let block: [u64; 17] = rng.random();
        let c = sampled(&block).expect("a block is enough");
        assert_eq!(c.iter().filter(|&&number| number != 0).count(), 60);
        assert_eq!(picked(&block), (c, true));
    }
    // Invariant: a block whose places run out leaves the challenge unfilled, and says so.
    let mut block: [u64; 17] = rng.random();
    block[5..].fill(u64::MAX);
    assert!(sampled(&block).is_none());
    assert!(!picked(&block).1);
}

/// A hidden proof of one instance the size a payment with its signature will be: `2^28` bits once padded,
/// 79 million gates. Not a statement of the coin's; run alone, by name, to measure the prover's time and
/// memory at that size.
#[test]
#[ignore = "a measurement: run alone, by name"]
fn a_hidden_proof_of_one_instance_the_size_of_a_signed_payment() {
    let mut config = FlockConfig::default();
    config.pcs.first_folding = 5;
    let (log_bits, log_copies) = (crate::hidden::kind_log_bits(&config), 14);
    let circuit = Circuit::composite(vec![(KeccakRounds::circuit(), log_copies)]);
    let mut rng = SmallRng::seed_from_u64(0x28);
    let rows: Vec<KeccakRounds> = (0..1 << log_copies)
        .map(|_| KeccakRounds {
            state: rng.random(),
            constants: KeccakRounds::constants(0),
        })
        .collect();
    let pieces = KeccakRounds::witness(circuit.parts()[0].kind(), log_copies, &rows, &rows[0]);
    let witness =
        Witness::composite(&circuit, &[pieces]).padded(&circuit, log_bits, || rng.next_u64());
    let padded = circuit.padded(log_bits);
    let (batch, wiring, public) = (
        Batch::new(&padded, 0).unwrap(),
        crate::Wiring::default(),
        PublicPorts::default(),
    );
    std::eprintln!("bits 2^{}, gates {}", padded.k_log(), circuit.num_ands());
    let sponge = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
    let time = std::time::Instant::now();
    let proof = crate::hidden::prove(
        &config,
        &batch,
        &public,
        &wiring,
        witness,
        &mut sponge(),
        || 7,
    )
    .unwrap();
    std::eprintln!(
        "proved in {:?}, {} bytes",
        time.elapsed(),
        postcard::to_allocvec(&proof).unwrap().len()
    );
    let time = std::time::Instant::now();
    crate::hidden::verify(&config, &batch, &public, &wiring, &proof, &mut sponge()).unwrap();
    std::eprintln!("verified in {:?}", time.elapsed());
}

/// A signature made by the coin's own `crates/keys` (ML-DSA-87 over a transaction's id under `null0z-tx`)
/// passes the check's circuit; another id, another key or a changed signature does not.
#[test]
fn a_signature_of_the_coins_passes_the_check_and_no_other() {
    use super::signature::{KEY, SIGNATURE, Signature};
    use crate::Wiring;

    let mut vector = include_str!("vectors/ml_dsa.txt").lines().map(|line| {
        (0..line.len() / 2)
            .map(|at| u8::from_str_radix(&line[2 * at..2 * at + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    });
    let key: [u8; KEY] = vector.next().unwrap().try_into().unwrap();
    let id: [u8; 64] = vector.next().unwrap().try_into().unwrap();
    let signature: [u8; SIGNATURE] = vector.next().unwrap().try_into().unwrap();

    let check = Signature::new();
    let circuit = check.circuit();
    assert_eq!((circuit.k_log(), circuit.num_ands()), (27, 69_765_408));
    let (batch, wiring) = (
        Batch::new(circuit, 0).unwrap(),
        Wiring::new(0, check.links(0)),
    );
    let witness = check.witness(&key, &id, &signature);
    assert!(
        wiring.broken(&batch, witness.z()).is_none(),
        "the signature passes"
    );

    // Invariant: the check is of this id, this key and this signature: a bit of any changed breaks a link.
    let mut other = id;
    other[63] ^= 1;
    assert!(
        wiring
            .broken(&batch, check.witness(&key, &other, &signature).z())
            .is_some()
    );
    for at in [31, KEY - 1] {
        let mut other = key;
        other[at] ^= 1;
        assert!(
            wiring
                .broken(&batch, check.witness(&other, &id, &signature).z())
                .is_some(),
            "key byte {at}"
        );
    }
    for at in [63, 2000, SIGNATURE - 1] {
        let mut other = signature;
        other[at] ^= 1;
        assert!(
            wiring
                .broken(&batch, check.witness(&key, &id, &other).z())
                .is_some(),
            "signature byte {at}"
        );
    }

    // The check proved without showing the signature.
    let mut hiding = FlockConfig::default();
    hiding.pcs.first_folding = 5;
    let log_bits = crate::hidden::kind_log_bits(&hiding);
    let padded = circuit.padded(log_bits);
    assert_eq!(padded.k_log(), 28);
    let hidden_batch = Batch::new(&padded, 0).unwrap();
    let mut rng = SmallRng::seed_from_u64(0x87);
    let hidden_witness = witness.padded(circuit, log_bits, || rng.next_u64());
    let (hidden_wiring, public) = (wiring.padded(circuit, log_bits), PublicPorts::default());
    let sponge = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
    let proof = crate::hidden::prove(
        &hiding,
        &hidden_batch,
        &public,
        &hidden_wiring,
        hidden_witness,
        &mut sponge(),
        || 7,
    )
    .unwrap();
    crate::hidden::verify(
        &hiding,
        &hidden_batch,
        &public,
        &hidden_wiring,
        &proof,
        &mut sponge(),
    )
    .unwrap();
}

/// A sumcheck's rounds as a circuit draw the transcript's challenges and come to what the verifier's own
/// arithmetic does.
#[test]
fn the_rounds_of_a_sumcheck_end_at_the_verifiers_claim() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_challenger::{CanObserve, CanSample};
    use p3_sumcheck::lagrange::extrapolate_01inf;

    use super::rounds::{self, LIMBS};
    use crate::{Wiring, prove_wired, verify_wired};

    const ROUNDS: usize = 27;
    let mut rng = SmallRng::seed_from_u64(0x50C);
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let (state, start): ([u64; 8], [u64; LIMBS]) = (rng.random(), rng.random());
    let messages: Vec<[[u64; LIMBS]; 2]> = (0..ROUNDS).map(|_| rng.random()).collect();
    // The verifier's own: its sponge from this state, each round's messages bound and its challenge drawn.
    let before: Vec<u8> = state.iter().flat_map(|lane| lane.to_le_bytes()).collect();
    let mut sponge = FlockChallenger::from_hasher(before, Shake256Hash);
    let mut expected = element(start);
    let mut challenges = Vec::new();
    for &[q0, q_inf] in &messages {
        for limb in q0.into_iter().chain(q_inf) {
            sponge.observe(Poly64::new(limb));
        }
        let r: Poly320 = sponge.sample();
        expected = extrapolate_01inf(element(q0), expected + element(q0), element(q_inf), r);
        challenges.push(r.coefficients().map(Poly64::to_bits));
    }

    let circuit = rounds::circuit(ROUNDS);
    // Two permutations and two products a round.
    assert_eq!((circuit.k_log(), circuit.num_ands()), (23, 3_204_096));
    assert_eq!(rounds::links(&circuit, 0, ROUNDS).len(), 12_984);
    let (witness, ran) = rounds::witness(&circuit, state, start, &messages);
    assert_eq!(ran.challenges, challenges);
    assert_eq!(ran.claim, expected.coefficients().map(Poly64::to_bits));

    // With the state and the claim before, the messages, and the state and the claim after fixed, the links
    // hold; with any of them another, one is broken.
    let at = rounds::words(&circuit, ROUNDS);
    assert_eq!(witness.z()[at.end[0].clone()], ran.state);
    let free: Vec<usize> = (at.start.iter().cloned().flatten())
        .chain(at.messages.iter().flatten().flat_map(Clone::clone))
        .chain(at.end.iter().cloned().flatten())
        .collect();
    let wired = |change: Option<usize>| {
        let mut links = rounds::links(&circuit, 0, ROUNDS);
        links.extend(free.iter().enumerate().map(|(n, &word)| {
            crate::wiring::Link::fixed((0, word), witness.z()[word] ^ u64::from(change == Some(n)))
        }));
        Wiring::new(0, links)
    };
    let batch = Batch::new(&circuit, 0).unwrap();
    assert!(wired(None).broken(&batch, witness.z()).is_none());
    for change in [0, 8, 13 + 7 * LIMBS + 3, free.len() - 13, free.len() - 1] {
        assert!(
            wired(Some(change)).broken(&batch, witness.z()).is_some(),
            "word {change}"
        );
    }
    // A challenge that is not the transcript's is refused: the circuit draws it, the prover does not.
    let mut links = rounds::links(&circuit, 0, ROUNDS);
    links.push(crate::wiring::Link::fixed(
        (0, at.challenges[3].start),
        challenges[3][0] ^ 1,
    ));
    assert!(Wiring::new(0, links).broken(&batch, witness.z()).is_some());

    let (config, public, wiring) = (FlockConfig::default(), PublicPorts::default(), wired(None));
    let sponge = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
    let proof = prove_wired(&config, &batch, &public, &wiring, witness, &mut sponge()).unwrap();
    verify_wired(&config, &batch, &public, &wiring, &proof, &mut sponge()).unwrap();
}

/// With salts on, the prover's own tree opens a row with its salt, and the circuit, given the row then the salt,
/// reaches the tree's root; the row without its salt, or with another salt, does not.
#[cfg(feature = "salt")]
#[test]
fn a_salted_leaf_reopened_by_the_circuit_is_under_the_trees_root() {
    use p3_binary_field::Poly64;
    use p3_binary_pcs::whir::preset::keccak320::{Mmcs, OsWords, SALT, Sponge};
    use p3_commit::Mmcs as _;
    use p3_keccak::KeccakF;
    use p3_matrix::dense::RowMajorMatrix;
    use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};

    use super::opened;

    const LANES: usize = 32;
    const DEPTH: usize = 6;
    let mut rng = SmallRng::seed_from_u64(0x5A17);
    let values: Vec<Poly64> = (0..LANES << DEPTH)
        .map(|_| Poly64::new(rng.random()))
        .collect();
    let sponge = Sponge::new(KeccakF {});
    let mmcs = Mmcs::new(
        SerializingHasher::new(sponge),
        CompressionFunctionFromHasher::new(sponge),
        0,
        OsWords::from_seed([]),
    );
    let (commitment, data) = mmcs.commit_matrix(RowMajorMatrix::new(values, LANES));
    let index = 0b01_0110;
    let opening = mmcs.open_batch(index, &data);
    let (salts, siblings) = &opening.opening_proof;
    let bits = |words: &[Poly64]| {
        words
            .iter()
            .map(|word| word.to_bits())
            .collect::<Vec<u64>>()
    };
    let (row, salt) = (bits(&opening.opened_values[0]), bits(&salts[0]));
    assert_eq!(salt.len(), SALT);
    assert!(salt.iter().any(|&word| word != 0), "a salt drawn");

    let salted = [row.clone(), salt.clone()].concat();
    let circuit = opened::circuit(LANES + SALT, DEPTH);
    let (_, root) = opened::witness(&circuit, &salted, index, siblings);
    assert_eq!(root, commitment.roots()[0], "the native tree's root");
    let mut other = salt.clone();
    other[SALT - 1] ^= 1;
    let (_, wrong) = opened::witness(&circuit, &[row.clone(), other].concat(), index, siblings);
    assert_ne!(wrong, root, "another salt");
    let bare = opened::circuit(LANES, DEPTH);
    let (_, wrong) = opened::witness(&bare, &row, index, siblings);
    assert_ne!(wrong, root, "no salt");
}

/// A row the commitment's own tree opens is under its root by the circuit too, and no other row is.
#[test]
fn a_row_of_the_commitments_tree_is_under_its_root() {
    use p3_binary_field::Poly64;
    use p3_binary_pcs::whir::preset::keccak320::Sponge;
    use p3_commit::Mmcs as _;
    use p3_keccak::KeccakF;
    use p3_matrix::dense::RowMajorMatrix;
    use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};

    use super::opened;
    use crate::Wiring;

    // Rows of 32 words, as the opening's first round has them: two blocks, the second not full.
    const LANES: usize = 32;
    const DEPTH: usize = 6;
    let mut rng = SmallRng::seed_from_u64(0x0BE);
    let values: Vec<Poly64> = (0..LANES << DEPTH)
        .map(|_| Poly64::new(rng.random()))
        .collect();
    let sponge = Sponge::new(KeccakF {});
    let mmcs = Plain::new(
        SerializingHasher::new(sponge),
        CompressionFunctionFromHasher::new(sponge),
        0,
    );
    let (commitment, data) = mmcs.commit_matrix(RowMajorMatrix::new(values, LANES));
    let index = 0b10_1101;
    let opening = mmcs.open_batch(index, &data);
    let row: Vec<u64> = opening.opened_values[0]
        .iter()
        .map(|word| word.to_bits())
        .collect();

    let circuit = opened::circuit(LANES, DEPTH);
    let (witness, root) = opened::witness(&circuit, &row, index, &opening.opening_proof);
    assert_eq!(root, commitment.roots()[0]);
    let at = opened::words(&circuit, LANES, DEPTH);
    assert_eq!(witness.z()[at.root.clone()], root);
    assert_eq!(
        at.row
            .iter()
            .map(|&word| witness.z()[word])
            .collect::<Vec<_>>(),
        row
    );

    // With the root fixed, the row at this index holds; a changed lane, bit or sibling does not.
    let fixed = |words: Vec<(usize, u64)>| {
        let mut links = opened::links(&circuit, 0, LANES, DEPTH);
        links.extend(
            at.root
                .clone()
                .zip(root)
                .map(|(word, value)| crate::wiring::Link::fixed((0, word), value)),
        );
        links.extend(
            words
                .into_iter()
                .map(|(word, value)| crate::wiring::Link::fixed((0, word), value)),
        );
        Wiring::new(0, links)
    };
    let batch = Batch::new(&circuit, 0).unwrap();
    assert!(fixed(Vec::new()).broken(&batch, witness.z()).is_none());
    let other = |row: &[u64], index: usize, siblings: &[[u64; 8]]| {
        let (witness, _) = opened::witness(&circuit, row, index, siblings);
        fixed(Vec::new()).broken(&batch, witness.z()).is_some()
    };
    for lane in [0, 16, 17, 31] {
        let mut changed = row.clone();
        changed[lane] ^= 1;
        assert!(
            other(&changed, index, &opening.opening_proof),
            "lane {lane}"
        );
    }
    assert!(other(&row, index ^ 4, &opening.opening_proof));
    let mut siblings = opening.opening_proof.clone();
    siblings[3][0] ^= 1;
    assert!(other(&row, index, &siblings));
    // The index is the circuit's to read: a bit fixed to another value is refused with the true path.
    assert!(
        fixed(vec![(at.index[2], 0)])
            .broken(&batch, witness.z())
            .is_some()
    );
    assert!(
        fixed(vec![(at.index[2], 1)])
            .broken(&batch, witness.z())
            .is_none()
    );
    // Two permutations of the leaf and six of the path.
    assert_eq!((circuit.k_log(), circuit.num_ands()), (20, 311_296));
}

/// A row folded by the circuit comes to the value the opening's verifier works out for it.
#[test]
fn a_row_folds_to_the_verifiers_value() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_multilinear_util::point::Point;
    use p3_multilinear_util::poly::Poly;

    use super::fold;
    use super::rounds::LIMBS;
    use crate::Wiring;

    let mut rng = SmallRng::seed_from_u64(0xF01D);
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    // The opening's rows: 32 words in its first round, 16 elements after.
    for (log_width, words) in [(5, true), (4, false)] {
        let row: Vec<[u64; LIMBS]> = (0..1 << log_width)
            .map(|_| {
                if words {
                    [rng.random(), 0, 0, 0, 0]
                } else {
                    rng.random()
                }
            })
            .collect();
        let point: Vec<[u64; LIMBS]> = (0..log_width).map(|_| rng.random()).collect();
        let at_point = Point::new(point.iter().map(|&x| element(x)).collect());
        let expected = if words {
            Poly::new(
                row.iter()
                    .map(|value| Poly64::new(value[0]))
                    .collect::<Vec<_>>(),
            )
            .eval_base(&at_point)
        } else {
            Poly::new(row.iter().map(|&value| element(value)).collect::<Vec<_>>())
                .eval_ext::<Poly64>(&at_point)
        };

        let circuit = fold::circuit(log_width, words);
        let (witness, value) = fold::witness(&circuit, &row, &point, words);
        assert_eq!(value, limbs(expected));
        let at = fold::words(&circuit, log_width, words);
        assert_eq!(witness.z()[at.value.clone()], value);
        let free: Vec<usize> = (at.row.iter().chain(&at.point).flat_map(Clone::clone))
            .chain(at.value.clone())
            .collect();
        let wired = |change: Option<usize>| {
            let mut links = fold::links(&circuit, 0, log_width, words);
            links.extend(free.iter().enumerate().map(|(n, &word)| {
                crate::wiring::Link::fixed(
                    (0, word),
                    witness.z()[word] ^ u64::from(change == Some(n)),
                )
            }));
            Wiring::new(0, links)
        };
        let batch = Batch::new(&circuit, 0).unwrap();
        assert!(wired(None).broken(&batch, witness.z()).is_none());
        for change in [0, 7, free.len() - 3 * LIMBS, free.len() - 1] {
            assert!(
                wired(Some(change)).broken(&batch, witness.z()).is_some(),
                "word {change}"
            );
        }
        // A word of the first round's rows is a word: a second limb is refused.
        if words {
            let mut wide = row.clone();
            wide[3][1] = 1;
            let (witness, _) = fold::witness(&circuit, &wide, &point, words);
            let links = fold::links(&circuit, 0, log_width, words);
            assert!(Wiring::new(0, links).broken(&batch, witness.z()).is_some());
        }
        // 80 products of a limb by a word and 15 whole ones; or 15 whole ones.
        let sized = (
            circuit.k_log(),
            circuit.num_ands(),
            fold::links(&circuit, 0, log_width, words).len(),
        );
        assert_eq!(
            sized,
            if words {
                (20, 373_248, 683)
            } else {
                (19, 186_624, 395)
            }
        );
    }
}

/// The indices the circuit draws are the verifier's sponge's, with lanes left over from a challenge or none.
#[test]
fn the_rows_indices_are_drawn_as_the_verifiers_sponge_draws_them() {
    use p3_binary_field::Poly320;
    use p3_challenger::{CanSample, CanSampleBits};
    use p3_symmetric::CryptographicHasher;

    use super::draws;
    use crate::Wiring;

    // The first round's 266 rows of a tree of 2^18.
    const DRAWS: usize = 266;
    const BITS: usize = 18;
    let mut rng = SmallRng::seed_from_u64(0xD4A);
    let before: [u8; 64] = rng.random();
    for left in [0, 3] {
        // The verifier's own: with lanes left, it has just drawn a challenge from the state's last five.
        let mut sponge = FlockChallenger::from_hasher(before.to_vec(), Shake256Hash);
        let mut state = before;
        if left > 0 {
            let _: Poly320 = sponge.sample();
            state = Shake256Hash.hash_iter(before);
        }
        let expected: Vec<usize> = (0..DRAWS).map(|_| sponge.sample_bits(BITS)).collect();
        let state: [u64; 8] = core::array::from_fn(|lane| {
            u64::from_le_bytes(core::array::from_fn(|byte| state[8 * lane + byte]))
        });

        let circuit = draws::circuit(DRAWS, BITS, left);
        let (witness, indices, after) = draws::witness(&circuit, state, DRAWS, BITS, left);
        assert_eq!(indices, expected);
        let at = draws::words(&circuit, DRAWS, BITS, left);
        assert_eq!(witness.z()[at.end.clone()], after);
        for (draw, &index) in indices.iter().enumerate() {
            let bits = at.bits[draw].clone().enumerate();
            assert_eq!(
                bits.fold(0, |index, (bit, word)| index
                    | (witness.z()[word] as usize) << bit),
                index
            );
        }
        // With the state before fixed, the bits are the circuit's: one fixed to another value is refused.
        let wired = |bit: Option<(usize, u64)>| {
            let mut links = draws::links(&circuit, 0, DRAWS, BITS, left);
            links.extend(
                at.start
                    .clone()
                    .zip(state)
                    .map(|(word, lane)| crate::wiring::Link::fixed((0, word), lane)),
            );
            links.extend(bit.map(|(word, value)| crate::wiring::Link::fixed((0, word), value)));
            Wiring::new(0, links)
        };
        let batch = Batch::new(&circuit, 0).unwrap();
        assert!(wired(None).broken(&batch, witness.z()).is_none());
        for draw in [0, 2, 3, 100, DRAWS - 1] {
            let word = at.bits[draw].start + 5;
            assert!(
                wired(Some((word, witness.z()[word] ^ 1)))
                    .broken(&batch, witness.z())
                    .is_some(),
                "draw {draw}"
            );
        }
        // 34 hashes of one permutation, or 33 with three lanes left.
        assert_eq!(circuit.num_ands(), 2_457_600);
    }
}

/// A round's rows, each under the commitment's root at the index the verifier's sponge draws for it and folded
/// to the verifier's value.
#[test]
fn a_rounds_rows_are_under_one_root_and_folded_at_one_point() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_binary_pcs::whir::preset::keccak320::Sponge;
    use p3_challenger::CanSampleBits;
    use p3_commit::Mmcs as _;
    use p3_field::{Field, PrimeCharacteristicRing};
    use p3_keccak::KeccakF;
    use p3_matrix::dense::RowMajorMatrix;
    use p3_multilinear_util::point::Point;
    use p3_multilinear_util::poly::Poly;
    use p3_sumcheck::constraints::statement::SelectStatement;
    use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};

    use super::query::{self, Shape};
    use super::rounds::LIMBS;
    use super::stands;
    use crate::Wiring;
    use crate::wiring::Link;

    // Eleven rows of 32 words, as the opening's first round has them, in a tree of 64: more than one hash of
    // the transcript gives.
    let shape = Shape {
        rows: 11,
        depth: 6,
        log_width: 5,
        salt: 0,
        words: true,
        left: 0,
        variables: 4,
        outside: 1,
        last: false,
    };
    let mut rng = SmallRng::seed_from_u64(0x9E7);
    let values: Vec<Poly64> = (0..32 << shape.depth)
        .map(|_| Poly64::new(rng.random()))
        .collect();
    let sponge = Sponge::new(KeccakF {});
    let mmcs = Plain::new(
        SerializingHasher::new(sponge),
        CompressionFunctionFromHasher::new(sponge),
        0,
    );
    let (commitment, data) = mmcs.commit_matrix(RowMajorMatrix::new(values, 32));
    let point: Vec<[u64; LIMBS]> = (0..shape.log_width).map(|_| rng.random()).collect();
    let at_point = Point::new(
        point
            .iter()
            .map(|x| Poly320::new(x.map(Poly64::new)))
            .collect(),
    );
    // The verifier's own draws from its transcript, in strata: eleven rows are eight, two and one, so a row
    // for each eighth of the tree, each half, and the whole, the transcript giving the place within.
    let before: [u8; 64] = rng.random();
    let mut transcript = FlockChallenger::from_hasher(before.to_vec(), Shake256Hash);
    let drawn: Vec<usize> = [3, 1, 0]
        .into_iter()
        .flat_map(|power| (0..1usize << power).map(move |stratum| (power, stratum)))
        .map(|(power, stratum)| {
            stratum << (shape.depth - power) | transcript.sample_bits(shape.depth - power)
        })
        .collect();
    let state: [u64; 8] = core::array::from_fn(|lane| {
        u64::from_le_bytes(core::array::from_fn(|byte| before[8 * lane + byte]))
    });
    let (indices, after) = query::indices(&shape, state);
    assert_eq!(indices, drawn);
    let shown = |index: usize| -> (Vec<[u64; LIMBS]>, Vec<[u64; 8]>, [u64; LIMBS]) {
        let opening = mmcs.open_batch(index, &data);
        let value = Poly::new(opening.opened_values[0].clone()).eval_base(&at_point);
        let row = opening.opened_values[0]
            .iter()
            .map(|word| [word.to_bits(), 0, 0, 0, 0])
            .collect();
        (
            row,
            opening.opening_proof,
            value.coefficients().map(Poly64::to_bits),
        )
    };
    let honest: Vec<_> = indices.iter().map(|&index| shown(index)).collect();
    let rows = |shown: &[(Vec<[u64; LIMBS]>, Vec<[u64; 8]>, [u64; LIMBS])]| -> Vec<(Vec<[u64; LIMBS]>, Vec<[u64; 8]>)> {
        shown.iter().map(|(row, path, _)| (row.clone(), path.clone())).collect()
    };
    // The round's challenge, the folding point its rows' points are weighed at, and the answer outside the
    // domain with its point's weight, here any two elements.
    let asked: [[[u64; LIMBS]; 2]; 1] = rng.random();
    let challenge: [u64; LIMBS] = rng.random();
    let folding: Vec<[u64; LIMBS]> = (0..shape.variables).map(|_| rng.random()).collect();
    let made =
        |rows: &[(Vec<[u64; LIMBS]>, Vec<[u64; 8]>)], circuit: &Circuit, point: &[[u64; LIMBS]]| {
            let rows: Vec<query::Row<'_>> = rows
                .iter()
                .map(|(row, path)| (&row[..], &[][..], &path[..]))
                .collect();
            query::witness(
                circuit,
                &shape,
                state,
                &rows,
                [point, &folding],
                (challenge, &asked),
            )
        };

    let circuit = query::circuit(&shape);
    let (witness, came) = made(&rows(&honest), &circuit, &point);
    let at = query::words(&circuit, &shape);
    // The verifier's own statement of these rows: its sum into the claim, and its weights at the folding point.
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let mut statement = SelectStatement::<Poly64, Poly320>::initialize(shape.variables);
    for (row, (.., value)) in honest.iter().enumerate() {
        assert_eq!(came.roots[row], commitment.roots()[0]);
        assert_eq!(came.values[row], *value);
        let stood = stands::point(indices[row], shape.variables);
        statement.add_point_constraint(
            Point::new(stood.into_iter().map(Poly64::new).collect()),
            element(*value),
        );
    }
    let mut sum = Poly320::ZERO;
    statement.combine_evals(&mut sum, element(challenge), 2);
    sum += element(challenge) * element(asked[0][0]);
    let weighed_at = Point::new(folding.iter().map(|&x| element(x)).collect());
    let powers = element(challenge).shifted_powers(element(challenge).exp_u64(2));
    let weight: Poly320 = statement
        .weights_at(&weighed_at)
        .zip(powers)
        .map(|(weight, power)| weight * power)
        .sum();
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let weight = weight + element(challenge) * element(asked[0][1]);
    assert_eq!((came.sum, came.weight), (limbs(sum), limbs(weight)));
    assert_eq!(witness.z()[at.sum.clone()], came.sum);
    assert_eq!(witness.z()[at.weight.clone()], came.weight);
    assert_eq!(witness.z()[at.transcript[1].clone()], after);

    // With the transcript's state, the root, the two points and the challenge fixed, the rows hold and the two
    // sums are the verifier's. A row that is another index's, a sum changed, or a fold at another point does
    // not hold: the indices are no longer the prover's to give.
    let fixed = |more: Vec<(usize, u64)>| {
        let mut links = query::links(&circuit, 0, &shape);
        let root = at.root.clone().zip(commitment.roots()[0]);
        let coordinates =
            (at.point.iter().flat_map(Clone::clone)).zip(point.iter().flatten().copied());
        let weighed = (at.at.iter().flat_map(Clone::clone)).zip(folding.iter().flatten().copied());
        links.extend(
            (at.transcript[0].clone().zip(state))
                .chain(root)
                .chain(coordinates)
                .chain(weighed)
                .chain(at.challenge.clone().zip(challenge))
                .chain(
                    at.outside
                        .iter()
                        .flatten()
                        .flat_map(Clone::clone)
                        .zip(asked[0].into_iter().flatten()),
                )
                .chain(more)
                .map(|(word, value)| Link::fixed((0, word), value)),
        );
        Wiring::new(0, links)
    };
    let batch = Batch::new(&circuit, 0).unwrap();
    assert!(fixed(Vec::new()).broken(&batch, witness.z()).is_none());
    let mut elsewhere = rows(&honest);
    let (row, path, _) = shown(indices[3] ^ 1);
    elsewhere[3] = (row, path);
    let (moved, went) = made(&elsewhere, &circuit, &point);
    // The row is a true one of the tree, shown where it does not stand: its path no longer ends at the root.
    assert_ne!(went.roots[3], commitment.roots()[0]);
    assert!(fixed(Vec::new()).broken(&batch, moved.z()).is_some());
    for word in [at.sum.start, at.weight.end - 1] {
        assert!(
            fixed(vec![(word, witness.z()[word] ^ 1)])
                .broken(&batch, witness.z())
                .is_some()
        );
    }
    let mut other = point.clone();
    other[0][0] ^= 1;
    let (unfolded, _) = made(&rows(&honest), &circuit, &other);
    assert!(fixed(Vec::new()).broken(&batch, unfolded.z()).is_some());
    assert_eq!((circuit.k_log(), circuit.num_ands()), (24, 7_966_720));
    // The last round: the same rows, each held to a polynomial sent whole, at its point.
    let last = Shape {
        last: true,
        outside: 0,
        ..shape
    };
    let closing = query::circuit(&last);
    // A polynomial through every row's value at its point: the rows' points give equations in its elements,
    // their coefficients in the small field, solved here by elimination with the elements left over at zero.
    let mut equations: Vec<(Vec<Poly64>, Poly320)> = (indices.iter().zip(&came.values))
        .map(|(&index, &value)| {
            let stood = stands::point(index, last.variables);
            let terms = (0..1usize << last.variables).map(|term| {
                let set = (0..last.variables).filter(|j| term >> (last.variables - 1 - j) & 1 == 1);
                set.map(|j| Poly64::new(stood[j])).product()
            });
            (terms.collect(), element(value))
        })
        .collect();
    let mut solved = vec![Poly320::ZERO; 1 << last.variables];
    let mut pivots = Vec::new();
    for column in 0..1 << last.variables {
        let Some(found) =
            (pivots.len()..equations.len()).find(|&row| equations[row].0[column] != Poly64::ZERO)
        else {
            continue;
        };
        equations.swap(pivots.len(), found);
        let (by, at) = (equations[pivots.len()].0[column].inverse(), pivots.len());
        equations[at].0.iter_mut().for_each(|x| *x *= by);
        equations[at].1 *= by;
        let pivot = equations[at].clone();
        for (row, equation) in equations.iter_mut().enumerate() {
            let factor = equation.0[column];
            if row != at && factor != Poly64::ZERO {
                equation
                    .0
                    .iter_mut()
                    .zip(&pivot.0)
                    .for_each(|(x, &y)| *x += y * factor);
                equation.1 += pivot.1 * factor;
            }
        }
        pivots.push(column);
    }
    for (equation, &column) in equations.iter().zip(&pivots) {
        solved[column] = equation.1;
    }
    let polynomial: Vec<[u64; LIMBS]> = solved.into_iter().map(limbs).collect();
    let shown_last: Vec<query::Row<'_>> = honest
        .iter()
        .map(|(row, path, _)| (&row[..], &[][..], &path[..]))
        .collect();
    let (held, came_last) = query::witness(
        &closing,
        &last,
        state,
        &shown_last,
        [&point, &polynomial],
        (challenge, &[]),
    );
    assert_eq!(came_last.values, came.values);
    let free = query::words(&closing, &last);
    let closed = |sent: &[[u64; LIMBS]]| {
        let mut links = query::links(&closing, 0, &last);
        let given = (free.transcript[0].clone().zip(state))
            .chain(free.root.clone().zip(commitment.roots()[0]))
            .chain((free.point.iter().flat_map(Clone::clone)).zip(point.iter().flatten().copied()))
            .chain((free.at.iter().flat_map(Clone::clone)).zip(sent.iter().flatten().copied()));
        links.extend(given.map(|(word, value)| Link::fixed((0, word), value)));
        Wiring::new(0, links)
    };
    let batch_last = Batch::new(&closing, 0).unwrap();
    // The rows hold to that polynomial, and to no other: with one element changed, a witness made with either
    // polynomial breaks a link.
    assert!(closed(&polynomial).broken(&batch_last, held.z()).is_none());
    let mut wrong = polynomial.clone();
    wrong[0][0] ^= 1;
    assert!(closed(&wrong).broken(&batch_last, held.z()).is_some());
    let (other, _) = query::witness(
        &closing,
        &last,
        state,
        &shown_last,
        [&point, &wrong],
        (challenge, &[]),
    );
    assert!(closed(&wrong).broken(&batch_last, other.z()).is_some());
    assert_eq!((closing.k_log(), closing.num_ands()), (24, 7_966_720));
    // The spend's own last round: 30 rows of 16 elements under 13 levels, a polynomial of 5 variables.
    let spends = query::circuit(&Shape {
        rows: 30,
        depth: 13,
        log_width: 4,
        salt: 0,
        words: false,
        left: 0,
        variables: 5,
        outside: 0,
        last: true,
    });
    assert_eq!((spends.k_log(), spends.num_ands()), (27, 51_527_680));
    // The rounds of the signed spend's opening that speak of a next polynomial (`docs/recursion.md`, "Values
    // under a challenge's powers, and the rounds as they are"): one out-of-domain point before the rows.
    let real = |rows, depth, log_width, words, variables| {
        let circuit = query::circuit(&Shape {
            rows,
            depth,
            log_width,
            salt: 0,
            words,
            left: 0,
            variables,
            outside: 1,
            last: false,
        });
        (circuit.k_log(), circuit.num_ands())
    };
    assert_eq!(
        [
            real(266, 18, 5, true, 17),
            real(123, 15, 4, false, 13),
            real(47, 14, 4, false, 9)
        ],
        [(30, 509_870_080), (29, 206_110_720), (27, 63_733_760)]
    );
}

/// An index's point by the circuit is the one the opening's verifier takes it to.
#[test]
fn an_index_stands_for_the_verifiers_point() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_binary_pcs::whir::BinaryWhirDomain;
    use p3_whir::{WhirDomain, WhirQueryPoint};

    use super::stands;
    use crate::Witness;

    let mut rng = SmallRng::seed_from_u64(0x57A);
    let domain: BinaryWhirDomain<Poly64> = BinaryWhirDomain::default();
    // The first round's indices of 18 bits, into a polynomial of 14 variables; and a later round's.
    for (bits, variables) in [(18, 14), (15, 10)] {
        let circuit = stands::circuit(bits, variables);
        assert_eq!(circuit.num_ands(), 0);
        let indices: Vec<usize> = [0, 1, (1 << bits) - 1]
            .into_iter()
            .chain((0..13).map(|_| rng.random_range(0..1 << bits)))
            .collect();
        let rows: Vec<Vec<u64>> = indices
            .iter()
            .map(|&index| (0..bits).map(|bit| (index >> bit & 1) as u64).collect())
            .collect();
        let witness = Witness::generate(&circuit, 4, &rows, &rows[0], |row, words| {
            words.copy_from_slice(row);
        });
        let out = circuit.port(crate::circuit::Port::Output(0)).unwrap().start;
        for (copy, &index) in indices.iter().enumerate() {
            let expected =
                match WhirDomain::<Poly64, Poly320>::query_point(&domain, bits, variables, index) {
                    WhirQueryPoint::Multilinear(point) => point,
                    WhirQueryPoint::Univariate(_) => panic!("a point of coordinates"),
                };
            let expected: Vec<u64> = expected.as_slice().iter().map(|x| x.to_bits()).collect();
            assert_eq!(stands::point(index, variables), expected);
            let words = (copy << circuit.k_log()) / 64 + out;
            assert_eq!(witness.z()[words..words + variables], expected);
        }
    }
}

/// A point's weight by the circuit is the one the opening's verifier gives its row.
#[test]
fn a_point_is_weighed_as_the_verifier_weighs_it() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_field::PrimeCharacteristicRing;
    use p3_multilinear_util::point::Point;
    use p3_sumcheck::constraints::statement::SelectStatement;

    use super::rounds::LIMBS;
    use super::{stands, weigh};
    use crate::Wiring;
    use crate::wiring::Link;

    let mut rng = SmallRng::seed_from_u64(0x3E1);
    // An index of the first round, of 18 bits, into a polynomial of 14 variables.
    let (bits, variables) = (18, 14);
    let point = stands::point(rng.random_range(0..1 << bits), variables);
    let at: Vec<[u64; LIMBS]> = (0..variables).map(|_| rng.random()).collect();
    let mut statement = SelectStatement::<Poly64, Poly320>::initialize(variables);
    statement.add_point_constraint(
        Point::new(point.iter().map(|&x| Poly64::new(x)).collect()),
        Poly320::ZERO,
    );
    let folding = Point::new(
        at.iter()
            .map(|x| Poly320::new(x.map(Poly64::new)))
            .collect(),
    );
    let expected: Vec<Poly320> = statement.weights_at(&folding).collect();
    let expected = expected[0].coefficients().map(Poly64::to_bits);

    let circuit = weigh::circuit(variables);
    let (witness, weight) = weigh::witness(&circuit, &point, &at);
    assert_eq!(weight, expected);
    let free = weigh::words(&circuit, variables);
    assert_eq!(witness.z()[free.weight.clone()], expected);

    // With the point and the folding point fixed the weight holds, and no other does.
    let fixed = |weight: [u64; LIMBS]| {
        let mut links = weigh::links(&circuit, 0, variables);
        let given = (free.point.iter().copied().zip(point.iter().copied()))
            .chain(
                free.at
                    .iter()
                    .flat_map(Clone::clone)
                    .zip(at.iter().flatten().copied()),
            )
            .chain(free.weight.clone().zip(weight));
        links.extend(given.map(|(word, value)| Link::fixed((0, word), value)));
        Wiring::new(0, links)
    };
    let batch = Batch::new(&circuit, 0).unwrap();
    assert!(fixed(expected).broken(&batch, witness.z()).is_none());
    let mut other = expected;
    other[4] ^= 1 << 63;
    assert!(fixed(other).broken(&batch, witness.z()).is_some());
    let (elsewhere, _) = weigh::witness(&circuit, &stands::point(5, variables), &at);
    assert!(fixed(expected).broken(&batch, elsewhere.z()).is_some());
    assert_eq!((circuit.k_log(), circuit.num_ands()), (19, 186_624));
}

/// Values summed under a challenge's powers by the circuit are the verifier's own sum into its claim.
#[test]
fn values_are_summed_under_the_powers_the_verifier_uses() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_field::PrimeCharacteristicRing;
    use p3_multilinear_util::point::Point;
    use p3_sumcheck::constraints::statement::SelectStatement;

    use super::combine;
    use super::rounds::LIMBS;
    use crate::Wiring;
    use crate::wiring::Link;

    let mut rng = SmallRng::seed_from_u64(0xC0B);
    let element = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    // Eleven rows after no power, after one, and after six: the powers a round's other claims have used.
    for (count, shift) in [(11, 0), (11, 1), (11, 6), (1, 5)] {
        let challenge: [u64; LIMBS] = rng.random();
        let values: Vec<[u64; LIMBS]> = (0..count).map(|_| rng.random()).collect();
        let mut statement = SelectStatement::<Poly64, Poly320>::initialize(1);
        for &value in &values {
            statement.add_point_constraint(Point::new(vec![Poly64::ZERO]), element(value));
        }
        let mut expected = Poly320::ZERO;
        statement.combine_evals(&mut expected, element(challenge), shift);
        let expected = expected.coefficients().map(Poly64::to_bits);

        let circuit = combine::circuit(count, shift);
        let (witness, sum) = combine::witness(&circuit, challenge, &values, shift);
        assert_eq!(sum, expected);
        let free = combine::words(&circuit, count);
        let fixed = |sum: [u64; LIMBS]| {
            let mut links = combine::links(&circuit, 0, count, shift);
            let given = (free.challenge.clone().zip(challenge))
                .chain(
                    free.values
                        .iter()
                        .flat_map(Clone::clone)
                        .zip(values.iter().flatten().copied()),
                )
                .chain(free.sum.clone().zip(sum));
            links.extend(given.map(|(word, value)| Link::fixed((0, word), value)));
            Wiring::new(0, links)
        };
        let batch = Batch::new(&circuit, 0).unwrap();
        assert!(fixed(expected).broken(&batch, witness.z()).is_none());
        let mut other = expected;
        other[2] ^= 1;
        assert!(fixed(other).broken(&batch, witness.z()).is_some());
    }
    let circuit = combine::circuit(266, 2);
    assert_eq!((circuit.k_log(), circuit.num_ands()), (23, 2_985_984));
}

/// An out-of-domain point's weight by the circuit is the one the opening's verifier gives it.
#[test]
fn an_out_of_domain_point_is_weighed_as_the_verifier_weighs_it() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_field::PrimeCharacteristicRing;
    use p3_multilinear_util::point::Point;
    use p3_sumcheck::constraints::statement::EqStatement;

    use super::outside;
    use super::rounds::LIMBS;
    use crate::Wiring;
    use crate::wiring::Link;

    let mut rng = SmallRng::seed_from_u64(0x00D);
    let of = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    // The next polynomials of the spend's first and third rounds: 17 variables, and 9.
    for variables in [17, 9] {
        let element: [u64; LIMBS] = rng.random();
        let at: Vec<[u64; LIMBS]> = (0..variables).map(|_| rng.random()).collect();
        let mut statement = EqStatement::<Poly320>::initialize(variables);
        statement.add_evaluated_constraint(
            Point::expand_from_univariate(of(element), variables),
            Poly320::ZERO,
        );
        let folding = Point::new(at.iter().map(|&x| of(x)).collect());
        let expected: Vec<Poly320> = statement.weights_at(&folding).collect();
        let expected = expected[0].coefficients().map(Poly64::to_bits);

        let circuit = outside::circuit(variables);
        let (witness, weight) = outside::witness(&circuit, element, &at);
        assert_eq!(weight, expected);
        let free = outside::words(&circuit, variables);
        let fixed = |weight: [u64; LIMBS]| {
            let mut links = outside::links(&circuit, 0, variables);
            let given = (free.element.clone().zip(element))
                .chain(
                    free.at
                        .iter()
                        .flat_map(Clone::clone)
                        .zip(at.iter().flatten().copied()),
                )
                .chain(free.weight.clone().zip(weight));
            links.extend(given.map(|(word, value)| Link::fixed((0, word), value)));
            Wiring::new(0, links)
        };
        let batch = Batch::new(&circuit, 0).unwrap();
        assert!(fixed(expected).broken(&batch, witness.z()).is_none());
        let mut other = expected;
        other[0] ^= 2;
        assert!(fixed(other).broken(&batch, witness.z()).is_some());
    }
    let circuit = outside::circuit(17);
    assert_eq!((circuit.k_log(), circuit.num_ands()), (20, 373_248));
}

/// The polynomial sent at a row's point, by the circuit, is the value the opening's verifier holds the row to.
#[test]
fn the_polynomial_sent_is_worked_out_at_a_rows_point_as_the_verifier_does() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_multilinear_util::point::Point;
    use p3_multilinear_util::poly::Poly;
    use p3_sumcheck::constraints::statement::SelectStatement;

    use super::rounds::LIMBS;
    use super::{sent, stands};
    use crate::Wiring;
    use crate::wiring::Link;

    let mut rng = SmallRng::seed_from_u64(0x5E7);
    // The spend's last round: indices of 13 bits, and a polynomial of 5 variables sent as 32 elements.
    let (bits, variables) = (13, 5);
    let polynomial: Vec<[u64; LIMBS]> = (0..1 << variables).map(|_| rng.random()).collect();
    let point = stands::point(rng.random_range(0..1 << bits), variables);
    let circuit = sent::circuit(variables);
    let (witness, value) = sent::witness(&circuit, &polynomial, &point);
    // The verifier's statement of that point holds on the polynomial at this value, and at no other.
    let of = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let poly = Poly::new(polynomial.iter().map(|&x| of(x)).collect());
    let holds = |value: [u64; LIMBS]| {
        let mut statement = SelectStatement::<Poly64, Poly320>::initialize(variables);
        statement.add_point_constraint(
            Point::new(point.iter().map(|&x| Poly64::new(x)).collect()),
            of(value),
        );
        statement.verify(&poly)
    };
    let mut other = value;
    other[3] ^= 1 << 17;
    assert!(holds(value) && !holds(other));

    let free = sent::words(&circuit, variables);
    let fixed = |value: [u64; LIMBS]| {
        let mut links = sent::links(&circuit, 0, variables);
        let given = (free
            .sent
            .iter()
            .flat_map(Clone::clone)
            .zip(polynomial.iter().flatten().copied()))
        .chain(free.point.iter().copied().zip(point.iter().copied()))
        .chain(free.value.clone().zip(value));
        links.extend(given.map(|(word, value)| Link::fixed((0, word), value)));
        Wiring::new(0, links)
    };
    let batch = Batch::new(&circuit, 0).unwrap();
    assert!(fixed(value).broken(&batch, witness.z()).is_none());
    assert!(fixed(other).broken(&batch, witness.z()).is_some());
    let (elsewhere, _) = sent::witness(&circuit, &polynomial, &stands::point(7, variables));
    assert!(fixed(value).broken(&batch, elsewhere.z()).is_some());
    assert_eq!((circuit.k_log(), circuit.num_ands()), (19, 186_624));
}

/// The step between a fold and the rows, by the circuit, is the verifier's own: the same point, the same
/// grind, and the same first index after.
#[test]
fn a_rounds_commitment_is_asked_and_ground_as_the_verifier_does() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_challenger::{CanObserve, CanSample, CanSampleBits, GrindingChallenger};

    use super::asked;
    use super::rounds::LIMBS;
    use crate::Wiring;
    use crate::wiring::Link;

    let mut rng = SmallRng::seed_from_u64(0xA5C);
    let bits = 16;
    let before: [u8; 64] = rng.random();
    let lanes = |bytes: &[u8]| -> Vec<u64> {
        (bytes
            .chunks(8)
            .map(|lane| u64::from_le_bytes(lane.try_into().unwrap())))
        .collect()
    };
    let state: [u64; 8] = lanes(&before).try_into().unwrap();
    let (root, answer): ([u64; 8], [u64; LIMBS]) = (rng.random(), rng.random());
    // The verifier's transcript: the root bound, the point sampled, the answer bound, the grind, an index.
    let mut transcript = FlockChallenger::from_hasher(before.to_vec(), Shake256Hash);
    root.into_iter()
        .for_each(|lane| transcript.observe(Poly64::new(lane)));
    let point: Poly320 = transcript.sample();
    answer
        .into_iter()
        .for_each(|lane| transcript.observe(Poly64::new(lane)));
    let ground = transcript.grind(bits).to_bits();
    let index = transcript.sample_bits(18);

    let circuit = asked::circuit(bits);
    let (witness, asked_at, end) = asked::witness(&circuit, bits, [state, root], answer, ground);
    assert_eq!(asked_at, point.coefficients().map(Poly64::to_bits));
    // The lane the next draw takes is the one below the grind's.
    assert_eq!((end[6].swap_bytes() & ((1 << 18) - 1)) as usize, index);

    let free = asked::words(&circuit, bits);
    assert_eq!(witness.z()[free.point.clone()], asked_at);
    assert_eq!(witness.z()[free.end.clone()], end);
    let fixed = |witness: u64| {
        let mut links = asked::links(&circuit, 0, bits);
        let given = (free.start.clone().zip(state))
            .chain(free.root.clone().zip(root))
            .chain(free.answer.clone().zip(answer))
            .chain(free.witness.clone().zip([witness]));
        links.extend(given.map(|(word, value)| Link::fixed((0, word), value)));
        Wiring::new(0, links)
    };
    let batch = Batch::new(&circuit, 0).unwrap();
    assert!(fixed(ground).broken(&batch, witness.z()).is_none());
    // A witness that misses the grind: the bits that must be zero are not. The library gives the smallest that
    // passes, so the one before it misses.
    let missed = ground.wrapping_sub(1);
    let (unground, ..) = asked::witness(&circuit, bits, [state, root], answer, missed);
    assert!(fixed(missed).broken(&batch, unground.z()).is_some());
    assert_eq!((circuit.k_log(), circuit.num_ands()), (18, 76_800));
}

/// A round of an opening through one transcript, beside the verifier's own: its challenger gives the same
/// indices, and its constraint of the same answers and rows the same two sums.
#[test]
fn a_round_of_an_opening_runs_as_the_verifier_runs_it() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_binary_pcs::whir::preset::keccak320::Sponge;
    use p3_challenger::{CanObserve, CanSample, CanSampleBits, GrindingChallenger};
    use p3_commit::Mmcs as _;
    use p3_field::PrimeCharacteristicRing;
    use p3_keccak::KeccakF;
    use p3_matrix::dense::RowMajorMatrix;
    use p3_multilinear_util::point::Point;
    use p3_multilinear_util::poly::Poly;
    use p3_sumcheck::constraints::statement::{EqStatement, SelectStatement};
    use p3_sumcheck::constraints::{Constraint, Statements};
    use p3_sumcheck::strategy::VariableOrder;
    use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};

    use super::opening::{self, Round};
    use super::query::{self, Shape};
    use super::rounds::LIMBS;
    use super::stands;
    use crate::Wiring;
    use crate::wiring::Link;

    let rows = Shape {
        rows: 11,
        depth: 6,
        log_width: 5,
        salt: 0,
        words: true,
        left: opening::LEFT,
        variables: 4,
        outside: 1,
        last: false,
    };
    let round = Round { grind: 16, rows };
    let mut rng = SmallRng::seed_from_u64(0x0BE);
    let of = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let values: Vec<Poly64> = (0..32 << rows.depth)
        .map(|_| Poly64::new(rng.random()))
        .collect();
    let sponge = Sponge::new(KeccakF {});
    let mmcs = Plain::new(
        SerializingHasher::new(sponge),
        CompressionFunctionFromHasher::new(sponge),
        0,
    );
    let (commitment, data) = mmcs.commit_matrix(RowMajorMatrix::new(values, 32));
    let root = commitment.roots()[0];
    // The round binds the next polynomial's root; its rows are under the one before.
    let bound: [u64; 8] = rng.random();

    // The verifier's transcript: the root, the point, the answer, the grind, the indices in strata, the
    // round's challenge.
    let before: [u8; 64] = rng.random();
    let state: [u64; 8] = core::array::from_fn(|lane| {
        u64::from_le_bytes(before[8 * lane..8 * lane + 8].try_into().unwrap())
    });
    let answer: [u64; LIMBS] = rng.random();
    let mut transcript = FlockChallenger::from_hasher(before.to_vec(), Shake256Hash);
    bound
        .into_iter()
        .for_each(|lane| transcript.observe(Poly64::new(lane)));
    let asked_at: Poly320 = transcript.sample();
    answer
        .into_iter()
        .for_each(|lane| transcript.observe(Poly64::new(lane)));
    let ground = transcript.grind(round.grind).to_bits();
    let drawn: Vec<usize> = [3, 1, 0]
        .into_iter()
        .flat_map(|power| (0..1usize << power).map(move |stratum| (power, stratum)))
        .map(|(power, stratum)| {
            stratum << (rows.depth - power) | transcript.sample_bits(rows.depth - power)
        })
        .collect();
    let given = ([state, bound], answer, ground);
    assert_eq!(round.indices(given), drawn);
    // Eleven rows after the grind leave four lanes: the challenge lies across two states.
    let batching: Poly320 = transcript.sample();
    let next = transcript.sample_bits(20);

    let point: Vec<[u64; LIMBS]> = (0..rows.log_width).map(|_| rng.random()).collect();
    let folding: Vec<[u64; LIMBS]> = (0..rows.variables).map(|_| rng.random()).collect();
    let at_point = Point::new(point.iter().map(|&x| of(x)).collect());
    let shown: Vec<(Vec<[u64; LIMBS]>, Vec<[u64; 8]>, Poly320)> = drawn
        .iter()
        .map(|&index| {
            let opened = mmcs.open_batch(index, &data);
            let value = Poly::new(opened.opened_values[0].clone()).eval_base(&at_point);
            let row = opened.opened_values[0]
                .iter()
                .map(|word| [word.to_bits(), 0, 0, 0, 0])
                .collect();
            (row, opened.opening_proof, value)
        })
        .collect();
    let rows_shown: Vec<query::Row<'_>> = shown
        .iter()
        .map(|(row, path, _)| (&row[..], &[][..], &path[..]))
        .collect();
    let circuit = round.circuit();
    let (witness, made, challenge) =
        round.witness(&circuit, given, &rows_shown, [&point, &folding]);
    assert_eq!(challenge, limbs(batching));
    // The state the round leaves gives the transcript's next draw.
    let free = round.words(&circuit);
    let lane = witness.z()[free.transcript[1].start + round.left_after() - 1];
    assert_eq!((lane.swap_bytes() & ((1 << 20) - 1)) as usize, next);
    assert!(made.roots.iter().all(|&under| under == root));

    // The verifier's constraint of this round: the out-of-domain answer, then the rows, after the claim
    // carried in. Its sum into the claim and its weights at the folding point are the circuit's two sums.
    let mut outside = EqStatement::<Poly320>::initialize(rows.variables);
    outside.add_evaluated_constraint(
        Point::expand_from_univariate(asked_at, rows.variables),
        of(answer),
    );
    let mut selected = SelectStatement::<Poly64, Poly320>::initialize(rows.variables);
    for (&index, (.., value)) in drawn.iter().zip(&shown) {
        let stood = stands::point(index, rows.variables);
        selected.add_point_constraint(
            Point::new(stood.into_iter().map(Poly64::new).collect()),
            *value,
        );
    }
    let constraint = Constraint::new_with_existing_claim(
        of(challenge),
        rows.variables,
        vec![Statements::Eq(outside), Statements::Select(selected)],
    );
    let mut claim = Poly320::ZERO;
    constraint.combine_evals(&mut claim);
    let weighed_at = Point::new(folding.iter().map(|&x| of(x)).collect());
    let weights = VariableOrder::Prefix.eval_constraints_poly(&[constraint], &weighed_at);
    assert_eq!((made.sum, made.weight), (limbs(claim), limbs(weights)));

    // With what the transcript and the proof give fixed, the round holds and the sums are those.
    assert_eq!(witness.z()[free.rows.sum.clone()], made.sum);
    assert_eq!(witness.z()[free.rows.weight.clone()], made.weight);
    let fixed = |more: Vec<(usize, u64)>| {
        let mut links = round.links(&circuit, 0);
        let given = (free.transcript[0].clone().zip(state))
            .chain(free.root.clone().zip(bound))
            .chain(free.rows.root.clone().zip(root))
            .chain(free.answer.clone().zip(answer))
            .chain(free.witness.clone().zip([ground]))
            .chain(
                (free.rows.point.iter().flat_map(Clone::clone))
                    .zip(point.iter().flatten().copied()),
            )
            .chain(
                (free.rows.at.iter().flat_map(Clone::clone)).zip(folding.iter().flatten().copied()),
            )
            .chain(more);
        links.extend(given.map(|(word, value)| Link::fixed((0, word), value)));
        Wiring::new(0, links)
    };
    let batch = Batch::new(&circuit, 0).unwrap();
    assert!(fixed(Vec::new()).broken(&batch, witness.z()).is_none());
    for word in [free.rows.sum.start, free.rows.weight.start] {
        assert!(
            fixed(vec![(word, witness.z()[word] ^ 1)])
                .broken(&batch, witness.z())
                .is_some()
        );
    }
    // Another answer moves the transcript: the grind's witness and the rows shown are no longer the round's.
    let mut other = answer;
    other[0] ^= 1;
    let (moved, ..) = round.witness(
        &circuit,
        ([state, bound], other, ground),
        &rows_shown,
        [&point, &folding],
    );
    assert!(fixed(Vec::new()).broken(&batch, moved.z()).is_some());
    assert_eq!((circuit.k_log(), circuit.num_ands()), (24, 7_966_720));
}

/// The fingerprint a run of `rounds` fold rounds opens with, as the library seeds it.
fn fold_seed(rounds: usize) -> [u64; super::folds::SEED] {
    use p3_binary_field::{Poly64, Poly320};
    use p3_challenger::CanObserve;
    use p3_sumcheck::strategy::Basis;
    use p3_sumcheck::transcript::SumcheckShape;

    struct Seen(Vec<u64>);
    impl CanObserve<Poly64> for Seen {
        fn observe(&mut self, lane: Poly64) {
            self.0.push(lane.to_bits());
        }
    }
    let mut seen = Seen(Vec::new());
    SumcheckShape::new(rounds, 0, Basis::Evaluation)
        .domain_separator::<Poly64, Poly320>()
        .seed(&mut seen);
    seen.0.try_into().expect("fifteen lanes")
}

/// The folds' rounds beside the verifier's own: the same challenges, the same claim after, and the transcript
/// left where the verifier's is.
#[test]
fn the_folds_rounds_run_as_the_verifier_runs_them() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_challenger::CanSampleBits;
    use p3_sumcheck::SumcheckData;
    use p3_sumcheck::strategy::Basis;

    use super::folds;
    use super::rounds::LIMBS;
    use crate::Wiring;
    use crate::wiring::Link;

    let mut rng = SmallRng::seed_from_u64(0xF01D);
    let of = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    for rounds in [5, 4, 1] {
        let before: [u8; 64] = rng.random();
        let state: [u64; 8] = core::array::from_fn(|lane| {
            u64::from_le_bytes(before[8 * lane..8 * lane + 8].try_into().unwrap())
        });
        let start: [u64; LIMBS] = rng.random();
        let messages: Vec<[[u64; LIMBS]; 2]> = (0..rounds).map(|_| rng.random()).collect();
        let data = SumcheckData::<Poly64, Poly320> {
            polynomial_evaluations: messages.iter().map(|pair| pair.map(of)).collect(),
            pow_witnesses: Vec::new(),
            mask_sum: None,
        };
        let mut transcript = FlockChallenger::from_hasher(before.to_vec(), Shake256Hash);
        let mut claim = of(start);
        let point = data
            .verify_rounds(&mut transcript, &mut claim, rounds, 0, Basis::Evaluation)
            .unwrap();
        let next = transcript.sample_bits(24);

        let (seed, circuit) = (fold_seed(rounds), folds::circuit(rounds));
        let (witness, ran) = folds::witness(&circuit, &seed, state, start, &messages);
        let challenges: Vec<[u64; LIMBS]> = point.as_slice().iter().map(|&r| limbs(r)).collect();
        assert_eq!(
            (ran.challenges.clone(), ran.claim),
            (challenges, limbs(claim))
        );
        // Three lanes of the last state are left after the challenge.
        assert_eq!((ran.state[2].swap_bytes() & ((1 << 24) - 1)) as usize, next);

        let free = folds::words(&circuit, rounds);
        let fixed = |seed: &[u64; folds::SEED], more: Vec<(usize, u64)>| {
            let mut links = folds::links(&circuit, 0, rounds, seed);
            let given = (free.start[0].clone().zip(state))
                .chain(free.start[1].clone().zip(start))
                .chain(
                    (free.messages.iter().flatten().flat_map(Clone::clone))
                        .zip(messages.iter().flatten().flatten().copied()),
                )
                .chain(more);
            links.extend(given.map(|(word, value)| Link::fixed((0, word), value)));
            Wiring::new(0, links)
        };
        let batch = Batch::new(&circuit, 0).unwrap();
        assert!(
            fixed(&seed, Vec::new())
                .broken(&batch, witness.z())
                .is_none()
        );
        assert_eq!(witness.z()[free.end[1].clone()], ran.claim);
        assert_eq!(witness.z()[free.end[0].clone()], ran.state);
        for word in [
            free.end[0].start,
            free.end[1].start,
            free.challenges[0].start,
        ] {
            assert!(
                fixed(&seed, vec![(word, witness.z()[word] ^ 1)])
                    .broken(&batch, witness.z())
                    .is_some()
            );
        }
        // A run of another shape has another fingerprint.
        assert!(
            fixed(&fold_seed(rounds + 1), Vec::new())
                .broken(&batch, witness.z())
                .is_some()
        );
        let size = [(5, (21, 801_024)), (4, (20, 400_512)), (1, (18, 100_128))];
        assert!(size.contains(&(rounds, (circuit.k_log(), circuit.num_ands()))));
    }
}

/// The last round of an opening through one transcript, beside the verifier's challenger: the polynomial
/// bound, the grind, the indices in strata; and the rows held to that polynomial.
#[test]
fn the_last_round_of_an_opening_runs_as_the_verifier_runs_it() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_binary_pcs::whir::preset::keccak320::Sponge;
    use p3_challenger::{CanObserve, CanSampleBits, GrindingChallenger};
    use p3_commit::Mmcs as _;
    use p3_field::{Field, PrimeCharacteristicRing};
    use p3_keccak::KeccakF;
    use p3_matrix::dense::RowMajorMatrix;
    use p3_multilinear_util::point::Point;
    use p3_multilinear_util::poly::Poly;
    use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};

    use super::opening::{self, Last};
    use super::query::{self, Shape};
    use super::rounds::LIMBS;
    use crate::Wiring;
    use crate::wiring::Link;

    let rows = Shape {
        rows: 11,
        depth: 6,
        log_width: 4,
        salt: 0,
        words: false,
        left: opening::LEFT,
        variables: 4,
        outside: 0,
        last: true,
    };
    let last = Last { grind: 16, rows };
    let mut rng = SmallRng::seed_from_u64(0x1A57);
    let of = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    // Rows of sixteen elements, each different, all folding at the point to one value: the polynomial sent is
    // that constant. A row's first element is solved for, the fold being linear in it.
    let point: Vec<[u64; LIMBS]> = (0..rows.log_width).map(|_| rng.random()).collect();
    let at_point = Point::new(point.iter().map(|&x| of(x)).collect());
    let value: [u64; LIMBS] = rng.random();
    let fold = |row: &[Poly320]| Poly::new(row.to_vec()).eval_ext::<Poly64>(&at_point);
    let mut unit = vec![Poly320::ZERO; 16];
    unit[0] = Poly320::ONE;
    let by = fold(&unit).inverse();
    let table: Vec<Vec<Poly320>> = (0..1 << rows.depth)
        .map(|_| {
            let mut row: Vec<Poly320> = (0..16).map(|_| of(rng.random())).collect();
            row[0] = Poly320::ZERO;
            row[0] = (of(value) + fold(&row)) * by;
            row
        })
        .collect();
    let lanes: Vec<Poly64> = table
        .iter()
        .flatten()
        .flat_map(|element| element.coefficients())
        .collect();
    let sponge = Sponge::new(KeccakF {});
    let mmcs = Plain::new(
        SerializingHasher::new(sponge),
        CompressionFunctionFromHasher::new(sponge),
        0,
    );
    let (commitment, data) = mmcs.commit_matrix(RowMajorMatrix::new(lanes, 16 * LIMBS));
    let root = commitment.roots()[0];
    let mut sent = vec![[0; LIMBS]; 1 << rows.variables];
    sent[0] = value;

    // The verifier's transcript: the polynomial, the grind, the indices in strata.
    let before: [u8; 64] = rng.random();
    let state: [u64; 8] = core::array::from_fn(|lane| {
        u64::from_le_bytes(before[8 * lane..8 * lane + 8].try_into().unwrap())
    });
    let mut transcript = FlockChallenger::from_hasher(before.to_vec(), Shake256Hash);
    sent.iter()
        .flatten()
        .for_each(|&lane| transcript.observe(Poly64::new(lane)));
    let ground = transcript.grind(last.grind).to_bits();
    let drawn: Vec<usize> = [3, 1, 0]
        .into_iter()
        .flat_map(|power| (0..1usize << power).map(move |stratum| (power, stratum)))
        .map(|(power, stratum)| {
            stratum << (rows.depth - power) | transcript.sample_bits(rows.depth - power)
        })
        .collect();
    assert_eq!(last.indices((state, &sent, ground)), drawn);

    let shown: Vec<(Vec<[u64; LIMBS]>, Vec<[u64; 8]>)> = drawn
        .iter()
        .map(|&index| {
            let opened = mmcs.open_batch(index, &data);
            (
                table[index].iter().map(|&element| limbs(element)).collect(),
                opened.opening_proof,
            )
        })
        .collect();
    let rows_shown: Vec<query::Row<'_>> = shown
        .iter()
        .map(|(row, path)| (&row[..], &[][..], &path[..]))
        .collect();
    let circuit = last.circuit();
    let (witness, made) = last.witness(&circuit, (state, &sent, ground), &rows_shown, &point);
    assert!(made.roots.iter().all(|&under| under == root));
    assert!(made.values.iter().all(|&folded| folded == value));

    let (start, ground_at, free) = last.words(&circuit);
    let fixed = |sent: &[[u64; LIMBS]]| {
        let mut links = last.links(&circuit, 0);
        let given = (start.clone().zip(state))
            .chain(ground_at.clone().zip([ground]))
            .chain(free.root.clone().zip(root))
            .chain((free.point.iter().flat_map(Clone::clone)).zip(point.iter().flatten().copied()))
            .chain((free.at.iter().flat_map(Clone::clone)).zip(sent.iter().flatten().copied()));
        links.extend(given.map(|(word, value)| Link::fixed((0, word), value)));
        Wiring::new(0, links)
    };
    let batch = Batch::new(&circuit, 0).unwrap();
    assert!(fixed(&sent).broken(&batch, witness.z()).is_none());
    // Another polynomial is another transcript, and not the rows' values: no witness holds.
    let mut wrong = sent.clone();
    wrong[1][0] ^= 1;
    assert!(fixed(&wrong).broken(&batch, witness.z()).is_some());
    let (moved, _) = last.witness(&circuit, (state, &wrong, ground), &rows_shown, &point);
    assert!(fixed(&wrong).broken(&batch, moved.z()).is_some());
    assert_eq!((circuit.k_log(), circuit.num_ands()), (24, 7_966_720));
}

/// The closing check beside the library: the polynomial sent at the last fold's point is the library's
/// value, and the claim is the weights' value by it.
#[test]
fn an_opening_closes_on_the_product_the_verifier_checks() {
    use p3_binary_field::{Poly64, Poly320};
    use p3_multilinear_util::point::Point;
    use p3_multilinear_util::poly::Poly;

    use super::opening;
    use super::rounds::LIMBS;
    use crate::Wiring;
    use crate::wiring::Link;

    let mut rng = SmallRng::seed_from_u64(0xC105E);
    let of = |limbs: [u64; LIMBS]| Poly320::new(limbs.map(Poly64::new));
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    for (variables, size) in [(5, (20, 373_248)), (1, (16, 23_328))] {
        let sent: Vec<[u64; LIMBS]> = (0..1 << variables).map(|_| rng.random()).collect();
        let point: Vec<[u64; LIMBS]> = (0..variables).map(|_| rng.random()).collect();
        let weights: [u64; LIMBS] = rng.random();
        let value = Poly::new(sent.iter().map(|&x| of(x)).collect::<Vec<Poly320>>())
            .eval_ext::<Poly64>(&Point::new(point.iter().map(|&x| of(x)).collect()));
        let circuit = opening::closed(variables);
        let (witness, claim) = opening::closed_witness(&circuit, &sent, &point, weights);
        assert_eq!(claim, limbs(of(weights) * value));
        let (free, links) = opening::closed_links(&circuit, 0, variables);
        let fixed = |claim: [u64; LIMBS]| {
            let given = (free
                .sent
                .iter()
                .flat_map(Clone::clone)
                .zip(sent.iter().flatten().copied()))
            .chain(
                free.point
                    .iter()
                    .flat_map(Clone::clone)
                    .zip(point.iter().flatten().copied()),
            )
            .chain(free.weights.clone().zip(weights))
            .chain(free.claim.clone().zip(claim));
            let fixed = given.map(|(word, value)| Link::fixed((0, word), value));
            Wiring::new(0, links.iter().cloned().chain(fixed).collect())
        };
        let batch = Batch::new(&circuit, 0).unwrap();
        assert!(fixed(claim).broken(&batch, witness.z()).is_none());
        let mut other = claim;
        other[4] ^= 1 << 63;
        assert!(fixed(other).broken(&batch, witness.z()).is_some());
        let (moved, _) =
            opening::closed_witness(&circuit, &sent, &point, limbs(of(weights) + of(other)));
        assert!(fixed(other).broken(&batch, moved.z()).is_some());
        assert_eq!((circuit.k_log(), circuit.num_ands()), size);
    }
}

/// A real opening, made by the library's prover and accepted by its verifier, checked by the joined circuit:
/// the transcript is the verifier's own byte for byte, the rows are under the proof's roots by paths rebuilt
/// from its shared proofs, and the product closes on the weights the verifier takes.
///
/// A claim on `2^bits` bits at `security` bits; the circuit dealt over `2^log_block` instances; `whole` also
/// makes the one great instance's witness. Returns the folds of each run with the rows of each step, the two
/// circuits' sizes, and the times to prove and to check.
#[allow(clippy::type_complexity)]
fn real_opening(
    fixed: &[Vec<super::claims::Fixed>],
    bits: usize,
    security: usize,
    log_block: usize,
    whole: bool,
) -> (
    (Vec<usize>, Vec<usize>),
    [(usize, usize); 2],
    [std::time::Duration; 2],
) {
    use std::sync::{Arc, Mutex};

    use p3_binary_field::{BinaryChallenger, Poly64, Poly320};
    use p3_binary_pcs::whir::preset::keccak320::{self, Sponge};
    use p3_binary_pcs::whir::{BitCommitment, CommitmentParams, WeightedClaim, WeightedOpening};
    use p3_challenger::{CanObserve, CanSample, HashChallenger};
    use p3_field::PrimeCharacteristicRing;
    use p3_keccak::KeccakF;
    use p3_multilinear_util::point::Point;
    use p3_multilinear_util::poly::Poly;
    use p3_sumcheck::SumcheckData;
    use p3_sumcheck::ring_switch::bits::{BitRingSwitch, BitRingSwitchClaims};
    use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
    use p3_whir::pcs::proof::QueryOpenings;

    use super::joined::{Opening, Proof, Shown};
    use super::opening::{self, Last, Round};
    use super::query::Shape;
    use super::rounds::LIMBS;
    use super::{folds, paths};
    use crate::Wiring;
    use crate::wiring::Link;

    /// The transcript's bytes, kept as the verifier binds and draws them.
    struct Seen {
        inner: HashChallenger<u8, Shake256Hash, 64>,
        log: Option<Arc<Mutex<Vec<(bool, u8)>>>>,
    }
    // A copy is a grind's trial: it keeps nothing.
    impl Clone for Seen {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
                log: None,
            }
        }
    }
    impl CanObserve<u8> for Seen {
        fn observe(&mut self, byte: u8) {
            if let Some(log) = &self.log {
                log.lock().unwrap().push((true, byte));
            }
            self.inner.observe(byte);
        }
    }
    impl CanSample<u8> for Seen {
        fn sample(&mut self) -> u8 {
            let byte = self.inner.sample();
            if let Some(log) = &self.log {
                log.lock().unwrap().push((false, byte));
            }
            byte
        }
    }
    type Kept = BinaryChallenger<Poly64, Seen>;
    let fresh = |log| {
        Kept::new(Seen {
            inner: HashChallenger::new(Vec::new(), Shake256Hash),
            log,
        })
    };

    // The first codeword's rate and the grinding can be set from outside, to weigh the proof being checked
    // against the circuit that checks it.
    let set = |name: &str, default: usize| {
        std::env::var(name).map_or(default, |value| value.parse().unwrap())
    };
    let default = CommitmentParams::default();
    let params = CommitmentParams {
        security_bits: security,
        log_inv_rate: set("FLOCK_RATE", default.log_inv_rate),
        query_grinding: set("FLOCK_GRIND", default.query_grinding),
        ..default
    };
    let sponge = Sponge::new(KeccakF {});
    let commitment = BitCommitment::<Poly64, Poly320, keccak320::Mmcs, Kept>::new(
        bits,
        &params,
        fixed.len(),
        |_| {
            keccak320::Mmcs::new(
                SerializingHasher::new(sponge),
                CompressionFunctionFromHasher::new(sponge),
                0,
                #[cfg(feature = "salt")]
                <p3_binary_pcs::whir::preset::keccak320::OsWords as SeedableRng>::from_seed([]),
            )
        },
    )
    .unwrap();
    let mut rng = SmallRng::seed_from_u64(0x2EA1);
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let words: Vec<u64> = (0..1 << (bits - 6)).map(|_| rng.random()).collect();
    // A claim of each shape: any point with the shape's coordinates fixed, and the value there.
    let claims: Vec<WeightedClaim<Poly320>> = (fixed.iter())
        .map(|shape| {
            let at = Point::new(
                (0..bits)
                    .map(|_| Poly320::new(rng.random::<[u64; LIMBS]>().map(Poly64::new)))
                    .collect(),
            );
            let mut asked = WeightedOpening::at_point(&at, 6);
            let mut high = asked.high.as_slice().to_vec();
            for (coordinate, fixed) in high.iter_mut().zip(shape) {
                if let Some(bit) = fixed {
                    *coordinate = if *bit { Poly320::ONE } else { Poly320::ZERO };
                }
            }
            asked.high = Point::new(high);
            let weights = Poly::new_from_point(asked.high.as_slice(), Poly320::ONE);
            let value: Poly320 = (words.iter().zip(weights.as_slice()))
                .map(|(&word, &weight)| {
                    let bits: Poly320 = (0..64)
                        .filter(|bit| word >> bit & 1 == 1)
                        .map(|bit| asked.low_weights[bit])
                        .sum();
                    weight * bits
                })
                .sum();
            WeightedClaim {
                opening: asked,
                value,
            }
        })
        .collect();
    let values: Vec<Poly320> = claims.iter().map(|claim| claim.value).collect();
    let mut prover = fresh(None);
    let inner = std::time::Instant::now();
    let (root, data) = commitment.commit(words.clone(), &mut prover).unwrap();
    let committed = inner.elapsed();
    let proof = commitment.open(data, &claims, &[], &mut prover).unwrap();
    if !whole {
        std::eprintln!(
            "INNER the proof checked: committed in {committed:?}, opened in {:?}",
            inner.elapsed() - committed
        );
    }

    // The real verifier accepts it, its transcript kept.
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut verifier = fresh(Some(log.clone()));
    commitment.observe(&root, &mut verifier);
    commitment
        .verify(&root, &claims, &proof, &mut verifier)
        .unwrap();
    // What the opening starts from: the claim the reduction before it leaves.
    let mut again = fresh(None);
    commitment.observe(&root, &mut again);
    let reduced = claims.iter().map(|claim| {
        BitRingSwitch::<Poly64, Poly320>::with_low_weights(
            &claim.opening.high,
            &claim.opening.low_weights,
        )
        .unwrap()
    });
    let batch = BitRingSwitchClaims::new(reduced.collect()).unwrap();
    let closing = batch
        .verify_deferred(&proof.reduction, &values, &mut again)
        .unwrap();
    let start = limbs(closing.claimed_sum());

    // The opening's shape, read from the proof and the parameters.
    let whir = &proof.opening;
    let count = |data: &SumcheckData<Poly64, Poly320>| data.polynomial_evaluations.len();
    let messages = |data: &SumcheckData<Poly64, Poly320>| -> Vec<[[u64; LIMBS]; 2]> {
        data.polynomial_evaluations
            .iter()
            .map(|pair| pair.map(limbs))
            .collect()
    };
    let last_folds = whir.final_sumcheck.as_ref().unwrap();
    let runs: Vec<usize> = [&whir.initial_sumcheck]
        .into_iter()
        .chain(whir.rounds.iter().map(|round| &round.sumcheck))
        .map(count)
        .collect();
    let n = whir.rounds.len();
    type Step = (bool, Vec<Vec<[u64; LIMBS]>>, (Vec<Vec<u64>>, Vec<[u64; 8]>));
    let opened: Vec<Step> = (whir.rounds.iter().map(|round| &round.openings))
        .chain([&whir.final_openings])
        .map(|openings| match openings {
            QueryOpenings::Base(shown) => {
                let rows = shown.rows.iter().map(|row| {
                    row.iter()
                        .map(|word| [word.to_bits(), 0, 0, 0, 0])
                        .collect()
                });
                (
                    true,
                    rows.collect(),
                    <keccak320::Mmcs as super::read::Tree>::salted(&shown.proof, shown.rows.len()),
                )
            }
            QueryOpenings::Extension(shown) => {
                let rows = shown
                    .rows
                    .iter()
                    .map(|row| row.iter().map(|&element| limbs(element)).collect());
                (
                    false,
                    rows.collect(),
                    <keccak320::Mmcs as super::read::Tree>::salted(&shown.proof, shown.rows.len()),
                )
            }
        })
        .collect();
    let domain = |at: usize| {
        bits - 6 + params.log_inv_rate
            - if at == 0 {
                0
            } else {
                params.first_reduction + at - 1
            }
    };
    let shape = |at: usize| Shape {
        rows: opened[at].1.len(),
        depth: domain(at) - runs[at],
        log_width: runs[at],
        salt: p3_binary_pcs::whir::preset::keccak320::SALT,
        words: opened[at].0,
        left: opening::LEFT,
        variables: runs[at + 1..].iter().sum::<usize>() + count(last_folds),
        outside: usize::from(at < n),
        last: at == n,
    };
    let shapes = (
        [runs.clone(), vec![count(last_folds)]].concat(),
        (0..=n).map(|at| shape(at).rows).collect(),
    );
    // Each step's queries are ground by the bits the parameters come to, and no fold is ground.
    let (ground, folds_ground) = commitment.pcs().grinding();
    assert!(
        folds_ground == 0 && ground.iter().all(|&bits| bits > 0),
        "{ground:?} {folds_ground}"
    );
    let joined = Opening {
        folds: runs.clone(),
        rounds: (0..n)
            .map(|at| Round {
                grind: ground[at],
                rows: shape(at),
            })
            .collect(),
        last: Last {
            grind: ground[n],
            rows: shape(n),
        },
        closing: count(last_folds),
        claims: fixed.to_vec(),
    };
    let all: Vec<Vec<[[u64; LIMBS]; 2]>> = [&whir.initial_sumcheck]
        .into_iter()
        .chain(whir.rounds.iter().map(|round| &round.sumcheck))
        .chain([last_folds])
        .map(messages)
        .collect();
    let bound: Vec<([u64; 8], [u64; LIMBS], u64)> = (whir.rounds.iter())
        .map(|round| {
            assert_eq!(round.ood_answers.len(), 1);
            (
                round.commitment.as_ref().unwrap().roots()[0],
                limbs(round.ood_answers[0]),
                round.pow_witness.to_bits(),
            )
        })
        .collect();
    let sent: Vec<[u64; LIMBS]> = whir
        .final_poly
        .as_ref()
        .unwrap()
        .as_slice()
        .iter()
        .map(|&x| limbs(x))
        .collect();
    let mut shown = |at: usize, indices: &[usize]| -> Vec<Shown> {
        let (words, rows, (salts, shared)) = &opened[at];
        let lanes = |row: &Vec<[u64; LIMBS]>| -> Vec<u64> {
            row.iter()
                .flat_map(|value| value[..if *words { 1 } else { LIMBS }].to_vec())
                .collect()
        };
        let placed: Vec<(usize, Vec<u64>)> = indices
            .iter()
            .copied()
            .zip(
                rows.iter()
                    .zip(salts)
                    .map(|(row, salt)| [lanes(row), salt.clone()].concat()),
            )
            .collect();
        let restored =
            paths::restore(shape(at).depth, &placed, shared).expect("the shared proof's siblings");
        (rows
            .iter()
            .cloned()
            .zip(salts.iter().cloned())
            .zip(restored))
        .map(|((row, salt), path)| (row, salt, path))
        .collect()
    };

    // The verifier's transcript run again from its bytes: the state before each run of folds that opens as
    // the first does, and the state at the end.
    let events = log.lock().unwrap().clone();
    let seed: Vec<u8> = folds::seed(runs[0])
        .iter()
        .flat_map(|lane| lane.to_le_bytes())
        .collect();
    let lanes = |bytes: &[u8]| -> [u64; 8] {
        core::array::from_fn(|lane| {
            u64::from_le_bytes(bytes[8 * lane..8 * lane + 8].try_into().unwrap())
        })
    };
    let (mut input, mut left, mut starts) = (Vec::new(), Vec::new(), Vec::new());
    for (at, &(observed, byte)) in events.iter().enumerate() {
        let opens = events[at..]
            .iter()
            .take(seed.len())
            .map(|&(observed, byte)| (observed, byte));
        if input.len() == 64 && opens.eq(seed.iter().map(|&byte| (true, byte))) {
            starts.push(lanes(&input));
        }
        if observed {
            left.clear();
            input.push(byte);
        } else {
            if left.is_empty() {
                let hashed: [u8; 64] = Shake256Hash.hash_iter(input.iter().copied());
                (input, left) = (hashed.to_vec(), hashed.to_vec());
            }
            assert_eq!(
                left.pop(),
                Some(byte),
                "the transcript as the circuits take it"
            );
        }
    }
    let end = lanes(&input);

    // What the first constraint's weights are worked out from: the claim's point as the commitment keeps it,
    // and the reduction's batching point, read back from its table.
    let each = |of: &[Poly320]| of.iter().map(|&x| limbs(x)).collect::<Vec<_>>();
    let batching: Vec<[u64; LIMBS]> = {
        use p3_field::Field;
        let table = closing.batching()[0];
        let coordinate = |k: usize| {
            let ratio = table[1 << (super::switch::BATCH - 1 - k)] * table[0].inverse();
            limbs(ratio * (Poly320::ONE + ratio).inverse())
        };
        (0..super::switch::BATCH).map(coordinate).collect()
    };
    // Each claim's point, the element the reduction sent for it, a word a row, and the weights of a word's
    // bits.
    let sent_for: Vec<(Vec<[u64; LIMBS]>, Vec<u64>, Vec<[u64; LIMBS]>)> = (claims.iter())
        .zip(&proof.reduction.claims)
        .map(|(claim, sent)| {
            (
                each(claim.opening.high.as_slice()),
                sent.tensor.rows().iter().map(|row| row.to_bits()).collect(),
                each(&claim.opening.low_weights),
            )
        })
        .collect();
    let reduction: Vec<super::claims::Given<'_>> = (sent_for.iter())
        .map(|(point, element, low)| (&point[..], &element[..], &low[..]))
        .collect();
    let lambda = limbs(closing.lambda());
    let circuit = joined.circuit();
    let given = |state, start| Proof {
        start: (state, start),
        claims: (&reduction, &batching, lambda),
        folds: &all,
        rounds: &bound,
        sent: (&sent, whir.final_pow_witness.to_bits()),
    };
    // The run of folds that is the opening's first is the one the transcript ends from.
    let found = starts.iter().copied().find_map(|state| {
        let ran = joined.ran(&given(state, start), &mut shown);
        (ran.state == end).then_some((state, ran))
    });
    let (state, ran) = found.expect("the opening's first folds");
    // The lead into the opening, from the verifier's own bytes: what it binds before its first draw (the
    // root, the reduction's header, the claims), and the opening's header after the draws.
    {
        use super::lead::{Given, Lead};
        let bound = |from: usize| -> Vec<u64> {
            let bytes: Vec<u8> = (events[from..].iter())
                .take_while(|&&(observed, _)| observed)
                .map(|&(_, byte)| byte)
                .collect();
            bytes
                .chunks(8)
                .map(|lane| u64::from_le_bytes(lane.try_into().unwrap()))
                .collect()
        };
        let first = bound(0);
        let drawn = 8 * first.len() + 8 * LIMBS * (super::switch::BATCH + 1);
        let header = bound(drawn);
        let claimed: usize = fixed
            .iter()
            .map(|shape| LIMBS * shape.len() + LIMBS * 64 + 64 * LIMBS)
            .sum();
        let root = 8;
        let lead = Lead {
            bound: root,
            headers: [first.len() - root - claimed, header.len()],
            claims: fixed.iter().map(Vec::len).collect(),
        };
        let made = lead.circuit();
        let given = Given {
            bound: &first[..root],
            headers: [&first[root..first.len() - claimed], &header],
            claims: &reduction,
        };
        let (witness, led) = lead.witness(&made, &given);
        assert_eq!(
            led.batching, batching,
            "the lead draws as the verifier draws"
        );
        // One claim alone is weighed by one, whatever is drawn.
        assert!(fixed.len() == 1 || led.lambda == lambda);
        assert_eq!(
            led.state, state,
            "the opening starts from the lead's last state"
        );
        let alone = Batch::new(&made, 0).unwrap();
        assert_eq!(
            Wiring::new(0, lead.links(&made, 0)).broken(&alone, witness.z()),
            None
        );
        if !whole {
            std::eprintln!(
                "LEAD headers {:?}, bits 2^{}, products {}",
                lead.headers,
                made.k_log(),
                made.num_ands()
            );
        }
    }
    // The first constraint's weights, as the verifier takes them: at every challenge, the last first.
    let folded = Point::new(
        ran.challenges
            .iter()
            .rev()
            .map(|&r| Poly320::new(r.map(Poly64::new)))
            .collect(),
    );
    let weight = limbs(closing.weight_at(&folded).unwrap());
    let ran = joined.ran(&given(state, start), &mut shown);
    assert_eq!(
        ran.weight, weight,
        "the switch circuit's weight is the verifier's"
    );
    assert_eq!(
        ran.values,
        each(&values),
        "each element sent stands for the value claimed"
    );
    assert_eq!(ran.closes, ran.claim);

    let free = joined.words(&circuit);
    let fixed = |start: [u64; LIMBS]| {
        let mut links = joined.links(&circuit, 0);
        let messages = free
            .folds
            .iter()
            .flat_map(|run| run.messages.iter().flatten());
        let rounds = free
            .rounds
            .iter()
            .zip(&bound)
            .flat_map(|(round, &(root, answer, ground))| {
                (round.root.clone().zip(root))
                    .chain(round.answer.clone().zip(answer))
                    .chain(round.witness.clone().zip([ground]))
            });
        let given = (free.start[0].clone().zip(state))
            .chain(free.start[1].clone().zip(start))
            .chain(free.root.clone().zip(root.roots()[0]))
            .chain(free.weight.clone().zip(weight))
            .chain(
                messages
                    .flat_map(Clone::clone)
                    .zip(all.iter().flatten().flatten().flatten().copied()),
            )
            .chain(rounds)
            .chain(free.last.1.clone().zip([whir.final_pow_witness.to_bits()]))
            .chain(
                free.last
                    .2
                    .at
                    .iter()
                    .flat_map(Clone::clone)
                    .zip(sent.iter().flatten().copied()),
            );
        links.extend(given.map(|(word, value)| Link::fixed((0, word), value)));
        Wiring::new(0, links)
    };
    // A broken link named: its words' kinds and copies, and what the witness holds there.
    let sound = |broken: Option<crate::wiring::WiringError>, z: &[u64], dealt: Option<&Wiring>| {
        if let Some(crate::wiring::WiringError::Broken { link, .. }) = broken {
            let whole = fixed(start);
            let words = &whole.links()[link].words;
            let named = joined.named(
                &circuit,
                &words.iter().map(|&(_, word)| word).collect::<Vec<_>>(),
            );
            let placed = dealt.map_or(&whole, |dealt| dealt).links()[link].clone();
            let words_in = z.len() >> dealt.map_or(0, Wiring::log_block);
            let held: Vec<u64> = placed
                .words
                .iter()
                .map(|&(slot, word)| z[slot * words_in + word])
                .collect();
            panic!(
                "link {link} of {} own: {named:?} placed {placed:?} holds {held:x?}",
                joined.links(&circuit, 0).len()
            );
        }
    };
    // Another claim than the one the proof was made for does not close.
    let mut other = start;
    other[0] ^= 1;
    if whole {
        let batch = Batch::new(&circuit, 0).unwrap();
        let (witness, _) = joined.witness(&circuit, &given(state, start), &mut shown);
        sound(fixed(start).broken(&batch, witness.z()), witness.z(), None);

        assert_eq!(witness.z()[free.end.clone()], end);
        let (moved, _) = joined.witness(&circuit, &given(state, other), &mut shown);
        assert!(fixed(other).broken(&batch, moved.z()).is_some());
    }

    if !whole {
        let mut kinds = joined.kinds();
        kinds.sort_by_key(|&(_, copies, _, ands)| core::cmp::Reverse(copies * ands));
        for (name, copies, log, ands) in kinds {
            std::eprintln!(
                "KIND {:>13} products {:>11} bits  {copies:>8} x (2^{log}, {ands})  {name}",
                copies * ands,
                copies << log
            );
        }
    }
    if !whole {
        // The links by shape, a shape being the kinds and words joined; and a shape's runs, a run being links
        // whose copies step alike from one to the next.
        use std::collections::BTreeMap;
        let wiring = fixed(start);
        let flat: Vec<usize> = wiring
            .links()
            .iter()
            .flat_map(|link| link.words.iter().map(|&(_, word)| word))
            .collect();
        let mut all = joined.named(&circuit, &flat).into_iter();
        let mut shapes: BTreeMap<Vec<(std::string::String, usize)>, Vec<Vec<isize>>> =
            BTreeMap::new();
        for link in wiring.links() {
            let named: Vec<_> = all.by_ref().take(link.words.len()).collect();
            let shape = named
                .iter()
                .map(|(name, _, word)| (name.clone(), *word))
                .collect();
            shapes
                .entry(shape)
                .or_default()
                .push(named.iter().map(|&(_, copy, _)| copy as isize).collect());
        }
        // By the kinds joined: links, shapes, runs.
        let mut joins: BTreeMap<Vec<std::string::String>, [usize; 3]> = BTreeMap::new();
        for (shape, copies) in &mut shapes {
            copies.sort_unstable();
            let step = |pair: &[Vec<isize>]| -> Vec<isize> {
                pair[1]
                    .iter()
                    .zip(&pair[0])
                    .map(|(to, from)| to - from)
                    .collect()
            };
            let steps: Vec<Vec<isize>> = copies.windows(2).map(step).collect();
            let runs = 1 + steps.windows(2).filter(|pair| pair[0] != pair[1]).count();
            let entry = joins
                .entry(shape.iter().map(|(name, _)| name.clone()).collect())
                .or_default();
            *entry = [entry[0] + copies.len(), entry[1] + 1, entry[2] + runs];
        }
        let total = joins.values().fold([0; 3], |sum, of| {
            [sum[0] + of[0], sum[1] + of[1], sum[2] + of[2]]
        });
        let fixed = wiring
            .links()
            .iter()
            .filter(|link| link.constant != 0)
            .count();
        std::eprintln!("LINKS {total:?} links, shapes, runs; {fixed} with a constant not zero");
        let mut most: Vec<_> = joins.iter().collect();
        most.sort_unstable_by_key(|(_, of)| core::cmp::Reverse(of[0]));
        for (kinds, of) in most.iter().take(12) {
            std::eprintln!("LINKS {of:>8?} {kinds:?}");
        }
    }
    // The same circuit dealt over a block of small instances, which is what the prover can take: the same
    // links, across the instances; proved and checked.
    let dealt = joined.dealt(log_block);
    let (small, _) = joined.witness_dealt(&dealt, &given(state, start), &mut shown);
    let wires = |start: [u64; LIMBS]| dealt.wiring(fixed(start).links().to_vec());
    let block = Batch::new(dealt.circuit(), dealt.log_block()).unwrap();
    sound(
        wires(start).broken(&block, small.z()),
        small.z(),
        Some(&wires(start)),
    );
    assert!(wires(other).broken(&block, small.z()).is_some());
    let size = |circuit: &Circuit| (circuit.k_log(), circuit.num_ands());
    let sizes = [size(&circuit), size(dealt.circuit())];
    // The merge's own proof is made as the proof it checks was: at the same rate, grinding and bits (128 at
    // the least, where a small test checks a proof of fewer).
    let config = FlockConfig {
        pcs: CommitmentParams {
            security_bits: security.max(128),
            ..params
        },
        ..FlockConfig::default()
    };
    let public = PublicPorts::default();
    let sponge = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
    // The wiring is made once for a shape, not for each proof: outside the clock.
    let wiring = wires(start);
    let clock = std::time::Instant::now();
    let merged =
        crate::prove_wired(&config, &block, &public, &wiring, small, &mut sponge()).unwrap();
    let proved = clock.elapsed();
    crate::verify_wired(&config, &block, &public, &wiring, &merged, &mut sponge()).unwrap();
    let times = [proved, clock.elapsed() - proved];
    if !whole {
        // Two claims of this wiring's weight folded into one, and the one weighed.
        use crate::wiring::fold::WiringClaim;
        let mut coordinates = |n: usize| {
            (0..n)
                .map(|_| Poly320::new(rng.random::<[u64; LIMBS]>().map(Poly64::new)))
                .collect::<Vec<_>>()
        };
        let count = wiring.links().len().next_power_of_two().ilog2() as usize;
        let width = dealt.log_block() + dealt.circuit().k_log() - 6;
        let mut claims: Vec<WiringClaim> = (0..2)
            .map(|_| WiringClaim {
                links: coordinates(count),
                words: coordinates(width),
                value: Poly320::ZERO,
            })
            .collect();
        let clock = std::time::Instant::now();
        for claim in &mut claims {
            claim.value = wiring.weight(claim);
        }
        let weighed = clock.elapsed();
        let (proof, one) = wiring.fold(&block, &claims, &mut sponge());
        let folded = clock.elapsed() - weighed;
        assert_eq!(
            Wiring::folded(&claims, &proof, &mut sponge()),
            Ok(one.clone())
        );
        let replayed = clock.elapsed() - weighed - folded;
        assert!(wiring.holds(&one));
        use crate::wiring::fold::ConstantsClaim;
        let mut fixed: Vec<ConstantsClaim> = (0..2)
            .map(|_| ConstantsClaim {
                links: coordinates(count),
                bits: coordinates(64),
                value: Poly320::ZERO,
            })
            .collect();
        fixed
            .iter_mut()
            .for_each(|claim| claim.value = wiring.constants(claim));
        let clock = std::time::Instant::now();
        let (proof_fixed, one) = wiring.fold_constants(&fixed, &mut sponge());
        let took = clock.elapsed();
        assert_eq!(
            Wiring::folded_constants(&fixed, &proof_fixed, &mut sponge()),
            Ok(one.clone())
        );
        let checked = clock.elapsed() - took;
        assert_eq!(wiring.constants(&one), one.value);
        std::eprintln!(
            "FOLD constants: two folded in {took:?}, checked in {checked:?}, rounds {}",
            proof_fixed.rounds.len()
        );
        std::eprintln!(
            "FOLD two weighed in {weighed:?}, folded in {folded:?}, the fold checked in {replayed:?}, rounds {}",
            proof.rounds.len()
        );
    }
    (shapes, sizes, times)
}

#[test]
fn a_real_opening_is_checked_by_the_joined_circuit() {
    let (shapes, sizes, _) = real_opening(&[vec![None; 14]], 20, 32, 8, true);
    assert_eq!(shapes, (vec![6, 4, 4], vec![19, 9]));
    // The salts' words hashed into each opened row: 4,800 ANDs more for the reading circuit.
    let read = if cfg!(feature = "salt") {
        460_123
    } else {
        455_323
    };
    assert_eq!(sizes, [(29, 211_025_920), (20, read)]);
}

/// The same of three claims in one opening, two with coordinates fixed as a payment's are: zeros first, a
/// zero between and a one last.
#[test]
fn a_real_opening_of_three_claims_is_checked_by_the_joined_circuit() {
    let (no, yes) = (Some(false), Some(true));
    let mut region = vec![None; 14];
    (region[0], region[1], region[2], region[7], region[13]) = (no, no, no, no, yes);
    let (shapes, sizes, _) =
        real_opening(&[vec![None; 14], region.clone(), region], 20, 32, 8, false);
    assert_eq!(shapes, (vec![6, 4, 4], vec![19, 9]));
    std::eprintln!("THREE {sizes:?}");
}

/// The same at a spend's size: a claim on `2^28` bits at 128 bits. Run by hand: minutes and gigabytes.
#[test]
#[ignore = "minutes and gigabytes: run by hand"]
fn a_real_opening_of_a_spends_size_is_proved() {
    let log_block = std::env::var("FLOCK_LOG_BLOCK").map_or(9, |log| log.parse().unwrap());
    let bits = std::env::var("FLOCK_BITS").map_or(28, |bits| bits.parse().unwrap());
    let security = std::env::var("FLOCK_SECURITY").map_or(128, |bits| bits.parse().unwrap());
    let whole = std::env::var_os("FLOCK_WHOLE").is_some();
    // `FLOCK_CLAIMS` set: the three claims of a payment's opening, which are of `2^28` bits.
    let shapes = match std::env::var_os("FLOCK_CLAIMS") {
        Some(_) => payment_claims(),
        None => vec![vec![None; bits - 6]],
    };
    std::eprintln!(
        "MERGE {:?}",
        real_opening(&shapes, bits, security, log_block, whole)
    );
}

#[test]
fn the_reductions_weight_is_the_verifiers() {
    // Invariant: the circuit's weight is the rows of the equality element by `eq` of the batching point, as
    // who checks an opening takes them; its links hold on its own witness and on no other weight.
    use p3_multilinear_util::poly::Poly;
    use p3_sumcheck::ring_switch::bits::BitTensor;

    use p3_binary_field::{Poly64, Poly320};
    use p3_field::PrimeCharacteristicRing;

    use super::layout::{Layout, Rows};
    use super::switch;
    use crate::{Batch, Wiring};

    let mut rng = SmallRng::seed_from_u64(0x7E45);
    let variables = 3;
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let mut random = |n: usize| -> Vec<Poly320> {
        (0..n)
            .map(|_| Poly320::new(rng.random::<[u64; 5]>().map(Poly64::new)))
            .collect()
    };
    let (point, folding, batching) = (random(variables), random(variables), random(switch::BATCH));
    let mut element = BitTensor::<Poly320, Poly320>::one();
    point
        .iter()
        .zip(&folding)
        .for_each(|(&a, &b)| element.mul_equality_factor(a, b));
    let eq = Poly::new_from_point(&batching, Poly320::ONE);
    let expected: Poly320 = element
        .rows()
        .iter()
        .zip(eq.as_slice())
        .map(|(&row, &by)| by * row)
        .sum();

    let each = |of: &[Poly320]| of.iter().map(|&x| limbs(x)).collect::<Vec<_>>();
    // The element sent: any rows, and any weights for a word's bits; its value by its columns.
    let sent: Vec<u64> = random(64).iter().flat_map(|&x| limbs(x)).collect();
    let low = random(64);
    let columns = BitTensor::<Poly320, Poly64>::try_from(
        sent.iter().map(|&row| Poly64::new(row)).collect::<Vec<_>>(),
    )
    .unwrap()
    .columns();
    let value: Poly320 = columns
        .iter()
        .zip(&low)
        .map(|(&column, &by)| by * column)
        .sum();
    let sum: Poly320 = sent
        .iter()
        .zip(eq.as_slice())
        .map(|(&row, &by)| by * Poly64::new(row))
        .sum();
    let (products, held, turns, ends) = switch::rows(
        &each(&point),
        &each(&folding),
        &each(&batching),
        &sent,
        &each(&low),
    );
    assert_eq!(ends, [expected, value, sum].map(limbs));

    let mut layout = Layout::default();
    let runs = switch::take(&mut layout, variables);
    let circuit = layout.circuit();
    let parts = runs.map(|run| layout.part(&circuit, run));
    let filled = |held: Vec<super::rounds::Hold>| {
        let mut rows = Rows::default();
        switch::put(&mut rows, runs, (products.clone(), held, turns.clone()));
        layout.witness(&circuit, &rows)
    };
    let wiring = Wiring::new(
        0,
        switch::links_at([&parts[0], &parts[1], &parts[2]], 0, variables),
    );
    let batch = Batch::new(&circuit, 0).unwrap();
    assert_eq!(wiring.broken(&batch, filled(held.clone()).z()), None);
    // Each of the three ends is held: another weight, value or sum breaks a link.
    let ends = [
        1 + 2 * variables + switch::BATCH,
        held.len() - 2,
        held.len() - 1,
    ];
    for end in ends {
        let mut other = held.clone();
        other[end].0[2] ^= 1 << 17;
        assert!(wiring.broken(&batch, filled(other).z()).is_some());
    }
    std::eprintln!(
        "SWITCH copies at 22 coordinates {:?}, links here {}",
        switch::copies(22),
        wiring.links().len()
    );
}

/// The reduction's weight at a spend's 22 coordinates, dealt over a block and proved: what it adds to a merge.
#[test]
#[ignore = "a quarter of a gigabit; run alone"]
fn the_reductions_weight_at_a_spends_size_is_proved() {
    use p3_keccak::Shake256Hash;

    use super::layout::{Layout, Rows};
    use super::switch;
    use crate::ports::PublicPorts;
    use crate::{Batch, FlockChallenger, FlockConfig};

    let mut rng = SmallRng::seed_from_u64(0x7E46);
    let (variables, log_block) = (22, 11);
    let mut random = |n: usize| -> Vec<[u64; 5]> { (0..n).map(|_| rng.random()).collect() };
    let (point, folding, batching) = (random(variables), random(variables), random(switch::BATCH));
    let (sent, low): (Vec<u64>, Vec<[u64; 5]>) =
        (random(64).into_iter().flatten().collect(), random(64));
    let (products, held, turns, _) = switch::rows(&point, &folding, &batching, &sent, &low);
    let mut layout = Layout::default();
    let runs = switch::take(&mut layout, variables);
    let circuit = layout.circuit();
    let parts = runs.map(|run| layout.part(&circuit, run));
    let links = switch::links_at([&parts[0], &parts[1], &parts[2]], 0, variables);
    let dealt = layout.deal(log_block);
    let mut rows = Rows::default();
    switch::put(&mut rows, runs, (products, held, turns));
    let witness = dealt.witness(&rows);
    let wiring = dealt.wiring(links);
    let block = Batch::new(dealt.circuit(), dealt.log_block()).unwrap();
    assert_eq!(wiring.broken(&block, witness.z()), None);
    let (config, public) = (FlockConfig::default(), PublicPorts::default());
    let sponge = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
    let size = (
        dealt.circuit().k_log(),
        dealt.circuit().num_ands(),
        wiring.links().len(),
    );
    let clock = std::time::Instant::now();
    let proof =
        crate::prove_wired(&config, &block, &public, &wiring, witness, &mut sponge()).unwrap();
    let proved = clock.elapsed();
    crate::verify_wired(&config, &block, &public, &wiring, &proof, &mut sponge()).unwrap();
    let checked = clock.elapsed() - proved;
    std::eprintln!(
        "SWITCH an instance's bits and products, and the links {size:?}; proved {proved:?}, checked {checked:?}"
    );
}

/// The shapes of the claims of a payment's opening (`hidden`'s test of them): the linear check's, every
/// coordinate free, and the two on the mask's region.
fn payment_claims() -> Vec<Vec<super::claims::Fixed>> {
    let region = [
        (8, Some(false)),
        (5, None),
        (1, Some(false)),
        (7, None),
        (1, Some(true)),
    ];
    let region: Vec<_> = (region.iter())
        .flat_map(|&(count, fixed)| vec![fixed; count])
        .collect();
    vec![vec![None; 22], region.clone(), region]
}

#[test]
fn several_claims_weigh_as_the_verifier_weighs_them() {
    // Invariant: the weight and the sum are the claims' own by the powers of `lambda`, a claim's weight the
    // rows of its whole equality element, fixed coordinates and all, by `eq` of the batching point.
    use p3_binary_field::{Poly64, Poly320};
    use p3_field::PrimeCharacteristicRing;
    use p3_multilinear_util::poly::Poly;
    use p3_sumcheck::ring_switch::bits::BitTensor;

    use super::claims;
    use super::layout::{Layout, Rows};
    use super::switch;
    use crate::wiring::Link;
    use crate::{Batch, Wiring};

    let mut rng = SmallRng::seed_from_u64(0xC1A1);
    let limbs = |element: Poly320| element.coefficients().map(Poly64::to_bits);
    let mut random = |n: usize| -> Vec<Poly320> {
        (0..n)
            .map(|_| Poly320::new(rng.random::<[u64; 5]>().map(Poly64::new)))
            .collect()
    };
    let (no, yes) = (Some(false), Some(true));
    let shapes = vec![
        vec![None; 5],
        vec![no, None, no, None, yes],
        vec![no, yes, None, None, None],
    ];
    let (folding, batching, lambda) = (random(5), random(switch::BATCH), random(1)[0]);
    let eq = Poly::new_from_point(&batching, Poly320::ONE);
    let (mut points, mut sents, mut lows) = (Vec::new(), Vec::new(), Vec::new());
    let (mut weight, mut sum, mut power) = (Poly320::ZERO, Poly320::ZERO, Poly320::ONE);
    for shape in &shapes {
        let mut point = random(5);
        for (at, fixed) in shape.iter().enumerate() {
            if let Some(bit) = fixed {
                point[at] = if *bit { Poly320::ONE } else { Poly320::ZERO };
            }
        }
        let mut element = BitTensor::<Poly320, Poly320>::one();
        (point.iter().zip(&folding)).for_each(|(&a, &b)| element.mul_equality_factor(a, b));
        let own: Poly320 = (element.rows().iter().zip(eq.as_slice()))
            .map(|(&row, &by)| by * row)
            .sum();
        let sent: Vec<u64> = random(64).iter().flat_map(|&x| limbs(x)).collect();
        let part: Poly320 = (sent.iter().zip(eq.as_slice()))
            .map(|(&row, &by)| by * Poly64::new(row))
            .sum();
        (weight, sum) = (weight + power * own, sum + power * part);
        power *= lambda;
        points.push(point.iter().map(|&x| limbs(x)).collect::<Vec<_>>());
        sents.push(sent);
        lows.push(random(64).iter().map(|&x| limbs(x)).collect::<Vec<_>>());
    }
    let each = |of: &[Poly320]| of.iter().map(|&x| limbs(x)).collect::<Vec<_>>();
    let given: Vec<claims::Given<'_>> = (0..3)
        .map(|i| (&points[i][..], &sents[i][..], &lows[i][..]))
        .collect();
    let made = claims::rows(
        &shapes,
        &given,
        &each(&folding),
        &each(&batching),
        limbs(lambda),
    );
    assert_eq!((made.weight, made.sum), (limbs(weight), limbs(sum)));

    let mut layout = Layout::default();
    let runs = claims::take(&mut layout, &shapes);
    let circuit = layout.circuit();
    let parts = claims::parts(&layout, &circuit, &runs);
    let (words, links) = (
        claims::words_at(&parts, &shapes),
        claims::links_at(&parts, 0, &shapes),
    );
    let mut rows = Rows::default();
    claims::put(&mut rows, &runs, made);
    let witness = layout.witness(&circuit, &rows);
    let batch = Batch::new(&circuit, 0).unwrap();
    // The links hold with the weight and the sum fixed at the verifier's, and with another of either do not.
    let ends = [
        (words.weight.clone(), limbs(weight)),
        (words.sum.clone(), limbs(sum)),
    ];
    for wrong in [None, Some(0), Some(1)] {
        let mut all = links.clone();
        for (end, (at, value)) in ends.iter().enumerate() {
            let flip = |limb: usize| u64::from(wrong == Some(end) && limb == 3) << 9;
            all.extend(
                (at.clone().zip(value).enumerate())
                    .map(|(limb, (word, &value))| Link::fixed((0, word), value ^ flip(limb))),
            );
        }
        let broken = Wiring::new(0, all).broken(&batch, witness.z());
        assert_eq!(broken.is_none(), wrong.is_none(), "{wrong:?}");
    }
}

/// The three claims of a payment's opening through the reduction, dealt over a block and proved: what the
/// reduction is in a merge of a real payment's proof.
#[test]
#[ignore = "a gigabit; run alone"]
fn a_payments_three_claims_are_weighed_and_proved() {
    use p3_keccak::Shake256Hash;

    use super::claims;
    use super::layout::{Layout, Rows};
    use super::switch;
    use crate::ports::PublicPorts;
    use crate::{Batch, FlockChallenger, FlockConfig};

    let mut rng = SmallRng::seed_from_u64(0xC1A2);
    let (shapes, log_block) = (payment_claims(), 11);
    let mut random = |n: usize| -> Vec<[u64; 5]> { (0..n).map(|_| rng.random()).collect() };
    let (folding, batching, lambda) = (random(22), random(switch::BATCH), random(1)[0]);
    let all: Vec<(Vec<[u64; 5]>, Vec<u64>, Vec<[u64; 5]>)> = (0..3)
        .map(|_| {
            (
                random(22),
                random(64).into_iter().flatten().collect(),
                random(64),
            )
        })
        .collect();
    let given: Vec<claims::Given<'_>> = all
        .iter()
        .map(|(point, sent, low)| (&point[..], &sent[..], &low[..]))
        .collect();
    let made = claims::rows(&shapes, &given, &folding, &batching, lambda);
    let mut layout = Layout::default();
    let runs = claims::take(&mut layout, &shapes);
    let circuit = layout.circuit();
    let links = claims::links_at(&claims::parts(&layout, &circuit, &runs), 0, &shapes);
    let dealt = layout.deal(log_block);
    let mut rows = Rows::default();
    claims::put(&mut rows, &runs, made);
    let witness = dealt.witness(&rows);
    let wiring = dealt.wiring(links);
    let block = Batch::new(dealt.circuit(), dealt.log_block()).unwrap();
    assert_eq!(wiring.broken(&block, witness.z()), None);
    let (config, public) = (FlockConfig::default(), PublicPorts::default());
    let sponge = || FlockChallenger::from_hasher(Vec::new(), Shake256Hash);
    let size = (
        layout.kinds(),
        dealt.circuit().k_log(),
        dealt.circuit().num_ands(),
        wiring.links().len(),
    );
    let clock = std::time::Instant::now();
    let proof =
        crate::prove_wired(&config, &block, &public, &wiring, witness, &mut sponge()).unwrap();
    let proved = clock.elapsed();
    crate::verify_wired(&config, &block, &public, &wiring, &proof, &mut sponge()).unwrap();
    let checked = clock.elapsed() - proved;
    std::eprintln!(
        "CLAIMS kinds, an instance's bits and products, and the links {size:?}; proved {proved:?}, checked {checked:?}"
    );
}
