//! Hash gadget tests: official vectors, outputs against reference implementations, witness generators against each other, and the rows of the relation.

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
use super::arx::{G_LANES, IV};
use super::blake2s::{Blake2sCompress, SIGMA};
use super::blake3::{Blake3Compress, MSG_PERMUTATION};
use super::keccak::KeccakF1600;
use super::keccak_rounds::{KeccakRounds, ROUNDS};
use super::merkle::{self, MerkleNode, MerklePath};
use super::mul64::Mul64;
use super::mul320::Mul320;
use super::sha256::Sha256Compress;
use crate::tests::satisfies;
use crate::zerocheck::MIN_LOG_N;
use crate::{
    Batch, Builder, Circuit, FlockChallenger, FlockConfig, Port, PublicPorts, Witness, prove,
    verify,
};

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
    let mmcs = keccak320::Mmcs::new(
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

/// A payment of two notes in and two out, against the coin's own hashes (`crates/hash`, as `crates/keys` and
/// `crates/note` use it): keys of bytes counting up from 3 and 5, `nk` from 7; notes of addresses 9 and 10,
/// `r` from 11 and 12, values 1,000,000 and 234,567, `rho` from 13 and 14, side by side at 0x5a5a5a5a5a under
/// siblings counting up from 100 and the level; outputs to owner tags from 40 and 41, `r` from 50 and 51,
/// values 700,000 and 500,000; fee 34,567.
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
    };
    // The padding of a pair: cSHAKE's suffix, then the last bit.
    starts.node[16] ^= 0x8000_0000_0000_0004;
    starts.nf[16] ^= 0x8000_0000_0000_0004;
    starts.dummy[16] ^= 0x8000_0000_0000_0004;
    #[rustfmt::skip]
    let root: [u64; 8] = [
        0x89fc838900ff01be, 0x14a03263ce5dbed4, 0xc381955e105dabb3, 0x4220e38a59959bd4,
        0x81cd2575c25b37dd, 0x482b95f99dc1907c, 0xdcb64922d842bdfa, 0x6c0dad02d4178803,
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
    let leaves: [[u64; 8]; 2] = [[
        0xd75e9e4e732c13ab, 0x20867ee39f0ee626, 0x36f743e96c969126, 0xc5f920698a26107f,
        0x96c41346723555db, 0x8d43f35418138045, 0xa1fff80c57ffe7e3, 0x35910ac86b811e6a,
    ], [
        0x4ea0a863b2d923ae, 0x250aca807350bd12, 0xcabb8473011ad5a5, 0x8bcd07a45f0a7ff1,
        0x2cb40680584e22ae, 0xe13265d7f1b5c6ff, 0xf5ae40b19599cc9c, 0xeae05939b322c135,
    ]];
    #[rustfmt::skip]
    let commitments: [[u64; 8]; 2] = [[
        0xcd2bf7fb9feaf45f, 0x7f47d90d809ab520, 0x1e41854421de20d9, 0x6c32b3dbae6f5c32,
        0x7446a489e614f027, 0x51925e7179084ad8, 0xe210c547cd50360b, 0xfc3deab334c7810d,
    ], [
        0x2d91a24bd6e39d72, 0xf5113aaa1fef8a2c, 0x4605cd63d25d8086, 0x865c7f8fb31959be,
        0xb78a0dc16a4ff346, 0x36e732c2863cf995, 0xbafd78dcf08316bc, 0x5634028b2f453d8b,
    ]];
    let lanes = |bytes: [u8; 64]| -> [u64; 8] {
        core::array::from_fn(|lane| {
            u64::from_le_bytes(core::array::from_fn(|byte| bytes[8 * lane + byte]))
        })
    };
    let note = |at: usize| Input {
        ml_dsa: count(3, 2592),
        slh_dsa: count(5, 64),
        index: 9 + at as u32,
        nk: digest(7),
        r: digest(11 + at as u8),
        value: [1_000_000, 234_567][at],
        rho: digest(13 + at as u8),
        owner: None,
        lock: [0; 105],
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
        value: [700_000, 500_000][at],
    };
    let paid = Payment::<2> {
        inputs: [note(0), note(1)],
        anchor: root,
        outputs: [output(0), output(1)],
        t_in: 0,
        t_out: 0,
        fee: 34_567,
        reveal: [[0; 4]; 2],
        not_before: 0,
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
        assert_eq!(witness.z()[at.nullifiers[note].clone()], nullifiers[note]);
        assert_eq!(witness.z()[at.commitments[note].clone()], commitments[note]);
    }
    assert_eq!(at.amounts.map(|word| witness.z()[word]), [0, 0, 34_567]);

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

    // Invariant: a payment that makes more than it spends breaks the balance's link, whatever the prover says
    // of the hashes.
    let mut richer = paid.clone();
    richer.outputs[1].value += 1;
    assert!(
        prove_wired(
            &config,
            &batch,
            &public,
            &wiring,
            made(&richer),
            &mut sponge()
        )
        .is_err()
    );

    // Invariant: a note that is not under the other's root breaks the roots' link.
    let mut elsewhere = paid.clone();
    elsewhere.inputs[1].siblings[7][0] ^= 1;
    assert!(
        prove_wired(
            &config,
            &batch,
            &public,
            &wiring,
            made(&elsewhere),
            &mut sponge()
        )
        .is_err()
    );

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

    // A note of value 0 pads the payment: it is in no tree, and its nullifier has the name of its own
    // (`pair(dummy, nk, rho)`, as `crates/hash` gives it for the second note's `rho`).
    #[rustfmt::skip]
    let (dummy, change): ([u64; 8], [u64; 8]) = ([
        0xc4b261d0bc89925d, 0x4ce60782ff4c6ba6, 0x3501a6f4ebfc88d3, 0xf77303d50b48473f,
        0x47d2fb980caea645, 0x67b0f9897853ae35, 0xf660545d830d0034, 0x81128bc881bc9b65,
    ], [
        0x0772bd79d6d190bd, 0xcc37fb027bd86fdb, 0x61c2a655dfdc3937, 0xe98cb5a98960ccd9,
        0x1926f9f859ac7ad9, 0x63d09dc1c69ba6e5, 0x99399749fabc4a20, 0xb0e8c758d1d9687b,
    ]);
    let mut padded = paid.clone();
    padded.inputs[1].value = 0;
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
        0xf4897b212474b486, 0xd3f98f3a4af2a0aa, 0x1f2f4bdd41973382, 0xa3b725e926157c47,
        0x0cc8fea1aa7c8bd4, 0x2876ab046a50a603, 0x038634296a3bf2ca, 0x8a50ac55121b0f6d,
    ], [
        0x70500f3ba3e1539c, 0xb4db78910999e3da, 0xb3eb7756f20c4c04, 0x191a70a2d0944c20,
        0x2f8a48fdf8f841cd, 0x4ba491f10e221e5d, 0xcd940a84c55ace1f, 0x95810f54d2716121,
    ]);
    #[rustfmt::skip]
    let locked: [[u64; 8]; 3] = [[
        0xfe6c4492c73688c8, 0x97b7da2720273bee, 0x71e6aaadb03de749, 0x3f8c5e31e3c231ff,
        0x4083fc56c1eafaa1, 0xc006acbff33ebd8e, 0xd458bef003d71b99, 0x61d3f794abab1c0c,
    ], [
        0x4cf842d2ac2e3822, 0x8c38d3d519ea1536, 0x3a67abff1869dd19, 0x9f649cb34841955e,
        0xa2bfd46a96a6c3f7, 0x70092c73df55b0ec, 0xb8d1fe0e6f7ca0ce, 0xc75565dadb6a526b,
    ], [
        0x27591f6966314911, 0xc21d58b03c31decc, 0x1a5c7f035de9b3f4, 0x0c5a2ac1b30932ea,
        0xebb1fb048b85bc2f, 0x269069b1060a37ad, 0x6f4c07e539a64262, 0x3b6f7cbc49d868a2,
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
    assert!(
        spent(lock(&sha, &digest(60), 2), None, [sha, sha], 0)
            .1
            .is_err()
    );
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
    // Invariant: a note with no lock is its owner's alone.
    assert!(spent([0; 105], Some(theirs), [sha, keccak], 500).1.is_err());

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
    assert_eq!((signed.k_log(), signed.num_ands()), (27, 73_937_140));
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
    let hidden_wiring = wiring.padded(&signed, log_bits);
    let proof = crate::hidden::prove(
        &hiding,
        &hidden_batch,
        &public,
        &hidden_wiring,
        hidden_witness,
        &mut sponge(),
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

/// A payment balances only as integers: a sum that wraps 64 bits is not a balance.
#[test]
fn a_balance_is_zero_only_when_both_sides_sum_alike() {
    use super::balance::Balance;

    let circuit = Balance::<2>::circuit();
    let differs = |b: Balance<2>| {
        let witness = Balance::witness(&circuit, 0, &[b], &b);
        Balance::<2>::decode_output(circuit.output_words(witness.z())) != [0, 0]
    };
    let fair = Balance {
        notes_in: [700, 50],
        t_in: 9,
        notes_out: [u64::from(u32::MAX), 0],
        t_out: 3,
        fee: 0,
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
        fee: 1
    }));
    // Two to the 64th and one on one side, one on the other: alike in 64 bits, not as integers.
    assert!(differs(Balance {
        notes_in: [u64::MAX, 2],
        t_in: 0,
        notes_out: [1, 0],
        t_out: 0,
        fee: 0
    }));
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
    assert_eq!((sampler.num_ands(), sampler.k_log()), (57_955, 17));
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
    let (numbers, short) = run(&sampler, &Sample(lanes(&bytes)));
    assert_eq!((numbers.to_vec(), short), (sampled(&bytes), 0));
    // Invariant: an entry that would pass over more than the circuit can is not sampled wrongly but refused.
    for at in 0..TRIES + 1 - passed {
        bytes[3 * (10 + at)..][..3].copy_from_slice(&[0xff, 0xff, 0xff]);
    }
    assert_eq!(run(&sampler, &Sample(lanes(&bytes))).1, 1);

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
    assert_eq!(witness.z()[at_numbers], sampled(&stream));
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
    use super::mldsa::{Ball, Hints, Response, UseHint};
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
    let hints = Hints::circuit();
    assert_eq!(shape(&hints), (182_107, 18));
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
        assert_eq!(run(&hints, &Hints(y)), (h, 0));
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
        assert_eq!(run(&hints, &Hints(y)).1, 1);
    }

    // The hints used (algorithms 36 and 40) and `w1` packed four bits a coefficient.
    let use_hint = UseHint::circuit();
    assert_eq!(shape(&use_hint), (45_312, 16));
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
        assert_eq!(run(&use_hint, &UseHint { w, hints }), expected);
    }

    // The challenge (algorithm 29) from the block's signs and places.
    let ball = Ball::circuit();
    assert_eq!(shape(&ball), (237_565, 18));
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
        assert_eq!(run(&ball, &Ball(block)), (c, 0));
    }
    // Invariant: a block whose places run out leaves the challenge unfilled, and says so.
    let mut block: [u64; 17] = rng.random();
    block[5..].fill(u64::MAX);
    assert!(sampled(&block).is_none());
    assert_eq!(run(&ball, &Ball(block)).1, 1);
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
    let proof =
        crate::hidden::prove(&config, &batch, &public, &wiring, witness, &mut sponge()).unwrap();
    std::eprintln!(
        "proved in {:?}, {} bytes",
        time.elapsed(),
        postcard::to_allocvec(&proof).unwrap().len()
    );
    let time = std::time::Instant::now();
    crate::hidden::verify(&config, &batch, &public, &wiring, &proof, &mut sponge()).unwrap();
    std::eprintln!("verified in {:?}", time.elapsed());
}

/// A signature made by the coin's own `crates/keys` (ML-DSA-87 over a transaction's id under `coin-tx`)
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
    assert_eq!((circuit.k_log(), circuit.num_ands()), (27, 68_472_600));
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
