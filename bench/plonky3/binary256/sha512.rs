//! The SHA-512 compression function (FIPS 180-4, Section 6.4.2): the message schedule, 80 rounds and the feed-forward.

use alloc::vec::Vec;

use super::Gadget;
use crate::circuit::{Builder, Circuit, Word};

/// The round constants (FIPS 180-4, Section 4.2.3).
#[rustfmt::skip]
pub(crate) const K: [u64; 80] = [
    0x428A_2F98_D728_AE22, 0x7137_4491_23EF_65CD, 0xB5C0_FBCF_EC4D_3B2F, 0xE9B5_DBA5_8189_DBBC,
    0x3956_C25B_F348_B538, 0x59F1_11F1_B605_D019, 0x923F_82A4_AF19_4F9B, 0xAB1C_5ED5_DA6D_8118,
    0xD807_AA98_A303_0242, 0x1283_5B01_4570_6FBE, 0x2431_85BE_4EE4_B28C, 0x550C_7DC3_D5FF_B4E2,
    0x72BE_5D74_F27B_896F, 0x80DE_B1FE_3B16_96B1, 0x9BDC_06A7_25C7_1235, 0xC19B_F174_CF69_2694,
    0xE49B_69C1_9EF1_4AD2, 0xEFBE_4786_384F_25E3, 0x0FC1_9DC6_8B8C_D5B5, 0x240C_A1CC_77AC_9C65,
    0x2DE9_2C6F_592B_0275, 0x4A74_84AA_6EA6_E483, 0x5CB0_A9DC_BD41_FBD4, 0x76F9_88DA_8311_53B5,
    0x983E_5152_EE66_DFAB, 0xA831_C66D_2DB4_3210, 0xB003_27C8_98FB_213F, 0xBF59_7FC7_BEEF_0EE4,
    0xC6E0_0BF3_3DA8_8FC2, 0xD5A7_9147_930A_A725, 0x06CA_6351_E003_826F, 0x1429_2967_0A0E_6E70,
    0x27B7_0A85_46D2_2FFC, 0x2E1B_2138_5C26_C926, 0x4D2C_6DFC_5AC4_2AED, 0x5338_0D13_9D95_B3DF,
    0x650A_7354_8BAF_63DE, 0x766A_0ABB_3C77_B2A8, 0x81C2_C92E_47ED_AEE6, 0x9272_2C85_1482_353B,
    0xA2BF_E8A1_4CF1_0364, 0xA81A_664B_BC42_3001, 0xC24B_8B70_D0F8_9791, 0xC76C_51A3_0654_BE30,
    0xD192_E819_D6EF_5218, 0xD699_0624_5565_A910, 0xF40E_3585_5771_202A, 0x106A_A070_32BB_D1B8,
    0x19A4_C116_B8D2_D0C8, 0x1E37_6C08_5141_AB53, 0x2748_774C_DF8E_EB99, 0x34B0_BCB5_E19B_48A8,
    0x391C_0CB3_C5C9_5A63, 0x4ED8_AA4A_E341_8ACB, 0x5B9C_CA4F_7763_E373, 0x682E_6FF3_D6B2_B8A3,
    0x748F_82EE_5DEF_B2FC, 0x78A5_636F_4317_2F60, 0x84C8_7814_A1F0_AB72, 0x8CC7_0208_1A64_39EC,
    0x90BE_FFFA_2363_1E28, 0xA450_6CEB_DE82_BDE9, 0xBEF9_A3F7_B2C6_7915, 0xC671_78F2_E372_532B,
    0xCA27_3ECE_EA26_619C, 0xD186_B8C7_21C0_C207, 0xEADA_7DD6_CDE0_EB1E, 0xF57D_4F7F_EE6E_D178,
    0x06F0_67AA_7217_6FBA, 0x0A63_7DC5_A2C8_98A6, 0x113F_9804_BEF9_0DAE, 0x1B71_0B35_131C_471B,
    0x28DB_77F5_2304_7D84, 0x32CA_AB7B_40C7_2493, 0x3C9E_BE0A_15C9_BEBC, 0x431D_67C4_9C10_0D4C,
    0x4CC5_D4BE_CB3E_42B6, 0x597F_299C_FC65_7E2A, 0x5FCB_6FAB_3AD6_FAEC, 0x6C44_198C_4A47_5817,
];

/// One compression: the new chaining value from `state` and one block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sha512Compress {
    /// The input chaining value.
    pub state: [u64; 8],
    /// The message block, as big-endian words.
    pub block: [u64; 16],
}

/// Three rotations of `x` XORed, free (FIPS 180-4, Section 4.1.3).
fn sigma3(c: &mut Builder, x: &Word, r: [usize; 3], shift: bool) -> Word {
    // The small sigmas shift instead of rotating the third time.
    let third = if shift {
        x >> r[2]
    } else {
        x.rotate_right(r[2])
    };
    let ab = c.xor_word(&x.rotate_right(r[0]), &x.rotate_right(r[1]));
    c.xor_word(&ab, &third)
}

impl Gadget for Sha512Compress {
    /// The chaining value, then the block.
    const INPUT_WORDS: usize = 24;

    /// The new chaining value.
    type Output = [u64; 8];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[512, 1024], &[512]);
        let (state, block) = (Word::split_u64(c.input(0)), Word::split_u64(c.input(1)));
        for (i, out) in compress(&mut c, &state, block).iter().enumerate() {
            for (bit, &wire) in out.iter().enumerate() {
                c.output(0, 64 * i + bit, wire);
            }
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..8].copy_from_slice(&self.state);
        words[8..24].copy_from_slice(&self.block);
    }

    fn decode_output(words: &[u64]) -> [u64; 8] {
        core::array::from_fn(|i| words[i])
    }

    fn write_output(output: &[u64; 8], words: &mut [u64]) {
        words[..8].copy_from_slice(output);
    }
}

/// The chaining value after `block`, from `state`.
pub(crate) fn compress(c: &mut Builder, state: &[Word], mut w: Vec<Word>) -> Vec<Word> {
    {
        // The schedule: one four-operand sum per word.
        for t in 16..80 {
            let s0 = sigma3(c, &w[t - 15], [1, 8, 7], true);
            let s1 = sigma3(c, &w[t - 2], [19, 61, 6], true);
            let next = c.wrapping_sum(&[&s1, &w[t - 7], &s0, &w[t - 16]]);
            w.push(next);
        }

        // Rounds: `T1` feeds both new words.
        let mut v: [Word; 8] = core::array::from_fn(|i| state[i].clone());
        for (t, &k) in K.iter().enumerate() {
            let [a, b, cc, d, e, f, g, h] = &v;
            let s1 = sigma3(c, e, [14, 18, 41], false);
            let ch = c.ch(e, f, g);
            let k = c.literal(k, 64);
            let t1 = c.wrapping_sum(&[h, &s1, &ch, &k, &w[t]]);
            let s0 = sigma3(c, a, [28, 34, 39], false);
            let maj = c.maj(a, b, cc);
            let new_e = c.wrapping_sum(&[d, &t1]);
            let new_a = c.wrapping_sum(&[&t1, &s0, &maj]);
            // The words shift down a place; `a` and `e` take the new values.
            v.rotate_right(1);
            (v[0], v[4]) = (new_a, new_e);
        }

        // The feed-forward.
        state
            .iter()
            .zip(&v)
            .map(|(s, x)| c.wrapping_sum(&[s, x]))
            .collect()
    }
}
