//! Ready-made instantiations of the bit commitment.

/// 64 bits per committed element, challenges in `GF(2^192)`, Keccak-256 Merkle trees and sponge.
pub mod keccak64 {
    use p3_binary_field::{BinaryChallenger, Poly64, Poly192};
    use p3_challenger::HashChallenger;
    use p3_commit::Mmcs as MmcsTrait;
    use p3_keccak::Keccak256Hash;
    use p3_merkle_tree::MerkleTreeMmcs;
    use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};

    use crate::whir::{
        BitCommitment, BooleanWhirData, BooleanWhirDeferredProof, CommitmentError, CommitmentParams,
    };

    /// The committed field: one element packs 64 bits.
    pub type Val = Poly64;

    /// The challenge field, a cubic extension of the committed field.
    pub type Challenge = Poly192;

    /// Merkle leaf hash.
    pub type Hash = SerializingHasher<Keccak256Hash>;

    /// Merkle node compression.
    pub type Compress = CompressionFunctionFromHasher<Keccak256Hash, 2, 32>;

    /// Merkle commitment to committed elements.
    pub type Mmcs = MerkleTreeMmcs<Val, u8, Hash, Compress, 2, 32>;

    /// The Fiat-Shamir sponge.
    pub type Challenger = BinaryChallenger<Val, HashChallenger<u8, Keccak256Hash, 32>>;

    /// A commitment.
    pub type Commitment = <Mmcs as MmcsTrait<Val>>::Commitment;

    /// What the prover keeps between committing and opening.
    pub type ProverData = BooleanWhirData<Val, Challenge, Mmcs>;

    /// One opening proof for every claim.
    pub type OpeningProof = BooleanWhirDeferredProof<Val, Challenge, Mmcs>;

    /// The bit commitment of this preset.
    pub type WitnessCommitment = BitCommitment<Val, Challenge, Mmcs, Challenger>;

    /// The bit commitment for `2^num_variables` bits, one opening batching `claims` weighted claims.
    ///
    /// # Errors
    ///
    /// As `BitCommitment::new`.
    pub fn witness_commitment(
        num_variables: usize,
        params: &CommitmentParams,
        claims: usize,
    ) -> Result<WitnessCommitment, CommitmentError> {
        WitnessCommitment::new(num_variables, params, claims, |cap_height| {
            Mmcs::new(
                Hash::new(Keccak256Hash),
                Compress::new(Keccak256Hash),
                cap_height,
            )
        })
    }
}

/// The coin's 256-bit preset: challenges in `GF(2^320)`, 512-bit Keccak sponge Merkle trees.
pub mod keccak320 {
    use p3_binary_field::{BinaryChallenger, Poly64, Poly320};
    use p3_challenger::HashChallenger;
    use p3_commit::Mmcs as MmcsTrait;
    use p3_keccak::{KeccakF, Shake256Hash};
    #[cfg(not(feature = "salt"))]
    use p3_merkle_tree::MerkleTreeMmcs;
    use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};

    use crate::whir::{
        BitCommitment, BooleanWhirData, BooleanWhirDeferredProof, CommitmentError, CommitmentParams,
    };

    /// The committed field: one element packs 64 bits.
    pub type Val = Poly64;

    /// The challenge field, a quintic extension of the committed field.
    pub type Challenge = Poly320;

    /// The Keccak sponge at SHAKE256's rate, 512-bit output.
    pub type Sponge = PaddingFreeSponge<KeccakF, 25, 17, 8>;

    /// Merkle commitment to committed elements.
    #[cfg(not(feature = "salt"))]
    pub type Mmcs = MerkleTreeMmcs<
        Val,
        u64,
        SerializingHasher<Sponge>,
        CompressionFunctionFromHasher<Sponge, 2, 8>,
        2,
        8,
    >;

    /// The words of random salt each leaf is hashed with, after its values: none without the feature `salt`.
    pub const SALT: usize = if cfg!(feature = "salt") { 16 } else { 0 };

    /// Merkle commitment to committed elements, each leaf hashed with 1,024 random bits of its own ([`SALT`]
    /// words): an unopened leaf's hash shows nothing of it.
    #[cfg(feature = "salt")]
    pub type Mmcs = p3_merkle_tree::MerkleTreeHidingMmcs<
        Val,
        u64,
        SerializingHasher<Sponge>,
        CompressionFunctionFromHasher<Sponge, 2, 8>,
        OsWords,
        2,
        8,
        16,
    >;

    /// The salts' source: the operating system, read 64 kB at a time, each word wiped from the block once handed
    /// out (protocol 14; ChaCha12 from one 256-bit seed a commitment before), so no salt is a function of another
    /// and hiding owes nothing to a generator. Seeding is ignored: every copy reads the operating system itself.
    /// Panics if the operating system gives no randomness; the coin's prover turns that into no proof.
    #[cfg(feature = "salt")]
    pub struct OsWords {
        block: alloc::vec::Vec<u8>,
        at: usize,
    }

    #[cfg(feature = "salt")]
    impl OsWords {
        fn word(&mut self) -> u64 {
            use rand::TryRng;
            if self.at == self.block.len() {
                rand::rngs::SysRng
                    .try_fill_bytes(&mut self.block)
                    .expect("the operating system gives randomness");
                self.at = 0;
            }
            let word = &mut self.block[self.at..self.at + 8];
            let value = u64::from_le_bytes(word.try_into().expect("eight bytes"));
            word.fill(0);
            self.at += 8;
            value
        }
    }

    /// The words not yet handed out would be the next salts.
    #[cfg(feature = "salt")]
    impl Drop for OsWords {
        fn drop(&mut self) {
            p3_util::wipe(&mut self.block);
        }
    }

    #[cfg(feature = "salt")]
    impl rand::TryRng for OsWords {
        type Error = core::convert::Infallible;

        #[allow(clippy::cast_possible_truncation)] // the low half of a random word
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.word() as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(self.word())
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(8) {
                chunk.copy_from_slice(&self.word().to_le_bytes()[..chunk.len()]);
            }
            Ok(())
        }
    }

    #[cfg(feature = "salt")]
    impl rand::TryCryptoRng for OsWords {}

    #[cfg(feature = "salt")]
    impl rand::SeedableRng for OsWords {
        type Seed = [u8; 0];

        fn from_seed(_: [u8; 0]) -> Self {
            OsWords {
                block: alloc::vec![0; 1 << 16],
                at: 1 << 16,
            }
        }
    }

    /// Merkle commitment with no salt, a merge's own at every level (protocol 15): a merge's trace is a function
    /// of public values and the payments' proofs, so salting its leaves hides nothing, and its salts held most
    /// of a gigabyte for every eight rows of a million.
    pub type PlainMmcs = p3_merkle_tree::MerkleTreeMmcs<
        Val,
        u64,
        SerializingHasher<Sponge>,
        CompressionFunctionFromHasher<Sponge, 2, 8>,
        2,
        8,
    >;

    /// What the prover keeps between committing and opening, under the plain tree.
    pub type PlainProverData = BooleanWhirData<Val, Challenge, PlainMmcs>;

    /// One opening proof for every claim, under the plain tree.
    pub type PlainOpeningProof = BooleanWhirDeferredProof<Val, Challenge, PlainMmcs>;

    /// The bit commitment under the plain tree.
    pub type PlainCommitment = BitCommitment<Val, Challenge, PlainMmcs, Challenger>;

    /// The bit commitment under the plain tree for `2^num_variables` bits, one opening batching `claims`
    /// weighted claims.
    ///
    /// # Errors
    ///
    /// As `BitCommitment::new`.
    pub fn plain_commitment(
        num_variables: usize,
        params: &CommitmentParams,
        claims: usize,
    ) -> Result<PlainCommitment, CommitmentError> {
        let sponge = Sponge::new(KeccakF {});
        PlainCommitment::new(num_variables, params, claims, |cap_height| {
            PlainMmcs::new(
                SerializingHasher::new(sponge),
                CompressionFunctionFromHasher::new(sponge),
                cap_height,
            )
        })
    }

    /// The Fiat-Shamir sponge: SHAKE256 with 512-bit outputs.
    pub type Challenger = BinaryChallenger<Val, HashChallenger<u8, Shake256Hash, 64>>;

    /// A commitment.
    pub type Commitment = <Mmcs as MmcsTrait<Val>>::Commitment;

    /// What the prover keeps between committing and opening.
    pub type ProverData = BooleanWhirData<Val, Challenge, Mmcs>;

    /// One opening proof for every claim.
    pub type OpeningProof = BooleanWhirDeferredProof<Val, Challenge, Mmcs>;

    /// The bit commitment of this preset.
    pub type WitnessCommitment = BitCommitment<Val, Challenge, Mmcs, Challenger>;

    /// The bit commitment for `2^num_variables` bits, one opening batching `claims` weighted claims.
    ///
    /// # Errors
    ///
    /// As `BitCommitment::new`.
    pub fn witness_commitment(
        num_variables: usize,
        params: &CommitmentParams,
        claims: usize,
    ) -> Result<WitnessCommitment, CommitmentError> {
        let sponge = Sponge::new(KeccakF {});
        WitnessCommitment::new(num_variables, params, claims, |cap_height| {
            Mmcs::new(
                SerializingHasher::new(sponge),
                CompressionFunctionFromHasher::new(sponge),
                cap_height,
                #[cfg(feature = "salt")]
                <OsWords as rand::SeedableRng>::from_seed([]),
            )
        })
    }
}
