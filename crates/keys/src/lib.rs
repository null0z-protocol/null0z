//! Every key from one 256-bit seed (spec: "Keys and addresses").
//!
//! Each key is drawn from `hash(key, label, seed, index)`, so keys are independent and the same seed always gives the
//! same wallet. The spend keys belong on a hardware wallet; `nk` and the view keys live where proving and scanning run.
//!
//! Transparent addresses (spec: "Transparent pool") have key pairs of their own, one per address, never the shielded
//! spend keys, so a transparent payment says nothing about the wallet's notes. Not here yet: signing transparent
//! spends with SLH-DSA, which a consensus height turns on if ML-DSA is ever broken.

use hash::{Digest, Second, Tag, hash, second, shake};
use libcrux_ml_dsa::ml_dsa_87::{self, MLDSA87KeyPair, MLDSA87Signature, MLDSA87VerificationKey};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024PrivateKey, MlKem1024PublicKey};
use slh_dsa::{Shake256s, SigningKey, VerifyingKey};
use zeroize::{Zeroize, Zeroizing};

/// The wallet seed: 256 bits, written down as 24 words.
pub type Seed = [u8; 32];

/// A transparent address, or what one holds beside its ML-DSA key: a half under each hash, SHAKE256 then BLAKE2b-512,
/// each cut to 24 bytes. A spend must open both, so taking a transparent coin with keys that are not its owner's
/// needs a second preimage of 384 bits, or of 192 under the one hash left if the other falls (spec: "Transparent
/// addresses").
pub type TAddr = [u8; T_ADDR];

/// Bytes in a transparent address: short enough to write as 88 characters ([`TAddr`]).
pub const T_ADDR: usize = 48;
/// Bytes of an address under each hash.
const HALF: usize = T_ADDR / 2;

/// Bytes in an ML-DSA-87 public key, as a transparent input shows it.
pub const T_KEY: usize = 2_592;
/// Bytes in an ML-DSA-87 signature.
pub const T_SIGNATURE: usize = 4_627;
/// ML-DSA context string of a shielded spend, so the signature is good for nothing else.
pub const CONTEXT: &[u8] = b"null0z-tx";
/// ML-DSA context string of a transparent spend.
const T_CONTEXT: &[u8] = b"null0z-transparent";
/// The context of a relay's notice, signed with its lasting key.
const RELAY_CONTEXT: &[u8] = b"null0z-relay";
/// The context of a relay's report on the relays it checked, signed with its lasting key.
const REPORT_CONTEXT: &[u8] = b"null0z-report";
/// The context of a relay's word on a waiting payment, signed with its lasting key.
const LOCK_CONTEXT: &[u8] = b"null0z-lock";
/// The context of a relay's vote on blocks, signed with its lasting key.
const VOTE_CONTEXT: &[u8] = b"null0z-vote";
/// The context of what a contract's code checks a signature under: a word to a contract is nothing else.
const CONTRACT_CONTEXT: &[u8] = b"null0z-contract";
/// What a relay signs the owner of its bond under.
const BOND_CONTEXT: &[u8] = b"null0z-bond";
/// What a bond's owner signs the transaction that posts it under.
const OWNER_CONTEXT: &[u8] = b"null0z-bond-owner";
/// What a transparent address signs a site's request to sign in under: such a signature spends nothing.
const LOGIN_CONTEXT: &[u8] = b"null0z-login";

/// The two key pairs that authorize spending: the wallet's shielded ones, or one transparent address's. They
/// never leave the wallet.
pub struct Spend {
    /// ML-DSA-87: authorizes spends today.
    pub ml_dsa: MLDSA87KeyPair,
    /// SLH-DSA-SHAKE-256s: authorizes spends if lattices ever fall, without moving coins.
    pub slh_dsa: SigningKey<Shake256s>,
    /// The enroll secret: no spend uses it. A later proof version may take it to bind a key of a scheme not yet
    /// written, if both of the above fall (spec: "A third switch").
    pub enroll: Zeroizing<Digest>,
}

/// What a payer needs: where to encrypt the note, and who owns it.
#[derive(Clone)]
pub struct Address {
    /// ML-KEM-1024 encapsulation key, one per address so addresses cannot be linked.
    pub kem: MlKem1024PublicKey,
    /// Binds both spend keys, `nk` and the address index (see [`owner_tag`]).
    pub owner: Digest,
    /// The same under the second hash (see [`owner2`]): what the note's second commitment is made to.
    pub owner2: Digest,
}

/// The spend key pairs.
#[must_use]
pub fn spend(seed: &Seed) -> Spend {
    pair(seed, [b"ml-dsa", b"slh-dsa", b"slh-dsa pk", b"enroll"], 0)
}

/// The key pairs of transparent address `index`. Making one is slow (SLH-DSA).
#[must_use]
pub fn transparent(seed: &Seed, index: u32) -> Spend {
    pair(seed, [b"t ml-dsa", b"t slh-dsa", b"t slh-dsa pk", b"t enroll"], index)
}

/// The ML-DSA key of transparent address `index`, the one contracts know: made without the slow pair beside it.
#[must_use]
pub fn t_ml_dsa(seed: &Seed, index: u32) -> [u8; T_KEY] {
    *ml_dsa_pair(seed, b"t ml-dsa", index).verification_key.as_ref()
}

/// The nullifier key. Spending needs it, and whoever holds it can tell when the wallet's notes are spent.
#[must_use]
pub fn nk(seed: &Seed) -> Zeroizing<Digest> {
    derive(seed, b"nk", 0)
}

/// The view key pair of address `index` (0 is the main address).
#[must_use]
pub fn view(seed: &Seed, index: u32) -> View {
    let (private, public) = mlkem1024::generate_key_pair(*derive(seed, b"view", index)).into_parts();
    View { private, public }
}

/// An ML-KEM-1024 key pair whose private key is wiped where it lies when it is dropped: libcrux's pair
/// gives no way to change its private key, so the two are kept apart. Wiping a copy taken out of the pair would
/// leave the key itself in memory. A copy is wiped as the key is.
#[derive(Clone)]
pub struct View {
    private: MlKem1024PrivateKey,
    public: MlKem1024PublicKey,
}

impl View {
    /// The private key, which opens what is sealed to the address.
    #[must_use]
    pub fn private_key(&self) -> &MlKem1024PrivateKey {
        &self.private
    }

    /// The public key, the address's `kem`.
    #[must_use]
    pub fn public_key(&self) -> &MlKem1024PublicKey {
        &self.public
    }
}

impl Drop for View {
    fn drop(&mut self) {
        self.private[0..].zeroize();
    }
}

impl Drop for Spend {
    fn drop(&mut self) {
        self.ml_dsa.signing_key.as_ref_mut().zeroize(); // the SLH-DSA key and the enroll secret wipe themselves
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.0.signing_key.as_ref_mut().zeroize();
    }
}

/// Address `index`, ready to hand to a payer.
#[must_use]
pub fn address(seed: &Seed, index: u32) -> Address {
    addresses(seed, [index]).remove(0)
}

/// Several addresses at once. Making the spend keys is slow (SLH-DSA), so they are made once for all of them.
#[must_use]
pub fn addresses(seed: &Seed, indices: impl IntoIterator<Item = u32>) -> Vec<Address> {
    let tags = Tags::new(seed);
    let address = |index| {
        let (owner, owner2) = tags.of(index);
        Address { kem: view(seed, index).public_key().clone(), owner, owner2 }
    };
    indices.into_iter().map(address).collect()
}

/// What a wallet's owner tags are made of, made once: nothing in it spends.
#[derive(Clone)]
pub struct Tags {
    ml_dsa: Box<[u8; T_KEY]>,
    slh_dsa: [u8; 64],
    nk_cm: Digest,
    beside: [Digest; 2],
    seconds: [Digest; 3],
}

impl Tags {
    /// Those of `seed`. Making the spend keys is slow (SLH-DSA).
    #[must_use]
    pub fn new(seed: &Seed) -> Tags {
        let (keys, nk, [move_cm, move2]) = (spend(seed), nk(seed), moving(seed));
        let (ml_dsa, slh_dsa) = public(&keys);
        let (beside, seconds) = ([enroll_cm(&keys), move_cm], [nk2(&nk), enroll2(&keys), move2]);
        Tags { ml_dsa: Box::new(ml_dsa), slh_dsa, nk_cm: nk_cm(&nk), beside, seconds }
    }

    /// The two owner tags of address `index`.
    #[must_use]
    pub fn of(&self, index: u32) -> (Digest, Digest) {
        let owner = owner_tag_of(&self.ml_dsa[..], &self.slh_dsa, &self.nk_cm, &self.beside, index);
        (owner, owner2(&self.ml_dsa, &self.slh_dsa, &self.seconds, index))
    }
}

/// The public keys of `keys`, ML-DSA then SLH-DSA: what an owner tag binds and the spend proof takes as witness.
#[must_use]
pub fn public(keys: &Spend) -> ([u8; T_KEY], [u8; 64]) {
    let slh_dsa: &VerifyingKey<Shake256s> = keys.slh_dsa.as_ref();
    (*keys.ml_dsa.verification_key.as_ref(), slh_dsa.to_bytes().into())
}

/// `hash(nk_cm, nk)`: what an owner tag holds of the nullifier key. Whoever is given it with the public keys can
/// check a tag without being able to spend from it.
#[must_use]
pub fn nk_cm(nk: &Digest) -> Digest {
    hash(Tag::NkCm, &[nk])
}

/// `hash(enroll_cm, s)` of the enroll secret of `keys`: what an owner tag and a transparent address hold of it,
/// so that knowing `s` can one day stand for the keys (spec: "A third switch").
#[must_use]
pub fn enroll_cm(keys: &Spend) -> Digest {
    hash(Tag::EnrollCm, &[&keys.enroll[..]])
}

/// `hash(owner, ML-DSA key, SLH-DSA key, nk_cm, index, enroll_cm)`. The index gives each address its own tag, so
/// tags do not link addresses; the spend circuit recomputes the tag from private inputs.
#[must_use]
pub fn owner_tag(ml_dsa: &[u8], slh_dsa: &[u8], nk: &Digest, beside: &[Digest; 2], index: u32) -> Digest {
    owner_tag_of(ml_dsa, slh_dsa, &nk_cm(nk), beside, index)
}

/// The owner tag from `nk_cm`, for whoever does not hold `nk`. `beside` is [`enroll_cm`] and the first of
/// [`moving`].
#[must_use]
pub fn owner_tag_of(ml_dsa: &[u8], slh_dsa: &[u8], nk_cm: &Digest, beside: &[Digest; 2], index: u32) -> Digest {
    hash(Tag::Owner, &[ml_dsa, slh_dsa, nk_cm, &index.to_le_bytes(), &beside[0], &beside[1]])
}

/// What an owner tag and its second hold of the wallet's move key: `hash(move, key)` and `second(move2, key)`.
/// The key is ML-DSA-87, drawn from the seed under its own label and never from the spend key; no spend uses it
/// before protocol 16, where it may only move notes to the same owner, so a running wallet can move them without
/// the spend key (spec: "The pool schedule"). It will sign under its own context, `null0z-move`.
#[must_use]
pub fn moving(seed: &Seed) -> [Digest; 2] {
    let mut pair = ml_dsa_pair(seed, b"move", 0);
    let key = pair.verification_key.as_ref();
    let held = [hash(Tag::Move, &[key]), second(Second::Move, &[key])];
    pair.signing_key.as_ref_mut().zeroize();
    held
}

/// `second(nk2, nk)`: what a second owner tag holds of the nullifier key.
#[must_use]
pub fn nk2(nk: &Digest) -> Digest {
    second(Second::Nk, &[nk])
}

/// `second(enroll2, s)` of the enroll secret of `keys`: what a second owner tag holds of it.
#[must_use]
pub fn enroll2(keys: &Spend) -> Digest {
    second(Second::Enroll, &[&keys.enroll[..]])
}

/// `second(owner2, ML-DSA key, SLH-DSA key, nk2, index, enroll2, move2)`, `seconds` being [`nk2`], [`enroll2`]
/// and the second of [`moving`]: the owner tag again with no Keccak in it. Notes commit to it beside the first (`note::commitment2`), so that if
/// SHAKE256 falls a later proof version can open that chain alone (spec: "Changing a primitive quickly").
#[must_use]
pub fn owner2(ml_dsa: &[u8; T_KEY], slh_dsa: &[u8; 64], seconds: &[Digest; 3], index: u32) -> Digest {
    second(Second::Owner, &[ml_dsa, slh_dsa, &seconds[0], &index.to_le_bytes(), &seconds[1], &seconds[2]])
}

/// Signs transaction `id` with the shielded spend key, for the spend proof to check. `randomness` must be fresh.
///
/// A signature the proof cannot check ([`sampled`]) is made again, with randomness drawn from the last.
#[must_use]
pub fn sign(keys: &Spend, id: &Digest, mut randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
    loop {
        let signature = sign_as(CONTEXT, keys, id, randomness);
        if sampled(&signature) {
            return signature;
        }
        let again = hash(Tag::Key, &[b"sign again", &randomness]);
        randomness.copy_from_slice(&again[..32]);
    }
}

/// Whether the spend proof can check signatures of `ml_dsa`: each of the 56 polynomials of its matrix is found
/// in the first 264 numbers of its hash, at most 8 of them passed over for not being below the modulus (FIPS
/// 204, Algorithm 30). A circuit reads a fixed count where the standard reads on. One key in two billion fails,
/// and [`spend`] draws another.
#[must_use]
pub fn provable(ml_dsa: &[u8; T_KEY]) -> bool {
    let entry = |row: u8, column: u8| found(shake(168, &[&ml_dsa[..32], &[column, row][..]].concat()));
    (0..8).all(|row| (0..7).all(|column| entry(row, column)))
}

/// Whether 256 numbers below the modulus are among the first 264 of `bytes`, three bytes a number.
fn found(mut bytes: impl Iterator<Item = u8>) -> bool {
    let number = |_| {
        let [low, mid, high] = std::array::from_fn(|_| bytes.next().unwrap_or(0));
        u32::from_le_bytes([low, mid, high & 127, 0])
    };
    (0..264).map(number).filter(|number| *number >= 8_380_417).count() <= 8
}

/// Whether the spend proof can check `signature`: its challenge's 60 places are found in the first block of its
/// hash, 128 bytes after the signs (FIPS 204, Algorithm 29). Next to none fails, and [`sign`] signs again.
#[must_use]
pub fn sampled(signature: &[u8; T_SIGNATURE]) -> bool {
    placed(shake(136, &signature[..64]).skip(8).take(128))
}

/// Whether `bytes` hold a place for each of the challenge's coefficients: for the one at `i`, a byte not above it.
fn placed(mut bytes: impl Iterator<Item = u8>) -> bool {
    (196..=255).all(|i| bytes.by_ref().any(|j| j <= i))
}

/// Whether `signature` is `ml_dsa`'s over transaction `id` as a shielded spend: what the spend proof shows.
///
/// A key or a signature the proof's circuit cannot read ([`provable`], [`sampled`]) is refused here as there.
#[must_use]
pub fn verify(ml_dsa: &[u8; T_KEY], id: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    provable(ml_dsa) && sampled(signature) && verify_as(CONTEXT, ml_dsa, id, signature)
}

/// The transparent address of `keys`: what a payer is given, 48 bytes, public on chain.
#[must_use]
pub fn t_address(keys: &Spend) -> TAddr {
    t_addr(keys.ml_dsa.verification_key.as_ref(), &t_other(keys))
}

/// `hash(t_other, hash of the SLH-DSA key, enroll_cm, enroll2)` of `keys`, then `second(t_other2, SLH-DSA key,
/// enroll_cm, enroll2)`: what a transparent input shows in place of what its address holds beside the ML-DSA key.
#[must_use]
pub fn t_other(keys: &Spend) -> TAddr {
    t_other_of(&public(keys).1, &[enroll_cm(keys), enroll2(keys)])
}

/// [`t_other`] from what it is made of: the SLH-DSA key, and the enroll secret's commitment under each hash.
/// What a transparent input shows once it must sign with that key ([`t_fallback`]).
#[must_use]
pub fn t_other_of(slh_dsa: &[u8; 64], enroll: &[Digest; 2]) -> TAddr {
    // Each half is of everything the other is of, here and in every address below: with a half of its own inputs
    // each, the halves are searched one at a time, a second preimage at 2^193 in place of 2^384 and a collision
    // of an address several make together at 2^97 in place of 2^192.
    let first = hash(Tag::TOther, &[&t_key(slh_dsa), &enroll[0], &enroll[1]]);
    halves(first, second(Second::TOther, &[slh_dsa, &enroll[0], &enroll[1]]))
}

/// Bytes of an SLH-DSA-SHAKE-256s signature.
pub const T_FALLBACK: usize = 29_792;

/// The second leave of `keys` to spend a transparent output in the transaction `id`, asked for from the height
/// that switches transparent spends to SLH-DSA: the SLH-DSA key, the enroll secret's two commitments, and that
/// key's signature. Slow: seconds. `randomness` must be fresh.
///
/// # Panics
/// Never: signing fails only on a context over 255 bytes.
#[must_use]
pub fn t_fallback(keys: &Spend, id: &Digest, randomness: [u8; 32]) -> ([u8; 64], [Digest; 2], Box<[u8; T_FALLBACK]>) {
    let signature = keys.slh_dsa.try_sign_with_context(id, T_CONTEXT, Some(&randomness));
    let signature = signature.expect("the context is short").to_bytes();
    let signature = Box::new(std::array::from_fn(|i| signature[i]));
    (public(keys).1, [enroll_cm(keys), enroll2(keys)], signature)
}

/// Whether `signature` is the SLH-DSA key's over the transaction `id`.
#[must_use]
pub fn t_fallback_verify(slh_dsa: &[u8; 64], id: &Digest, signature: &[u8; T_FALLBACK]) -> bool {
    let key = VerifyingKey::<Shake256s>::try_from(&slh_dsa[..]);
    let signature = slh_dsa::Signature::<Shake256s>::try_from(&signature[..]);
    key.ok()
        .zip(signature.ok())
        .is_some_and(|(key, signature)| key.try_verify_with_context(id, T_CONTEXT, &signature).is_ok())
}

/// `hash(t_addr, hash of the ML-DSA key, other)`, then `second(t_addr2, ML-DSA key, other)`: from the ML-DSA key a transparent input shows and what it keeps back ([`t_other`]). Committing to all
/// three keeps the SLH-DSA fallback and the enroll secret.
#[must_use]
pub fn t_addr(ml_dsa: &[u8; T_KEY], other: &TAddr) -> TAddr {
    halves(hash(Tag::TAddr, &[&t_key(ml_dsa), other]), second(Second::TAddr, &[ml_dsa, other]))
}

/// `hash(t_multi, k, n, members' addresses)`, and the same under the second hash: the transparent address of
/// coins any `k` of the `members` sign to spend, each with its own key (spec: "Multisignature addresses"). The
/// order of `members` is part of it; a spend shows them all and its signers in that order.
#[must_use]
pub fn t_multi(k: u8, members: &[TAddr]) -> TAddr {
    let counts = [k, u8::try_from(members.len()).unwrap_or(u8::MAX)];
    let of: Vec<&[u8]> = std::iter::once(&counts[..]).chain(members.iter().map(|m| &m[..])).collect();
    halves(hash(Tag::TMulti, &of), second(Second::TMulti, &of))
}

/// `hash(t_locked, owner's address, refund's address, height, lock)`, and the same under the second hash:
/// the transparent address of coins the owner spends with the secret `lock` is the SHA-256 of, or the refund
/// alone from `height` on. What a swap with a chain that has no shielded notes waits in (spec: "Swaps").
#[must_use]
pub fn t_locked(owner: &TAddr, refund: &TAddr, height: u64, lock: &[u8; 32]) -> TAddr {
    let of: [&[u8]; 4] = [owner, refund, &height.to_le_bytes(), lock];
    halves(hash(Tag::TLocked, &of), second(Second::TLocked, &of))
}

/// `hash(t_contract, code)`, and the same under the second hash: the transparent address of a contract, which
/// issues tokens and objects where its code says yes (spec: "Contracts"). Code that differs by a byte is another.
#[must_use]
pub fn t_contract(code: &[u8]) -> TAddr {
    halves(hash(Tag::TContract, &[code]), second(Second::TContract, &[code]))
}

/// `hash(t_full, program, transaction, index)`, and the same under the second hash: the transparent address of a full
/// contract, from its program's hash and the first coin spent by the transaction that puts it on the chain (spec: "Full
/// contracts"). A coin is spent once, so no two contracts share an address and nobody else can take one.
#[must_use]
pub fn t_full(program: &Digest, tx: &Digest, index: u32) -> TAddr {
    let of: [&[u8]; 3] = [program, tx, &index.to_le_bytes()];
    halves(hash(Tag::TFull, &of), second(Second::TFull, &of))
}

/// The first [`HALF`] bytes of each digest, as one.
fn halves(first: Digest, second: Digest) -> TAddr {
    std::array::from_fn(|i| if i < HALF { first[i] } else { second[i - HALF] })
}

/// Signs transaction `id` for a transparent input of `keys`. `randomness` must be fresh.
#[must_use]
pub fn t_sign(keys: &Spend, id: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
    sign_as(T_CONTEXT, keys, id, randomness)
}

/// Signs `word` for a contract's code to check, with the key of a transparent address. `randomness` must be fresh.
#[must_use]
pub fn contract_sign(keys: &Spend, word: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
    sign_as(CONTRACT_CONTEXT, keys, word, randomness)
}

/// Whether `signature` is `ml_dsa`'s over `word` as a word to a contract.
#[must_use]
pub fn contract_verify(ml_dsa: &[u8; T_KEY], word: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    verify_as(CONTRACT_CONTEXT, ml_dsa, word, signature)
}

/// Whether `signature` is `ml_dsa`'s over transaction `id` as a transparent spend.
#[must_use]
pub fn t_verify(ml_dsa: &[u8; T_KEY], id: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    verify_as(T_CONTEXT, ml_dsa, id, signature)
}

/// Signs the hash of a site's request to sign in as the transparent address of `keys`: the only signature under
/// this context, and `login::Answer::sign`, which takes a request of one fixed form, its only caller.
/// `randomness` must be fresh.
#[must_use]
pub fn login_sign(keys: &Spend, request: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
    sign_as(LOGIN_CONTEXT, keys, request, randomness)
}

/// Whether `signature` is `ml_dsa`'s over the hash of a request to sign in.
#[must_use]
pub fn login_verify(ml_dsa: &[u8; T_KEY], request: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    verify_as(LOGIN_CONTEXT, ml_dsa, request, signature)
}

/// Signs transaction `id` as the one that posts a bond of the transparent address of `keys`. `randomness` must be fresh.
#[must_use]
pub fn owner_sign(keys: &Spend, id: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
    sign_as(OWNER_CONTEXT, keys, id, randomness)
}

/// Whether `signature` is `ml_dsa`'s over transaction `id` as the owner of the bond it posts.
#[must_use]
pub fn owner_verify(ml_dsa: &[u8; T_KEY], id: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    verify_as(OWNER_CONTEXT, ml_dsa, id, signature)
}

/// The context of a node's signature over a link's name.
const NODE_CONTEXT: &[u8] = b"null0z-node";
/// The context of a release's signature.
const RELEASE_CONTEXT: &[u8] = b"null0z-release";

/// Bytes of a release's signature: ML-DSA-87's, then SLH-DSA's.
pub const RELEASE: usize = T_SIGNATURE + T_FALLBACK;

/// Both of `keys`' signatures over `file`, the hash of a released file: who runs the file checks both, so a
/// break of one scheme alone forges no release (spec: "Defences against breaks not yet known"). Slow: seconds.
///
/// # Panics
/// Never: signing fails only on a context over 255 bytes.
#[must_use]
pub fn release_sign(keys: &Spend, file: &Digest, randomness: [u8; 32]) -> Vec<u8> {
    let second = keys.slh_dsa.try_sign_with_context(file, RELEASE_CONTEXT, Some(&randomness));
    let second = second.expect("the context is short").to_bytes();
    [&sign_as(RELEASE_CONTEXT, keys, file, randomness)[..], &second[..]].concat()
}

/// Whether `signature` is both keys' over `file`.
#[must_use]
pub fn release_verify(ml_dsa: &[u8; T_KEY], slh_dsa: &[u8; 64], file: &Digest, signature: &[u8; RELEASE]) -> bool {
    let (first, second) = signature.split_at(T_SIGNATURE);
    let key = VerifyingKey::<Shake256s>::try_from(&slh_dsa[..]);
    let second = slh_dsa::Signature::<Shake256s>::try_from(second);
    first.try_into().is_ok_and(|first| verify_as(RELEASE_CONTEXT, ml_dsa, file, first))
        && key
            .ok()
            .zip(second.ok())
            .is_some_and(|(key, s)| key.try_verify_with_context(file, RELEASE_CONTEXT, &s).is_ok())
}

/// A node's identity: the ML-DSA-87 key pair it signs the names of its links with, so that a peer who knows
/// its name knows it is the one at the other end. It holds no coins.
pub struct Identity(MLDSA87KeyPair);

impl Identity {
    /// The identity made from `seed`, which is the node's to keep secret.
    #[must_use]
    pub fn new(seed: [u8; 32]) -> Identity {
        Identity(ml_dsa_87::generate_key_pair(seed))
    }

    /// The key a peer checks the node's signatures with.
    #[must_use]
    pub fn key(&self) -> &[u8; T_KEY] {
        self.0.verification_key.as_ref()
    }

    /// Signs a link's `name`. `randomness` must be fresh.
    #[must_use]
    pub fn sign(&self, name: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
        signed(NODE_CONTEXT, &self.0, name, randomness)
    }

    /// Signs the hash of a relay's notice. `randomness` must be fresh.
    #[must_use]
    pub fn notice(&self, notice: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
        signed(RELAY_CONTEXT, &self.0, notice, randomness)
    }

    /// Signs the hash of a relay's report on the relays it checked. `randomness` must be fresh.
    #[must_use]
    pub fn report(&self, report: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
        signed(REPORT_CONTEXT, &self.0, report, randomness)
    }

    /// Signs the hash of who may hold this relay's bond. `randomness` must be fresh.
    #[must_use]
    pub fn bond(&self, owner: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
        signed(BOND_CONTEXT, &self.0, owner, randomness)
    }

    /// Signs the hash of a relay's word that it saw a payment first. `randomness` must be fresh.
    #[must_use]
    pub fn lock(&self, lock: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
        signed(LOCK_CONTEXT, &self.0, lock, randomness)
    }

    /// Step `index` of the chain of checks of this relay's word to hold a bond until `until`, `c_index`: from a seed
    /// only its identity's secret makes, each step hashed from the one below, so a step shown opens every step above
    /// it and none below. Each word starts a chain of its own, so a relay that can no longer report under one takes
    /// another. `index` is at most [`STEPS`]; the top, `c_STEPS`, is what the word carries (spec: "Who judges a relay
    /// down").
    #[must_use]
    pub fn step(&self, until: u64, index: u32) -> Zeroizing<[u8; 32]> {
        let name = node_name(self.key());
        let seed = Zeroizing::new(hash(Tag::CheckSeed, &[self.0.signing_key.as_ref(), &until.to_le_bytes()]));
        let mut c = Zeroizing::new(std::array::from_fn(|i| seed[i]));
        // Each step below is a secret yet to open, so each is wiped as the next is made.
        for _ in 0..index.min(STEPS) {
            let next = Zeroizing::new(hash(Tag::CheckStep, &[&name, &c[..]]));
            c.copy_from_slice(&next[..32]);
        }
        c
    }

    /// What the chain of links of this relay's word to hold a bond until `until` is made from (`turns::link`): each
    /// word starts a chain of its own, as with [`Identity::step`].
    #[must_use]
    pub fn links(&self, until: u64) -> Zeroizing<Digest> {
        Zeroizing::new(hash(Tag::LinkSeed, &[self.0.signing_key.as_ref(), &until.to_le_bytes()]))
    }

    /// Signs the hash of a relay's vote for a block. `randomness` must be fresh.
    #[must_use]
    pub fn vote(&self, vote: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
        signed(VOTE_CONTEXT, &self.0, vote, randomness)
    }
}

/// The steps in a relay's chain of checks: at a stretch a block's ID can set, about 3,100 a year on the main network,
/// they last 21 years.
pub const STEPS: u32 = 1 << 16;

/// The step after `c` in the chain of the relay `name`: its name is in each step, so no two relays' chains meet.
#[must_use]
pub fn check_step(name: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let next = hash(Tag::CheckStep, &[name, c]);
    std::array::from_fn(|i| next[i])
}

/// Whether `signature` is the relay's with lasting `key` over the hash of who may hold its bond.
#[must_use]
pub fn bond_verify(key: &[u8; T_KEY], owner: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    verify_as(BOND_CONTEXT, key, owner, signature)
}

/// Whether `signature` is the relay's with lasting `key` over the hash of its report.
#[must_use]
pub fn report_verify(key: &[u8; T_KEY], report: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    verify_as(REPORT_CONTEXT, key, report, signature)
}

/// Whether `signature` is the relay's with lasting `key` over the hash of its word on a payment.
#[must_use]
pub fn lock_verify(key: &[u8; T_KEY], lock: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    verify_as(LOCK_CONTEXT, key, lock, signature)
}

/// Whether `signature` is the relay's with lasting `key` over the hash of its vote for a block.
#[must_use]
pub fn vote_verify(key: &[u8; T_KEY], vote: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    verify_as(VOTE_CONTEXT, key, vote, signature)
}

/// Whether `signature` is the relay's with lasting `key` over the hash of its notice.
#[must_use]
pub fn notice_verify(key: &[u8; T_KEY], notice: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    verify_as(RELAY_CONTEXT, key, notice, signature)
}

/// A node's name: the first half of the hash of its identity key. What an operator gives out and a peer pins.
#[must_use]
pub fn node_name(key: &[u8; T_KEY]) -> [u8; 32] {
    let name = hash(Tag::Name, &[key]);
    std::array::from_fn(|i| name[i])
}

/// Whether `signature` is the node's with identity `key` over the link's `name`.
#[must_use]
pub fn node_verify(key: &[u8; T_KEY], name: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    verify_as(NODE_CONTEXT, key, name, signature)
}

fn sign_as(context: &[u8], keys: &Spend, id: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
    signed(context, &keys.ml_dsa, id, randomness)
}

fn signed(context: &[u8], pair: &MLDSA87KeyPair, id: &Digest, randomness: [u8; 32]) -> [u8; T_SIGNATURE] {
    let signature = ml_dsa_87::sign(&pair.signing_key, id, context, randomness);
    *signature.expect("signing fails only on a context over 255 bytes").as_ref()
}

fn verify_as(context: &[u8], ml_dsa: &[u8; T_KEY], id: &Digest, signature: &[u8; T_SIGNATURE]) -> bool {
    let (key, signature) = (MLDSA87VerificationKey::new(*ml_dsa), MLDSA87Signature::new(*signature));
    ml_dsa_87::verify(&key, id, context, &signature).is_ok()
}

fn t_key(key: &[u8]) -> Digest {
    hash(Tag::TKey, &[key])
}

fn pair(seed: &Seed, labels: [&[u8]; 4], index: u32) -> Spend {
    let [slh_dsa, pk_seed] = [labels[1], labels[2]].map(|label| derive(seed, label, index));
    Spend {
        ml_dsa: ml_dsa_pair(seed, labels[0], index),
        slh_dsa: SigningKey::slh_keygen_internal(&slh_dsa[..32], &slh_dsa[32..], &pk_seed[..32]),
        enroll: derive(seed, labels[3], index),
    }
}

/// The first draw under `label` whose key the spend proof can check: the first, but for one wallet in two billion.
fn ml_dsa_pair(seed: &Seed, label: &[u8], index: u32) -> MLDSA87KeyPair {
    let ml_dsa = |again| {
        let drawn = draw(seed, label, index, again);
        let pair = ml_dsa_87::generate_key_pair(std::array::from_fn(|i| drawn[i]));
        provable(pair.verification_key.as_ref()).then_some(pair)
    };
    (0..).find_map(ml_dsa).expect("draws do not run out")
}

fn derive(seed: &Seed, label: &[u8], index: u32) -> Zeroizing<Digest> {
    draw(seed, label, index, 0)
}

/// Draw `again` of a key: the first is `hash(key, label, seed, index)`, a later one has its number as a last part.
fn draw(seed: &Seed, label: &[u8], index: u32, again: u32) -> Zeroizing<Digest> {
    let (index, again) = (index.to_le_bytes(), again.to_le_bytes());
    let parts: [&[u8]; 4] = [label, seed, &index, &again];
    Zeroizing::new(hash(Tag::Key, &parts[..if again == [0; 4] { 3 } else { 4 }]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: Seed = [7; 32];

    /// The spend proof's circuit reads a fixed count of what ML-DSA samples from: 264 numbers for a polynomial of
    /// the matrix, one block for the challenge.
    #[test]
    fn what_the_proof_cannot_read_is_told_apart() {
        let numbers = |over: usize| std::iter::repeat_n(255, 3 * over).chain(std::iter::repeat(0));
        assert!(found(numbers(0)) && found(numbers(8)) && !found(numbers(9)));
        // A number not below the modulus anywhere in the 264 counts, the last one too; one after them does not.
        let last = |at: usize| std::iter::repeat_n(0, 3 * at).chain(numbers(9));
        assert!(!found(last(255)) && found(last(256)));
        // The modulus itself is passed over; one below it is not.
        let at_modulus = |low: u8| std::iter::repeat_n([low, 0xe0, 0x7f], 9).flatten().chain(numbers(0));
        assert!(!found(at_modulus(1)) && found(at_modulus(0)));

        assert!(placed(std::iter::repeat_n(0, 60)) && !placed(std::iter::repeat_n(0, 59)));
        assert!(placed((196..=255).rev().chain(196..=255)) && !placed(std::iter::repeat_n(255, 128)));

        let (keys, id) = (spend(&SEED), [3; 64]);
        let (key, signature) = (public(&keys).0, sign(&keys, &id, [4; 32]));
        assert!(provable(&key) && sampled(&signature) && verify(&key, &id, &signature));
        assert_ne!(*draw(&SEED, b"ml-dsa", 0, 0), *draw(&SEED, b"ml-dsa", 0, 1));
    }

    #[test]
    fn same_seed_same_wallet() {
        assert_eq!(address(&SEED, 0).owner, address(&SEED, 0).owner);
        assert_eq!(address(&SEED, 0).kem.as_slice(), address(&SEED, 0).kem.as_slice());
    }

    #[test]
    fn the_enroll_secret_is_in_every_address() {
        // Invariant: an owner tag and a transparent address each hold a commitment to a secret that no spend
        // uses, so another secret is another tag, and the secret is not one of the other keys'.
        let (keys, nk) = (spend(&SEED), nk(&SEED));
        let (ml_dsa, slh_dsa) = public(&keys);
        let tag = |beside: &[Digest; 2]| owner_tag(&ml_dsa, &slh_dsa, &nk, beside, 0);
        let moved = moving(&SEED)[0];
        assert_eq!(tag(&[enroll_cm(&keys), moved]), address(&SEED, 0).owner);
        assert_ne!(tag(&[[0; 64], moved]), address(&SEED, 0).owner);
        assert_ne!(tag(&[enroll_cm(&keys), [0; 64]]), address(&SEED, 0).owner, "and the move key");
        assert_ne!(moving(&SEED), moving(&[8; 32]));
        assert_ne!(*keys.enroll, *nk);
        let (mut one, other) = (transparent(&SEED, 0), transparent(&SEED, 1));
        assert_ne!(*one.enroll, *other.enroll);
        let before = t_address(&one);
        one.enroll = other.enroll.clone();
        let after = t_address(&one);
        assert!(after[..HALF] != before[..HALF] && after[HALF..] != before[HALF..], "in each half");
    }

    /// The second owner tag binds what the first does: another key, `nk`, index or enroll secret is another tag.
    #[test]
    fn the_second_owner_tag_binds_keys_nk_index_and_enroll_secret() {
        let (keys, nk) = (spend(&SEED), nk(&SEED));
        let ((ml_dsa, slh_dsa), seconds) = (public(&keys), [nk2(&nk), enroll2(&keys), moving(&SEED)[1]]);
        let own = address(&SEED, 0).owner2;
        assert_eq!(own, owner2(&ml_dsa, &slh_dsa, &seconds, 0));
        assert_ne!(own, address(&SEED, 0).owner);
        assert_ne!(own, owner2(&ml_dsa, &slh_dsa, &seconds, 1));
        assert_ne!(own, owner2(&ml_dsa, &[0; 64], &seconds, 0));
        assert_ne!(own, owner2(&ml_dsa, &slh_dsa, &[nk2(&[0; 64]), seconds[1], seconds[2]], 0));
        assert_ne!(own, owner2(&ml_dsa, &slh_dsa, &[seconds[0], [0; 64], seconds[2]], 0));
        assert_ne!(own, owner2(&ml_dsa, &slh_dsa, &[seconds[0], seconds[1], [0; 64]], 0), "the move key");
        let other = public(&transparent(&SEED, 0)).0;
        assert_ne!(own, owner2(&other, &slh_dsa, &seconds, 0));
    }

    #[test]
    fn addresses_share_nothing_public() {
        let (a, b) = (address(&SEED, 0), address(&SEED, 1));
        assert_ne!(a.owner, b.owner);
        assert_ne!(a.owner2, b.owner2);
        assert_ne!(a.kem.as_slice(), b.kem.as_slice());
    }

    #[test]
    fn view_key_opens_what_the_address_seals() {
        let to = address(&SEED, 3);
        let (ciphertext, sent) = mlkem1024::encapsulate(&to.kem, [9; 32]);
        assert_eq!(mlkem1024::decapsulate(view(&SEED, 3).private_key(), &ciphertext), sent);
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Long keys are compared by `hash(key, key bytes)`, worked out with pycryptodome from NIST's values.
    fn fingerprint(bytes: &[u8]) -> Vec<u8> {
        hash(Tag::Key, &[bytes]).to_vec()
    }

    /// NIST ACVP key generation vectors (ACVP-Server, gen-val/json-files, first test of each set), fed in the way
    /// this crate feeds its derived seeds.
    #[test]
    fn nist_acvp_key_generation() {
        let ml_kem = mlkem1024::generate_key_pair(std::array::from_fn(|i| {
            unhex(concat!(
                "7c8871d318c2c067887104c7e51c86d10f91ce1ebbfdc1c05584468e878d1114",
                "ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0"
            ))[i]
        }));
        assert_eq!(
            fingerprint(ml_kem.pk()),
            unhex(concat!(
                "cc9ae67e248caa6b65b6d31cdff62f0fe1746988abc6d6651266139f3599199e",
                "afdc4773fc64cacf8ecc718eda34e5332f6623b29659dc66d6428b9465ef7dde"
            ))
        );
        assert_eq!(
            fingerprint(ml_kem.sk()),
            unhex(concat!(
                "b2bd90832bf01f9edf805796ea5090f61b601755a6ce5be94473311adeffb004",
                "5ce9e6e599ca70237d1b77c82813a7a4617c6542decc48f39c8c94fb74d6ad7f"
            ))
        );

        let ml_dsa = ml_dsa_87::generate_key_pair(std::array::from_fn(|i| {
            unhex("8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8")[i]
        }));
        assert_eq!(
            fingerprint(ml_dsa.verification_key.as_ref()),
            unhex(concat!(
                "afa2317aacf4600534dfa07b42b244f67a40bb65f0dd333caae8c9f5ec9f4f85",
                "1cfac90dfc0dc45f486aa0e99b0616d391701c8257d141c47c3d351c653264bd"
            ))
        );

        let slh_dsa = SigningKey::<Shake256s>::slh_keygen_internal(
            &unhex("ff5f8fb96649e664d83377719c089390af3372b8ce8fb1cdb5bc309ffa4c5b9c"),
            &unhex("3efb56e7b995742825b3e54f49c262beea0e448d0acd9c583895a7d43f73d755"),
            &unhex("0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52"),
        );
        let public: &VerifyingKey<Shake256s> = slh_dsa.as_ref();
        assert_eq!(
            public.to_bytes().as_slice(),
            unhex(concat!(
                "0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52",
                "343f3c942f389822cb5db8c5fc21e4e7fb7b5becd5b1f1655c8db8755af5b4d6"
            ))
        );
    }

    #[test]
    fn transparent_keys_sign_and_are_their_own() {
        let (keys, other) = (transparent(&SEED, 0), transparent(&SEED, 1));
        let (key, id) = (keys.ml_dsa.verification_key.as_ref(), [3; 64]);
        assert_ne!(t_address(&keys), t_address(&other), "an address each");
        assert_ne!(key, spend(&SEED).ml_dsa.verification_key.as_ref(), "never the shielded spend key");
        let signature = t_sign(&keys, &id, [1; 32]);
        assert!(t_verify(key, &id, &signature));
        assert!(!t_verify(key, &[4; 64], &signature), "another transaction");
        assert!(!t_verify(other.ml_dsa.verification_key.as_ref(), &id, &signature), "another key");
        let plain = ml_dsa_87::sign(&keys.ml_dsa.signing_key, &id, b"", [1; 32]).unwrap();
        assert!(!t_verify(key, &id, plain.as_ref()), "a signature made for another use");
    }

    #[test]
    fn spend_keys_sign() {
        let (keys, id) = (spend(&SEED), [3; 64]);
        let (key, signature) = (keys.ml_dsa.verification_key.as_ref(), sign(&keys, &id, [1; 32]));
        assert!(verify(key, &id, &signature));
        assert!(!verify(key, &[4; 64], &signature), "another transaction");
        assert!(!t_verify(key, &id, &signature), "not good as a transparent spend");
    }

    #[test]
    fn a_sign_in_spends_nothing() {
        let (keys, id) = (spend(&SEED), [3; 64]);
        let (key, signature) = (keys.ml_dsa.verification_key.as_ref(), login_sign(&keys, &id, [1; 32]));
        assert!(login_verify(key, &id, &signature));
        assert!(!login_verify(key, &[4; 64], &signature), "another request");
        assert!(!verify(key, &id, &signature) && !t_verify(key, &id, &signature), "not good as a spend");
        assert!(!login_verify(key, &id, &t_sign(&keys, &id, [1; 32])), "a spend is no sign-in");
    }

    #[test]
    fn a_release_needs_both_signatures() {
        let (keys, file) = (spend(&[7; 32]), [3; 64]);
        let (ml_dsa, slh_dsa) = public(&keys);
        let signature: Box<[u8; RELEASE]> = release_sign(&keys, &file, [1; 32]).try_into().unwrap();
        assert!(release_verify(&ml_dsa, &slh_dsa, &file, &signature));
        assert!(!release_verify(&ml_dsa, &slh_dsa, &[4; 64], &signature), "another file");
        for at in [0, T_SIGNATURE] {
            let mut bent = signature.clone();
            bent[at] ^= 1;
            assert!(!release_verify(&ml_dsa, &slh_dsa, &file, &bent), "one scheme's signature alone is not enough");
        }
        let other = public(&spend(&[8; 32]));
        assert!(
            !release_verify(&other.0, &slh_dsa, &file, &signature)
                && !release_verify(&ml_dsa, &other.1, &file, &signature)
        );
    }
}
