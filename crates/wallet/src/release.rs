//! Signing the files of a release and checking them (spec: "Defences against breaks not yet known", the release
//! key): `wallet release-key`, `release-sign` and `release-check`. A file's signature is ML-DSA-87's and
//! SLH-DSA's over the hash of the network's name, the release's number, the file's name and its bytes, and lies
//! beside it as `<file>.sig`, the number on its first line; the release key's words are a wallet's of their own,
//! used for nothing else. Each network's public key is built into the program (`PINNED`), so a check takes
//! no key from outside: a key file put beside a forged release cannot make it pass. A network's key is its own:
//! a test release never checks under the main network's key, nor the other way round.

use super::{random, seed, usage};
use hash::{Tag, hash};
use keys::{RELEASE, T_KEY};
use std::io::{self, Error};

/// Runs `command`, one of the three.
pub fn command(command: &str, rest: &[&str]) -> io::Result<()> {
    match (command, rest) {
        ("release-key", []) => {
            let (ml_dsa, slh_dsa) = keys::public(&keys::spend(&*seed()?));
            println!("{}", hex(&[&ml_dsa[..], &slh_dsa].concat()));
        }
        ("release-sign", [number, files @ ..]) if !files.is_empty() => {
            let (number, keys) =
                (number.parse().map_err(|_| Error::other("the release's number"))?, keys::spend(&*seed()?));
            for file in files {
                let signature = keys::release_sign(&keys, &named(file, number)?, *random()?);
                std::fs::write(format!("{file}.sig"), format!("{number}\n{}", hex(&signature)))?;
            }
        }
        ("release-check", files) if !files.is_empty() => {
            let key =
                PINNED.ok_or_else(|| Error::other("this build carries no release key: no release of it exists"))?;
            let (ml_dsa, slh_dsa) = key_of(key).ok_or_else(|| Error::other("the built-in release key is malformed"))?;
            for file in files {
                let text = std::fs::read_to_string(format!("{file}.sig"))?;
                let (number, signature) = text.split_once('\n').unwrap_or_default();
                let number: u32 = number.trim().parse().unwrap_or(0);
                let signature = bytes(signature).and_then(|signature| <Box<[u8; RELEASE]>>::try_from(signature).ok());
                let file_hash = named(file, number)?;
                if !signature.is_some_and(|signature| keys::release_verify(&ml_dsa, &slh_dsa, &file_hash, &signature)) {
                    return Err(Error::other(format!("{file} is NOT signed by the release key: do not run it")));
                }
                // The number is signed with the file: an older release's file shows its own number.
                println!("{file} is release {number} of this network, signed by the release key under both schemes");
            }
        }
        _ => return usage(),
    }
    Ok(())
}

/// The release key of the network this program is built for, as `release-key` prints it. The main network has
/// none until its key is made, offline, before launch; the 5-second test network has none, as it has no releases.
#[cfg(feature = "public-test-network")]
const PINNED: Option<&str> = Some(TESTNET_1);
#[cfg(not(feature = "public-test-network"))]
const PINNED: Option<&str> = None;

/// The public test network's release key, for that network alone: it signs release 27 and later. Those up to 26 are
/// signed by the key before it, which wallets up to release 25 carry.
#[cfg_attr(not(feature = "public-test-network"), allow(dead_code))]
const TESTNET_1: &str = include_str!("../../../release/testnet-1.key");

/// The two public keys in a release key's text: ML-DSA-87's, then SLH-DSA's.
fn key_of(text: &str) -> Option<([u8; T_KEY], [u8; 64])> {
    let key = bytes(text).filter(|key| key.len() == T_KEY + 64)?;
    let (ml_dsa, slh_dsa) = key.split_at(T_KEY);
    Some((ml_dsa.try_into().ok()?, slh_dsa.try_into().ok()?))
}

/// What is signed for a file of release `number`: the network's name, the number, the file's name without the
/// directory, and its bytes. With the name in it, a signature made for one program does not pass for another put
/// in its place; with the network and number, not for another network's, and an older release shows as older.
fn named(file: &str, number: u32) -> io::Result<[u8; 64]> {
    let name = std::path::Path::new(file).file_name().ok_or_else(|| Error::other("not a file"))?;
    let parts: [&[u8]; 4] = [tx::NETWORK, &number.to_le_bytes(), name.as_encoded_bytes(), &std::fs::read(file)?];
    Ok(hash(Tag::Release, &parts))
}

/// `bytes` in hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

/// A node's name, 32 bytes in hex, as `<address>=<name>` gives it.
pub fn name(hex: &str) -> Option<[u8; 32]> {
    bytes(hex)?.try_into().ok()
}

/// The bytes written in `hex`.
pub fn bytes(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.trim().as_bytes();
    let pairs = hex.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok());
    pairs.collect::<Option<_>>().filter(|_| hex.len().is_multiple_of(2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_public_test_networks_key_is_well_formed_and_checks_only_its_own_signatures() {
        let (ml_dsa, slh_dsa) = key_of(TESTNET_1).unwrap();
        let other = keys::spend(&[7; 32]);
        let file = [5; 64];
        let signature: Box<[u8; RELEASE]> = keys::release_sign(&other, &file, [1; 32]).try_into().unwrap();
        assert!(!keys::release_verify(&ml_dsa, &slh_dsa, &file, &signature), "another key's signature");
        assert!(key_of(&TESTNET_1[2..]).is_none(), "a cut key is no key");
    }

    /// Both halves are new: the start of the ML-DSA-87 key of releases up to 26, and their SLH-DSA key.
    #[test]
    fn no_half_of_the_key_before_is_in_the_one_built_in() {
        for half in [
            "9cdb1086a3354ac4693855a9925064c398eef216bc2353b62a035b1524c53cff",
            "6878ce57189583b5827e82adc5b41239910be7cc7b30ede52528546045a7fb48\
             833c656db983e2418ea1d9af271627152e16c7041d0e0496c5e196a3f8ca4521",
        ] {
            assert!(!TESTNET_1.contains(half));
        }
    }
}
