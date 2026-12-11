//! Signing the files of a release and checking them (spec: "Defences against breaks not yet known", the release
//! key): `wallet release-key`, `release-sign` and `release-check`. A file's signature is ML-DSA-87's and
//! SLH-DSA's over the hash of its name and its bytes and lies beside it as `<file>.sig`; the release key's words are a wallet's of their
//! own, used for nothing else.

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
        ("release-sign", files) if !files.is_empty() => {
            let keys = keys::spend(&*seed()?);
            for file in files {
                let signature = keys::release_sign(&keys, &named(file)?, *random()?);
                std::fs::write(format!("{file}.sig"), hex(&signature))?;
            }
        }
        ("release-check", [key, files @ ..]) if !files.is_empty() => {
            let key = bytes(&std::fs::read_to_string(key)?).filter(|key| key.len() == T_KEY + 64);
            let key = key.ok_or_else(|| Error::other("the key file does not hold a release key"))?;
            let (ml_dsa, slh_dsa) = key.split_at(T_KEY);
            let (ml_dsa, slh_dsa) = (ml_dsa.try_into().unwrap_or(&[0; T_KEY]), slh_dsa.try_into().unwrap_or(&[0; 64]));
            for file in files {
                let signature = bytes(&std::fs::read_to_string(format!("{file}.sig"))?);
                let signature = signature.and_then(|signature| <Box<[u8; RELEASE]>>::try_from(signature).ok());
                let file_hash = named(file)?;
                if !signature.is_some_and(|signature| keys::release_verify(ml_dsa, slh_dsa, &file_hash, &signature)) {
                    return Err(Error::other(format!("{file} is NOT signed by that key: do not run it")));
                }
                println!("{file} is signed by that key under both schemes");
            }
        }
        _ => return usage(),
    }
    Ok(())
}

/// What is signed for a file: its name without the directory, and its bytes. With the name in it, a signature
/// made for one program does not pass for another put in its place.
fn named(file: &str) -> io::Result<[u8; 64]> {
    let name = std::path::Path::new(file).file_name().ok_or_else(|| Error::other("not a file"))?;
    Ok(hash(Tag::Release, &[name.as_encoded_bytes(), &std::fs::read(file)?]))
}

/// `bytes` in hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

fn bytes(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.trim().as_bytes();
    let pairs = hex.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok());
    pairs.collect::<Option<_>>().filter(|_| hex.len().is_multiple_of(2))
}
