//! Atomic swaps with Bitcoin, Litecoin and EVM chains such as Base (spec: "Swaps"). On this chain a swap is a
//! shielded note locked to the hash of a secret: the payee's with the secret, the payer's again from a height
//! (`swap-lock`, `swap-claim`, `swap-refund`, in the program's main file). Here: the secret and its lock, the
//! secret read off this chain once the other side has claimed with it (`swap-watch`), and the other chain's half
//! (`swap-htlc`): the script for Bitcoin and Litecoin, the values for an EVM contract. Only hashes and this
//! chain's own signatures are used here; the other chain's keys are that chain's.
//!
//! The one secret opens both halves, so whoever sees it on one chain finds the other half by it: a swap links
//! the two payments for anyone who looks.

use super::{address, follow, lock_in, locked, number, random, units, usage};
use note::LockHash;
use sha2::{Digest as _, Sha256};
use std::io::{self, Error, ErrorKind};
use wallet::{Ledger, Spent, Swap, Viewer};

/// What a command on locked notes puts in a payment: whom it pays, the locked note it spends and its swap.
type Made<'a> = (Vec<(keys::Address, u64, [u8; note::MEMO])>, Option<Spent<'a>>, Option<Swap>);

/// The commands of this file.
pub const OWN: [&str; 5] = ["swap-secret", "swap-hex", "swap-import", "swap-watch", "swap-htlc"];

/// Runs the command `command`, one of [`OWN`], on the arguments after it.
pub fn command(command: &str, rest: &[&str]) -> io::Result<()> {
    match (command, rest) {
        ("swap-secret", [secret, lock, with @ ..]) if with.len() <= 1 => {
            let with = match with.first().copied() {
                None | Some("sha256") => LockHash::Sha256,
                Some("keccak256") => LockHash::Keccak256,
                Some(_) => return usage(),
            };
            let made = random()?;
            std::fs::write(secret, wallet::lock_text('s', &made))?;
            std::fs::write(lock, wallet::lock_text(kind(with), &note::locked_by(with, &made)))?;
            println!("keep the secret file to yourself until you claim; the lock file is for the other side");
        }
        // The other chain claims with the secret itself, 32 bytes in hex, and shows it the same way.
        ("swap-hex", [secret]) => println!("{}", hex(&lock_in('s', secret)?)),
        ("swap-import", [text, lock, secret]) => {
            let ((hash, with), made) = (self::lock(lock)?, bytes(text, 32)?);
            let made: [u8; 32] = made.try_into().map_err(|_| ErrorKind::InvalidInput)?;
            if note::locked_by(with, &made) != hash {
                return Err(Error::other("that is not the secret of this lock"));
            }
            std::fs::write(secret, wallet::lock_text('s', &made))?;
            println!("the secret opens the lock: it is in the file, for swap-claim");
        }
        ("swap-watch", [node, lock, secret]) => watch(node, lock, secret)?,
        ("swap-htlc", [chain, lock, claim, refund, locktime]) => htlc(chain, lock, claim, refund, number(locktime)?)?,
        _ => return usage(),
    }
    Ok(())
}

/// `swap-lock <address file> <amount> <lock file> <blocks>` pays the address a note locked to the hash, this
/// wallet's again `blocks` from now; `swap-claim <place> <secret file>` takes a note locked to this wallet with
/// the secret, which the claim shows; `swap-refund <place>` and `take <place>` take one back from its lock's height
/// (a saving of this wallet's at any time).
pub fn made<'a>(command: &str, rest: &[&str], ledger: &'a Ledger) -> io::Result<Made<'a>> {
    match (command, rest) {
        ("swap-lock", [file, amount, lock, blocks]) => {
            let ((hash, with), height) = (self::lock(lock)?, ledger.end.height.saturating_add(number(blocks)?));
            println!("locked to the hash; this wallet's again from block {height}");
            println!("{ORDER}");
            let to = vec![(address(file)?, units(amount)?, [0; note::MEMO])];
            Ok((to, None, Some(Swap::Lock { hash, with, height })))
        }
        ("swap-claim", [place, secret]) => {
            let (coin, path) = locked(ledger, place)?;
            let secret = lock_in('s', secret)?;
            let opens = coin.note.lock.as_ref().is_some_and(|lock| note::locked_by(lock.with, &secret) == lock.hash);
            if !ledger.own(coin) || !opens {
                return Err(Error::other("that secret does not open a note locked to this wallet at that place"));
            }
            // A claim shows the secret. Too near the refund's height, the payer can take the note back and the
            // other chain's coins with the secret too, so it is not made (audit #90).
            let refund = coin.note.lock.as_ref().map_or(0, |lock| lock.height);
            if ledger.end.height.saturating_add(MARGIN) >= refund {
                return Err(Error::other(format!(
                    "the payer may take this note back from block {refund}, too near to claim it safely; not claimed"
                )));
            }
            Ok((vec![], Some((coin, path)), Some(Swap::Claim(secret))))
        }
        ("swap-refund" | "take", [place]) => {
            let (coin, path) = locked(ledger, place)?;
            let opens = coin.note.lock.as_ref().map_or(0, |lock| lock.height);
            if !ledger.own(coin) && ledger.end.height < opens {
                return Err(Error::other(format!("its lock opens to this wallet at block {opens}")));
            }
            Ok((vec![], Some((coin, path)), None))
        }
        _ => usage(),
    }
}

/// The fewest blocks a claim must leave before the refund's height, for it to be mined in time (audit #90;
/// provisional): an hour at five minutes a block.
pub const MARGIN: u64 = 12;

/// The order of a swap's two timelocks, printed with each lock made.
const ORDER: &str = "the one who made the secret takes the other side's coins first, which shows the secret: so the \
    lock that comes back to the secret's maker must open well after the other chain's lock comes back to the other \
    side. Blocks come every 5 minutes on Null0z (1 on the public test network), 10 on Bitcoin, 2.5 on Litecoin; \
    leave hours between the two";

/// The hash in a lock file and which hash it is: `k` for SHA-256 (Bitcoin, Litecoin, and EVM's SHA-256
/// precompile), `e` for Keccak-256 (EVM's own).
pub fn lock(file: &str) -> io::Result<([u8; 32], LockHash)> {
    lock_in('k', file)
        .map(|hash| (hash, LockHash::Sha256))
        .or_else(|_| lock_in('e', file).map(|hash| (hash, LockHash::Keccak256)))
}

fn kind(with: LockHash) -> char {
    match with {
        LockHash::Sha256 => 'k',
        LockHash::Keccak256 => 'e',
    }
}

/// Reads this chain from its first block for a transaction that shows the secret of the lock in `lock`, and
/// writes it to `secret` if one does: what the other side of a swap learns once its counterpart has claimed here.
fn watch(node: &str, lock: &str, secret: &str) -> io::Result<()> {
    let (hash, with) = self::lock(lock)?;
    let (ledger, ..) = follow(None, Ledger::new(Viewer::new(&[0; 32], 0)), false, node, randomx::work())?;
    match ledger.shown.iter().find(|shown| note::locked_by(with, shown) == hash) {
        Some(shown) => {
            std::fs::write(secret, wallet::lock_text('s', shown))?;
            println!("the chain shows the secret at or before block {}: it is in the file", ledger.end.height);
        }
        None => println!("the chain does not show the secret at block {}", ledger.end.height),
    }
    Ok(())
}

/// Prints the other chain's half of a swap locked to the hash in `lock`: the claimer takes it with the secret, the
/// refunder from `locktime` (a block height there, or a Unix time for EVM). `claim` and `refund` are that chain's
/// keys in hex: compressed public keys for Bitcoin and Litecoin, 20-byte addresses for EVM.
fn htlc(chain: &str, lock: &str, claim: &str, refund: &str, locktime: u32) -> io::Result<()> {
    let (hash, with) = self::lock(lock)?;
    let hrp = match chain {
        "bitcoin" => "bc",
        "bitcoin-test" => "tb",
        "litecoin" => "ltc",
        "litecoin-test" => "tltc",
        "evm" => {
            let (claim, refund) = (bytes(claim, 20)?, bytes(refund, 20)?);
            let name = if with == LockHash::Sha256 { "sha256" } else { "keccak256" };
            println!("hashlock   0x{}  ({name} of the secret)", hex(&hash));
            println!("recipient  0x{}", hex(&claim));
            println!("refund to  0x{}", hex(&refund));
            println!("timelock   {locktime}  (Unix seconds: the refund opens then)");
            println!("preimage   bytes32  (exactly 32 bytes, as this chain's secret is)");
            // Audit #10: a contract whose claim takes `bytes` lets the side that made the lock claim there with a
            // longer preimage of the same hash, which opens nothing here, and take its note back after the height.
            println!("Lock the coins only in an HTLC contract whose claim takes a bytes32 preimage, never `bytes`;");
            println!("the claim shows the secret there.");
            println!("{ORDER}");
            return Ok(());
        }
        _ => return usage(),
    };
    if with != LockHash::Sha256 {
        return Err(Error::other("Bitcoin and Litecoin scripts check SHA-256: make the secret with sha256"));
    }
    let script = script(&hash, &bytes(claim, 33)?, &bytes(refund, 33)?, locktime);
    let program: [u8; 32] = Sha256::digest(&script).into();
    println!("script     {}", hex(&script));
    println!("output     0020{}", hex(&program));
    println!("address    {}", segwit(hrp, &program));
    println!(
        "Pay the coins to the address; claim with <signature> <secret> 1, refund from {locktime} with <signature> 0."
    );
    println!("{ORDER}");
    Ok(())
}

/// `OP_IF OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 <hash> OP_EQUALVERIFY <claim> OP_ELSE <locktime>
/// OP_CHECKLOCKTIMEVERIFY OP_DROP <refund> OP_ENDIF OP_CHECKSIG`: the usual hash-time-locked script. The secret
/// must be 32 bytes, as this chain's `reveal` is, so a secret that opens one side opens the other.
fn script(hash: &[u8; 32], claim: &[u8], refund: &[u8], locktime: u32) -> Vec<u8> {
    let time: Vec<u8> = {
        // A script number: little-endian, shortest, with a zero byte if the top bit would read as a sign.
        let mut n: Vec<u8> = locktime.to_le_bytes().into_iter().collect();
        while n.len() > 1 && n[n.len() - 1] == 0 && n[n.len() - 2] & 0x80 == 0 {
            n.pop();
        }
        if n.last().is_some_and(|top| top & 0x80 != 0) {
            n.push(0);
        }
        n
    };
    let push = |data: &[u8]| [&[u8::try_from(data.len()).unwrap_or(0)][..], data].concat();
    [
        &[0x63, 0x82, 0x01, 0x20, 0x88, 0xa8][..],
        &push(hash),
        &[0x88],
        &push(claim),
        &[0x67],
        &push(&time),
        &[0xb1, 0x75],
        &push(refund),
        &[0x68, 0xac],
    ]
    .concat()
}

/// A version 0 witness program as a segwit address (BIP 173).
fn segwit(hrp: &str, program: &[u8; 32]) -> String {
    tx::address::bech32(hrp, &[&[0][..], &tx::address::fives(program)].concat(), tx::address::BECH32)
}

fn bytes(text: &str, len: usize) -> io::Result<Vec<u8>> {
    let text = text.trim().trim_start_matches("0x");
    let byte = |i: usize| text.get(2 * i..2 * i + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok());
    let bytes: Option<Vec<u8>> = (text.len() == 2 * len).then(|| (0..len).map(byte).collect()).flatten();
    bytes.ok_or_else(|| Error::from(ErrorKind::InvalidInput))
}

fn hex(bytes: &[u8]) -> String {
    super::release::hex(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_witness_program_is_written_as_bip_173_has_it() {
        // BIP 173's own vector: the P2WSH of a 1-of-1 multisig script on mainnet.
        let program = bytes("1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262", 32).unwrap();
        let address = segwit("bc", &program.try_into().unwrap());
        assert_eq!(address, "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3");
    }

    #[test]
    fn the_script_pushes_its_locktime_as_a_script_number() {
        let at = |locktime| script(&[1; 32], &[2; 33], &[3; 33], locktime);
        assert_eq!(&at(500_000)[74..79], &[0x67, 0x03, 0x20, 0xa1, 0x07]);
        assert_eq!(&at(128)[74..78], &[0x67, 0x02, 0x80, 0x00], "a sign byte when the top bit is set");
        assert_eq!(at(500_000).len(), 117);
    }
}
