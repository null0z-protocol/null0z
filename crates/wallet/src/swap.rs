//! Atomic swaps with Bitcoin, Litecoin and EVM chains such as Base (spec: "Swaps"). On this chain a swap is a
//! shielded note locked to the hash of a secret: the payee's with the secret, the payer's again from a height
//! (`swap-lock`, `swap-claim`, `swap-refund`, in the program's main file). Here: the secret and its lock, the
//! secret read off this chain once the other side has claimed with it (`swap-watch`), and the other chain's half
//! (`swap-htlc`): the script for Bitcoin and Litecoin, the values for an EVM contract. Only hashes and this
//! chain's own signatures are used here; the other chain's keys are that chain's.
//!
//! The one secret opens both halves, so whoever sees it on one chain finds the other half by it: a swap links
//! the two payments for anyone who looks.
//!
//! Private escrow is the same lock on this chain alone ([`wallet::escrow`]): `escrow-pay` locks the seller's note and
//! sends the arbiter its secret, `escrow-release` sends the seller the secret, `escrow-claim` takes the note with it,
//! `escrow-refund` takes it back from the height, and `escrow-list` shows each escrow the wallet is in.

use super::{address, coins, follow, lock_in, locked, number, payee, random, say, units, usage};
use note::LockHash;
use sha2::{Digest as _, Sha256};
use std::io::{self, Error, ErrorKind};
use wallet::{Ledger, Spent, Swap, Viewer, escrow};

/// What a command on locked notes puts in a payment: whom it pays, the locked note it spends and its swap.
pub(super) type Made<'a> = (Vec<(keys::Address, u64, [u8; note::MEMO])>, Option<Spent<'a>>, Option<Swap>);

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
///
/// `escrow-pay <seller's address file> <amount> <arbiter's address file> <blocks> [memo]` pays the seller a note
/// locked as `swap-lock` locks one and the arbiter the secret; `escrow-release <place> <seller's address file>` sends
/// the seller the secret of the escrow at that place, the buyer's or the arbiter's; `escrow-claim <place>` takes the
/// note there with the secret a release brought; `escrow-refund <place>` is `swap-refund`.
pub fn made<'a>(command: &str, rest: &[&str], ledger: &'a Ledger) -> io::Result<Made<'a>> {
    match (command, rest) {
        ("escrow-pay", [seller, amount, arbiter, blocks, memo @ ..]) if memo.len() <= 1 => {
            let blocks = number(blocks)?;
            // The seller's claim must be mined before the height, or the secret released would open nothing.
            if blocks <= MARGIN {
                return Err(Error::other(format!(
                    "an escrow is held for more than {MARGIN} blocks, so it can be claimed"
                )));
            }
            let height = ledger.end.height.saturating_add(blocks);
            let seller = payee(seller, amount, memo.first().copied().unwrap_or_default())?;
            say(&format!("held for the seller until released; this wallet's again from block {height}"));
            let to = vec![seller, (address(arbiter)?, escrow::LEAST, [0; note::MEMO])];
            Ok((to, None, Some(Swap::Escrow { height })))
        }
        ("escrow-release", [place, seller]) => {
            let (secret, owner) = ledger
                .escrow_secret(number(place)?)
                .ok_or_else(|| Error::other("this wallet holds the secret of no escrow at that place"))?;
            let seller = address(seller)?;
            if owner.is_some_and(|owner| owner != seller.owner) {
                return Err(Error::other("that address is not the seller's: the escrow pays another"));
            }
            Ok((vec![(seller, escrow::LEAST, escrow::memo(&secret))], None, None))
        }
        ("escrow-claim", [place]) => {
            let (coin, _) = locked(ledger, place)?;
            let secret = ledger.carried().map(|(_, secret)| secret).find(|secret| escrow::unlocks(coin, secret));
            claim(ledger, place, secret.ok_or_else(|| Error::other("no release has brought the secret yet"))?)
        }
        ("escrow-refund", [place]) => made("swap-refund", &[*place], ledger),
        ("swap-lock", [file, amount, lock, blocks]) => {
            let ((hash, with), height) = (self::lock(lock)?, ledger.end.height.saturating_add(number(blocks)?));
            say(&format!("locked to the hash; this wallet's again from block {height}\n{ORDER}"));
            let to = vec![(address(file)?, units(amount)?, [0; note::MEMO])];
            Ok((to, None, Some(Swap::Lock { hash, with, height })))
        }
        ("swap-claim", [place, secret]) => claim(ledger, place, lock_in('s', secret)?),
        ("swap-refund" | "take", [place]) => {
            let (coin, path) = locked(ledger, place)?;
            let opens = coin.note.swap().map_or(0, |lock| lock.height);
            if !ledger.own(coin) && ledger.end.height < opens {
                return Err(Error::other(format!("its lock opens to this wallet at block {opens}")));
            }
            Ok((vec![], Some((coin, path)), None))
        }
        _ => usage(),
    }
}

/// Takes the note locked to this wallet at `place` with `secret`, which the claim shows.
pub(super) fn claim<'a>(ledger: &'a Ledger, place: &str, secret: [u8; 32]) -> io::Result<Made<'a>> {
    let (coin, path) = locked(ledger, place)?;
    if !ledger.own(coin) || !escrow::unlocks(coin, &secret) {
        return Err(Error::other("that secret does not open a note locked to this wallet at that place"));
    }
    // A claim shows the secret. Too near the refund's height, the payer can take the note back and the other chain's
    // coins with the secret too, so it is not made.
    let refund = coin.note.swap().map_or(0, |lock| lock.height);
    if ledger.end.height.saturating_add(MARGIN) >= refund {
        return Err(Error::other(format!(
            "the payer may take this note back from block {refund}, too near to claim it safely; not claimed"
        )));
    }
    Ok((vec![], Some((coin, path)), Some(Swap::Claim(secret))))
}

/// `escrow-list`: each escrow the wallet is in. A seller and an arbiter compare the lock: the arbiter holds the
/// secret of the seller's note only if both show the same one.
pub fn listed(ledger: &Ledger) {
    for held in ledger.escrows() {
        let (place, lock) = (held.place, shown(held.with, &held.lock));
        let value = held.value.map_or_default(|value| format!(" {} NLZ,", coins(value)));
        let height = held.height.map_or_default(|height| format!(", the buyer's again from block {height}"));
        let released = if held.released { ", released" } else { "" };
        let role = match held.role {
            escrow::Role::Buyer => "paid",
            escrow::Role::Seller => "held for this wallet",
            escrow::Role::Arbiter => "arbiter",
        };
        println!("{role}, place {place}:{value} lock {lock}{height}{released}");
    }
    println!("read to block {}", ledger.end.height);
}

/// Why a claim of too small a fee is not sent.
pub(super) const CHEAP: &str = "a node would refuse this claim: its fee is less than its size asks; nothing was sent";

/// Refuses the claim `tx`, made for the block at `height`, where the wallet knows that a node would: its fee is less than
/// `scale` times its floor, or no block at that height takes a private payment.
pub(super) fn admitted(tx: &tx::Tx, height: u64, scale: u64) -> io::Result<()> {
    if tx.fee < tx.floor().saturating_mul(scale) {
        return Err(Error::other(CHEAP));
    }
    if money::stopped(height) {
        return Err(Error::other("no block takes a private payment now: this claim was not sent"));
    }
    Ok(())
}

/// A lock as text, as a lock file holds it.
fn shown(with: LockHash, hash: &[u8; 32]) -> String {
    wallet::lock_text(kind(with), hash)
}

/// The fewest blocks a claim must leave before the refund's height, for it to be mined in time
/// (provisional): an hour at five minutes a block.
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

pub(crate) fn kind(with: LockHash) -> char {
    match with {
        LockHash::Sha256 => 'k',
        LockHash::Keccak256 => 'e',
    }
}

/// Reads this chain from its first block for a transaction that shows the secret of the lock in `lock`, and
/// writes it to `secret` if one does: what the other side of a swap learns once its counterpart has claimed here.
fn watch(node: &str, lock: &str, secret: &str) -> io::Result<()> {
    let (hash, with) = self::lock(lock)?;
    let (ledger, ..) = follow(
        None,
        Ledger::new(Viewer::new(&[0; 32], 0)),
        false,
        (node, false),
        randomx::work_on(wallet::checkers()),
    )?;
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
            // A contract whose claim takes `bytes` lets the side that made the lock claim there with a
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
pub(super) mod tests {
    use super::*;
    use keys::Seed;
    use mempool::{Mempool, stamp};
    use state::{Block, Machine, State};
    use std::slice;
    use tx::Tx;
    use wallet::{Coin, Payment};

    /// The next block with `txs`, its reward `miner`'s, taken into `state` and `views`.
    pub fn grows(state: &mut State, views: &mut [Ledger], miner: &keys::Address, txs: Vec<Tx>) {
        let height = state.height();
        let time = chain::GENESIS_TIME + height * chain::TARGET;
        let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
        let block = if height == 0 {
            state::genesis()
        } else {
            let header = chain::Header {
                version: state::VERSION,
                height,
                prev: state.tip(),
                time,
                difficulty: state.difficulty(time),
                tree: state.tree_after(&txs).unwrap(),
                state: state.root(),
                last: [0; 64],
                txs: [0; 64],
                nonce: 0,
            };
            let coinbase = coinbase::pay(height, &[(miner.clone(), money::reward(height) + fees)], [1; 32]);
            let (reports, wrongs, merge, results) = (vec![], vec![], vec![], vec![]);
            let mut block = Block { header, coinbase, reports, wrongs, txs, merge, results, link: None, round: 0 };
            block.header.txs = block.txs_root();
            block
        };
        state.apply(&block, &[0; 32], block.header.time, |_| true, &Machine::here()).unwrap();
        for view in views {
            assert!(view.add(Block::decode(&block.encode()).unwrap(), u64::MAX, |_, _| [0; 32]));
        }
    }

    /// What `seed`'s wallet of `ledger` makes of `pay`, with a proof in name alone.
    pub fn unproven(seed: &Seed, ledger: &Ledger, pay: Payment, lot: u8) -> Tx {
        let (mut tx, _) = wallet::spend(seed, pay, ledger.anchor(), ledger.end.height, [lot; 32]).unwrap();
        tx.proof = vec![1];
        tx
    }

    /// The same with `coin` alone.
    pub fn spent(seed: &Seed, ledger: &Ledger, coin: &Spent, pay: Payment, lot: u8) -> Tx {
        unproven(seed, ledger, Payment { coins: slice::from_ref(coin), ..pay }, lot)
    }

    /// Whether a node at `state` lets `tx` wait, which `what` made.
    pub fn waits(tx: &Tx, state: &State, what: &str) {
        let sent = Tx::decode(&tx.encode()).unwrap();
        assert_eq!(Mempool::default().add(sent, stamp(tx), state, |_| true), Ok(()), "{what}, its fee {}", tx.fee);
    }

    /// A chain with a reward of `seed`'s wallet for each of `coins`, and its view with that of `other`'s.
    pub fn begun(seed: &Seed, other: &Seed, coins: usize) -> (State, [Ledger; 2]) {
        let mut views = [seed, other].map(|seed| Ledger::new(Viewer::new(seed, 1)));
        let (mut state, miner) = (State::default(), keys::address(seed, 0));
        while views[0].notes.len() < coins {
            grows(&mut state, &mut views, &miner, vec![]);
        }
        (state, views)
    }

    /// A view of `seed`'s wallet with a note of three digits after its fee locked to it under `secret`, and its place.
    pub fn claimable(seed: &Seed, secret: [u8; 32]) -> (Ledger, String) {
        let (ours, to) = ([5; 32], [(keys::address(seed, 0), 569_000, [0; note::MEMO])]);
        let (mut state, mut views) = begun(&ours, seed, 1);
        let (hash, height) = (note::locked_by(LockHash::Sha256, &secret), state.height() + 100);
        let swap = Some(Swap::Lock { hash, with: LockHash::Sha256, height });
        let pay = Payment { to: &to, fee: 2 * tx::STEP, swap, ..Payment::default() };
        let (coin, path) = &views[0].notes[0];
        let lock = spent(&ours, &views[0], &(coin, *path), pay, 1);
        grows(&mut state, &mut views, &keys::address(&ours, 0), vec![lock]);
        let [_, view] = views;
        let place = view.notes[0].0.position.to_string();
        (view, place)
    }

    /// What `command` with `rest` makes of a note of `ledger`, its fee as the program sets it, or as it does while blocks are
    /// so full that it is `scale` times the floor.
    fn makes(command: &str, rest: &[&str], (seed, ledger): (&Seed, &Ledger), scale: u64, lot: u8) -> io::Result<Tx> {
        let (to, coin, swap) = made(command, rest, ledger)?;
        let coin = coin.unwrap();
        assert!(to.is_empty());
        let part = crate::chosen(ledger, Some(&coin), (0, 0), &[0], false)?.remove(0);
        let fee = if scale == 1 { part.1 } else { wallet::fee_alone(coin.0, 0, 0, ledger.newest(), scale).unwrap() };
        let tx = spent(seed, ledger, &coin, Payment { fee, swap, ..Payment::default() }, lot);
        assert!(admitted(&tx, ledger.end.height, scale).is_ok(), "{command}");
        assert_eq!(admitted(&tx, 510, scale).is_err(), money::stopped(510), "in a stop none is sent");
        Ok(tx)
    }

    /// What the notes below hold: the fee and what is left of it 1, 2, 3, 5, 7 and 8 digits that are not 0; two that the
    /// fee of each shape leaves with the digits of another; the fee alone; and one that does not hold it.
    const WORTH: [u64; 10] =
        [51_000, 58_000, 569_000, 12_353_000, 1_242_567, 12_353_678, 1_002_100, 1_118_100, tx::STEP, tx::STEP - 1];

    /// A note of each worth, claimed, taken back or taken from the savings by the command for it, makes a transaction that
    /// a node lets wait and a block takes.
    #[test]
    fn a_locked_note_s_spend_pays_the_fee_of_its_shape() {
        let (ours, theirs, folder) = ([5; 32], [8; 32], crate::tests::folder("coin-wallet-fees"));
        let (file, secret) = (folder.join("secret"), [9; 32]);
        std::fs::write(&file, wallet::lock_text('s', &secret)).unwrap();
        let (miner, seller, backup) = (keys::address(&ours, 0), keys::address(&theirs, 0), keys::address(&[7; 32], 0));
        let (mut state, mut views) = begun(&ours, &theirs, 3 * WORTH.len() + 1);
        let height = state.height() + MARGIN + 5;
        let hash = note::locked_by(LockHash::Sha256, &secret);
        let swaps = [Swap::Lock { hash, with: LockHash::Sha256, height }, Swap::Escrow { height }];
        let lock = |(i, (coin, path)): (usize, &Coin)| {
            let (value, fee) = (WORTH[i / 3], 2 * tx::STEP);
            let to =
                [(seller.clone(), value), (backup.clone(), escrow::LEAST)].map(|(to, sum)| (to, sum, [0; note::MEMO]));
            let pay = match swaps.get(i % 3).copied() {
                Some(swap) => Payment { to: &to[..=i % 3], fee, swap: Some(swap), ..Payment::default() },
                None => Payment { fee, save: Some((&backup, value)), ..Payment::default() },
            };
            spent(&ours, &views[0], &(coin, *path), pay, u8::try_from(i).unwrap())
        };
        let locks = views[0].notes[..3 * WORTH.len()].iter().enumerate().map(lock).collect();
        grows(&mut state, &mut views, &miner, locks);
        // The buyer releases every escrow in one payment.
        let secrets = views[0].escrows().into_iter().filter_map(|held| views[0].escrow_secret(held.place));
        let to: Vec<_> = secrets.map(|(of, _)| (seller.clone(), escrow::LEAST, escrow::memo(&of))).collect();
        assert_eq!(to.len(), WORTH.len());
        let (coin, path) = views[0].notes.iter().find(|(coin, _)| coin.note.lock.is_none()).unwrap();
        let pay = Payment { to: &to, fee: 8 * tx::STEP, ..Payment::default() };
        let release = spent(&ours, &views[0], &(coin, *path), pay, 99);
        grows(&mut state, &mut views, &miner, vec![release]);

        // What `asked` make of the locked notes of `seed`'s view: each waits at a node, or is refused by the wallet itself.
        let takes = |seed: &Seed, ledger: &Ledger, state: &State, asked: &[&str]| -> Vec<Tx> {
            let (mut txs, mut lot) = (vec![], 100);
            for (coin, _) in ledger.notes.iter().filter(|(coin, _)| coin.note.swap().is_some()) {
                let swapped = coin.note.swap().is_some_and(|lock| lock.hash == hash);
                let command = match (ledger.own(coin), *seed == ours, swapped) {
                    (true, true, _) => "take",
                    (true, false, true) => "swap-claim",
                    (true, false, false) => "escrow-claim",
                    (false, _, true) => "swap-refund",
                    (false, _, false) => "escrow-refund",
                };
                if !asked.contains(&command) {
                    continue;
                }
                let (place, worth) = (coin.position.to_string(), coin.note.value);
                let rest = [&place[..], file.to_str().unwrap()];
                let rest = &rest[..if command == "swap-claim" { 2 } else { 1 }];
                for scale in [1, 16].into_iter().filter(|scale| *scale == 1 || worth > 128 * tx::STEP) {
                    lot += 1;
                    let tx = match makes(command, rest, (seed, ledger), scale, lot) {
                        Ok(tx) => tx,
                        Err(e) => {
                            assert_eq!((worth, e.to_string()), (tx::STEP - 1, "too little".into()), "{command}");
                            continue;
                        }
                    };
                    waits(&tx, state, &format!("{command} of {worth}, {scale} times the floor"));
                    if scale == 1 {
                        txs.push(tx);
                    }
                }
            }
            assert_eq!(txs.len(), asked.len() * (WORTH.len() - 1), "every note that holds its fee");
            txs
        };
        let mut txs = takes(&theirs, &views[1], &state, &["swap-claim", "escrow-claim"]);
        txs.extend(takes(&ours, &views[0], &state, &["take"]));
        grows(&mut state.clone(), &mut [], &miner, txs);
        while views[0].end.height < height {
            grows(&mut state, &mut views, &miner, vec![]);
        }
        let txs = takes(&ours, &views[0], &state, &["swap-refund", "escrow-refund"]);
        grows(&mut state, &mut [], &miner, txs);
        std::fs::remove_dir_all(&folder).unwrap();
    }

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
