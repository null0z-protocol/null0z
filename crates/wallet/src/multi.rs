//! Coins at a k-of-n address (spec: "Multisignature addresses"): making the address from its members' public
//! addresses, a spend of its coins written to a file, each member signing that file in turn with its own words,
//! and sending it once `k` have. No member's words leave its machine; the file holds nothing secret.

use super::{ADDRESSES, follow, random, seed, t_address, units, usage};
use keys::TAddr;
use std::io::{self, Error, ErrorKind};
use tx::{Asset, Multi, TInput, TOutput, Tx};
use wallet::{Ledger, Viewer, coins};

/// Runs the command `command`, one of this file's, on the arguments after it.
pub fn command(command: &str, rest: &[&str]) -> io::Result<()> {
    match (command, rest) {
        ("multi-address", [k, file, members @ ..]) => address(k, file, members),
        ("multi-spend", [node, file, to, amount, out]) => spend(node, file, to, units(amount)?, out),
        ("multi-sign", [node, file]) => show(node, file),
        ("multi-sign", [node, file, code]) => sign(node, file, code, false),
        ("multi-sign", [node, file, code, "--carried"]) => sign(node, file, code, true),
        ("multi-send", [node, file]) => send(node, file),
        _ => usage(),
    }
}

/// Writes to `file` the address `k` of the members in the files `members` sign for, and prints it.
fn address(k: &str, file: &str, members: &[&str]) -> io::Result<()> {
    let k: u8 = k.parse().map_err(|_| ErrorKind::InvalidInput)?;
    let members: Vec<TAddr> = members.iter().map(|file| t_address(file)).collect::<io::Result<_>>()?;
    let unique = (1..members.len()).all(|i| !members[..i].contains(&members[i]));
    if k == 0 || usize::from(k) > members.len() || members.len() > tx::MULTI_MOST || !unique {
        return Err(Error::other(format!("k of n: 1 to n of at most {} members, each once", tx::MULTI_MOST)));
    }
    let lines: Vec<String> = std::iter::once(k.to_string()).chain(members.iter().map(wallet::t_text)).collect();
    std::fs::write(file, lines.join("\n") + "\n")?;
    println!("{}", wallet::t_text(&keys::t_multi(k, &members)));
    Ok(())
}

/// The address in a file `address` wrote: `k`, then the members in order.
fn multi(file: &str) -> io::Result<Multi> {
    let text = std::fs::read_to_string(file)?;
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let k = lines.next().and_then(|k| k.parse().ok()).ok_or(ErrorKind::InvalidData)?;
    let members = lines.map(wallet::t_parse).collect::<Option<_>>().ok_or(ErrorKind::InvalidData)?;
    Ok(Multi { k, members, signers: vec![] })
}

/// Writes to `file` a spend, not yet signed, of every coin at the address in `multi` that pays `amount` to the
/// address in `to` and the rest back to the address. Needs no words. The fee is the floor for
/// the public bytes the signed transaction will take.
fn spend(node: &str, multi_file: &str, to: &str, amount: u64, file: &str) -> io::Result<()> {
    let (multi, to) = (multi(multi_file)?, t_address(to)?);
    let address = multi.address();
    let watch = watch(node, address)?;
    let held: u64 = watch.public.iter().map(|coin| coin.value).sum();
    let input = |coin: &wallet::Public| TInput {
        tx: coin.tx,
        index: coin.index,
        key: [0; keys::T_KEY],
        other: [0; keys::T_ADDR],
        signature: [0; keys::T_SIGNATURE],
        locked: None,
        fallback: None,
        multi: Some(Multi { k: multi.k, members: multi.members.clone(), signers: vec![] }),
    };
    let mut tx = Tx {
        version: tx::VERSION,
        anchor: [0; 64],
        not_before: watch.end.height,
        reveal: [0; 32],
        pool: 0,
        moves: vec![],
        nullifiers: vec![],
        outputs: vec![],
        t_inputs: watch.public.iter().map(input).collect(),
        t_outputs: vec![TOutput { value: amount, t_addr: to }, TOutput { value: 0, t_addr: address }],
        fee: 0,
        proof: vec![],
        bond: None,
        carried: vec![],
        calls: vec![],
    };
    // Each input will carry `k - 1` signers more than it does now, each with its key and signature.
    let signer = 1 + keys::T_KEY + keys::T_ADDR + keys::T_SIGNATURE + tx::FALLBACK;
    // Each signer's SLH-DSA leave is carried once, by the first input.
    let signers =
        tx.t_inputs.len() * (usize::from(multi.k) - 1) * (signer - tx::FALLBACK) + usize::from(multi.k) * tx::FALLBACK;
    tx.fee = tx::fee_floor(0, tx.transparent() + signers);
    let change = held.checked_sub(amount).and_then(|left| left.checked_sub(tx.fee));
    let Some(change) = change.filter(|_| !tx.t_inputs.is_empty()) else {
        return Err(Error::other(format!("the address holds {}", coins(held))));
    };
    tx.t_outputs[1].value = change;
    tx.t_outputs.retain(|out| out.value > 0);
    write(file, &tx)?;
    let k = multi.k;
    println!(
        "{} coins, paying {} and a fee of {}; {k} of the members sign it",
        tx.t_inputs.len(),
        coins(amount),
        coins(tx.fee)
    );
    Ok(())
}

/// The plain coins at `address` on the chain the node at `node` follows. Needs no words.
fn watch(node: &str, address: TAddr) -> io::Result<Ledger> {
    let mut watch = Ledger::new(Viewer::new(&[0; 32], 0));
    watch.t_addrs = vec![address];
    Ok(follow(None, watch, false, (node, false), randomx::work())?.0)
}

/// Which of the inputs of `tx` are not plain coins of its address on the chain the node at `node` follows: a
/// coin that carries a token or an object, or no coin of the address at all.
///
/// The file says nothing of what its inputs carry, and whoever wrote the file could say anything. A spend that
/// takes in a coin carrying a token or an object and names it in no output destroys it; where the address is
/// the issuer, the chain allows that. So a member is told of each such input by its own view of the chain.
fn strange(node: &str, tx: &Tx) -> io::Result<Vec<usize>> {
    let address = tx.t_inputs.first().and_then(|input| input.multi.as_ref()).map(Multi::address);
    Ok(beside(&watch(node, address.ok_or(ErrorKind::InvalidData)?)?.public, &tx.t_inputs))
}

/// Which of `inputs`, by their places, are none of the plain `coins`.
fn beside(coins: &[wallet::Public], inputs: &[TInput]) -> Vec<usize> {
    let plain = |input: &TInput| coins.iter().any(|coin| (coin.tx, coin.index) == (input.tx, input.index));
    (0..inputs.len()).filter(|i| !plain(&inputs[*i])).collect()
}

/// Shows what the spend in `file` pays, and the code that signs it: a member signs only a spend it has seen
///, not whatever file a coordinator hands it.
fn show(node: &str, file: &str) -> io::Result<()> {
    let tx = read(file)?;
    let (back, strange) =
        (tx.t_inputs.first().and_then(|input| input.multi.as_ref()).map(Multi::address), strange(node, &tx)?);
    println!("spends {} coins of the address", tx.t_inputs.len());
    for i in &strange {
        println!("coin {} carries a token or an object, or is not a coin of this address", i + 1);
    }
    for (index, out) in tx.t_outputs.iter().enumerate() {
        let to = if Some(out.t_addr) == back { "back to the address".to_owned() } else { wallet::t_text(&out.t_addr) };
        println!("pays {} to {to}", coins(out.value));
        // What the output carries, whole: a member of an issuer's address signs what is made of its tokens and
        // objects, so it sees each one. What the coins spent carried is not in the file; the chain refuses a
        // spend that drops or changes any of it without its issuer.
        match tx.carried.iter().find(|(output, _)| usize::from(*output) == index) {
            Some((_, Asset::Token(token, amount))) => {
                let (name, issuer) = (super::release::hex(&token.name), wallet::t_text(&token.issuer));
                println!("  and with it {amount} of the token {name} of {issuer}{}", marked(token.marks));
            }
            Some((_, Asset::Object { issuer, marks, data })) => {
                let (bytes, issuer) = (super::release::hex(data), wallet::t_text(issuer));
                println!("  and with it an object of {issuer}{}, {} bytes: {bytes}", marked(*marks), data.len());
            }
            None => {}
        }
    }
    println!("fee {}", coins(tx.fee));
    let carried = if strange.is_empty() { "" } else { " --carried" };
    println!("to sign it: wallet multi-sign {node} {file} {}{carried}", code(&tx));
    Ok(())
}

/// The code that names a spend when a member signs it: the first 16 bytes of its ID, in hex, so a coordinator
/// cannot find a second spend with the same code (2^64 work, not 2^32:).
fn code(tx: &Tx) -> String {
    super::release::hex(&tx.id()[..16])
}

/// The marks of a token or an object, as a signer reads them.
fn marked(marks: u8) -> &'static str {
    match marks {
        0 => "",
        tx::PUBLIC_ONLY => " (Public only)",
        _ => " (Freezable, Public only)",
    }
}

/// Signs the spend in `file` with this wallet's key among the members, in the members' order beside the others
/// who have signed, and writes it back, if `code` is the one [`show`] gave for it. A spend with an input that
/// is no plain coin of the address ([`strange`]) is signed only with `carried`, the member's word that it saw so.
fn sign(node: &str, file: &str, code: &str, carried: bool) -> io::Result<()> {
    let mut tx = read(file)?;
    if code != self::code(&tx) {
        return Err(Error::other("the spend in the file is not the one shown: run multi-sign without the code"));
    }
    if !carried && !strange(node, &tx)?.is_empty() {
        let wrong = "a coin it spends carries a token or an object, or is not a coin of this address: run \
                     multi-sign without the code to see which, and sign with --carried if that is meant";
        return Err(Error::other(wrong));
    }
    let seed = seed()?;
    let id = tx.id();
    let first = tx.t_inputs.first().and_then(|input| input.multi.as_ref()).ok_or(ErrorKind::InvalidData)?;
    let (k, members) = (first.k, first.members.clone());
    let keys = (0..ADDRESSES).map(|index| keys::transparent(&seed, index));
    let keys = keys.into_iter().find(|keys| members.contains(&keys::t_address(keys)));
    let keys = keys.ok_or_else(|| Error::other("this wallet is not one of the members"))?;
    let mine: tx::Second =
        (*keys.ml_dsa.verification_key.as_ref(), keys::t_other(&keys), keys::t_sign(&keys, &id, *random()?));
    let leave = tx::Fallback::sign(&keys, &id, *random()?);
    let mut count = 0;
    for (i, input) in tx.t_inputs.iter_mut().enumerate() {
        let multi = input.multi.as_mut().ok_or(ErrorKind::InvalidData)?;
        let mut all: Vec<_> = multi.signers.drain(..).map(|(second, fallback)| (*second, fallback)).collect();
        if input.key != [0; keys::T_KEY] {
            all.insert(0, ((input.key, input.other, input.signature), input.fallback.take()));
        }
        all.retain(|(signer, _)| keys::t_addr(&signer.0, &signer.1) != keys::t_address(&keys));
        all.push((mine, Some(leave.clone())));
        all.sort_by_key(|(signer, _)| multi.place(&signer.0, &signer.1));
        if all.len() > usize::from(k) {
            return Err(Error::other(format!("{k} have signed already")));
        }
        let mut all = all.into_iter();
        let ((key, other, signature), fallback) = all.next().ok_or(ErrorKind::InvalidData)?;
        (input.key, input.other, input.signature, input.fallback) = (key, other, signature, fallback);
        multi.signers = all.map(|(signer, fallback)| (Box::new(signer), fallback)).collect();
        // Every input names the same members, so their leaves ride on the first alone.
        if i > 0 {
            input.fallback = None;
            multi.signers.iter_mut().for_each(|(_, leave)| *leave = None);
        }
        count = multi.signers.len() + 1;
    }
    write(file, &tx)?;
    println!("signed: {count} of the {k} it needs");
    Ok(())
}

/// Sends the spend in `file` to the node at `node` once `k` members have signed it.
fn send(node: &str, file: &str) -> io::Result<()> {
    let tx = read(file)?;
    let short = tx
        .t_inputs
        .iter()
        .filter_map(|input| input.multi.as_ref())
        .any(|multi| multi.signers.len() + 1 < usize::from(multi.k));
    if short || tx.t_inputs.iter().any(|input| input.key == [0; keys::T_KEY]) {
        return Err(Error::other("not yet signed by enough members"));
    }
    // The link follows the chain first: a path of relays is drawn from the registrations it shows.
    let (_, mut link, _) = follow(None, Ledger::new(Viewer::new(&[0; 32], 0)), false, (node, false), randomx::work())?;
    link.send(tx, *random()?)?;
    println!("sent; the chain takes it from block {} on", tx::MULTI_FROM);
    Ok(())
}

/// The spend in `file`, as hex.
fn read(file: &str) -> io::Result<Tx> {
    let text = std::fs::read_to_string(file)?;
    let text = text.trim();
    let byte = |i: usize| text.get(2 * i..2 * i + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok());
    let bytes: Vec<u8> = (0..text.len() / 2).map(byte).collect::<Option<_>>().ok_or(ErrorKind::InvalidData)?;
    Ok(Tx::decode(&bytes).ok_or(ErrorKind::InvalidData)?)
}

/// Writes `tx` to `file` as hex.
fn write(file: &str, tx: &Tx) -> io::Result<()> {
    std::fs::write(file, super::release::hex(&tx.encode()) + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A member is told of every coin a spend takes in that its own view of the chain does not show as a plain
    /// coin of the address: one that carries a token or an object is not among them (`wallet::transparent`).
    #[test]
    fn a_coin_that_is_no_plain_coin_of_the_address_is_named_to_who_signs() {
        let coin = |tx: u8, index| wallet::Public { tx: [tx; 64], index, address: 0, value: 5 };
        let input = |tx: u8, index| TInput {
            tx: [tx; 64],
            index,
            key: [0; keys::T_KEY],
            other: [0; keys::T_ADDR],
            signature: [0; keys::T_SIGNATURE],
            locked: None,
            fallback: None,
            multi: None,
        };
        let coins = [coin(1, 0), coin(2, 3)];
        let spent = |places: &[(u8, u32)]| places.iter().map(|(tx, index)| input(*tx, *index)).collect::<Vec<_>>();
        assert_eq!(beside(&coins, &spent(&[(2, 3), (1, 0)])), [0usize; 0]);
        assert_eq!(beside(&coins, &spent(&[(1, 0), (1, 1), (2, 3), (3, 0)])), [1, 3]);
    }
}
