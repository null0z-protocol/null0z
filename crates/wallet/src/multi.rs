//! Coins at a k-of-n address (spec: "Multisignature addresses"): making the address from its members' public
//! addresses, a spend of its coins written to a file, each member signing that file in turn with its own words,
//! and sending it once `k` have. No member's words leave its machine; the file holds nothing secret.

use super::{ADDRESSES, follow, open_units, random, seed, t_address, usage};
use keys::TAddr;
use std::cmp::Reverse;
use std::io::{self, Error, ErrorKind};
use tx::{Asset, Multi, TInput, TOutput, Tx};
use wallet::{Ledger, Viewer, coins};

/// Runs the command `command`, one of this file's, on the arguments after it.
pub fn command(command: &str, rest: &[&str]) -> io::Result<()> {
    match (command, rest) {
        ("multi-address", [k, file, members @ ..]) => address(k, file, members),
        ("multi-spend", [node, file, to, amount, out]) => spend(node, file, to, open_units(amount)?, out),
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

/// The most public bytes of a spend: a relay's largest packet carries it with the rest of the transaction.
const ROOM: usize = route::MOST - 1_000;

/// The public bytes of a spend of `coins` coins of the address of `multi` to two outputs, once `k` members have signed
/// it. Each signer's SLH-DSA leave is carried once, by the first input.
fn bytes(multi: &Multi, coins: usize) -> usize {
    let signer = 1 + keys::T_KEY + keys::T_ADDR + keys::T_SIGNATURE;
    let rest = 3 + keys::T_ADDR * multi.members.len() + usize::from(multi.k).saturating_sub(1) * signer;
    tx::open_bytes(coins, 0, 2, 0) + coins * rest + usize::from(multi.k) * tx::FALLBACK
}

/// The fewest of `coins`, the largest first, that pay `amount` from the address of `multi`, and the fee: the floor for
/// the public bytes they take, and the rest where an output cannot hold so little. A coin worth less than its place is
/// never one of them, so whoever pays the address many small ones stops no spend. If none do, the most one spend pays,
/// in the coins `ROOM` holds.
fn chosen(coins: &mut [wallet::Public], multi: &Multi, amount: u64) -> Result<(usize, u64), u64> {
    coins.sort_by_key(|coin| Reverse(coin.value));
    let (mut held, mut most) = (0u64, 0);
    for (coin, n) in coins.iter().zip(1..).take_while(|(_, n)| bytes(multi, *n) <= ROOM) {
        let fee = tx::fee_floor(0, bytes(multi, n));
        held = held.saturating_add(coin.value);
        let Some(pays) = held.checked_sub(fee) else { continue };
        if let Some(left) = pays.checked_sub(amount) {
            return Ok((n, fee + wallet::crumbs(left)));
        }
        most = most.max(pays);
    }
    Err(most)
}

/// Writes to `file` a spend, not yet signed, that pays `amount` to the address in `to` from the coins at the address
/// in `multi`, as few as pay it ([`chosen`]), and the rest back to the address. Needs no words.
fn spend(node: &str, multi_file: &str, to: &str, amount: u64, file: &str) -> io::Result<()> {
    let (multi, to) = (multi(multi_file)?, t_address(to)?);
    let address = multi.address();
    let mut watch = watch(node, address)?;
    let all: u64 = watch.public.iter().map(|coin| coin.value).sum();
    let (count, fee) = chosen(&mut watch.public, &multi, amount).map_err(|most| {
        Error::other(format!("the address holds {}, and one spend pays {} of it at most", coins(all), coins(most)))
    })?;
    let spent = &watch.public[..count];
    let change = spent.iter().map(|coin| coin.value).sum::<u64>() - amount - fee;
    let input = |coin: &wallet::Public| TInput {
        tx: coin.tx,
        index: coin.index,
        key: [0; keys::T_KEY].into(),
        other: [0; keys::T_ADDR],
        signature: [0; keys::T_SIGNATURE].into(),
        locked: None,
        fallback: None,
        multi: Some(Multi { k: multi.k, members: multi.members.clone(), signers: vec![] }),
        unsigned: None,
    };
    let outputs = [TOutput { value: amount, t_addr: to }, TOutput { value: change, t_addr: address }];
    let tx = spending(spent.iter().map(input).collect(), outputs, fee, watch.end.height);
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

/// The transaction that spends `t_inputs` to those of `outputs` worth anything, from the block at `height` on.
fn spending(t_inputs: Vec<TInput>, outputs: [TOutput; 2], fee: u64, height: u64) -> Tx {
    Tx {
        version: tx::VERSION,
        anchor: [0; 64],
        not_before: height,
        reveal: [0; 32],
        pool: 0,
        moves: vec![],
        nullifiers: vec![],
        outputs: vec![],
        t_inputs,
        t_outputs: outputs.into_iter().filter(|out| out.value > 0).collect(),
        fee,
        proof: vec![],
        bond: None,
        carried: vec![],
        calls: vec![],
        full: None,
        seals: vec![],
    }
}

/// The plain coins at `address` on the chain the node at `node` follows. Needs no words.
fn watch(node: &str, address: TAddr) -> io::Result<Ledger> {
    let mut watch = Ledger::new(Viewer::new(&[0; 32], 0));
    watch.t_addrs = vec![address];
    Ok(follow(None, watch, false, (node, false), randomx::work_on(wallet::checkers()))?.0)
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
    let tx = own(read(file)?)?;
    let (back, strange) =
        (tx.t_inputs.first().and_then(|input| input.multi.as_ref()).map(Multi::address), strange(node, &tx)?);
    println!("spends {} coins of the address", tx.t_inputs.len());
    for i in &strange {
        println!("coin {} carries a token or an object, or is not a coin of this address", i + 1);
    }
    outputs(&tx, back);
    let carried = if strange.is_empty() { "" } else { " --carried" };
    println!("to sign it: wallet multi-sign {node} {file} {}{carried}", code(&tx));
    Ok(())
}

/// Prints what `tx` pays in the open, each output with what it carries, and its fee; `back`, the address that
/// spends, is named as such.
pub(super) fn outputs(tx: &Tx, back: Option<TAddr>) {
    for (index, out) in tx.t_outputs.iter().enumerate() {
        let to = if Some(out.t_addr) == back { "back to the address".to_owned() } else { wallet::t_text(&out.t_addr) };
        println!("pays {} to {to}", coins(out.value));
        // What the output carries, whole: a member of an issuer's address signs what is made of its tokens and
        // objects, so it sees each one. What the coins spent carried is not in the file; the chain refuses a
        // spend that drops or changes any of it without its issuer.
        if let Some(asset) = tx.carried_by(index) {
            println!("  and with it {}", described(asset));
        }
    }
    println!("fee {}", coins(tx.fee));
}

/// The code that names a spend when a member signs it: the first 16 bytes of its ID, in hex, so a coordinator
/// cannot find a second spend with the same code (2^64 work, not 2^32:).
fn code(tx: &Tx) -> String {
    super::release::hex(&tx.id()[..16])
}

/// A token's amount as its places show it: 1,050 with 2 places is 10.50.
pub(super) fn placed(amount: u64, places: u8) -> String {
    let places = usize::from(places);
    let digits = format!("{amount:0>width$}", width = places + 1);
    let (whole, part) = digits.split_at(digits.len() - places);
    if part.is_empty() { whole.to_owned() } else { format!("{whole}.{part}") }
}

/// The amount [`placed`] writes as `text`, or `None` if it is none of a token with that many places.
pub(super) fn unplaced(text: &str, places: u8) -> Option<u64> {
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    let digits = |text: &str| text.bytes().all(|digit| digit.is_ascii_digit());
    let fits = !whole.is_empty() && digits(whole) && digits(part) && part.len() <= usize::from(places);
    fits.then(|| format!("{whole}{part:0<width$}", width = usize::from(places)).parse().ok())?
}

/// A token's amount or an object, whole, with its issuer and marks, and what an NFT's data says.
pub(super) fn described(asset: &Asset) -> String {
    match asset {
        Asset::Token(token, amount) => {
            let (name, issuer) = (super::release::hex(&token.name), wallet::t_text(&token.issuer));
            format!("{} of the token {name} of {issuer}{}", placed(*amount, token.places), marked(token.marks))
        }
        Asset::Object { issuer, marks, data } => {
            let (bytes, issuer) = (super::release::hex(data), wallet::t_text(issuer));
            let says = nft::Form::read(data).map_or_else(String::new, |(form, _)| {
                let (card, from) = (super::release::hex(&form.card), form.from);
                let from = if from.is_empty() { from } else { format!(" at {from}") };
                format!("; the NFT {} of kind {}, its card {card}{from}", form.number, form.kind)
            });
            format!("an object of {issuer}{}, {} bytes: {bytes}{says}", marked(*marks), data.len())
        }
    }
}

/// The marks of a token or an object, as a signer reads them.
pub(super) fn marked(marks: u8) -> &'static str {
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
    let mut tx = own(read(file)?)?;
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
        if *input.key != [0; keys::T_KEY] {
            all.insert(0, ((*input.key, input.other, *input.signature), input.fallback.take()));
        }
        all.retain(|(signer, _)| keys::t_addr(&signer.0, &signer.1) != keys::t_address(&keys));
        all.push((mine, Some(leave.clone())));
        all.sort_by_key(|(signer, _)| multi.place(&signer.0, &signer.1));
        if all.len() > usize::from(k) {
            return Err(Error::other(format!("{k} have signed already")));
        }
        let mut all = all.into_iter();
        let ((key, other, signature), fallback) = all.next().ok_or(ErrorKind::InvalidData)?;
        (input.key, input.other, input.signature, input.fallback) = (key.into(), other, signature.into(), fallback);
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
    if short || tx.t_inputs.iter().any(|input| *input.key == [0; keys::T_KEY]) {
        return Err(Error::other("not yet signed by enough members"));
    }
    // The link follows the chain first: a path of relays is drawn from the registrations it shows.
    let (_, mut link, _) = follow(
        None,
        Ledger::new(Viewer::new(&[0; 32], 0)),
        false,
        (node, false),
        randomx::work_on(wallet::checkers()),
    )?;
    link.send(tx, *random()?)?;
    println!("sent");
    Ok(())
}

/// The transaction in `file`, as hex, if it is one [`outputs`] shows whole.
pub(super) fn read(file: &str) -> io::Result<Tx> {
    let text = std::fs::read_to_string(file)?;
    let text = text.trim();
    let byte = |i: usize| text.get(2 * i..2 * i + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok());
    let bytes: Vec<u8> = (0..text.len() / 2).map(byte).collect::<Option<_>>().ok_or(ErrorKind::InvalidData)?;
    open(Tx::decode(&bytes).ok_or(ErrorKind::InvalidData)?)
}

/// `tx`, if it only pays in the open: what goes into notes, a bond or a full contract could not be shown to who signs it.
fn open(tx: Tx) -> io::Result<Tx> {
    if tx.shielded() || tx.bond.is_some() || tx.full.is_some() {
        return Err(Error::other("the transaction in the file does more than pay in the open"));
    }
    Ok(tx)
}

/// `tx`, if it calls no contract: a call runs for a contract's coin, and each a member signs for is the address's.
fn own(tx: Tx) -> io::Result<Tx> {
    if tx.calls.is_empty() { Ok(tx) } else { Err(Error::other("the transaction in the file calls contracts")) }
}

/// Writes `tx` to `file` as hex.
pub(super) fn write(file: &str, tx: &Tx) -> io::Result<()> {
    std::fs::write(file, super::release::hex(&tx.encode()) + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tokens_amount_is_shown_with_its_places() {
        let shown = [(1_050, 2), (5, 2), (18, 0), (0, 0), (1, 18)].map(|(amount, places)| placed(amount, places));
        assert_eq!(shown, ["10.50", "0.05", "18", "0", "0.000000000000000001"]);
        assert_eq!(placed(u64::MAX, 18), "18.446744073709551615");
        for (amount, places) in [(1_050, 2), (5, 2), (18, 0), (1, 18), (u64::MAX, 18)] {
            assert_eq!(unplaced(&placed(amount, places), places), Some(amount));
        }
        assert_eq!((unplaced("7", 2), unplaced("7.5", 2)), (Some(700), Some(750)));
        for text in ["", ".5", "1.234", "-1", "+1", "1e3", "1 ", "18.446744073709551616"] {
            assert_eq!(unplaced(text, if text.len() > 9 { 18 } else { 2 }), None, "{text}");
        }
    }

    #[test]
    fn an_object_is_shown_whole_and_an_nft_with_its_number_and_card() {
        let thing = |data: Vec<u8>| Asset::Object { issuer: [1; keys::T_ADDR], marks: tx::PUBLIC_ONLY, data };
        let issuer = wallet::t_text(&[1; keys::T_ADDR]);
        let plain = format!("an object of {issuer} (Public only), 2 bytes: 0107");
        assert_eq!(described(&thing(vec![1, 7])), plain);
        let form = |from: &str| nft::Form { kind: 3, number: 412, card: [7; 64], from: from.into() };
        let said = |from| described(&thing(form(from).data(&[5]).unwrap()));
        let card = "07".repeat(64);
        assert!(said("").ends_with(&format!("05; the NFT 412 of kind 3, its card {card}")), "{}", said(""));
        let from = "https://files.example/boats/";
        assert!(said(from).ends_with(&format!("its card {card} at {from}")), "{}", said(from));
    }

    #[test]
    fn a_file_whose_payment_cannot_be_shown_whole_is_not_read() {
        let pays = || spending(vec![], [1, 2].map(|to| TOutput { value: 1_000, t_addr: [to; keys::T_ADDR] }), 1_000, 0);
        assert!(open(pays()).is_ok());
        assert!(open(Tx { nullifiers: vec![[1; 64]], ..pays() }).is_err(), "its coins may go into notes");
        let full = tx::Full {
            to: tx::To::At([9; keys::T_ADDR]),
            words: vec![],
            coins: 0,
            lays: 0,
            gives: vec![],
            back: [9; keys::T_ADDR],
            least: (0, vec![]),
            until: 9,
            most: 0,
            names: tx::full::Names::new(),
        };
        assert!(open(Tx { full: Some(full), ..pays() }).is_err(), "they may go to a full contract");
        let calls = vec![tx::Called { code: vec![1], args: vec![] }];
        assert!(own(pays()).is_ok() && own(Tx { calls, ..pays() }).is_err());
    }

    /// A member is told of every coin a spend takes in that its own view of the chain does not show as a plain
    /// coin of the address: one that carries a token or an object is not among them (`wallet::transparent`).
    #[test]
    fn a_coin_that_is_no_plain_coin_of_the_address_is_named_to_who_signs() {
        let coin = |tx: u8, index| wallet::Public { tx: [tx; 64], index, address: 0, value: 5 };
        let input = |tx: u8, index| TInput {
            tx: [tx; 64],
            index,
            key: [0; keys::T_KEY].into(),
            other: [0; keys::T_ADDR],
            signature: [0; keys::T_SIGNATURE].into(),
            locked: None,
            fallback: None,
            multi: None,
            unsigned: None,
        };
        let coins = [coin(1, 0), coin(2, 3)];
        let spent = |places: &[(u8, u32)]| places.iter().map(|(tx, index)| input(*tx, *index)).collect::<Vec<_>>();
        assert_eq!(beside(&coins, &spent(&[(2, 3), (1, 0)])), [0usize; 0]);
        assert_eq!(beside(&coins, &spent(&[(1, 0), (1, 1), (2, 3), (3, 0)])), [1, 3]);
    }

    #[test]
    fn a_spend_takes_the_fewest_coins_the_largest_first_and_never_more_than_a_relays_packet_holds() {
        let coin = |index, value| wallet::Public { tx: [1; 64], index, address: 0, value };
        let multi = |k, n: u8| Multi { k, members: (0..n).map(|i| [i; keys::T_ADDR]).collect(), signers: vec![] };
        // Many coins of 1 unit, which anyone may pay the address, are in no spend's way.
        let mut coins: Vec<_> = (0..1_000).map(|i| coin(i, 1)).collect();
        coins.extend([coin(2_000, 40_000), coin(2_001, 90_000)]);
        let of = multi(2, 3);
        // One coin, its members and the signature beside the first, and the two leaves: 74,831 bytes, 10 steps.
        assert_eq!((bytes(&of, 1), bytes(&of, 2) - bytes(&of, 1)), (74_831, 14_751));
        assert_eq!(chosen(&mut coins, &of, 80_000), Ok((1, 10_000)));
        assert_eq!((coins[0].index, coins[1].index), (2_001, 2_000));
        assert_eq!(chosen(&mut coins, &of, 80_001), Ok((2, 12_000)));
        assert_eq!(chosen(&mut coins, &of, 79_001), Ok((1, 10_999)), "no change of 999: it is fee");
        assert_eq!(chosen(&mut coins, &of, 118_001), Err(118_000), "the small ones add less than they cost");
        assert_eq!(chosen(&mut coins, &of, 0), Ok((1, 10_000)));
        assert_eq!(chosen(&mut [coin(0, 9_999)], &of, 0), Err(0), "less than its fee");
        assert_eq!(chosen(&mut [], &of, 5), Err(0));
        // The most a packet holds, each spend signed by `k`: as large as it was reckoned, and a packet takes it.
        for (k, n) in [(1, 1), (2, 3), (5, 9), (16, 16)] {
            let of = multi(k, n);
            let mut coins: Vec<_> = (0..200).map(|i| coin(i, 1_000_000)).collect();
            let most = chosen(&mut coins, &of, u64::MAX).unwrap_err();
            let (count, fee) = chosen(&mut coins, &of, most).unwrap();
            assert_eq!(most, 1_000_000 * u64::try_from(count).unwrap() - fee);
            assert!(bytes(&of, count) <= ROOM && bytes(&of, count + 1) > ROOM);
            let leave = || {
                let signature = vec![0; keys::T_FALLBACK].try_into().unwrap();
                Box::new(tx::Fallback { key: [0; 64], enroll: [[0; 64]; 2], signature })
            };
            let input = |i: usize| TInput {
                tx: [1; 64],
                index: 0,
                key: [0; keys::T_KEY].into(),
                other: [0; keys::T_ADDR],
                signature: [0; keys::T_SIGNATURE].into(),
                locked: None,
                fallback: (i == 0).then(leave),
                unsigned: None,
                multi: Some(Multi {
                    k,
                    members: of.members.clone(),
                    signers: (1..k)
                        .map(|_| {
                            let second = ([0; keys::T_KEY], [0; keys::T_ADDR], [0; keys::T_SIGNATURE]);
                            (Box::new(second), (i == 0).then(leave))
                        })
                        .collect(),
                }),
            };
            let mut tx = spending(
                vec![],
                [TOutput { value: 1, t_addr: [1; keys::T_ADDR] }, TOutput { value: 1, t_addr: [2; keys::T_ADDR] }],
                fee,
                0,
            );
            tx.t_inputs = (0..count).map(input).collect();
            assert_eq!(tx.transparent(), bytes(&of, count));
            assert!(peer::Message::Stem(Box::new(tx), 0).encode().len() <= route::MOST);
        }
    }
}
