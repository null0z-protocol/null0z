//! A person's word to a contract (`docs/contracts.md`): the signature a contract's code checks, made with the key of
//! one of the wallet's transparent addresses over the contract and the transaction (`contract::kit::word`). As a
//! member of a k-of-n address does, the person first sees what the transaction in the file pays and which contracts
//! it calls, and signs only the one shown, by its code. The signature and the key go last among the call's
//! arguments, where the kit's contracts read a word. A word names the transaction, so it is given last: a change
//! to the transaction after it voids it.

use super::multi::{outputs, read, write};
use super::{number, random, transparent, usage};
use keys::TAddr;
use std::io::{self, Error};
use tx::Tx;

/// `contract-word <file>` shows the transaction in the file; `contract-word <file> <call> <address index> <code>`
/// gives the word of that address to the contract of that call, numbered from 1 as shown.
pub fn command(rest: &[&str]) -> io::Result<()> {
    match rest {
        [file] => show(file),
        [file, call, index, code] => sign(file, number(call)?, index, code),
        _ => usage(),
    }
}

fn show(file: &str) -> io::Result<()> {
    let tx = read(file)?;
    outputs(&tx, None);
    for (call, called) in (1..).zip(&tx.calls) {
        let contract = keys::t_contract(&called.code);
        println!("call {call}: the contract {}", wallet::t_text(&contract));
        println!("to give it a word: wallet contract-word {file} {call} <address index> {}", code(&contract, &tx));
    }
    Ok(())
}

fn sign(file: &str, call: usize, index: &str, code: &str) -> io::Result<()> {
    let mut tx = read(file)?;
    let id = tx.id();
    let contract = call.checked_sub(1).and_then(|i| tx.calls.get(i)).map(|called| keys::t_contract(&called.code));
    let contract = contract.ok_or_else(|| Error::other("no such call"))?;
    if code != self::code(&contract, &tx) {
        return Err(Error::other(
            "the transaction or the contract in the file is not the one shown: run contract-word with the file alone",
        ));
    }
    let keys = transparent(index)?;
    let signature = keys::contract_sign(&keys, &contract::kit::word(&contract, &id), *random()?);
    let called = &mut tx.calls[call - 1];
    called.args.extend([signature.to_vec(), keys.ml_dsa.verification_key.as_ref().to_vec()]);
    write(file, &tx)?;
    println!("the word of address {index} is in call {call}, to the contract {}", wallet::t_text(&contract));
    Ok(())
}

/// The code that names the word a person gives: the first 16 bytes of what is signed, in hex. A call's code is not
/// in the transaction's ID, so a code of the ID alone would let the file's contract change between showing and
/// signing, and the word go to a contract never shown.
fn code(contract: &TAddr, tx: &Tx) -> String {
    super::release::hex(&contract::kit::word(contract, &tx.id())[..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file whose call is given other code after it was shown has another code: the word is not given to a
    /// contract the person never saw, though the transaction's ID is the same.
    #[test]
    fn a_word_names_the_contract_shown_as_well_as_the_transaction() {
        let calling = |code: &[u8]| Tx {
            version: tx::VERSION,
            anchor: [0; 64],
            not_before: 1,
            reveal: [0; 32],
            pool: 0,
            nullifiers: vec![],
            outputs: vec![],
            moves: vec![],
            t_inputs: vec![],
            t_outputs: vec![],
            fee: 1,
            proof: vec![],
            bond: None,
            carried: vec![],
            calls: vec![tx::Called { code: code.to_vec(), args: vec![] }],
            full: None,
            seals: vec![],
        };
        let (tx, swapped) = (calling(b"shown"), calling(b"other"));
        assert_eq!(tx.id(), swapped.id(), "a call's code is not in the ID");
        let contract = |tx: &Tx| keys::t_contract(&tx.calls[0].code);
        assert_ne!(code(&contract(&tx), &tx), code(&contract(&swapped), &swapped));
    }
}
