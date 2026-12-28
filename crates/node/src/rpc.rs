//! The calls an exchange makes of a Bitcoin node, under Bitcoin's names, for the transparent pool
//! (docs/exchanges.md): JSON-RPC over HTTP, as Bitcoin Core answers it. Taken from this computer alone and
//! only with the cookie: `__cookie__` and 32 random bytes in hex, written fresh at each start to the file `.cookie`
//! in the node's directory and given as HTTP Basic authentication, as Bitcoin Core's cookie is. The node holds no
//! wallet: addresses and payments are the wallet program's. IDs are 64 bytes, so hashes are 128 hex digits;
//! amounts are in NLZ, as Bitcoin's are in BTC.
//!
//! `getblockcount`, `getbestblockhash`, `getblockhash <height>`, `getblock <hash> [verbosity]` (0 the block's
//! bytes, 1 its transactions' IDs, 2 each with its transparent inputs and outputs and its count of shielded ones),
//! `getblockchaininfo`, `gettxout <txid> <n>` (an unspent transparent output), `sendrawtransaction <hex>` (stamped
//! here, then sent on), `validateaddress <address>` (transparent, or unified for its transparent receiver),
//! `estimatesmartfee` (the floor of a transaction with two outputs, not a rate a kilobyte), `getmempoolinfo`,
//! `getconnectioncount`, `getnetworkinfo`, `getmininginfo` and `getnetworkhashps` (the hashes a block takes over
//! the seconds it is meant to take).
//! Provisional.

use crate::{Node, hex, lock, random};
use rpc::{Json, coins, quote, unhex};
use std::io;
use std::net::TcpListener;
use std::path::Path;
use tx::{Proved, Tx};

/// Writes a new cookie to `.cookie` in `dir`, then answers at `listener`, one connection at a time, until the
/// listener fails.
pub fn serve<W, P>(node: &Node<W, P>, listener: &TcpListener, dir: &Path) -> io::Error
where
    W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
    P: Fn(Proved<'_>) -> bool + Sync,
{
    match random::<32>() {
        Ok(secret) => {
            rpc::serve(listener, &dir.join(".cookie"), &secret, |method, params| called(node, method, params))
        }
        Err(e) => e,
    }
}

/// The result of `method` with `params` as JSON, or Bitcoin's error code and why there is none.
pub(crate) fn called<W, P>(node: &Node<W, P>, method: Option<&str>, params: &Json) -> Result<String, (i32, String)>
where
    W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
    P: Fn(Proved<'_>) -> bool + Sync,
{
    let wrong = |why: &str| (-8, why.to_owned());
    let (difficulty, waiting, peers) = node.status();
    let forks = lock(&node.forks);
    let state = forks.state();
    // Blocks are counted: the height of each, until relays make them. The state counts the next one too; block 0 is
    // there from the node's first start.
    let (tip, last) = (quote(&hex(&state.tip())), state.blocks().saturating_sub(1));
    match method {
        Some("getblockcount") => Ok(last.to_string()),
        Some("getbestblockhash") => Ok(tip),
        Some("getblockchaininfo") => {
            let chain = quote(&String::from_utf8_lossy(tx::NETWORK));
            Ok(format!(
                r#"{{"chain":{chain},"blocks":{last},"headers":{last},"bestblockhash":{tip},"difficulty":{difficulty},"pruned":false}}"#
            ))
        }
        Some("getblockhash") => {
            let height = params.param(0).number().ok_or_else(|| wrong("a height"))?;
            let id = usize::try_from(height).ok().and_then(|height| forks.at(height));
            Ok(quote(&hex(&id.ok_or((-8, "Block height out of range".to_owned()))?)))
        }
        Some("getblock") => {
            let id = digest(params.param(0)).ok_or_else(|| wrong("a block hash"))?;
            let block = forks.light(&id).ok_or((-5, "Block not found".to_owned()))?;
            let verbosity = params.param(1).number().unwrap_or(1);
            if verbosity == 0 {
                return Ok(quote(&hex(&block.encode())));
            }
            let h = &block.header;
            let number = forks.number(&id);
            let at = number.and_then(|number| forks.at(usize::try_from(number).ok()?));
            let on = number.filter(|_| at == Some(id));
            let confirmations = on.map_or(-1, |number| i128::from(last) - i128::from(number) + 1);
            let txs: Vec<String> =
                block.txs.iter().map(|tx| if verbosity >= 2 { shown(tx) } else { quote(&hex(&tx.id())) }).collect();
            Ok(format!(
                r#"{{"hash":{},"confirmations":{confirmations},"height":{},"time":{},"difficulty":{},"previousblockhash":{},"nTx":{},"tx":[{}]}}"#,
                quote(&hex(&id)),
                number.unwrap_or(h.height),
                h.time,
                h.difficulty,
                quote(&hex(&h.prev)),
                txs.len(),
                txs.join(",")
            ))
        }
        Some("gettxout") => {
            let txid = digest(params.param(0)).ok_or_else(|| wrong("a transaction id"))?;
            let n = params.param(1).number().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| wrong("an index"))?;
            Ok(state.unspent(&txid, n).map_or("null".into(), |(value, t_addr)| {
                let address = quote(&tx::address::t_text(&t_addr));
                format!(r#"{{"bestblock":{tip},"value":{},"scriptPubKey":{{"address":{address}}}}}"#, coins(value))
            }))
        }
        Some("sendrawtransaction") => {
            let tx = unhex(params.param(0)).and_then(|bytes| Tx::decode(&bytes));
            let tx = tx.ok_or((-22, "TX decode failed".to_owned()))?;
            drop(forks);
            let (id, nonce) = (tx.id(), mempool::stamp(&tx));
            node.submit(tx, nonce).map_err(|refused| (-26, format!("{refused:?}")))?;
            Ok(quote(&hex(&id)))
        }
        Some("validateaddress") => {
            let text = params.param(0).text().ok_or_else(|| wrong("an address"))?;
            let t_addr = tx::address::t_parse(text).or_else(|| tx::address::u_parse(text).map(|(t_addr, _)| t_addr));
            Ok(t_addr.map_or(r#"{"isvalid":false}"#.into(), |t_addr| {
                let unified = tx::address::u_parse(text).is_some();
                let address = quote(&tx::address::t_text(&t_addr));
                format!(r#"{{"isvalid":true,"address":{address},"isscript":false,"unified":{unified}}}"#)
            }))
        }
        Some("estimatesmartfee") => Ok(format!(r#"{{"feerate":{},"blocks":1}}"#, coins(tx::fee_floor(2, 0)))),
        Some("getmempoolinfo") => Ok(format!(r#"{{"loaded":true,"size":{waiting}}}"#)),
        Some("getconnectioncount") => Ok(peers.to_string()),
        // Hashes a block takes over the seconds it is meant to take.
        Some("getnetworkhashps") => Ok((difficulty / chain::TARGET).to_string()),
        Some("getmininginfo") => {
            let hashps = difficulty / chain::TARGET;
            Ok(format!(
                r#"{{"blocks":{last},"difficulty":{difficulty},"networkhashps":{hashps},"pooledtx":{waiting}}}"#
            ))
        }
        Some("getnetworkinfo") => Ok(format!(
            r#"{{"version":{0},"subversion":"/Null0z:{1}/","protocolversion":{0},"connections":{peers}}}"#,
            peer::PROTOCOL,
            env!("CARGO_PKG_VERSION")
        )),
        _ => Err((-32601, "Method not found".into())),
    }
}

/// A transaction as `getblock` shows it at verbosity 2: its transparent part in Bitcoin's names, and how many
/// shielded spends and outputs it has, which show nothing more.
fn shown(tx: &Tx) -> String {
    let vin: Vec<String> = tx
        .t_inputs
        .iter()
        .map(|input| format!(r#"{{"txid":{},"vout":{}}}"#, quote(&hex(&input.tx)), input.index))
        .collect();
    let vout: Vec<String> = (0..)
        .zip(&tx.t_outputs)
        .map(|(n, out): (u32, _)| {
            let address = quote(&tx::address::t_text(&out.t_addr));
            format!(r#"{{"value":{},"n":{n},"scriptPubKey":{{"address":{address}}}}}"#, coins(out.value))
        })
        .collect();
    format!(
        r#"{{"txid":{},"vin":[{}],"vout":[{}],"fee":{},"shielded":{{"spends":{},"outputs":{}}}}}"#,
        quote(&hex(&tx.id())),
        vin.join(","),
        vout.join(","),
        coins(tx.fee),
        tx.nullifiers.len(),
        tx.outputs.len()
    )
}

/// The 64-byte ID a JSON string writes in hex, if it is one.
fn digest(json: &Json) -> Option<[u8; 64]> {
    unhex(json)?.try_into().ok()
}
