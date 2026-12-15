//! The calls `P2Pool` makes of a chain it merge-mines with Monero (spec: "Consensus", merge mining), over HTTP
//! with JSON: `merge_mining_get_chain_id`, `merge_mining_get_aux_block` and `merge_mining_submit_solution`. A
//! `P2Pool` node started with `--merge-mine http://<this place> <address>` asks for a block paying the address,
//! puts its commitment under the merge-mining tag of every Monero block it mines, and hands over each one whose
//! work meets this chain's difficulty. `P2Pool` sends an empty address when the one it was given does not fit its
//! request buffer, as a shielded address does not; the block then pays the node's own (`--mine`).

use crate::{Node, hex};
use rpc::{Json, Until, parse, quote, request, unhex};
use std::io::{self, BufReader, ErrorKind, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;
use tx::Proved;

/// How long a whole request may take to arrive, not each read (audit #135).
const SLOW: Duration = Duration::from_secs(10);

/// Answers `P2Pool` at `listener`, one connection at a time, until the listener fails. `own` is the address a block
/// pays when `P2Pool` names none.
///
/// # Errors
/// When the listener fails.
pub fn serve<W, P>(node: &Node<W, P>, listener: &TcpListener, own: Option<&str>) -> io::Error
where
    W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
    P: Fn(Proved<'_>) -> bool + Sync,
{
    loop {
        match listener.accept() {
            Ok((stream, _)) => drop(answer(node, stream, own)),
            Err(e) => return e,
        }
    }
}

/// Reads one request from `stream` and answers it.
fn answer<W, P>(node: &Node<W, P>, mut stream: TcpStream, own: Option<&str>) -> io::Result<()>
where
    W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
    P: Fn(Proved<'_>) -> bool + Sync,
{
    let (body, _) = request(&mut BufReader::new(Until::new(&stream, SLOW)), |_| true)?;
    let call = String::from_utf8(body).ok().and_then(|text| parse(&text)).ok_or(ErrorKind::InvalidData)?;
    let id = match call.get("id") {
        Json::Number(number) => number.clone(),
        Json::Text(text) => quote(text),
        _ => "null".into(),
    };
    // An error is a plain string: `P2Pool` shows an error object only as "an unknown error occurred".
    let reply = match called(node, call.get("method").text(), call.get("params"), own) {
        Ok(result) => format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#),
        Err(why) => format!(r#"{{"jsonrpc":"2.0","id":{id},"error":{}}}"#, quote(&why)),
    };
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", reply.len());
    stream.write_all(format!("{head}Connection: close\r\n\r\n{reply}").as_bytes())
}

/// The result of `method` with `params` as JSON, or why there is none.
fn called<W, P>(node: &Node<W, P>, method: Option<&str>, params: &Json, own: Option<&str>) -> Result<String, String>
where
    W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
    P: Fn(Proved<'_>) -> bool + Sync,
{
    match method {
        Some("merge_mining_get_chain_id") => {
            let id = hex(&chain::monero::chain_id());
            Ok(format!(r#"{{"chain_id":"{id}","ticker":"NLZ","denomination":{}}}"#, money::COIN))
        }
        Some("merge_mining_get_aux_block") => {
            let given = params.get("address").text().filter(|to| !to.is_empty());
            let to = given.or(own).ok_or("no address, and this node mines to none (--mine)")?;
            let job = node.job(to).map_err(|e| format!("no block for that address: {e}"))?;
            let (commitment, header) = job.ok_or("the chain moved on; ask again")?;
            let hash = hex(&commitment);
            if params.get("aux_hash").text() == Some(&hash) {
                return Ok("{}".into());
            }
            let (difficulty, height) = (header.difficulty, header.height);
            Ok(format!(r#"{{"aux_blob":"{hash}","aux_hash":"{hash}","aux_diff":{difficulty},"aux_height":{height}}}"#))
        }
        Some("merge_mining_submit_solution") => {
            let commitment =
                unhex(params.get("aux_hash")).and_then(|hash| hash.try_into().ok()).ok_or("no aux_hash")?;
            let blob = unhex(params.get("blob")).ok_or("no blob")?;
            let seed = unhex(params.get("seed_hash")).and_then(|seed| seed.try_into().ok()).ok_or("no seed_hash")?;
            let Json::List(proof) = params.get("merkle_proof") else { return Err("no merkle_proof".into()) };
            let aux: Option<Vec<[u8; 32]>> =
                proof.iter().map(|hash| unhex(hash).and_then(|hash| hash.try_into().ok())).collect();
            let joined = node.solved(&commitment, &blob, seed, aux.ok_or("a hash of the proof is not 32 bytes")?);
            match joined {
                Ok(true) => Ok(r#"{"status":"accepted"}"#.into()),
                Ok(false) => Err("Block not accepted".into()),
                Err(e) => Err(e.to_string()),
            }
        }
        _ => Err("no such method".into()),
    }
}
