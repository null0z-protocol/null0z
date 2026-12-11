//! The calls `P2Pool` makes of a chain it merge-mines with Monero (spec: "Consensus", merge mining), over HTTP
//! with JSON: `merge_mining_get_chain_id`, `merge_mining_get_aux_block` and `merge_mining_submit_solution`. A
//! `P2Pool` node started with `--merge-mine http://<this place> <address>` asks for a block paying the address,
//! puts its commitment under the merge-mining tag of every Monero block it mines, and hands over each one whose
//! work meets this chain's difficulty.

use crate::{Node, hex};
use serde_json::{Value, json};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;
use tx::Proved;

/// The most bytes of a request: a Monero block with its coinbase and the hashes of its transactions, in hex.
const BODY: usize = 8 << 20;
/// How long a request may take to arrive.
const SLOW: Duration = Duration::from_secs(10);

/// Answers `P2Pool` at `listener`, one connection at a time, until the listener fails.
///
/// # Errors
/// When the listener fails.
pub fn serve<W, P>(node: &Node<W, P>, listener: &TcpListener) -> io::Error
where
    W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
    P: Fn(Proved<'_>) -> bool + Sync,
{
    loop {
        match listener.accept() {
            Ok((stream, _)) => drop(answer(node, stream)),
            Err(e) => return e,
        }
    }
}

/// Reads one request from `stream` and answers it.
fn answer<W, P>(node: &Node<W, P>, mut stream: TcpStream) -> io::Result<()>
where
    W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
    P: Fn(Proved<'_>) -> bool + Sync,
{
    stream.set_read_timeout(Some(SLOW))?;
    let body = request(&mut BufReader::new(&stream))?;
    let call: Value = serde_json::from_slice(&body).map_err(|_| ErrorKind::InvalidData)?;
    let result = called(node, &call["method"], &call["params"]);
    let id = call.get("id").cloned().unwrap_or(Value::Null);
    let reply = match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(why) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -1, "message": why } }),
    };
    let reply = reply.to_string();
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", reply.len());
    stream.write_all(format!("{head}Connection: close\r\n\r\n{reply}").as_bytes())
}

/// The body of the HTTP request at the front of `from`, which must say its length.
fn request(from: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut length = None;
    let mut line = String::new();
    for _ in 0..64 {
        line.clear();
        from.take(8_192).read_line(&mut line)?;
        let line = line.trim_end();
        if line.is_empty() {
            let length = length.filter(|length| *length <= BODY).ok_or(ErrorKind::InvalidData)?;
            let mut body = vec![0; length];
            from.read_exact(&mut body)?;
            return Ok(body);
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().ok();
        }
    }
    Err(ErrorKind::InvalidData.into())
}

/// The result of `method` with `params`, or why there is none.
fn called<W, P>(node: &Node<W, P>, method: &Value, params: &Value) -> Result<Value, String>
where
    W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
    P: Fn(Proved<'_>) -> bool + Sync,
{
    match method.as_str() {
        Some("merge_mining_get_chain_id") => {
            Ok(json!({ "chain_id": hex(&chain::monero::chain_id()), "ticker": "NLZ", "denomination": money::COIN }))
        }
        Some("merge_mining_get_aux_block") => {
            let to = params["address"].as_str().ok_or("no address")?;
            let job = node.job(to).map_err(|e| format!("no block for that address: {e}"))?;
            let (commitment, header) = job.ok_or("the chain moved on; ask again")?;
            let hash = hex(&commitment);
            if params["aux_hash"].as_str() == Some(&hash) {
                return Ok(json!({}));
            }
            Ok(
                json!({ "aux_blob": hash, "aux_hash": hash, "aux_diff": header.difficulty, "aux_height": header.height }),
            )
        }
        Some("merge_mining_submit_solution") => {
            let commitment = unhex(&params["aux_hash"]).and_then(|hash| hash.try_into().ok()).ok_or("no aux_hash")?;
            let blob = unhex(&params["blob"]).ok_or("no blob")?;
            let seed = unhex(&params["seed_hash"]).and_then(|seed| seed.try_into().ok()).ok_or("no seed_hash")?;
            let proof = params["merkle_proof"].as_array().ok_or("no merkle_proof")?;
            let aux: Option<Vec<[u8; 32]>> =
                proof.iter().map(|hash| unhex(hash).and_then(|hash| hash.try_into().ok())).collect();
            let joined = node.solved(&commitment, &blob, seed, aux.ok_or("a hash of the proof is not 32 bytes")?);
            match joined {
                Ok(true) => Ok(json!({ "status": "accepted" })),
                Ok(false) => Err("Block not accepted".into()),
                Err(e) => Err(e.to_string()),
            }
        }
        _ => Err("no such method".into()),
    }
}

/// The bytes a JSON string writes in hex, if it is one.
fn unhex(text: &Value) -> Option<Vec<u8>> {
    let text = text.as_str()?.as_bytes();
    let digit = |c: u8| char::from(c).to_digit(16).and_then(|d| u8::try_from(d).ok());
    let (pairs, odd) = text.as_chunks::<2>();
    odd.is_empty().then_some(())?;
    pairs.iter().map(|[high, low]| Some(digit(*high)? << 4 | digit(*low)?)).collect()
}
