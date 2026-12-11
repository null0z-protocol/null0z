//! The calls `P2Pool` makes of a chain it merge-mines with Monero (spec: "Consensus", merge mining), over HTTP
//! with JSON: `merge_mining_get_chain_id`, `merge_mining_get_aux_block` and `merge_mining_submit_solution`. A
//! `P2Pool` node started with `--merge-mine http://<this place> <address>` asks for a block paying the address,
//! puts its commitment under the merge-mining tag of every Monero block it mines, and hands over each one whose
//! work meets this chain's difficulty.

use crate::{Node, hex};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;
use tx::Proved;

/// The most bytes of a request: a Monero block with its coinbase and the hashes of its transactions, in hex.
const BODY: usize = 8 << 20;
/// How long a request may take to arrive.
const SLOW: Duration = Duration::from_secs(10);
/// How deep JSON values may nest in a request: `P2Pool`'s go two deep.
const DEPTH: usize = 8;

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
    let call = String::from_utf8(body).ok().and_then(|text| parse(&text)).ok_or(ErrorKind::InvalidData)?;
    let id = match call.get("id") {
        Json::Number(number) => number.clone(),
        Json::Text(text) => quote(text),
        _ => "null".into(),
    };
    let reply = match called(node, call.get("method").text(), call.get("params")) {
        Ok(result) => format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#),
        Err(why) => format!(r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-1,"message":{}}}}}"#, quote(&why)),
    };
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

/// The result of `method` with `params` as JSON, or why there is none.
fn called<W, P>(node: &Node<W, P>, method: Option<&str>, params: &Json) -> Result<String, String>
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
            let to = params.get("address").text().ok_or("no address")?;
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

/// A JSON value, as `P2Pool`'s calls carry them: numbers are kept as written.
#[derive(Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

/// What an object's missing field is.
static NULL: Json = Json::Null;

impl Json {
    /// The field `key` of an object, or `Null`.
    fn get(&self, key: &str) -> &Json {
        let Json::Object(fields) = self else { return &NULL };
        fields.iter().find(|(name, _)| name == key).map_or(&NULL, |(_, value)| value)
    }

    /// The string this is, if it is one.
    fn text(&self) -> Option<&str> {
        if let Json::Text(text) = self { Some(text) } else { None }
    }
}

/// The JSON value `text` is, if it is one, nested at most `DEPTH` deep.
fn parse(text: &str) -> Option<Json> {
    let mut b = text.as_bytes();
    let json = value(&mut b, 0)?;
    space(&mut b);
    b.is_empty().then_some(json)
}

/// The JSON value at the front of `b`, which are moved past it.
fn value(b: &mut &[u8], depth: usize) -> Option<Json> {
    space(b);
    let word = |b: &mut &[u8], word: &[u8], json| {
        *b = b.strip_prefix(word)?;
        Some(json)
    };
    match b.first()? {
        _ if depth > DEPTH => None,
        b'"' => text(b).map(Json::Text),
        b't' => word(b, b"true", Json::Bool(true)),
        b'f' => word(b, b"false", Json::Bool(false)),
        b'n' => word(b, b"null", Json::Null),
        b'[' => list(b, b']', |b| value(b, depth + 1)).map(Json::List),
        b'{' => list(b, b'}', |b| {
            space(b);
            let name = text(b)?;
            space(b);
            *b = b.strip_prefix(b":")?;
            Some((name, value(b, depth + 1)?))
        })
        .map(Json::Object),
        _ => {
            let digits = b.iter().take_while(|c| c.is_ascii_digit() || b"-+.eE".contains(c)).count();
            let (number, rest) = b.split_at(digits);
            *b = rest;
            (digits > 0).then(|| Json::Number(String::from_utf8_lossy(number).into()))
        }
    }
}

/// The items between the bracket at the front of `b` and `close`, separated by commas, each read by `item`.
fn list<T>(b: &mut &[u8], close: u8, mut item: impl FnMut(&mut &[u8]) -> Option<T>) -> Option<Vec<T>> {
    *b = &b[1..];
    space(b);
    let mut items = vec![];
    if let Some(rest) = b.strip_prefix(&[close]) {
        *b = rest;
        return Some(items);
    }
    loop {
        items.push(item(b)?);
        space(b);
        let (next, rest) = b.split_first()?;
        *b = rest;
        match *next {
            b',' => {}
            next if next == close => return Some(items),
            _ => return None,
        }
    }
}

/// The JSON string at the front of `b`, with its escapes undone.
fn text(b: &mut &[u8]) -> Option<String> {
    *b = b.strip_prefix(b"\"")?;
    let mut out = vec![];
    loop {
        let (c, rest) = b.split_first()?;
        *b = rest;
        match c {
            b'"' => return String::from_utf8(out).ok(),
            b'\\' => {
                let (escaped, rest) = b.split_first()?;
                *b = rest;
                let plain = match escaped {
                    b'"' | b'\\' | b'/' => char::from(*escaped),
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let (code, rest) = b.split_at_checked(4)?;
                        *b = rest;
                        char::from_u32(u32::from_str_radix(std::str::from_utf8(code).ok()?, 16).ok()?)?
                    }
                    _ => return None,
                };
                out.extend(plain.encode_utf8(&mut [0; 4]).as_bytes());
            }
            _ => out.push(*c),
        }
    }
}

/// Skips the white space at the front of `b`.
fn space(b: &mut &[u8]) {
    *b = b.trim_ascii_start();
}

/// `text` as a JSON string.
fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if u32::from(c) < 0x20 => {
                let digit = |d: u32| char::from_digit(d, 16).unwrap_or('0');
                out.extend(['\\', 'u', '0', '0', digit(u32::from(c) >> 4), digit(u32::from(c) & 15)]);
            }
            c => out.push(c),
        }
    }
    out + "\""
}

/// The bytes a JSON string writes in hex, if it is one.
fn unhex(text: &Json) -> Option<Vec<u8>> {
    let text = text.text()?.as_bytes();
    let digit = |c: u8| char::from(c).to_digit(16).and_then(|d| u8::try_from(d).ok());
    let (pairs, odd) = text.as_chunks::<2>();
    odd.is_empty().then_some(())?;
    pairs.iter().map(|[high, low]| Some(digit(*high)? << 4 | digit(*low)?)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2pool_s_calls_are_read_and_nonsense_is_not() {
        let call = r#" {"jsonrpc":"2.0","id":7,"method":"merge_mining_submit_solution","params":{"merkle_proof":["ab", "c\u0064"],"path":0,"x":[true,false,null,{}],"s":"a\"\\b\n"}} "#;
        let json = parse(call).unwrap();
        assert_eq!(json.get("id"), &Json::Number("7".into()));
        assert_eq!(json.get("method").text(), Some("merge_mining_submit_solution"));
        let params = json.get("params");
        assert_eq!(params.get("merkle_proof"), &Json::List(vec![Json::Text("ab".into()), Json::Text("cd".into())]));
        assert_eq!(params.get("s").text(), Some("a\"\\b\n"));
        assert_eq!(params.get("missing"), &Json::Null);
        assert_eq!(parse(&quote("a\"\\b\n\u{1}")).unwrap().text(), Some("a\"\\b\n\u{1}"));
        for bad in ["", "{", "[1,]", r#"{"a" 1}"#, r#""open"#, "[1] 2", r#""\q""#, "tru", "{\"a\":1,}"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert!(parse(&"[".repeat(100)).is_none(), "too deep, and no stack spent on it");
    }
}
