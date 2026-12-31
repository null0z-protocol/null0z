//! JSON-RPC over HTTP as Bitcoin Core answers it, for the calls an exchange makes of the node and of the wallet
//! (docs/exchanges.md), and the JSON they speak. Taken from this computer alone and only
//! with the cookie: `__cookie__` and 32 random bytes in hex, written fresh at each start to a file its owner alone
//! reads and given as HTTP Basic authentication, as Bitcoin Core's cookie is. Amounts are in NLZ, as Bitcoin's are
//! in BTC.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Writes the cookie of `secret` to `file`, then answers at `listener` one connection at a time with `called`,
/// which gives a method's result as JSON or Bitcoin's error code and why, until the listener fails.
pub fn serve(
    listener: &TcpListener,
    file: &Path,
    secret: &[u8; 32],
    called: impl Fn(Option<&str>, &Json) -> Result<String, (i32, String)>,
) -> io::Error {
    let cookie = match cookie(file, secret) {
        Ok(cookie) => cookie,
        Err(e) => return e,
    };
    loop {
        match listener.accept() {
            Ok((stream, _)) => drop(answer(&cookie, stream, &called)),
            Err(e) => return e,
        }
    }
}

/// A JSON value: numbers are kept as written.
#[derive(Debug, PartialEq)]
pub enum Json {
    /// `null`, and what a missing field or parameter reads as.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, as written.
    Number(String),
    /// A string, its escapes undone.
    Text(String),
    /// A list.
    List(Vec<Json>),
    /// An object's fields in order.
    Object(Vec<(String, Json)>),
}

/// What an object's missing field is.
static NULL: Json = Json::Null;

impl Json {
    /// The field `key` of an object, or `Null`.
    #[must_use]
    pub fn get(&self, key: &str) -> &Json {
        let Json::Object(fields) = self else { return &NULL };
        fields.iter().find(|(name, _)| name == key).map_or(&NULL, |(_, value)| value)
    }

    /// The string this is, if it is one.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        if let Json::Text(text) = self { Some(text) } else { None }
    }

    /// The whole number this is, if it is one.
    #[must_use]
    pub fn number(&self) -> Option<u64> {
        if let Json::Number(number) = self { number.parse().ok() } else { None }
    }

    /// Parameter `at`: Bitcoin's calls take them in a list.
    #[must_use]
    pub fn param(&self, at: usize) -> &Json {
        if let Json::List(list) = self { list.get(at).unwrap_or(&NULL) } else { &NULL }
    }
}

/// The JSON value `text` is, if it is one, nested at most `DEPTH` deep.
#[must_use]
pub fn parse(text: &str) -> Option<Json> {
    let mut b = text.as_bytes();
    let json = value(&mut b, 0)?;
    space(&mut b);
    b.is_empty().then_some(json)
}

/// `text` as a JSON string.
#[must_use]
pub fn quote(text: &str) -> String {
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
#[must_use]
pub fn unhex(text: &Json) -> Option<Vec<u8>> {
    let text = text.text()?.as_bytes();
    let digit = |c: u8| char::from(c).to_digit(16).and_then(|d| u8::try_from(d).ok());
    let (pairs, odd) = text.as_chunks::<2>();
    odd.is_empty().then_some(())?;
    pairs.iter().map(|[high, low]| Some(digit(*high)? << 4 | digit(*low)?)).collect()
}

/// `bytes` in hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

/// `units` in NLZ, with every decimal place.
#[must_use]
pub fn coins(units: u64) -> String {
    format!("{}.{:08}", units / money::COIN, units % money::COIN)
}

/// The units an amount in NLZ is, as a JSON number or string (`0.5`, `"12"`), if it is one: at most eight
/// decimal places, more than nothing.
#[must_use]
pub fn units(json: &Json) -> Option<u64> {
    let text = match json {
        Json::Number(text) | Json::Text(text) => text.as_str(),
        _ => return None,
    };
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    let digits = |text: &str| text.bytes().all(|c| c.is_ascii_digit());
    if whole.is_empty() || part.len() > 8 || text.ends_with('.') || !digits(whole) || !digits(part) {
        return None;
    }
    let part: u64 = format!("{part:0<8}").parse().ok()?;
    whole.parse::<u64>().ok()?.checked_mul(money::COIN)?.checked_add(part).filter(|units| *units > 0)
}

/// The body of the HTTP request at the front of `from`, which must say its length, and its `Authorization`.
///
/// # Errors
/// When the request cannot be read, or is not one: no length, a body over 8 MiB, or a header that goes on.
pub fn request(
    from: &mut impl BufRead,
    allowed: impl Fn(Option<&str>) -> bool,
) -> io::Result<(Vec<u8>, Option<String>)> {
    let (mut length, mut authorization) = (None, None);
    let mut line = String::new();
    for _ in 0..64 {
        line.clear();
        from.take(8_192).read_line(&mut line)?;
        let line = line.trim_end();
        if line.is_empty() {
            // The header is judged before the body is read: a caller without the cookie sends nothing more.
            if !allowed(authorization.as_deref()) {
                return Err(ErrorKind::PermissionDenied.into());
            }
            let length = length.filter(|length| *length <= BODY).ok_or(ErrorKind::InvalidData)?;
            let mut body = vec![0; length];
            from.read_exact(&mut body)?;
            return Ok((body, authorization));
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().ok();
            } else if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(value.trim().to_owned());
            }
        }
    }
    Err(ErrorKind::InvalidData.into())
}

/// The most bytes of a request.
const BODY: usize = 8 << 20;
/// How long a whole request may take to arrive: the server answers one at a time, so a caller sending a byte at a
/// time must not hold it.
const SLOW: Duration = Duration::from_secs(10);
/// How deep JSON values may nest in a request.
const DEPTH: usize = 8;

/// The cookie of `secret` written to `file`, which its owner alone reads (on Windows, as its folder allows), and
/// the `Authorization` header that carries it.
fn cookie(file: &Path, secret: &[u8; 32]) -> io::Result<Zeroizing<String>> {
    let line = Zeroizing::new(format!("__cookie__:{}", hex(secret)));
    match fs::remove_file(file) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(file)?.write_all(line.as_bytes())?;
    Ok(Zeroizing::new(format!("Basic {}", base64(line.as_bytes()))))
}

/// Reads one request from `stream` and answers it with `called`, if it carries the cookie.
fn answer(
    cookie: &str,
    mut stream: TcpStream,
    called: impl Fn(Option<&str>, &Json) -> Result<String, (i32, String)>,
) -> io::Result<()> {
    let carries = |given: Option<&str>| given.is_some_and(|given| same(cookie.as_bytes(), given.as_bytes()));
    let body = match request(&mut BufReader::new(Until::new(&stream, SLOW)), carries) {
        Ok((body, given)) => {
            drop(given.map(Zeroizing::new));
            body
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            let head =
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"jsonrpc\"\r\nContent-Length: 0\r\n";
            return stream.write_all(format!("{head}Connection: close\r\n\r\n").as_bytes());
        }
        Err(e) => return Err(e),
    };
    let call = String::from_utf8(body).ok().and_then(|text| parse(&text)).ok_or(ErrorKind::InvalidData)?;
    let id = match call.get("id") {
        Json::Number(number) => number.clone(),
        Json::Text(text) => quote(text),
        _ => "null".into(),
    };
    let reply = match called(call.get("method").text(), call.get("params")) {
        Ok(result) => format!(r#"{{"result":{result},"error":null,"id":{id}}}"#),
        Err((code, why)) => {
            format!(r#"{{"result":null,"error":{{"code":{code},"message":{}}},"id":{id}}}"#, quote(&why))
        }
    };
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", reply.len());
    stream.write_all(format!("{head}Connection: close\r\n\r\n{reply}").as_bytes())
}

/// A stream read until a moment: each read waits only for what is left of the time, so a caller sending a byte
/// at a time cannot hold the reader past it.
pub struct Until<'a> {
    stream: &'a TcpStream,
    end: Instant,
}

impl<'a> Until<'a> {
    /// `stream`, read for at most `time` from now.
    #[must_use]
    pub fn new(stream: &'a TcpStream, time: Duration) -> Self {
        Until { stream, end: Instant::now() + time }
    }
}

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        (&mut &*self.stream).read(buf)
    }
}

/// Whether `given` is `cookie`, in time that does not depend on where they differ.
fn same(cookie: &[u8], given: &[u8]) -> bool {
    given.len() == cookie.len()
        && std::hint::black_box(cookie.iter().zip(given).fold(0, |differ, (a, b)| differ | (a ^ b))) == 0
}

/// `bytes` in base64 (RFC 4648), as HTTP Basic authentication writes them.
fn base64(bytes: &[u8]) -> String {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (0..).zip(chunk).fold(0u32, |n, (i, byte): (u32, _)| n | u32::from(*byte) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() { char::from(SET[(n >> (18 - 6 * i) & 63) as usize]) } else { '=' });
        }
    }
    out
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
    // Sized first, so the string is never moved as it grows and leaves no copy behind: `wallet serve` reads
    // passphrases and words this way.
    let mut size = 0;
    unquoted(&mut &**b, |_| size += 1)?;
    let mut out = Vec::with_capacity(size);
    unquoted(b, |byte| out.push(byte))?;
    String::from_utf8(out).ok()
}

/// Puts each byte of a string's text, its escapes undone, up to and past its closing quote.
fn unquoted(b: &mut &[u8], mut put: impl FnMut(u8)) -> Option<()> {
    loop {
        let (c, rest) = b.split_first()?;
        *b = rest;
        match c {
            b'"' => return Some(()),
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
                plain.encode_utf8(&mut [0; 4]).bytes().for_each(&mut put);
            }
            _ => put(*c),
        }
    }
}

/// Skips the white space at the front of `b`.
fn space(b: &mut &[u8]) {
    *b = b.trim_ascii_start();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_are_read_and_nonsense_is_not() {
        let call = r#" {"jsonrpc":"2.0","id":7,"method":"sendrawtransaction","params":{"merkle_proof":["ab", "c\u0064"],"path":0,"x":[true,false,null,{}],"s":"a\"\\b\n"}} "#;
        let json = parse(call).unwrap();
        assert_eq!(json.get("id"), &Json::Number("7".into()));
        assert_eq!(json.get("method").text(), Some("sendrawtransaction"));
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

    #[test]
    fn the_cookie_is_basic_authentication_and_compared_whole() {
        assert_eq!(base64(b"__cookie__:ab"), "X19jb29raWVfXzphYg==");
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert!(same(b"Basic abc", b"Basic abc"));
        assert!(!same(b"Basic abc", b"Basic abd"));
        assert!(!same(b"Basic abc", b"Basic ab"));
        let dir = std::env::temp_dir().join(format!("rpc-cookie-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let header = cookie(&dir.join(".cookie"), &[7; 32]).unwrap();
        let line = fs::read_to_string(dir.join(".cookie")).unwrap();
        assert_eq!(line, format!("__cookie__:{}", "07".repeat(32)));
        assert_eq!(*header, format!("Basic {}", base64(line.as_bytes())));
        #[cfg(unix)]
        {
            let file = fs::metadata(dir.join(".cookie")).unwrap();
            assert_eq!(
                std::os::unix::fs::PermissionsExt::mode(&file.permissions()) & 0o777,
                0o600,
                "its owner's alone"
            );
        }
        assert_ne!(*cookie(&dir.join(".cookie"), &[8; 32]).unwrap(), *header, "a new secret, a new cookie");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn amounts_are_in_nlz_and_params_are_a_list() {
        assert_eq!(coins(1_000), "0.00001000");
        assert_eq!(coins(250 * money::COIN + 7), "250.00000007");
        let call = parse(r#"{"method":"getblockhash","params":[12, "ab", 0.5, "1.00000001"]}"#).unwrap();
        let params = call.get("params");
        assert_eq!(params.param(0).number(), Some(12));
        assert_eq!(params.param(9), &Json::Null);
        assert_eq!(units(params.param(2)), Some(money::COIN / 2));
        assert_eq!(units(params.param(3)), Some(money::COIN + 1));
        for bad in ["0", "1.000000001", "-1", "1e3", ".5", "1.", "a"] {
            assert_eq!(units(&Json::Text(bad.into())), None, "{bad}");
        }
        assert_eq!(unhex(&Json::Text("0a".into())), Some(vec![10]));
        assert_eq!(unhex(&Json::Text("0".into())), None);
    }
}
