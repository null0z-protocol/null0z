//! What a program on this machine asks the proxy (`docs/network.md`, section 17): a SOCKS5 greeting and `CONNECT`,
//! or an HTTP `CONNECT` at an `HTTPTunnelPort`. Any program's bytes reach these first, so they refuse, never panic.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Reads a SOCKS5 greeting and `CONNECT` and gives the place asked for as `host:port`, and the user name and
/// password if the program gave them (RFC 1929). Any login is taken: it only keeps streams apart, as in Tor
/// (`IsolateSOCKSAuth`), and one is chosen when offered, so a program that sets one gets its isolation.
///
/// # Errors
/// If the program asks anything else or the stream ends; `Unsupported`, after telling it, if it spoke SOCKS4 or HTTP.
pub fn asked(local: &mut (impl Read + Write)) -> io::Result<(String, Option<Vec<u8>>)> {
    let mut head = [0; 2];
    local.read_exact(&mut head)?;
    // What a program set up for another proxy sends first: SOCKS4's version, or an HTTP request's first letter.
    if head[0] == 4 {
        // The request is read to its end first, as an HTTP head is below: closed unread, the connection is reset
        // and the refusal may be lost on its way. Port and address, the user's name, and SOCKS4a's host name after
        // an address of 0.0.0.x.
        let mut place = [0; 6];
        local.read_exact(&mut place)?;
        zero_ended(local)?;
        if place[2..5] == [0, 0, 0] && place[5] != 0 {
            zero_ended(local)?;
        }
        local.write_all(&[0, 91, 0, 0, 0, 0, 0, 0])?;
        let why = "it asked in SOCKS4, which this proxy does not speak: set it to SOCKS5";
        return Err(io::Error::new(ErrorKind::Unsupported, why));
    }
    if head[0].is_ascii_uppercase() {
        // The request's head is read first: closed unread, the connection is reset and the page never shows.
        let (mut seen, mut chunk) = (head.to_vec(), [0; 1024]);
        while !seen.windows(4).any(|end| end == b"\r\n\r\n") && seen.len() < 16 << 10 {
            match local.read(&mut chunk)? {
                0 => break,
                read => seen.extend_from_slice(&chunk[..read]),
            }
        }
        local.write_all(NOT_HTTP)?;
        let why = "it spoke HTTP to the SOCKS port: set it to a SOCKS5 proxy, or use HTTPTunnelPort";
        return Err(io::Error::new(ErrorKind::Unsupported, why));
    }
    let mut methods = vec![0; head[1].into()];
    local.read_exact(&mut methods)?;
    let Some(method) = [2, 0].into_iter().find(|method| head[0] == 5 && methods.contains(method)) else {
        local.write_all(&[5, 0xff])?;
        return Err(ErrorKind::InvalidData.into());
    };
    local.write_all(&[5, method])?;
    let auth = if method == 2 { Some(login(local)?) } else { None };
    let mut request = [0; 4];
    local.read_exact(&mut request)?;
    if request[..3] != [5, 1, 0] {
        code(local, 7)?;
        return Err(ErrorKind::InvalidData.into());
    }
    let host = match request[3] {
        1 => {
            let mut ip = [0; 4];
            local.read_exact(&mut ip)?;
            Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let mut length = [0; 1];
            local.read_exact(&mut length)?;
            let mut host = vec![0; length[0].into()];
            local.read_exact(&mut host)?;
            String::from_utf8(host).map_err(|_| ErrorKind::InvalidData)?
        }
        4 => {
            let mut ip = [0; 16];
            local.read_exact(&mut ip)?;
            format!("[{}]", Ipv6Addr::from(ip))
        }
        _ => {
            code(local, 8)?;
            return Err(ErrorKind::InvalidData.into());
        }
    };
    let mut port = [0; 2];
    local.read_exact(&mut port)?;
    Ok((format!("{host}:{}", u16::from_be_bytes(port)), auth))
}

/// Reads a SOCKS4 string to its zero byte, at most 255 bytes of it.
fn zero_ended(local: &mut impl Read) -> io::Result<()> {
    let mut byte = [0];
    for _ in 0..256 {
        local.read_exact(&mut byte)?;
        if byte[0] == 0 {
            return Ok(());
        }
    }
    Err(ErrorKind::InvalidData.into())
}

/// A SOCKS5 reply with its code; 7 is a command and 8 an address type the proxy does not take.
///
/// # Errors
/// If it cannot be written.
pub fn code(local: &mut impl Write, code: u8) -> io::Result<()> {
    local.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
}

/// Reads an HTTP `CONNECT` request and gives the place asked for; anything else is answered 405 and refused.
///
/// # Errors
/// If it is not a `CONNECT`, its place is not UTF-8, or the stream ends.
pub fn tunnel(local: &mut (impl Read + Write)) -> io::Result<String> {
    let head = head(local)?;
    let line = head.split(|byte| *byte == b'\r').next().unwrap_or_default();
    let words: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
    match words[..] {
        [b"CONNECT", place, version] if version.starts_with(b"HTTP/1.") => {
            String::from_utf8(place.to_vec()).map_err(|_| ErrorKind::InvalidData.into())
        }
        _ => {
            local.write_all(b"HTTP/1.0 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")?;
            Err(ErrorKind::InvalidData.into())
        }
    }
}

/// The most an HTTP proxy's answer, or an HTTP `CONNECT` request, may hold before its end.
pub const HEAD: usize = 8192;

/// An HTTP head, read a byte at a time up to its blank line so nothing after it is taken.
///
/// # Errors
/// If the stream ends first, or the head is longer than `HEAD`.
pub fn head(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() == HEAD {
            return Err(ErrorKind::InvalidData.into());
        }
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    Ok(head)
}

/// The answer to a browser that asks the SOCKS port as an HTTP proxy, as Tor answers it.
const NOT_HTTP: &[u8] =
    b"HTTP/1.0 501 NLZ Router is not an HTTP proxy\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
<html><head><title>NLZ Router is not an HTTP proxy</title></head><body><h1>NLZ Router is not an HTTP proxy</h1>\
<p>This port is a SOCKS5 proxy. Set the browser to use SOCKS5 at this address and port, with names sent through \
the proxy.</p></body></html>\n";

/// Reads RFC 1929's user name and password and accepts them: the two, each after its length.
fn login(local: &mut (impl Read + Write)) -> io::Result<Vec<u8>> {
    let mut head = [0; 2];
    local.read_exact(&mut head)?;
    let mut user = vec![0; head[1].into()];
    local.read_exact(&mut user)?;
    let mut length = [0; 1];
    local.read_exact(&mut length)?;
    let mut password = vec![0; length[0].into()];
    local.read_exact(&mut password)?;
    if head[0] != 1 {
        local.write_all(&[1, 1])?;
        return Err(ErrorKind::InvalidData.into());
    }
    local.write_all(&[1, 0])?;
    Ok([&[head[1]][..], &user, &length, &password].concat())
}
