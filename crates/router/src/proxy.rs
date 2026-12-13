//! The client's links to nodes through a proxy (`docs/network.md`, section 19: Tor's `Socks5Proxy` and `HTTPSProxy`).
//! The node then sees the proxy's address and the proxy sees which nodes the client links to, not what it says.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::Duration;

use crate::settings::Proxy;

/// The most an HTTP proxy's answer, or an HTTP `CONNECT` request, may hold before its end.
pub const HEAD: usize = 8192;

/// A TCP connection to `place`, `host:port`, through `proxy` if there is one.
///
/// # Errors
/// If the proxy or the place cannot be reached, or the proxy refuses.
pub fn connect(place: &str, proxy: Option<&Proxy>) -> io::Result<TcpStream> {
    let Some(proxy) = proxy else { return TcpStream::connect(place) };
    let (at, refused) = match proxy {
        Proxy::Socks5(at, _) | Proxy::Https(at, _) => (at, io::Error::new(ErrorKind::ConnectionRefused, "the proxy")),
    };
    let mut stream = TcpStream::connect(at)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let done = match proxy {
        Proxy::Socks5(_, login) => socks5(&mut stream, place, login.as_ref())?,
        Proxy::Https(_, login) => https(&mut stream, place, login.as_deref())?,
    };
    stream.set_read_timeout(None)?;
    if done { Ok(stream) } else { Err(refused) }
}

/// RFC 1928's `CONNECT`, with RFC 1929's user name and password if given: whether the proxy agreed.
fn socks5(stream: &mut TcpStream, place: &str, login: Option<&(String, String)>) -> io::Result<bool> {
    stream.write_all(if login.is_some() { &[5, 1, 2] } else { &[5, 1, 0] })?;
    let mut chosen = [0; 2];
    stream.read_exact(&mut chosen)?;
    match (chosen, login) {
        ([5, 0], None) => {}
        ([5, 2], Some((user, password))) => {
            let (user, password) = (user.as_bytes(), password.as_bytes());
            let (Ok(ulen), Ok(plen)) = (u8::try_from(user.len()), u8::try_from(password.len())) else {
                return Ok(false);
            };
            stream.write_all(&[&[1, ulen][..], user, &[plen], password].concat())?;
            let mut status = [0; 2];
            stream.read_exact(&mut status)?;
            if status != [1, 0] {
                return Ok(false);
            }
        }
        _ => return Ok(false),
    }
    let (host, port) = split(place)?;
    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => request.extend([&[1][..], &ip.octets()].concat()),
        Ok(IpAddr::V6(ip)) => request.extend([&[4][..], &ip.octets()].concat()),
        Err(_) => {
            let length = u8::try_from(host.len()).map_err(|_| ErrorKind::InvalidInput)?;
            request.extend([&[3, length][..], host.as_bytes()].concat());
        }
    }
    request.extend(port.to_be_bytes());
    stream.write_all(&request)?;
    let mut answer = [0; 4];
    stream.read_exact(&mut answer)?;
    let bound = match answer[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut length = [0; 1];
            stream.read_exact(&mut length)?;
            usize::from(length[0])
        }
        _ => return Ok(false),
    };
    stream.read_exact(&mut vec![0; bound + 2])?;
    Ok(answer[..2] == [5, 0])
}

/// HTTP `CONNECT`, with basic authentication if `login` is `user:password`: whether the proxy answered 200.
fn https(stream: &mut TcpStream, place: &str, login: Option<&str>) -> io::Result<bool> {
    let auth = login.map_or(String::new(), |login| format!("Proxy-Authorization: Basic {}\r\n", base64(login)));
    stream.write_all(format!("CONNECT {place} HTTP/1.1\r\nHost: {place}\r\n{auth}\r\n").as_bytes())?;
    let head = head(stream)?;
    let status = head.split(|byte| *byte == b' ').nth(1);
    Ok(head.starts_with(b"HTTP/1.") && status == Some(b"200"))
}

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

/// A place's host and port, the port after the last colon; an IPv6 host loses its brackets.
///
/// # Errors
/// If there is no port.
pub fn split(place: &str) -> io::Result<(&str, u16)> {
    let (host, port) = place.rsplit_once(':').ok_or(ErrorKind::InvalidInput)?;
    let port = port.parse().map_err(|_| ErrorKind::InvalidInput)?;
    Ok((host.trim_start_matches('[').trim_end_matches(']'), port))
}

/// Base64 with padding (RFC 4648), for a proxy's basic authentication.
fn base64(text: &str) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in text.as_bytes().chunks(3) {
        let bits = chunk.iter().enumerate().fold(0u32, |bits, (at, byte)| bits | u32::from(*byte) << (16 - 8 * at));
        for at in 0..4 {
            let letter = LETTERS[(bits >> (18 - 6 * at) & 63) as usize];
            out.push(if at <= chunk.len() { char::from(letter) } else { '=' });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn base64_is_rfc_4648s() {
        for (text, coded) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(text), coded);
        }
    }

    #[test]
    fn a_place_splits_at_its_last_colon() {
        assert_eq!(split("10.0.0.1:80").unwrap(), ("10.0.0.1", 80));
        assert_eq!(split("[::1]:18570").unwrap(), ("::1", 18570));
        assert_eq!(split("example.org:443").unwrap(), ("example.org", 443));
        assert!(split("example.org").is_err() && split("example.org:http").is_err());
    }

    /// A proxy that takes one connection, and for each step checks what is asked and answers as told, then echoes.
    fn proxy(steps: &'static [(&'static [u8], &'static [u8])]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap().to_string();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            for (expect, answer) in steps {
                let mut got = vec![0; expect.len()];
                stream.read_exact(&mut got).unwrap();
                assert_eq!(&got, expect);
                stream.write_all(answer).unwrap();
            }
            let mut byte = [0; 1];
            while stream.read_exact(&mut byte).is_ok() {
                stream.write_all(&byte).unwrap();
            }
        });
        at
    }

    #[test]
    fn a_link_goes_through_a_socks5_proxy() {
        let at = proxy(&[
            (b"\x05\x01\x00", b"\x05\x00"),
            (b"\x05\x01\x00\x01\x0a\x00\x00\x01\x48\x6a", b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"),
        ]);
        let mut stream = connect("10.0.0.1:18538", Some(&Proxy::Socks5(at, None))).unwrap();
        stream.write_all(b"x").unwrap();
        let mut back = [0; 1];
        stream.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"x", "the bytes after the exchange are the place's");
    }

    #[test]
    fn a_link_goes_through_an_https_proxy_with_a_login() {
        const ASKED: &[u8] =
            b"CONNECT n.example:18570 HTTP/1.1\r\nHost: n.example:18570\r\nProxy-Authorization: Basic dTpw\r\n\r\n";
        let at = proxy(&[(ASKED, b"HTTP/1.1 200 Connection established\r\n\r\n")]);
        assert!(connect("n.example:18570", Some(&Proxy::Https(at, Some("u:p".into())))).is_ok());
        let refused = proxy(&[(b"CONNECT", b"HTTP/1.1 403 Forbidden\r\n\r\n")]);
        assert!(connect("n.example:18570", Some(&Proxy::Https(refused, None))).is_err());
    }
}
