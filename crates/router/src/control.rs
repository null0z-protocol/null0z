//! The control port (`docs/network.md`, section 19): the part of Tor's control protocol a program needs to watch
//! this client and ask it for new circuits, and no more. It listens on this machine alone and takes a command only
//! after the cookie: 32 bytes from the operating system, fresh each start, in a file its owner alone reads. A web
//! page can make a browser send a request to 127.0.0.1 too, so a first line that is not one of the commands taken
//! before the cookie closes the connection without a word. It tells nothing of paths or streams and changes no
//! setting.

use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::circuits::{Router, Until};
use crate::log::Severity::Warn;
use crate::{log, random, store};

/// The cookie's length, Tor's.
const COOKIE: usize = 32;
/// The longest line taken before the cookie, so no one who lacks it makes the client hold much.
const SHORT: usize = 512;
/// The longest line taken after it.
const LONG: usize = 4096;
/// How long a connection has to give the cookie.
const AUTH: Duration = Duration::from_secs(30);
/// How long a connection that gave a wrong cookie waits before it is told so and closed: that connection's alone,
/// so a process guessing (at 2^256 cookies, hopeless) keeps no other controller out.
const PAUSE: Duration = Duration::from_secs(1);
/// The most control connections at once.
const MOST: usize = 16;
/// The version `PROTOCOLINFO` gives: the Tor release whose control protocol these commands follow, with this
/// client's name in Tor's place for a release's tag, so a controller that reads Tor's versions reads it.
pub const VERSION: &str = "0.4.8.0 (nlz-router-0.1.0)";

/// The control port's cookie, where it is, and what it answers. It has no `Debug`: the cookie is a secret.
pub struct Control {
    router: Arc<Router>,
    cookie: Zeroizing<[u8; COOKIE]>,
    file: PathBuf,
    open: AtomicUsize,
    told: Vec<(&'static str, String)>,
}

/// Binds the control port at `at`, which must be on this machine.
///
/// # Errors
/// If it cannot be bound, or is not a loopback address.
pub fn bind(at: &str) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(at)?;
    if !listener.local_addr()?.ip().is_loopback() {
        let why = "ControlPort listens on this machine alone: 127.0.0.1 or ::1";
        return Err(io::Error::new(ErrorKind::InvalidInput, why));
    }
    Ok(listener)
}

impl Control {
    /// A control port for `router`, its new cookie written to `file`. `told` is what `GETINFO` gives that does
    /// not change while the client runs.
    ///
    /// # Errors
    /// If the cookie cannot be written.
    pub fn new(router: Arc<Router>, file: &Path, told: Vec<(&'static str, String)>) -> io::Result<Self> {
        let cookie = Zeroizing::new(random());
        let file = std::path::absolute(file)?;
        store(&file, &*cookie)?;
        Ok(Self { router, cookie, file, open: AtomicUsize::new(0), told })
    }

    /// Where the cookie is.
    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Takes control connections, `MOST` at once, each on a thread.
    pub fn listen(self: &Arc<Self>, listener: &TcpListener) {
        for stream in listener.incoming().flatten() {
            if self.open.fetch_add(1, SeqCst) >= MOST {
                self.open.fetch_sub(1, SeqCst);
                continue;
            }
            let control = Arc::clone(self);
            thread::spawn(move || {
                _ = control.serve(&stream);
                _ = stream.shutdown(Shutdown::Both);
                control.open.fetch_sub(1, SeqCst);
            });
        }
    }

    /// One connection: `PROTOCOLINFO` once and `AUTHENTICATE` within `AUTH`, then commands until it ends.
    fn serve(&self, stream: &TcpStream) -> io::Result<()> {
        let mut lines = BufReader::new(Until(stream, Some(Instant::now() + AUTH)));
        let mut out = stream;
        let mut asked = false;
        let mut first = true;
        loop {
            let Some(line) = line(&mut lines, SHORT)? else { return Ok(()) };
            let (command, rest) = split(&line);
            match command.as_str() {
                "PROTOCOLINFO" if !asked => {
                    asked = true;
                    out.write_all(self.protocolinfo().as_bytes())?;
                }
                "AUTHENTICATE" if self.authenticate(rest) => break,
                "AUTHENTICATE" => {
                    thread::sleep(PAUSE);
                    return out.write_all(b"515 Authentication failed\r\n");
                }
                "QUIT" => return out.write_all(b"250 closing connection\r\n"),
                _ if first => return Ok(()),
                _ => return out.write_all(b"514 Authentication required\r\n"),
            }
            first = false;
        }
        out.write_all(b"250 OK\r\n")?;
        lines.get_mut().1 = None;
        loop {
            let Some(line) = line(&mut lines, LONG)? else { return Ok(()) };
            let (command, rest) = split(&line);
            let answer = match (command.as_str(), rest) {
                ("GETINFO", keys) => self.getinfo(keys),
                ("SIGNAL", "NEWNYM") => {
                    self.router.new_identity();
                    "250 OK".into()
                }
                ("SIGNAL", _) => "552 Unrecognized signal".into(),
                ("SETEVENTS", "") => "250 OK".into(),
                ("SETEVENTS", _) => "552 this client tells no events".into(),
                ("PROTOCOLINFO", _) => self.protocolinfo().trim_end().into(),
                ("QUIT", _) => return out.write_all(b"250 closing connection\r\n"),
                _ => "510 Unrecognized command".into(),
            };
            out.write_all(format!("{answer}\r\n").as_bytes())?;
        }
    }

    /// Whether `given` is the cookie, in hex. Its bytes are wiped after.
    fn authenticate(&self, given: &str) -> bool {
        let right = unhex(given).map(Zeroizing::new).is_some_and(|given| same(&self.cookie, &given));
        if !right {
            log::say(Warn, "a wrong cookie at the control port");
        }
        right
    }

    /// Tor's `PROTOCOLINFO` answer: the cookie is the one way in.
    fn protocolinfo(&self) -> String {
        let file = self.file.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE COOKIEFILE=\"{file}\"\r\n250-VERSION Tor=\"{VERSION}\"\r\n\
             250 OK\r\n"
        )
    }

    /// `GETINFO`: the client's own state, never a path or a stream.
    fn getinfo(&self, keys: &str) -> String {
        let mut answer = Vec::new();
        for key in keys.split_whitespace() {
            let value = match key {
                "dormant" => u8::from(self.router.dormant()).to_string(),
                "nlz/state" => self.router.state(),
                _ => match self.told.iter().find(|(name, _)| *name == key) {
                    Some((_, value)) => value.clone(),
                    None => return format!("552 Unrecognized key \"{key}\""),
                },
            };
            answer.push(format!("250-{key}={value}\r\n"));
        }
        answer.concat() + "250 OK"
    }
}

/// A line of at most `most` bytes without its end, or `None` when the connection ends.
fn line(lines: &mut impl BufRead, most: usize) -> io::Result<Option<String>> {
    let mut bytes = Vec::new();
    io::Read::take(&mut *lines, most as u64 + 1).read_until(b'\n', &mut bytes)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.pop() != Some(b'\n') {
        return Err(ErrorKind::InvalidData.into());
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    String::from_utf8(bytes).map(Some).map_err(|_| ErrorKind::InvalidData.into())
}

/// A line's command, in capitals as Tor reads it whatever its case, and the rest.
fn split(line: &str) -> (String, &str) {
    let (command, rest) = line.split_once(' ').unwrap_or((line, ""));
    (command.to_ascii_uppercase(), rest.trim())
}

/// Hex to bytes, or `None` if it is not hex.
fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok()).collect()
}

/// Whether `given` is the cookie, in time that does not depend on where they differ.
fn same(cookie: &[u8; COOKIE], given: &[u8]) -> bool {
    given.len() == COOKIE
        && std::hint::black_box(cookie.iter().zip(given).fold(0, |differ, (a, b)| differ | (a ^ b))) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cookie_is_compared_whole() {
        let cookie = [7; COOKIE];
        assert!(same(&cookie, &[7; COOKIE]));
        let mut last = [7; COOKIE];
        last[31] = 8;
        assert!(!same(&cookie, &last));
        assert!(!same(&cookie, &[7; 31]));
        assert_eq!(unhex("0aff"), Some(vec![10, 255]));
        assert_eq!(unhex("0af"), None);
        assert_eq!(unhex("zz"), None);
        assert_eq!(unhex("é0"), None);
    }

    #[test]
    fn lines_are_bounded() {
        let mut lines = &b"GETINFO version\r\nQUIT\n"[..];
        assert_eq!(line(&mut lines, SHORT).unwrap().as_deref(), Some("GETINFO version"));
        assert_eq!(line(&mut lines, SHORT).unwrap().as_deref(), Some("QUIT"));
        assert_eq!(line(&mut lines, SHORT).unwrap(), None);
        let long = vec![b'a'; SHORT + 1];
        assert!(line(&mut &long[..], SHORT).is_err());
        assert!(line(&mut &b"no end"[..], SHORT).is_err());
        assert_eq!(split("signal NEWNYM"), ("SIGNAL".into(), "NEWNYM"));
    }
}
