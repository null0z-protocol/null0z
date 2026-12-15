//! A relay passes payments between channels (`docs/channels.md`, "Through a relay"; the owner's rule that a relay and
//! the one that passes its payments are one thing). The node runs the wallet program beside its own as
//! `wallet relay-serve`, on a wallet whose seed comes from the node's identity, so there is one secret to keep and
//! nothing for the operator to start or set. That wallet posts and renews the relay's bond by itself (`wallet`'s
//! `hub.rs`).
//!
//! Payers reach the relay at the node's own port, so a relay opens one port. Their link is the node's like any
//! peer's, and its first message, `peer::PAY`, says it pays: the node then passes each message it opens there to
//! the wallet program on this machine, over a link of their own that starts with a token only the two know and the
//! outer link's name, which the wallet signs in its proofs. A marker before the link would show a watcher who pays.

use link::{Open, Seal};
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;
use zeroize::Zeroizing;

/// How long after the wallet program stops it is started again.
const AGAIN: Duration = Duration::from_secs(30);

/// The most payers' links the node passes on at once, each two threads: the wallet program's own limit.
const LINKS: usize = 64;

/// The most of them from one part of the network (`crate::group`): one address held all 64 for `IDLE` at a time,
/// at no cost, and honest payers were refused (audit #181).
const EACH: usize = LINKS / 8;

/// How long a payer's link may be silent: the wallet program's own wait.
const IDLE: Duration = Duration::from_mins(11);

/// Where the wallet program that passes payments takes the links the node joins to it, and the token they open with.
pub struct Passing {
    at: SocketAddr,
    token: Zeroizing<[u8; 32]>,
    /// The part of the network of each link passed on now.
    links: Mutex<Vec<u64>>,
}

impl Passing {
    /// A port on this machine, free now, and a fresh token.
    ///
    /// # Errors
    /// If no port is free or there is no randomness.
    pub fn new() -> io::Result<Passing> {
        let at = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
        Ok(Passing { at, token: crate::random()?, links: Mutex::default() })
    }

    /// Passes the payer's link from `at` on `outer`, opened as `seal` and `open`, to the wallet program and back
    /// until either end closes. Returns why it ended.
    pub fn join(&self, at: SocketAddr, outer: &TcpStream, seal: Seal, open: Open) -> io::Error {
        let part = crate::group(&at);
        if !self.placed(part) {
            return ErrorKind::ConnectionRefused.into();
        }
        let ended = self.joined(outer, seal, open).err().unwrap_or_else(|| ErrorKind::UnexpectedEof.into());
        let mut links = crate::lock(&self.links);
        if let Some(index) = links.iter().position(|each| *each == part) {
            links.swap_remove(index);
        }
        ended
    }

    /// Takes a place for a link from the part of the network `part`, if there is one for it.
    fn placed(&self, part: u64) -> bool {
        let mut links = crate::lock(&self.links);
        let free = links.len() < LINKS && links.iter().filter(|each| **each == part).count() < EACH;
        if free {
            links.push(part);
        }
        free
    }

    fn joined(&self, outer: &TcpStream, mut seal: Seal, mut open: Open) -> io::Result<()> {
        outer.set_read_timeout(Some(IDLE))?;
        outer.set_write_timeout(Some(IDLE))?;
        let mut inner = TcpStream::connect(self.at)?;
        let (mut inner_seal, mut inner_open) = link::connect(&mut inner, *crate::random()?)?;
        inner_seal.send(&mut inner, &Zeroizing::new([&self.token[..], seal.name()].concat()))?;
        let inner = &inner;
        let close = || {
            let _ = outer.shutdown(Shutdown::Both);
            let _ = inner.shutdown(Shutdown::Both);
        };
        std::thread::scope(|both| {
            both.spawn(|| {
                let _ = pass(&mut open, outer, &mut inner_seal, inner);
                close();
            });
            let _ = pass(&mut inner_open, inner, &mut seal, outer);
            close();
        });
        Ok(())
    }
}

/// Opens each message from `from` and seals it again to `to`, until one end fails.
fn pass(open: &mut Open, mut from: &TcpStream, seal: &mut Seal, mut to: &TcpStream) -> io::Result<()> {
    loop {
        let message = open.receive(&mut from)?;
        seal.send(&mut to, &message)?;
    }
}

/// Starts passing payments for the relay whose node keeps `dir`: the wallet program takes the links `passing` names
/// and follows the node at `node`. Writes the wallet's public address, where the relay's bond is paid in, to the file
/// `relay.address` of `dir`, and returns it as text. Each line the wallet program writes goes to `say`.
///
/// # Errors
/// If the identity cannot be read or the address file written.
pub fn start(dir: &Path, passing: &Passing, node: SocketAddr, say: fn(&str)) -> io::Result<String> {
    let seed = seed(dir)?;
    let address = wallet::t_text(&keys::t_address(&keys::transparent(&seed, 0)));
    std::fs::write(dir.join("relay.address"), format!("{address}\n"))?;
    let program = program()?;
    let args = [dir.to_string_lossy().into_owned(), passing.at.to_string(), node.to_string(), crate::name(dir)?];
    let token = passing.token.clone();
    std::thread::spawn(move || {
        loop {
            match run(&program, &args, (&seed, &token), say) {
                Ok(status) => say(&format!("the wallet that passes payments stopped ({status}): again in 30 s")),
                Err(error) => say(&format!("the wallet that passes payments did not start: {error}")),
            }
            std::thread::sleep(AGAIN);
        }
    });
    Ok(address)
}

/// Ends the registration of the relay whose node keeps `dir` (`new` none), or moves its bond to the relay `new`, a
/// name in hex or a node's file `identity`, by running `wallet relay-revoke` or `relay-rekey` once against the node at
/// `node` under the relay's own wallet, the bond's owner, so the operator needs no words (`docs/network.md`, section 19).
/// The wallet keeps its view of the chain in the file `owner` of `dir`. Says what the wallet program ended with.
///
/// # Errors
/// If the identity, or the new one, cannot be read, or the wallet program not run.
pub fn rekey(dir: &Path, node: &str, new: Option<&str>) -> io::Result<std::process::ExitStatus> {
    let new = new.map(named).transpose()?;
    let command = if new.is_some() { "relay-rekey" } else { "relay-revoke" };
    let store = dir.join("owner").to_string_lossy().into_owned();
    let args = [store, node.to_string(), crate::name(dir)?].into_iter().chain(new);
    let mut child = wallet(&program()?).arg(command).args(args).stdin(Stdio::piped()).spawn()?;
    let mut input = child.stdin.take().ok_or(ErrorKind::BrokenPipe)?;
    input.write_all(Zeroizing::new(format!("{}\n", *wallet::words(&*seed(dir)?))).as_bytes())?;
    drop(input); // the wallet reads its words to the input's end
    child.wait()
}

/// The relay name `new` gives: 64 hex digits as they are, or the name of the identity in the file at that path.
fn named(new: &str) -> io::Result<String> {
    if new.len() == 64 && new.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(new.to_ascii_lowercase());
    }
    let seed = Zeroizing::new(<[u8; 32]>::try_from(std::fs::read(new)?).map_err(|_| ErrorKind::InvalidData)?);
    Ok(crate::hex(&keys::node_name(keys::Identity::new(*seed).key())))
}

/// The wallet program, beside the node's.
fn program() -> io::Result<std::path::PathBuf> {
    Ok(std::env::current_exe()?.with_file_name(format!("wallet{}", std::env::consts::EXE_SUFFIX)))
}

/// The wallet program as a command with no console of its own on Windows, so a relay the app or `start` runs
/// opens no window for it.
fn wallet(program: &Path) -> Command {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut command = Command::new(program);
    // CREATE_NO_WINDOW.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    command
}

/// The seed of the relay's wallet, whose address 0 owns its bond: the hash of its identity seed under its own tag, or
/// of the file `float` in its place when there is one. A host rebuilt under a new identity keeps the bond its old one
/// owns by holding the old `identity` as `float`: its relay's wallet then renews the bond rekeyed to its new name.
fn seed(dir: &Path) -> io::Result<Zeroizing<keys::Seed>> {
    let file = if dir.join("float").exists() { "float" } else { "identity" };
    let identity = Zeroizing::new(std::fs::read(dir.join(file))?);
    let hashed = Zeroizing::new(hash::hash(hash::Tag::Float, &[&identity[..]]));
    Ok(Zeroizing::new(*hashed.first_chunk().ok_or(ErrorKind::InvalidData)?))
}

/// Runs the wallet program once, until it ends. Its words and the token go on standard input, never in its arguments
/// or on disk; the input stays open while the node runs, and the program ends when it closes.
fn run(
    program: &Path,
    args: &[String],
    (seed, token): (&keys::Seed, &[u8; 32]),
    say: fn(&str),
) -> io::Result<std::process::ExitStatus> {
    let piped = || Stdio::piped();
    let mut child =
        wallet(program).arg("relay-serve").args(args).stdin(piped()).stdout(piped()).stderr(piped()).spawn()?;
    let mut input = child.stdin.take().ok_or(ErrorKind::BrokenPipe)?;
    let token = Zeroizing::new(crate::hex(token));
    let words = Zeroizing::new(format!("{}\n{}\n", *wallet::words(seed), *token));
    input.write_all(words.as_bytes())?;
    // Its errors go to the node's log too, read beside its output so neither pipe fills: why it stopped shows there.
    let errors = child.stderr.take().map(|errors| {
        std::thread::spawn(move || BufReader::new(errors).lines().map_while(Result::ok).for_each(|line| say(&line)))
    });
    if let Some(output) = child.stdout.take() {
        BufReader::new(output).lines().map_while(Result::ok).for_each(|line| say(&line));
    }
    let _ = errors.map(std::thread::JoinHandle::join);
    let status = child.wait();
    drop(input);
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payer_s_link_reaches_the_wallet_program_with_the_token_and_its_name() {
        let passing = Passing::new().unwrap();
        let wallet = TcpListener::bind(passing.at).unwrap();
        let token = *passing.token;
        let program = std::thread::spawn(move || {
            let mut stream = wallet.accept().unwrap().0;
            let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
            let first = open.receive(&mut stream).unwrap();
            let said = open.receive(&mut stream).unwrap();
            seal.send(&mut stream, &[&said[..], b" back"].concat()).unwrap();
            first
        });
        let relay = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let at = relay.local_addr().unwrap();
        let payer = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(at).unwrap();
            let (mut seal, mut open) = link::connect(&mut stream, [2; 64]).unwrap();
            seal.send(&mut stream, b"terms").unwrap();
            (open.receive(&mut stream).unwrap(), *seal.name())
        });
        let (mut outer, from) = relay.accept().unwrap();
        let (seal, open) = link::accept(&mut outer, [3; 32]).unwrap();
        // One part of the network has `EACH` places, and another part its own.
        assert!((0..EACH).all(|_| passing.placed(7)) && !passing.placed(7) && passing.placed(8));
        crate::lock(&passing.links).clear();
        let ended = passing.join(from, &outer, seal, open);
        let (answer, name) = payer.join().unwrap();
        assert_eq!(answer, b"terms back", "passed both ways");
        assert_eq!(
            program.join().unwrap(),
            [&token[..], &name[..]].concat(),
            "the token, then the payer's link's name"
        );
        assert!(crate::lock(&passing.links).is_empty(), "{ended}: its place given back");
    }
}
