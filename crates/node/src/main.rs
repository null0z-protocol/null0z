//! The node program (spec: "Network", "Consensus"). `node --name <directory>` prints the node's name, what peers
//! pin and a relay is registered by, from the identity in the directory (made the first time), for scripts to
//! read; the start-up lines are for people and may change. `node --revoke <directory> [node]` ends the registration
//! of the relay whose identity is in the directory from the next block, and `node --rekey <directory> <new name or
//! identity file> [node]` moves its bond to another relay's name, each by the relay's own wallet, the bond's owner,
//! against the node at that place (this machine's at the network's port by default; `docs/network.md`, section 19).
//! Otherwise
//! `node <directory> <address to listen on> [--tor <proxy>] [--unlisted] [--until-input-ends] [--relay <place> [--exits <place or ports>,...] [--notice <place>] [--bandwidth <rate>[,<burst>]] [--accounting <amount>] [--queues <amount>] [--clients <number>]] [--p2pool <place>] [--rpc <place>] [--archive] [--merge [--mergers <address>,...]] [--mine <file> [--threads <number>] [--fast]] [peer]...`.
//!
//! It keeps the chain in the directory, takes connections at the address and connects to each peer named, again
//! whenever that link ends. With `--mine` it mines too, paying the address whose text is in the file (`wallet address`
//! writes it): on one thread unless `--threads` asks for more, each after the first with 256 MB more than the 256 MB a
//! node checks work with. With `--fast` each mining thread hashes in RandomX's fast mode, several times faster, over
//! one 2 GB dataset they share, and 2 MB each (built in about half a minute, again when the key changes): for a machine with the
//! memory to spare. What it prints is a log, each line with the time (UTC) and what the line is about, and every
//! ten seconds a mining node says how fast it mines and where the chain is. With `--archive` it keeps every block for
//! With `--merge` a mining node also merges the waiting payments, for its blocks to carry one proof in place of
//! theirs (`docs/block.md`): every core for about 16 seconds a payment, and gigabytes of memory; and a node that keeps
//! every block merges the old ones and deletes their proofs. With `--unlisted` it tells no peer where it listens, so no node passes its address on: for a computer at home. With `--tor` every link it makes goes by the SOCKS5 proxy
//! at that address, Tor's, and a peer may be named by an onion address. With `--mergers` the merging is done by the
//! machines at those addresses, each running `merger`, a job each at a time. With `--relay` it is a relay at that
//! place, its address on the internet, and passes payments between channels at the same place, with a wallet of its
//! own whose seed comes from its identity (`passing.rs`): it writes that wallet's public address to the file
//! `relay.address`, and once the address holds a bond and a fee it posts the bond for its name and renews it. A file
//! `return` holding an address stops the renewing: at the term's end the bond and what it earned go there. Once
//! the bond is on the chain the relay says so to the network every ten minutes and links to every other relay, and
//! wallets send payments by it. With `--exits`,
//! in a build with the feature `circuits`, circuits that end at the relay may open streams to those places, and to
//! no other (`docs/network.md`). A shielded transaction is taken if its
//! spend proof checks (`proof::checks`): the whole spend, its signature included.

use node::Node;
use std::fs;
use std::io::{self, ErrorKind, IsTerminal, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tx::Proved;

/// The port a node of this network listens at, as `start` runs one: where `--revoke` and `--rekey` find it.
const PORT: u16 = if cfg!(feature = "public-test-network") { 18445 } else { 18444 };

/// Where a relay takes connections, payers' too.
type Relay = SocketAddr;

/// Tor's `ReducedExitPolicy` (0.4.9.18, `src/core/or/policies.c`) less what `docs/network.md` section 8 leaves out:
/// logins in clear text (Telnet 23, POP3 110, IMAP 143) and the ports whose abuse brings complaints to the host (SSH
/// 22, RDP 3389, IRC 6660 to 6669). Mail, 25, is in neither. `--exits reduced` takes it.
#[rustfmt::skip]
const REDUCED: &[(u16, u16)] = &[
    (20, 21),       (43, 43),       (53, 53),       (79, 81),       (88, 88),       (194, 194),     (220, 220),
    (389, 389),     (443, 443),     (464, 464),     (465, 465),     (531, 531),     (543, 544),     (554, 554),
    (563, 563),     (587, 587),     (636, 636),     (706, 706),     (749, 749),     (873, 873),     (902, 904),
    (981, 981),     (989, 995),     (1194, 1194),   (1220, 1220),   (1293, 1293),   (1500, 1500),   (1533, 1533),
    (1677, 1677),   (1723, 1723),   (1755, 1755),   (1863, 1863),   (2082, 2083),   (2086, 2087),   (2095, 2096),
    (2102, 2104),   (3128, 3128),   (3690, 3690),   (4321, 4321),   (4643, 4643),   (5050, 5050),   (5190, 5190),
    (5222, 5223),   (5228, 5228),   (5900, 5900),   (6679, 6679),   (6697, 6697),   (8000, 8000),   (8008, 8008),
    (8074, 8074),   (8080, 8080),   (8082, 8082),   (8087, 8088),   (8232, 8233),   (8332, 8333),   (8443, 8443),
    (8888, 8888),   (9418, 9418),   (9999, 9999),   (10000, 10000), (11371, 11371), (18080, 18081), (18089, 18089),
    (19294, 19294), (19638, 19638), (50002, 50002), (64738, 64738),
];

/// What `--exits` lists, places by address and port ranges open to the web, and where `--notice` serves its page.
type Exits = (Vec<SocketAddr>, Vec<(u16, u16)>, Option<SocketAddr>);

/// What `--bandwidth`, `--accounting` and `--queues` ask, in bytes: the rate a second and its burst, the amount a
/// month, the amount all queues hold; then the most clients at once, `--clients`.
type Limits = (Option<(u64, u64)>, Option<u64>, Option<u64>, Option<usize>);

/// The relay's limits, after its exits in `rest`. Amounts are as Tor writes them: `512KB`, `2MB`, `1TB`.
fn limits(rest: &mut Vec<String>) -> io::Result<Limits> {
    let wrong = |flag: &str| {
        eprintln!("{flag} takes an amount of bytes: a number and B, KB, MB, GB or TB");
        io::Error::from(ErrorKind::InvalidInput)
    };
    let rate = match valued(rest, "--bandwidth") {
        None => None,
        Some(text) => {
            let (rate, burst) = text.split_once(',').unwrap_or((&text, &text));
            let (rate, burst) = (bytes(rate).ok_or_else(|| wrong("--bandwidth"))?, bytes(burst));
            let burst = burst.filter(|burst| *burst >= rate && rate > 0).ok_or_else(|| wrong("--bandwidth"))?;
            Some((rate, burst))
        }
    };
    let month = valued(rest, "--accounting").map(|text| bytes(&text).ok_or_else(|| wrong("--accounting")));
    let queued = valued(rest, "--queues").map(|text| bytes(&text).ok_or_else(|| wrong("--queues")));
    let clients = valued(rest, "--clients").map(|text| {
        text.parse().map_err(|_| {
            eprintln!("--clients takes the most clients at once, a number");
            io::Error::from(ErrorKind::InvalidInput)
        })
    });
    Ok((rate, month.transpose()?, queued.transpose()?, clients.transpose()?))
}

/// An amount of bytes as Tor writes one: a number, then `B` or none, `KB`, `MB`, `GB` or `TB`, each 1,024 times the
/// one before.
fn bytes(text: &str) -> Option<u64> {
    let (number, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len()));
    let step = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 0,
        "KB" => 1,
        "MB" => 2,
        "GB" => 3,
        "TB" => 4,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(1024u64.pow(step))
}

/// The place `--relay <place>` names, where it passes payments too, what
/// `--exits` opens to circuits ending at the relay, places and ports, where `--notice` serves the exit's page, and
/// the relay's limits. The page is served from here on.
fn relaying(rest: &mut Vec<String>) -> io::Result<(Option<Relay>, Exits, Limits)> {
    let (relay, exits) = (valued(rest, "--relay"), valued(rest, "--exits"));
    let (mut at, mut ports) = (vec![], vec![]);
    if exits.iter().flat_map(|list| list.split(',')).any(|entry| exit(entry, &mut at, &mut ports).is_none()) {
        eprintln!("--exits lists places (address:port), ports, ranges of ports (first-last) and the word reduced");
        return Err(ErrorKind::InvalidInput.into());
    }
    let notice: Option<SocketAddr> = valued(rest, "--notice").map(|place| place.parse()).transpose().map_err(|_| {
        eprintln!("--notice takes the place to serve the exit's page at, address:port");
        ErrorKind::InvalidInput
    })?;
    let limited = limits(rest)?;
    let listed = !at.is_empty() || !ports.is_empty() || notice.is_some() || limited != Limits::default();
    if listed && (relay.is_none() || cfg!(not(feature = "circuits"))) {
        eprintln!("--exits, --notice and the limits need --relay and a build with the feature circuits");
        return Err(ErrorKind::InvalidInput.into());
    }
    if notice.is_some() && ports.is_empty() {
        eprintln!("--notice is the page of an exit to the open web: --exits names no ports");
        return Err(ErrorKind::InvalidInput.into());
    }
    #[cfg(feature = "circuits")]
    if let Some(notice) = notice {
        let listener = TcpListener::bind(notice)?;
        thread::spawn(move || node::notice(&listener));
    }
    let Some(place) = relay else { return Ok((None, (at, ports, notice), limited)) };
    let place: SocketAddr = place.parse().map_err(|_| ErrorKind::InvalidInput)?;
    Ok((Some(place), (at, ports, notice), limited))
}

/// Takes one entry of `--exits` into the places or the ports: a place, `address:port`; a port; a range of ports,
/// `first-last`; or `reduced`, the policy an exit to the open web starts from.
fn exit(entry: &str, at: &mut Vec<SocketAddr>, ports: &mut Vec<(u16, u16)>) -> Option<()> {
    if entry == "reduced" {
        ports.extend_from_slice(REDUCED);
    } else if let Ok(place) = entry.parse() {
        at.push(place);
    } else {
        let (first, last) = entry.split_once('-').unwrap_or((entry, entry));
        let (first, last): (u16, u16) = (first.parse().ok()?, last.parse().ok()?);
        (0 < first && first <= last).then(|| ports.push((first, last)))?;
    }
    Some(())
}

/// A listener at the place after `flag`, if `rest` starts with it. `P2Pool` and an exchange run beside the node:
/// `P2Pool`'s calls carry no key, so they are taken from this computer alone (from anywhere else, sixteen made-up
/// jobs would push out the true one, and a made-up seed would cost a RandomX machine under the chain's lock, audit
/// #20), and an exchange's cookie is a file on this computer.
fn local(rest: &mut Vec<String>, flag: &str) -> io::Result<Option<TcpListener>> {
    let listener = valued(rest, flag).map(TcpListener::bind).transpose()?;
    if listener.as_ref().map(TcpListener::local_addr).transpose()?.is_some_and(|at| !at.ip().is_loopback()) {
        let why = format!("{flag} takes a place on this computer (127.0.0.1 or ::1)");
        return Err(io::Error::new(ErrorKind::InvalidInput, why));
    }
    Ok(listener)
}

/// The value after `flag` at the front of `rest`, both taken off. A flag with nothing after it is left, to be
/// refused as out of place.
fn valued(rest: &mut Vec<String>, flag: &str) -> Option<String> {
    (rest.len() > 1 && rest[0] == flag).then(|| rest.drain(..2).nth(1)).flatten()
}

/// Where the node takes connections: `at`, or for an unlisted node the same port on this computer alone, so no
/// outside node can link to it and learn its address from the link (audit #71). Its own wallets reach it there.
fn listening(at: &str, unlisted: bool) -> io::Result<std::net::SocketAddr> {
    let at: std::net::SocketAddr = at.parse().map_err(|_| ErrorKind::InvalidInput)?;
    let loopback =
        if at.is_ipv4() { std::net::Ipv4Addr::LOCALHOST.into() } else { std::net::Ipv6Addr::LOCALHOST.into() };
    Ok(if unlisted { std::net::SocketAddr::new(loopback, at.port()) } else { at })
}

/// Where the node listens, as its log says it.
fn heard_at(at: std::net::SocketAddr, tor: Option<&str>, unlisted: bool) -> String {
    match tor {
        Some(tor) => format!("{at}, by Tor at {tor}"),
        None if unlisted => format!("{at}, unlisted: this computer alone"),
        None => at.to_string(),
    }
}

/// What `--mine <file> [--threads <number>] [--fast]` asks for, at the front of `rest`: the file, the threads (0
/// for none), fast mode, and the peers after.
fn mining(rest: &[String]) -> io::Result<(Option<&String>, usize, bool, &[String])> {
    let (file, threads, peers) = match rest {
        [mine, file, flag, threads, peers @ ..] if mine == "--mine" && flag == "--threads" => {
            (Some(file), threads.parse().map_err(|_| ErrorKind::InvalidInput)?, peers)
        }
        [mine, file, peers @ ..] if mine == "--mine" => (Some(file), 1, peers),
        peers => (None, 0, peers),
    };
    let fast = file.is_some() && peers.first().is_some_and(|flag| flag == "--fast");
    Ok((file, threads, fast, &peers[usize::from(fast)..]))
}

/// The node's directory, the address it listens on and the rest of its arguments; `None` when it was asked only
/// for its help, version or name, which are printed, or to revoke or rekey its relay, which is done.
fn called() -> io::Result<Option<(String, String, Vec<String>)>> {
    let mut args = std::env::args().skip(1);
    match (std::env::args().nth(1).as_deref(), std::env::args().nth(2)) {
        (Some("--help" | "-h" | "help"), _) => writeln!(io::stdout(), "{HELP}")?,
        (Some("--version"), _) => version()?,
        (Some("--name"), Some(dir)) => writeln!(io::stdout(), "{}", node::name(Path::new(&dir))?)?,
        (Some(flag @ ("--revoke" | "--rekey")), Some(dir)) => {
            // The new name first for a rekey, then the node, by default this machine's at the network's port.
            let mut rest = args.skip(2);
            let new = if flag == "--rekey" { Some(rest.next().ok_or(ErrorKind::InvalidInput)?) } else { None };
            let at = rest.next().unwrap_or_else(|| format!("127.0.0.1:{PORT}"));
            let status = node::passing::rekey(Path::new(&dir), &at, new.as_deref())?;
            if !status.success() {
                return Err(io::Error::other(format!("the wallet program ended with {status}")));
            }
        }
        _ => {
            let (Some(dir), Some(at)) = (args.next(), args.next()) else {
                eprintln!(
                    "usage: node <directory> <address to listen on> [--tor <proxy>] [--unlisted] [--until-input-ends] [--relay <place> [--exits <place or ports>,...] [--notice <place>] [--bandwidth <rate>[,<burst>]] [--accounting <amount>] [--queues <amount>] [--clients <number>]] [--p2pool <place>] [--rpc <place>] [--archive] [--merge [--mergers <address>,...]] [--mine <file> [--threads <number>] [--fast]] [peer]..."
                );
                eprintln!("node --help says what each does.");
                return Err(ErrorKind::InvalidInput.into());
            };
            return Ok(Some((dir, at, args.collect())));
        }
    }
    Ok(None)
}

/// What `node --help` prints: what the program is, each setting in a line, how to stop it, and an example.
#[rustfmt::skip]
const HELP: &str = "node: a Null0z node. It keeps a copy of the chain, checks every block and payment, and passes them on.

usage: node <folder> <address to listen on> [setting]... [peer]...
  <folder>                  where the chain is kept
  <address to listen on>    such as 0.0.0.0:18444
  [peer]                    another node to join, address:port, or address:port=name to pin it
Settings, in this order:
  --tor <proxy>             every link through Tor's SOCKS5 proxy at that address
  --unlisted                tell no peer where this node listens: for a computer at home
  --until-input-ends        save the chain and stop when standard input closes: for a program that runs the node
  --relay <place>           be a relay at that public address, once a bond for its name is on the chain;
                            it passes payments there too, from the address it writes to relay.address;
                            then --exits <places>, --notice <place>, --bandwidth <rate>[,<burst>],
                            --accounting <amount>, --queues <amount>, --clients <number>
  --p2pool <place>          answer P2Pool's merge-mining calls there, paying --mine's address when P2Pool names none
  --rpc <place>             the exchange interface
  --archive                 keep every block
  --merge                   merge the waiting payments' proofs; --mergers <address>,... has other machines do it
  --mine <file>             mine, paying the address in the file (wallet address writes it);
                            --threads <number> for more threads, --fast for RandomX's fast mode (2 GB more)
Other forms:
  node --name <folder>      print this node's name, what peers pin
  node --revoke <folder> [node]
                            end this relay's registration at the next block: its bond moves to a name no key holds
  node --rekey <folder> <new name or identity file> [node]
                            move this relay's bond to a rebuilt host's name; that host keeps this identity as float
  node --version            print the build and the protocol
Ctrl+C stops it, or closing its input with --until-input-ends. docs/running.md says more.
example: node chain 0.0.0.0:18444 --unlisted --mine my.addr 5.180.151.214:18445";

fn main() -> io::Result<()> {
    let Some((dir, at, mut rest)) = called()? else { return Ok(()) };
    // A computer at home keeps its place to itself: it tells no peer where it listens, so none passes it on. A
    // program that runs the node (the app, `start`) stops it by closing its standard input. Both are taken wherever
    // they stand among the arguments, since updaters already out in the world put the first after the others.
    let mut taken = |flag: &str| rest.iter().position(|given| given == flag).map(|at| rest.remove(at)).is_some();
    let (unlisted, held) = (taken("--unlisted"), taken("--until-input-ends"));
    // Tor's proxy, if every link is to go by it.
    let tor = valued(&mut rest, "--tor");
    let (relay, exits, limits) = relaying(&mut rest)?;
    // Where P2Pool asks for blocks to merge-mine with Monero, and where an exchange asks under Bitcoin's names.
    let (p2pool, rpc) = (local(&mut rest, "--p2pool")?, local(&mut rest, "--rpc")?);
    let mut flag = |flag: &str| rest.first().is_some_and(|first| first == flag).then(|| rest.remove(0)).is_some();
    let (archive, merging) = (flag("--archive"), flag("--merge"));
    // The machines that merge for this one, if any: each does one job at a time.
    let mergers = valued(&mut rest, "--mergers");
    let mergers: Vec<String> = mergers.iter().flat_map(|list| list.split(',')).map(String::from).collect();
    let (file, threads, fast, peers) = mining(&rest)?;
    // A flag out of its place would be taken for a peer's address and quietly do nothing.
    if let Some(flag) = peers.iter().find(|peer| peer.starts_with("--")) {
        eprintln!("{flag} is out of place: the flags come in the order the usage line gives them");
        return Err(ErrorKind::InvalidInput.into());
    }
    let mined_to = file.map(fs::read_to_string).transpose()?.map(|text| text.trim().to_string());
    let miner = mined_to.as_deref().map(|to| node::miner(to).ok_or(ErrorKind::InvalidInput)).transpose()?;
    let checkers = if miner.is_some() { threads.max(1) } else { 1 }; // as many as mine, to check a peer's headers
    let work = randomx::work_on(checkers);
    let node = Node::open(Path::new(&dir), archive, &work, proof::proves)?
        .checking(checkers)
        .through(tor.clone())
        .unlisted(unlisted)
        .relaying(relay)
        .passing(relay.map(|_| node::passing::Passing::new()).transpose()?)
        .serving(limits.3.unwrap_or(node::CLIENTS));
    #[cfg(feature = "circuits")]
    let node = node
        .exits(exits.0.clone())
        .open_web(exits.1.clone())
        .limited(node::Limits { rate: limits.0, month: limits.1, queued: limits.2 }, Path::new(&dir));
    let (free, freed, me) = (Mutex::new(mergers.clone()), Condvar::new(), node::identity(Path::new(&dir))?);
    let ask = |job: &[u8]| ask(&free, &freed, &me, job);
    let merge = |paid: &[tx::Paid<'_>]| {
        if mergers.is_empty() { proof::merge::merged(paid) } else { proof::merge::merged_by(paid, &ask) }
    };
    let listener = TcpListener::bind(listening(&at, unlisted)?)?;
    titled(file.is_some());
    about("VERSION", &format!("{}, protocol {}", env!("CARGO_PKG_VERSION"), peer::PROTOCOL));
    about("NETWORK", &String::from_utf8_lossy(tx::NETWORK));
    about("HEIGHT", &node.height().to_string());
    if !node.holds_checkpoint() {
        say(
            "chain",
            "this chain has another block at the release's checkpoint: the release's wallets will not read it",
        );
    }
    about("LISTENING", &heard_at(listener.local_addr()?, tor.as_deref(), unlisted));
    about("NODE ID", &node.name());
    linked(relay, &exits, limits, [p2pool.as_ref(), rpc.as_ref()], peers)?;
    if let Some(miner) = &miner {
        let mode = if fast { ", fast mode, 2 GB shared" } else { "" };
        about("MINING", &format!("{threads} {}{mode}", if threads == 1 { "thread" } else { "threads" }));
        about("RANDOMX", &randomx::flags());
        about("REWARDS TO", &rewarded(miner));
    }
    about("TIMES", "UTC");
    if let Some(passing) = node.passes() {
        start_passing(Path::new(&dir), passing, listener.local_addr()?, node.period_bond())?;
    }
    let (tried, named) = (AtomicU64::new(0), !peers.is_empty());
    let dataset = randomx::Dataset::default(); // fast mode's, one for every mining thread
    thread::scope(|scope| {
        held.then(|| scope.spawn(|| stopped(&node)));
        // Others make the mergers, 2 GB, when a merged block first comes; it then waits a minute to be checked.
        merging.then(|| scope.spawn(proof::merge::ready));
        for peer in peers {
            let node = &node;
            scope.spawn(move || stay(node, peer));
        }
        if let Some(p2pool) = &p2pool {
            let node = &node;
            let own = mined_to.as_deref();
            scope.spawn(move || say("p2pool", &node::p2pool::serve(node, p2pool, own).to_string()));
        }
        if let Some(rpc) = &rpc {
            let (node, dir) = (&node, Path::new(&dir));
            scope.spawn(move || say("rpc", &node::rpc::serve(node, rpc, dir).to_string()));
        }
        if merging {
            let (node, mining) = (&node, miner.is_some());
            scope.spawn(move || merges(node, mining, archive, merge));
        }
        if let Some(miner) = &miner {
            for thread in 0..threads {
                let (node, work, tried, dataset) = (&node, &work, &tried, &dataset);
                // The first asks the machine the node checks with, so mining on one thread takes no memory of its
                // own: a check waits for one try at most.
                scope.spawn(move || match thread {
                    _ if fast => mine(node, miner, tried, fasten(work, dataset), named),
                    0 => mine(node, miner, tried, work, named),
                    _ => mine(node, miner, tried, randomx::work(), named),
                });
            }
            scope.spawn(|| report(&node, &tried, named, Path::new(&dir)));
        } else {
            scope.spawn(|| quiet(&node));
        }
        node.listen(&listener);
    });
    Ok(())
}

/// Waits for standard input to end, then saves the chain and ends the program: a clean stop the program that runs
/// the node asks for by closing it.
fn stopped(node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>) {
    let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
    match node.stop() {
        Ok(height) => say("chain", &format!("stopped at {height}")),
        Err(e) => say("chain", &format!("stopped without saving the chain, which opens from its blocks: {e}")),
    }
    std::process::exit(0);
}

/// Starts passing payments, as a relay does, following the node on this machine, which listens at `here`; `bond`
/// is the period's bond, in units.
fn start_passing(dir: &Path, passing: &node::passing::Passing, here: SocketAddr, bond: u64) -> io::Result<()> {
    let ip = if here.ip().is_unspecified() { [127, 0, 0, 1].into() } else { here.ip() };
    let address = node::passing::start(dir, passing, SocketAddr::new(ip, here.port()), |line| say("relay", line))?;
    // Read by the setup scripts: the wording stays.
    say("relay", &format!("passes payments from {address}; the bond in force is now {} NLZ", wallet::coins(bond)));
    Ok(())
}

/// How long after a link to a peer named ends it is tried again.
const AGAIN: Duration = Duration::from_secs(30);
/// How often a mining node says how fast it mines.
const RATE: Duration = Duration::from_secs(10);
/// The colour each kind of line has on a terminal, as the number of its escape sequence.
#[rustfmt::skip]
const COLOURS: [(&str, u8); 4] = [
    ("chain", 36),
    ("net",   34),
    ("miner", 35),
    ("block", 32),
];

/// Keeps a link to `peer`, a peer named on the command line, which is one to stay with: when the link ends it is
/// tried again.
fn stay(node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>, peer: &str) {
    let mut closed = 0;
    loop {
        // The place without the node's name, which is as long as the line.
        let place = peer.split('=').next().unwrap_or(peer);
        let end = node.connect(peer);
        // A link the other end closes again and again is one it refuses.
        closed = if matches!(end.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted) {
            closed + 1
        } else {
            0
        };
        if closed == 3 {
            // It cannot say which: it holds as many links from this address's part of the network as it takes (other
            // nodes behind the same address count), or another node at this address uses the same port.
            let why = "it may hold as many links from this network as it takes, or another node here uses this port";
            say("net", &format!("{place} refuses this node: {why}; a node at home can be named as a peer instead"));
        }
        // Linked already, by way of the places the node joins by itself: nothing to say.
        if end.kind() != ErrorKind::AlreadyExists && closed < 3 {
            say("net", &format!("{place}: {end}"));
        }
        thread::sleep(AGAIN);
    }
}

/// Merges for ever: what waits for the next block first, if the node mines; then, if it keeps every block, the
/// old blocks.
fn merges<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync>(
    node: &Node<W, P>,
    mining: bool,
    archive: bool,
    merge: impl Fn(&[tx::Paid<'_>]) -> Option<Vec<u8>> + Copy,
) {
    loop {
        let waiting = if mining { node.merge(merge) } else { 0 };
        let old = if waiting == 0 && archive { node.merge_old(merge) } else { Ok(None) };
        match (waiting, old) {
            (0, Ok(None)) => thread::sleep(RATE),
            (0, Ok(Some(height))) => say("merge", &format!("block {height}: a merge stands for its proofs")),
            (0, Err(e)) => {
                say("merge", &format!("the disk failed: {e}"));
                thread::sleep(RATE);
            }
            (merged, _) => say("miner", &format!("merged {merged} payments for the next block")),
        }
    }
}

/// Takes a job to the first of the mergers `free` that has none, waiting for one, and brings its part back.
fn ask(free: &Mutex<Vec<String>>, freed: &Condvar, me: &keys::Identity, job: &[u8]) -> Option<Vec<u8>> {
    let mut waiting = free.lock().unwrap_or_else(PoisonError::into_inner);
    let merger = loop {
        match waiting.pop() {
            Some(merger) => break merger,
            None => waiting = freed.wait(waiting).unwrap_or_else(PoisonError::into_inner),
        }
    };
    drop(waiting);
    let part = asked(&merger, me, job);
    if let Err(e) = &part {
        say("merge", &format!("{merger}: {e}"));
    }
    free.lock().unwrap_or_else(PoisonError::into_inner).push(merger);
    freed.notify_one();
    part.ok()
}

/// Sends a merger its job and takes the part it answers with, over an encrypted link on which each end has
/// shown who it is. A merger named as `<address>=<name>` must be that one.
fn asked(merger: &str, me: &keys::Identity, job: &[u8]) -> io::Result<Vec<u8>> {
    let (at, name) = merger.split_once('=').map_or((merger, None), |(at, name)| (at, Some(name)));
    let mut stream = TcpStream::connect(at)?;
    stream.set_read_timeout(Some(MERGED))?;
    let (mut seal, mut open, shown) = node::met(&mut stream, me, true)?;
    if name.is_some_and(|name| name != shown) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    seal.send(&mut stream, job)?;
    let part = open.receive(&mut stream)?;
    if part.is_empty() || part.len() > PART { Err(ErrorKind::InvalidData.into()) } else { Ok(part) }
}

/// How long a merger has for a job: minutes on a slow machine.
const MERGED: Duration = Duration::from_secs(600);
/// The longest part taken from a merger: a proof of half a megabyte and what it carries, with room.
const PART: usize = 1 << 25;

/// Prints one line of the log: the time of day (UTC), what it is about and the text. On a terminal the line
/// goes above the status line, which stays the last.
fn say(about: &str, text: &str) {
    let day = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_secs() % 86_400);
    let time = format!("[{:02}:{:02}:{:02}]", day / 3_600, day / 60 % 60, day % 60);
    let status = STATUS.lock().unwrap_or_else(PoisonError::into_inner);
    if !io::stdout().is_terminal() {
        return println!("{time} {about:<5}  {text}");
    }
    let colour = COLOURS.iter().find(|(name, _)| *name == about).map_or(0, |(_, colour)| *colour);
    // A block found is the line a miner waits for: all of it in its colour.
    let lit = if about == "block" { format!("\x1b[1;{colour}m") } else { String::new() };
    print!("\r\x1b[2K\x1b[90m{time}\x1b[0m \x1b[{colour}m{about:<5}\x1b[0m  {lit}{text}\x1b[0m\n{status}");
    let _ = io::stdout().flush();
}

/// Puts `text` in place of the status line: the last line of a terminal, written over as it changes.
fn status(text: String) {
    let mut status = STATUS.lock().unwrap_or_else(PoisonError::into_inner);
    if io::stdout().is_terminal() {
        print!("\r\x1b[2K{text}");
        let _ = io::stdout().flush();
        *status = text;
    }
}

/// The status line as it was last written.
static STATUS: Mutex<String> = Mutex::new(String::new());

/// A bar of `CELLS` cells, as many of them full as `percent` says.
fn bar(percent: u64) -> String {
    let full = usize::try_from(percent.saturating_mul(CELLS as u64) / 100).map_or(CELLS, |full| full.min(CELLS));
    format!("\x1b[32m{}\x1b[90m{}\x1b[0m", "\u{2588}".repeat(full), "\u{2591}".repeat(CELLS - full))
}

/// The cells of a bar.
const CELLS: usize = 16;

/// The coin's name in letters, a line each: `null` and then `0z`, which is drawn in the coin's colour.
#[rustfmt::skip]
const LOGO: [(&str, &str); 5] = [
    ("                     _  _ ", "  ___             "),
    ("       _ __   _   _ | || |", " / _ \\  ____      "),
    ("      | '_ \\ | | | || || |", "| | | ||_  /      "),
    ("      | | | || |_| || || |", "| |_| | / /       "),
    ("      |_| |_| \\__,_||_||_|", " \\___/ /___|      "),
];
/// The frame's top and bottom lines.
const FRAME: [&str; 2] =
    ["+============================================+", "+-- private . post-quantum . proof of work --+"];
/// On a terminal, names the window and draws the coin's name: a node, or a node and miner.
fn titled(mining: bool) {
    if io::stdout().is_terminal() {
        print!("\x1b]0;Null0z node{}\x07", if mining { " and miner" } else { "" });
        logo(if mining { "node and miner" } else { "node" });
    }
}

/// Draws the coin's name in its frame, and `under` it what the program is.
fn logo(under: &str) {
    let (grey, white, green, off) = ("\x1b[90m", "\x1b[1;97m", "\x1b[1;38;5;48m", "\x1b[0m");
    println!("\n {grey}{}{off}", FRAME[0]);
    for (null, rest) in LOGO {
        println!(" {grey}|{white}{null}{green}{rest}{grey}|{off}");
    }
    println!(" {grey}{}{off}\n   {white}{under}{off}\n", FRAME[1]);
}

/// Tries at one block before the next is made, so each is tried on the newest chain.
const TRIES: u64 = 100;

/// One line of what the node is, as it starts: a name in a column and what goes with it.
/// The start-up lines on where the node links: as a relay, to exits, for `P2Pool` and an exchange, to the peers
/// named.
fn linked(
    relay: Option<Relay>,
    exits: &Exits,
    (rate, month, queued, clients): Limits,
    [p2pool, rpc]: [Option<&TcpListener>; 2],
    peers: &[String],
) -> io::Result<()> {
    if let Some(place) = relay {
        about("RELAY", &format!("{place}, passing payments there too"));
    }
    for exit in &exits.0 {
        let open = if inside(exit) { ", inside: open to every client of the network" } else { "" };
        about("EXIT TO", &format!("{exit}{open}"));
    }
    if !exits.1.is_empty() {
        let policy = if exits.1 == REDUCED { "the reduced policy".to_owned() } else { format!("{:?}", exits.1) };
        about("EXIT TO", &format!("the open web, {policy}; never a private address nor the relay's own"));
    }
    if let Some(notice) = exits.2 {
        about("NOTICE", &format!("the exit's page at {notice}"));
    }
    if let Some((rate, burst)) = rate {
        about("BANDWIDTH", &format!("{} a second for circuits, bursts of {}", shown(rate), shown(burst)));
    }
    if let Some(month) = month {
        about("ACCOUNTING", &format!("{} a calendar month (UTC), then no new circuits", shown(month)));
    }
    if let Some(queued) = queued {
        about("QUEUES", &format!("{} of cells at most", shown(queued)));
    }
    if let Some(clients) = clients {
        about("CLIENTS", &format!("{clients} at most, apart from the peers"));
    }
    if let Some(p2pool) = p2pool {
        about("P2POOL", &format!("http://{}", p2pool.local_addr()?));
    }
    if let Some(rpc) = rpc {
        about("RPC", &format!("http://{}, Bitcoin's calls, the cookie in .cookie", rpc.local_addr()?));
    }
    for peer in peers {
        about("PEER", peer.split('=').next().unwrap_or(peer));
    }
    Ok(())
}

/// An amount of bytes in the largest unit that holds it whole, as `--bandwidth` and the others take it.
fn shown(bytes: u64) -> String {
    let step = (0..5).rev().find(|step| bytes.trailing_zeros() >= 10 * step && bytes > 0).unwrap_or(0);
    format!("{}{}", bytes >> (10 * step), ["B", "KB", "MB", "GB", "TB"][step as usize])
}

/// Whether `place` is on this machine or a private network: listed as an exit, it is open to every client of the
/// network, which an operator may not mean.
fn inside(place: &SocketAddr) -> bool {
    match place.ip() {
        std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        std::net::IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

fn about(name: &str, text: &str) {
    let star = if name.is_empty() { ' ' } else { '*' };
    if io::stdout().is_terminal() {
        println!(" \x1b[32m{star}\x1b[0m \x1b[1;37m{name:<10}\x1b[0m \x1b[36m{text}\x1b[0m");
    } else {
        println!(" {star} {name:<10} {text}");
    }
}

/// Says where the chain is each time it has a new last block, and once a minute how fast the node mines: over
/// the last ten seconds, the minute and the quarter of an hour (none before that long has passed), and the most
/// it reached. On a terminal the last line is the status, written each second: the speed, the chain, and the
/// chance that the tries since the last block would have found one. Finding a block is luck, so a share of the
/// average work would pass 100% on every slow block; the chance, `1 - e^(-tries / difficulty)`, never does. Each
/// minute the seconds a block takes this node alone go into the file `alone` of `dir`, with what a block pays its
/// miner now and the blocks before it may be spent, for `start` to show; until the first minute's is measured, none.
fn report(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    tried: &AtomicU64,
    named: bool,
    dir: &Path,
) {
    let (mut past, mut most, mut last, mut paused) = (std::collections::VecDeque::new(), 0, node.height(), false);
    let mut reported = (0, 0);
    let mut stall = Stall::default();
    _ = fs::remove_file(dir.join("alone"));
    // The tries of this ten seconds so far, and those since the chain's last block.
    let (mut fresh, mut since) = (0_u64, 0_u64);
    for second in (1..=6 * RATE.as_secs()).cycle() {
        thread::sleep(Duration::from_secs(1));
        let tried = tried.swap(0, Relaxed);
        (fresh, since) = (fresh + tried, since + tried);
        if second.is_multiple_of(RATE.as_secs()) {
            past.push_front(std::mem::take(&mut fresh));
            past.truncate(90);
        }
        let over = |ticks: usize| {
            (past.len() >= ticks).then(|| past.iter().take(ticks).sum::<u64>() / (RATE.as_secs() * ticks as u64))
        };
        let (now, shown) =
            (over(1).unwrap_or(0), |speed: Option<u64>| speed.map_or("n/a".to_owned(), |s| s.to_string()));
        most = most.max(now);
        let ((difficulty, waiting, peers), height) = (node.status(), node.height());
        checked(node, &mut reported);
        let moved = std::mem::replace(&mut last, height) != height;
        stall.tick(moved, || wrong(node, paused));
        if moved {
            since = 0;
            let alone = difficulty
                .checked_div(over(6).unwrap_or(now))
                .map_or_else(String::new, |s| format!(" (about {s} s a block alone)"));
            say(
                "chain",
                &format!("height {height}, difficulty {difficulty}{alone}, {waiting} tx waiting, {peers} peers"),
            );
        }
        // In whole percent, 99 at the most: the chance is never certain.
        let blocks = u32::try_from(since.saturating_mul(1_000) / difficulty.max(1)).unwrap_or(u32::MAX);
        let chance = 100.0 * (1.0 - (-f64::from(blocks) / 1_000.0).exp());
        let odds = (1..=99_u32).take_while(|percent| f64::from(*percent) <= chance).count() as u64;
        status(format!(
            " \x1b[1;35m{now} H/s\x1b[0m | height {height} | difficulty {difficulty} | odds {} {}% | {peers} peers | \
             {waiting} tx | {} found{}",
            bar(odds),
            odds,
            node.kept(),
            watch(node, named, &mut paused),
        ));
        if second == RATE.as_secs() {
            // The seconds to a block alone over the last minute, in the file `alone` for `start`'s list to show.
            if let Some(alone) = difficulty.checked_div(over(6).unwrap_or(now)) {
                let paid = wallet::coins(money::reward(height));
                _ = fs::write(dir.join("alone"), format!("{alone} {paid} {}", money::MATURITY));
            }
            say(
                "miner",
                &format!(
                    "speed 10s/60s/15m {now} {} {} H/s, max {most} H/s, {} blocks found",
                    shown(over(6)),
                    shown(over(90)),
                    node.kept()
                ),
            );
        }
    }
}

/// Says a relay's report when it makes a new one: the stretch, the relays it checked and how many answered, and
/// its own count of the period as the chain has it (`coinbase::checks`); and the circuits it closed for room.
fn checked(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    last: &mut (u64, u64),
) {
    let ((stretch, checked, answered), (done, due)) = node.checked();
    if checked > 0 && std::mem::replace(&mut last.0, stretch) != stretch {
        let count = format!("this relay's count of the period {done} of {due}");
        say("relay", &format!("checked {checked} in stretch {stretch}, {answered} answered; {count}"));
    }
    // Circuits closed for room: honest ones closed so mean the windows let too much on the way.
    #[cfg(feature = "circuits")]
    {
        let evicted = node.evicted();
        if evicted > last.1 {
            say("relay", &format!("{} circuits closed for room, {evicted} since the start", evicted - last.1));
            last.1 = evicted;
        }
    }
}

/// What a node that does not mine says: where the chain is and how many peers it has when either changes, and
/// what [`watch`] says.
fn quiet(node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>) {
    let (mut last, mut stall, mut reported) = ((0, 0), Stall::default(), (0, 0));
    loop {
        thread::sleep(RATE);
        let outdated = watch(node, false, &mut false);
        let now = (node.height(), node.status().2);
        checked(node, &mut reported);
        stall.tick(now.0 != last.0, || wrong(node, false));
        if std::mem::replace(&mut last, now) != now {
            say("chain", &format!("height {}, {} peers{outdated}", now.0, now.1));
        }
    }
}

/// Says what this build is: the network, the protocol, the commit the release script stamped, and that the
/// verifier it checks payments with refuses a payment with no proof, checked as it runs.
fn version() -> io::Result<()> {
    let network = String::from_utf8_lossy(tx::NETWORK);
    let commit = option_env!("NULL0Z_COMMIT").unwrap_or("none: not built by release/make.cmd");
    let unproven = tx::Tx {
        version: tx::VERSION,
        anchor: [0; 64],
        not_before: 0,
        reveal: [0; 32],
        pool: 0,
        moves: vec![],
        nullifiers: vec![[1; 64], [2; 64]],
        outputs: vec![],
        t_inputs: vec![],
        t_outputs: vec![],
        fee: 0,
        proof: vec![],
        relay: None,
    };
    let refused = !proof::proves(Proved::Tx(&unproven, 0));
    println!("node of {network}, protocol {}, commit {commit}", peer::PROTOCOL);
    println!("proofs checked: {}", if refused { "yes, a payment with no proof is refused" } else { "NO" });
    if refused { Ok(()) } else { Err(ErrorKind::Other.into()) }
}

/// When the chain's last block came, and when the node last said what is wrong: past `STALLED` without a block
/// it says so, and again each `STALLED` after, but only if something is wrong. A long wait alone is luck.
struct Stall(Instant, Instant);

impl Default for Stall {
    fn default() -> Self {
        Stall(Instant::now(), Instant::now())
    }
}

/// Seconds the last block may stand before the node looks for what is wrong: six blocks' time.
const STALLED: u64 = chain::WAIT;

impl Stall {
    /// Notes a look at the chain, `moved` if it has a new last block since the one before; says what is wrong
    /// when due.
    fn tick(&mut self, moved: bool, wrong: impl FnOnce() -> Option<String>) {
        let stalled = Duration::from_secs(STALLED);
        if moved {
            self.0 = Instant::now();
        } else if self.0.elapsed() >= stalled && self.1.elapsed() >= stalled {
            self.1 = Instant::now();
            if let Some(wrong) = wrong() {
                say("chain", &wrong);
            }
        }
    }
}

/// What keeps new blocks from this node, if anything does, in a few words.
fn wrong(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    paused: bool,
) -> Option<String> {
    if node.outdated() {
        Some(format!("a peer runs protocol {}: update", node.newest()))
    } else if node.status().2 == 0 {
        Some("no peers".to_owned())
    } else if paused && node.alone() >= ALONE {
        Some("mining paused: no peer".to_owned())
    } else if node.best() > node.height().saturating_sub(1) {
        Some(format!("behind: a peer is at block {}", node.best()))
    } else {
        None
    }
}

/// Says once each peer that runs another protocol, and when mining pauses or goes on, and gives what the status
/// line adds: that the node is out of date, or that mining waits for a peer or for the chain.
fn watch(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    named: bool,
    paused: &mut bool,
) -> String {
    let ours = peer::PROTOCOL;
    for (who, theirs) in node.other_protocols() {
        let older = if theirs < ours { "that node" } else { "this node" };
        say("net", &format!("peer {who} runs protocol {theirs}, this node runs {ours}: {older} must be updated"));
    }
    if waits(node, named) != std::mem::replace(paused, waits(node, named)) {
        say(
            "miner",
            match (*paused, node.alone() >= ALONE) {
                (true, true) => {
                    "paused: no peer for a while, and a chain mined alone is one the network would not take"
                }
                (true, false) => "waiting: the chain is still being fetched, and blocks mined on it would be lost",
                (false, _) => "mining: the chain is current",
            },
        );
    }
    let mut more = String::new();
    if node.outdated() {
        more += " | \x1b[1;31mout of date: update\x1b[0m";
    }
    if *paused {
        more += if node.alone() >= ALONE { " | paused: no peer" } else { " | waiting: fetching the chain" };
    }
    more
}

/// Whether mining waits: the node was told of peers and has had none for `ALONE` seconds, or has not caught up
/// with them. The first node of a network, told of none, mines alone.
fn waits(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    named: bool,
) -> bool {
    named && (node.alone() >= ALONE || !node.synced())
}

/// Seconds without a peer after which a node told of peers stops mining until one is back (provisional).
const ALONE: u64 = if cfg!(feature = "test-network") { 30 } else { 600 };

/// Where the rewards go, as the start-up line shows it: the address's two ends and whether it is private.
fn rewarded(miner: &coinbase::Miner) -> String {
    let (text, kind) = match miner {
        coinbase::Miner::Shielded(address) => (wallet::text(address), "private"),
        coinbase::Miner::Public(t_addr) => (wallet::t_text(t_addr), "public"),
    };
    format!("{}...{}, {kind}", &text[..16], &text[text.len() - 8..])
}

/// Mines on this thread for as long as the program runs and counts the tries that found nothing in `tried`. It
/// waits while [`waits`] says so.
fn mine(
    node: &Node<impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, impl Fn(Proved<'_>) -> bool + Sync>,
    to: &coinbase::Miner,
    tried: &AtomicU64,
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32],
    named: bool,
) {
    loop {
        if waits(node, named) {
            thread::sleep(Duration::from_secs(1));
            continue;
        }
        match node.mine(to, TRIES, &work) {
            // A block is found half way through its tries on average.
            Ok(true) => {
                tried.fetch_add(TRIES / 2, Relaxed);
                say(
                    "block",
                    &format!(
                        "found block {}, waiting for the network to build on it ({} kept since the start)",
                        // The state's height is the next block's: the one found is the last.
                        node.height().saturating_sub(1),
                        node.kept()
                    ),
                );
            }
            Ok(false) => _ = tried.fetch_add(TRIES, Relaxed),
            Err(e) => return say("miner", &format!("stopped: {e}")),
        }
    }
}

/// A mining thread's work in fast mode, its own machine's over the one `dataset`; a dataset that cannot be had leaves
/// it on `light`.
fn fasten<'a>(
    light: impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + 'a,
    dataset: &'a randomx::Dataset,
) -> impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + 'a {
    let fast = randomx::Fast::new(dataset);
    move |key, bytes| fast.hash(key, bytes).unwrap_or_else(|| light(key, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_are_read_as_tor_writes_them() {
        assert_eq!(bytes("512KB"), Some(512 << 10));
        assert_eq!(bytes("2mb"), Some(2 << 20));
        assert_eq!(bytes("1 TB"), Some(1 << 40));
        assert_eq!(bytes("100"), Some(100));
        assert_eq!((bytes("2.5MB"), bytes("MB"), bytes("3PB"), bytes("99999999999TB")), (None, None, None, None));
        let mut rest: Vec<String> =
            ["--bandwidth", "1MB,4MB", "--accounting", "500GB", "--clients", "64"].map(String::from).into();
        assert_eq!(limits(&mut rest).unwrap(), (Some((1 << 20, 4 << 20)), Some(500 << 30), None, Some(64)));
        let mut rest: Vec<String> = ["--clients", "many"].map(String::from).into();
        assert!(limits(&mut rest).is_err(), "--clients takes a number");
        let mut rest: Vec<String> = ["--bandwidth", "4MB,1MB"].map(String::from).into();
        assert!(limits(&mut rest).is_err(), "a burst below the rate");
        assert_eq!([shown(1536 << 10), shown(4 << 30), shown(100), shown(0)], ["1536KB", "4GB", "100B", "0B"]);
    }

    #[test]
    fn exits_list_places_ports_ranges_and_the_reduced_policy() {
        let (mut at, mut ports) = (vec![], vec![]);
        for entry in ["127.0.0.1:18578", "443", "8000-8100", "reduced"] {
            assert_eq!(exit(entry, &mut at, &mut ports), Some(()), "{entry}");
        }
        assert_eq!(at, ["127.0.0.1:18578".parse::<SocketAddr>().unwrap()]);
        assert_eq!(ports[..2], [(443, 443), (8000, 8100)]);
        assert_eq!(&ports[2..], REDUCED);
        for entry in ["0", "9-1", "25-", "65536", "null0z.org:443", "", "reduced,"] {
            assert_eq!(exit(entry, &mut at, &mut ports), None, "{entry}");
        }
        // What the reduced policy leaves out (`docs/network.md`, section 8), and what it keeps.
        let carried = |port: u16| REDUCED.iter().any(|&(first, last)| (first..=last).contains(&port));
        assert!([22, 23, 25, 110, 143, 3389, 6660, 6667, 6669].into_iter().all(|port| !carried(port)));
        assert!([20, 21, 53, 80, 443, 993, 995, 6697, 8443, 18080].into_iter().all(carried));
        assert!(
            REDUCED.windows(2).all(|pair| pair[0].1 < pair[1].0) && REDUCED.iter().all(|(first, last)| first <= last)
        );
    }

    /// The real work function, start to end: a block mined under RandomX is one the node's own check takes.
    #[test]
    fn an_unlisted_node_listens_on_this_computer_alone_and_a_flag_without_its_value_is_refused() {
        assert_eq!(listening("0.0.0.0:18445", true).unwrap().to_string(), "127.0.0.1:18445");
        assert_eq!(listening("[::]:18445", true).unwrap().to_string(), "[::1]:18445");
        assert_eq!(listening("0.0.0.0:18445", false).unwrap().to_string(), "0.0.0.0:18445");
        let mut rest = vec!["--tor".to_owned()];
        assert_eq!(valued(&mut rest, "--tor"), None);
        assert_eq!(rest, ["--tor"], "left, to be refused as out of place");
    }

    #[test]
    fn a_block_is_mined_under_randomx() {
        let dir = std::env::temp_dir().join(format!("coin-node-{}-randomx", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let node = Node::open(&dir, false, randomx::work(), |_| false).unwrap();
        let mined =
            node.mine(&coinbase::Miner::Shielded(Box::new(keys::address(&[9; 32], 0))), 100, randomx::work()).unwrap();
        assert!(mined, "the first block after block 0 is mined at difficulty 1");
        assert_eq!(node.height(), 2);
        drop(node);
        let again = Node::open(&dir, false, |_: &[u8; 32], _: &[u8]| [0xff; 32], |_| false).unwrap();
        assert_eq!(again.height(), 2, "and it is read back from the disk");
    }
}
