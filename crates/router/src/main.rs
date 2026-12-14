//! NLZ Router, `nlz-router` (`docs/network.md`, "The client program"): a SOCKS5 proxy on this machine (RFC 1928
//! and 1929, `CONNECT` only), and an HTTP `CONNECT` one if asked, whose streams go by circuits through three relays
//! to places the last one lists. It relays nothing for anyone else.
//!
//! `nlz-router [--browser] [-f <settings>] [<listen>] [<exit name> <place>=<name> x4... [middle name]]`: the build
//! for the public test network starts with its servers when none are named (`BUILT_IN`). With `--browser` it opens
//! a browser set to use it once it is connected (`browser`).
//! The settings file takes Tor's names for the options this client has (`settings`, section 19); the place to
//! listen on, given here, is its `SocksPort`, 127.0.0.1:9055 if neither gives one (Tor's is 9050). Each node is
//! pinned by name, as `node` pins a peer: the program opens the encrypted link to it, takes its signature over the
//! link's name, and asks it for the relays' notices. Each notice's signature is checked here; that its bond is on the
//! chain is the word of the nodes asked (provisional: the client follows no chain). At least four nodes must
//! answer, and a relay counts if more than half of them know it: no one node can make relays up or leave honest
//! ones out. A node that leaves out more than a quarter of those is named and no longer counted, and three must
//! be left (review finding N13). The guard is the first of those kept on disk that answers (`guards`); the middle
//! is drawn afresh for each circuit (`circuits`) unless one is named, never in the guard's or the exit's /16 nor
//! bonded in the same transaction as either. The program ends when the link to the guard does (provisional).

mod circuits;
mod control;
mod guards;
mod log;
mod proxy;
mod settings;

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use circuit::Cell;
use link::{Open, Seal};
use peer::{Message, Notice, apart};

use crate::circuits::{Ends, Router};
use crate::control::{Control, VERSION};
use crate::log::Severity::{Info, Notice as Told, Warn};
use crate::settings::{Port, Settings};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log::say(log::Severity::Err, &error.to_string());
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> io::Result<()> {
    if args.first().is_some_and(|flag| ["--help", "-h", "help"].contains(&flag.as_str())) {
        println!("{HELP}");
        return Ok(());
    }
    let (browser, args) = match args {
        [flag, rest @ ..] if flag == "--browser" => (true, rest),
        _ => (false, args),
    };
    let (mut settings, args) = match args {
        [flag, file, rest @ ..] if flag == "-f" => (Settings::read(&fs::read_to_string(file)?)?, rest),
        _ => (Settings::default(), args),
    };
    log::open(&settings.log)?;
    let directory = settings.data_directory.clone().unwrap_or_else(directory);
    made(&directory)?;
    let cookie = settings.cookie_file.clone().unwrap_or_else(|| directory.join(COOKIE));
    // The place to listen on, if given, is the first word, when it is neither a node (`<place>=<name>`) nor a name.
    let args = match args {
        [listen, rest @ ..] if !listen.contains('=') && name(listen).is_err() => {
            settings.socks = vec![Port::new(listen.clone(), -1)];
            rest
        }
        _ => args,
    };
    // A build for the public test network starts with its servers when no exit or node is named.
    let built: Vec<String> = BUILT_IN.iter().map(|arg| (*arg).to_owned()).collect();
    let args = if args.is_empty() && !built.is_empty() { &built[..] } else { args };
    let [exit, rest @ ..] = args else { return usage() };
    let exit = name(exit)?;
    let (nodes, middle): (Vec<&String>, Vec<&String>) = rest.iter().partition(|arg| arg.contains('='));
    let middle = match middle[..] {
        [] => None,
        [middle] => Some(name(middle)?),
        _ => return usage(),
    };
    let (socks, http) = (listening(&settings.socks, &settings)?, listening(&settings.http, &settings)?);
    let control = settings.control.as_deref().map(control::bind).transpose()?;
    println!("{UNDER}\n\nLearning the relays...");
    let notices = known(&nodes, &settings).inspect_err(|_| none())?;
    println!("{} relays known.\nBuilding a path through three relays...", notices.len());
    let (guard, mut link, seal, mut open) =
        guarded(&notices, &exit, &directory.join(STATE), &settings).inspect_err(|_| none())?;
    // A path is drawn here once so a client that can draw none says so before it listens.
    path(&notices, &guard, middle.as_ref(), &exit).inspect_err(|_| none())?;
    log::say(Warn, "use this for testing, not for privacy you depend on.");
    let pinned = [(!settings.entry.is_empty(), "guard"), (middle.is_some(), "middle"), (true, "exit")];
    let pinned: Vec<&str> = pinned.iter().filter(|(named, _)| *named).map(|(_, hop)| *hop).collect();
    let ours =
        vec![("nlz/pinned", pinned.join(" ")), ("nlz/relays", notices.len().to_string()), ("nlz/exit", hex(&exit))];
    let ends = Ends { guard, middle, exit };
    link.set_read_timeout(None)?;
    let router = Arc::new(Router::new((seal, link.try_clone()?), notices, ends, settings));
    let reader = Arc::clone(&router);
    thread::spawn(move || {
        let error = reader.read(&mut open, &mut link);
        log::say(Warn, &format!("the link to the guard ended: {error}"));
        std::process::exit(1);
    });
    let start = Instant::now();
    let first = router.build()?;
    let built = start.elapsed().as_secs_f64() * 1e3;
    let proxy = socks.first().map(|(listener, _)| listener.local_addr()).transpose()?;
    let at = proxy.map_or_else(|| "nowhere".into(), |at| at.to_string());
    log::say(Info, &format!("circuit through {} relays in {built:.1} ms", first.hops()));
    println!("\nConnected. The exit is {}.\n", hex(&exit));
    // A browser opened here is set already: the proxy's lines are for setting one by hand.
    if !(browser && proxy.is_some_and(|proxy| opened(proxy, &directory))) {
        println!("Point your browser at this SOCKS5 proxy:\n  {at}\n{DNS}\n");
    }
    println!("To stop, press Ctrl+C.");
    let quiet = Arc::clone(&router);
    thread::spawn(move || {
        while quiet.say(&Message::Quiet).is_ok() {
            thread::sleep(quiet.settings.keepalive);
        }
    });
    let keeper = Arc::clone(&router);
    thread::spawn(move || keeper.keep());
    let control = control.map(|listener| controlled(&router, listener, &cookie, told(ours, &socks, &http)));
    let control = control.transpose()?;
    thread::scope(|scope| {
        if let Some((control, listener)) = &control {
            scope.spawn(|| control.listen(listener));
        }
        for (listener, port) in &socks {
            scope.spawn(|| router.listen(listener, port, Front::Socks));
        }
        for (listener, port) in &http {
            log::say(
                Told,
                &format!("HTTP CONNECT at {}", listener.local_addr().map_or(port.at.clone(), |at| at.to_string())),
            );
            scope.spawn(|| router.listen(listener, port, Front::Http));
        }
    });
    Ok(())
}

/// The control port, its cookie written, once the client has its first circuit.
fn controlled(
    router: &Arc<Router>,
    listener: TcpListener,
    cookie: &Path,
    mut told: Vec<(&'static str, String)>,
) -> io::Result<(Arc<Control>, TcpListener)> {
    let at = listener.local_addr()?;
    told.push(("net/listeners/control", format!("\"{at}\"")));
    let control = Arc::new(Control::new(Arc::clone(router), cookie, told)?);
    log::say(Told, &format!("control port at {at}; its cookie in {}", control.file().display()));
    Ok((control, listener))
}

/// The file of the data directory the control port's cookie goes in when `CookieAuthFile` does not say, Tor's name.
const COOKIE: &str = "control_auth_cookie";
/// The file of the data directory the guards are kept in, Tor's name.
const STATE: &str = "state";

/// The data directory when `DataDirectory` does not name one: the user's own, as Tor's is.
fn directory() -> PathBuf {
    let home = |name| std::env::var_os(name).map(PathBuf::from);
    home("LOCALAPPDATA")
        .map(|at| at.join("nlz-router"))
        .or_else(|| home("HOME").map(|at| at.join(".nlz-router")))
        .unwrap_or_else(|| PathBuf::from("nlz-router"))
}

/// Makes the data directory if there is none, its owner's alone on Unix.
fn made(directory: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(directory)
}

/// Writes `bytes` to a new file its owner alone reads, then renames it into place, so no one reads it half written
/// or finds an old file there in its stead: the control port's cookie and the guards. On Windows the file takes its
/// folder's permissions.
fn store(file: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut new = file.as_os_str().to_owned();
    new.push(".new");
    match fs::remove_file(&new) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut out = options.open(&new)?;
    out.write_all(bytes)?;
    out.sync_all()?;
    drop(out);
    fs::rename(&new, file)
}

/// The relays that count: asked of each node named, at least `ASKED` of which must answer and `LEFT` agree.
fn known(nodes: &[&String], settings: &Settings) -> io::Result<Vec<Notice>> {
    let mut heard = Vec::new();
    for node in nodes {
        let (place, name) = pinned(node)?;
        match ask(place, &name, settings) {
            Ok(notices) => heard.push(notices),
            Err(error) => log::say(Warn, &format!("node {place} gave no relays: {error}")),
        }
    }
    let (notices, short) = counted(&heard);
    for at in &short {
        let theirs: Vec<[u8; 32]> = heard[*at].iter().map(|notice| keys::node_name(&notice.key)).collect();
        let left: Vec<String> = notices
            .iter()
            .map(|notice| keys::node_name(&notice.key))
            .filter(|name| !theirs.contains(name))
            .map(|name| hex(&name[..4]))
            .collect();
        log::say(Warn, &format!("node {} of those asked left out relays the others list: {}.", at + 1, left.join(" ")));
    }
    if heard.len() < ASKED || heard.len() - short.len() < LEFT {
        let text = format!("at least {ASKED} nodes must answer with the relays, and {LEFT} of them agree");
        return Err(io::Error::new(ErrorKind::InvalidInput, text));
    }
    log::say(Told, &format!("{} relays known to most of the {} nodes that answered.", notices.len(), heard.len()));
    if !settings.exclude.is_empty() {
        log::say(Warn, "ExcludeNodes leaves relays out: a client that avoids some relays can be told apart by it");
    }
    Ok(notices.into_iter().filter(|notice| !settings.exclude.contains(&keys::node_name(&notice.key))).collect())
}

/// The guard and the link to it: the first of `EntryNodes`, or else of the guards kept in `state`, that counts, is
/// apart from the exit and answers. A guard that does not answer is passed over, not dropped (`guards`).
fn guarded(notices: &[Notice], exit: &[u8; 32], state: &Path, settings: &Settings) -> io::Result<Linked> {
    let notice_of = |name: &[u8; 32]| notices.iter().find(|notice| keys::node_name(&notice.key) == *name);
    let last = notice_of(exit).ok_or_else(|| io::Error::new(ErrorKind::NotFound, "no current notice of the exit"))?;
    let names: Vec<[u8; 32]> = if settings.entry.is_empty() {
        let guards = guards::kept(guards::load(state)?, notices, &settings.exclude, guards::now());
        guards::save(state, &guards)?;
        guards.iter().map(|guard| guard.name).collect()
    } else {
        log::say(Warn, "EntryNodes names the guards: a guard picked by hand can set this client apart");
        settings.entry.clone()
    };
    for (at, name) in names.iter().enumerate() {
        let which = format!("guard {} of {}", at + 1, names.len());
        match notice_of(name) {
            None => log::say(Info, &format!("{which} is not among the relays that count")),
            // Passed over for the next: so a guard that is also the exit is not both ends of one path.
            Some(notice) if !apart(notice, last) => log::say(Info, &format!("{which} is too near the exit")),
            Some(notice) => match linked(&notice.place.to_string(), name, settings) {
                Ok((link, seal, open)) => {
                    log::say(Told, &format!("{which} is up"));
                    return Ok((*name, link, seal, open));
                }
                Err(error) => log::say(Warn, &format!("{which} did not answer: {error}")),
            },
        }
    }
    Err(io::Error::new(ErrorKind::NotFound, "no guard counts, is apart from the exit and answers"))
}

/// A guard's name, the link to it, and the link's two ends.
type Linked = ([u8; 32], TcpStream, Seal, Open);

/// What `GETINFO` gives that does not change while the client runs: Tor's keys for them, and `ours`: the hops named
/// on the command line (`nlz/pinned`), since a path chosen by hand is a setting a controller should see, how many
/// relays the client knows (`nlz/relays`) and the exit's name (`nlz/exit`), which its user chose. The guard and the
/// middle are never named: a controller is told the client's state, not its paths.
fn told(
    ours: Vec<(&'static str, String)>,
    socks: &[(TcpListener, Port)],
    http: &[(TcpListener, Port)],
) -> Vec<(&'static str, String)> {
    let places = |listeners: &[&TcpListener]| {
        let places = listeners.iter().filter_map(|listener| listener.local_addr().ok());
        places.map(|at| format!("\"{at}\"")).collect::<Vec<_>>().join(" ")
    };
    let all = |ports: &[(TcpListener, Port)]| places(&ports.iter().map(|(listener, _)| listener).collect::<Vec<_>>());
    vec![
        ("version", VERSION.into()),
        ("net/listeners/socks", all(socks)),
        ("net/listeners/httptunnel", all(http)),
        ("status/bootstrap-phase", "NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"".into()),
        ("status/circuit-established", "1".into()),
        ("network-liveness", "up".into()),
    ]
    .into_iter()
    .chain(ours)
    .collect()
}

/// A listener for each of `ports`, each closed to the world: on this machine, or behind a `SocksPolicy`.
fn listening(ports: &[Port], settings: &Settings) -> io::Result<Vec<(TcpListener, Port)>> {
    let bound = |port: &Port| {
        let listener = TcpListener::bind(&port.at).inspect_err(|error| {
            if let (ErrorKind::AddrInUse, Ok(at)) = (error.kind(), port.at.parse::<SocketAddr>()) {
                taken(at);
            }
        })?;
        if !settings.closed(listener.local_addr()?.ip()) {
            let why = "a proxy on an address other machines reach needs a SocksPolicy saying who may use it";
            return Err(io::Error::new(ErrorKind::InvalidInput, why));
        }
        Ok((listener, port.clone()))
    };
    ports.iter().map(bound).collect()
}

/// What `nlz-router --help` prints: what the program is, what it takes, how to use and stop it.
const HELP: &str = "nlz-router: NLZ Router, a SOCKS5 proxy on this computer whose streams go through three relays.

usage: nlz-router [--browser] [-f <settings>] [<listen>] [<exit name> <place>=<name> x4... [<middle name>]]
  --browser         once connected, open Chrome, else Edge, else Firefox, in a profile of its own set to use it
  -f <settings>     a settings file, in Tor's names (docs/network.md, section 19)
  <listen>          where the proxy listens: 127.0.0.1:9055 if neither this nor the settings give one
  <exit name>       the relay the streams leave from, by its name (64 hex digits)
  <place>=<name>    four nodes or more to learn the relays from, each pinned by its name
  <middle name>     the middle relay; drawn afresh for each circuit if none is named
The build for the public test network needs no exit or nodes: it starts with the network's three servers, the
third its exit.

Point a browser's SOCKS5 proxy at <listen> and send name lookups through it too. Ctrl+C stops it.
The guard it keeps and the control port's cookie are in its data directory: DataDirectory in the settings, or
%LOCALAPPDATA%\\nlz-router on Windows and ~/.nlz-router elsewhere. It is for testing, not for privacy you depend on.";

/// Opens a browser pointed at `proxy` in a profile of its own under `directory`, says which or why not, and whether
/// one opened. Each answer's first line starts with a fixed word, `browser:` or `no-browser:`, for a program that
/// runs this one.
fn opened(proxy: SocketAddr, directory: &Path) -> bool {
    match router::browser::open(proxy, directory, router::browser::PAGE) {
        Ok((browser, _)) => {
            println!("browser: {}", format!("{:?}", browser.kind).to_lowercase());
            let profile = router::browser::profile(browser.kind, directory);
            println!(
                "Opened {:?} in a profile of its own, set to use NLZ Router:\n  {}\n",
                browser.kind,
                profile.display()
            );
            true
        }
        Err(error) => {
            println!("no-browser: {error}\nNo browser was opened.\n");
            false
        }
    }
}

/// Says how the program is called.
fn usage<T>() -> io::Result<T> {
    eprintln!(
        "usage: nlz-router [--browser] [-f <settings>] [<listen>] [<exit name> <place>=<name> x4... [<middle name>]]"
    );
    eprintln!("nlz-router --help says more.");
    Err(ErrorKind::InvalidInput.into())
}

/// Which proxy a local program came to: SOCKS5, or HTTP `CONNECT` (Tor's `HTTPTunnelPort`).
#[derive(Clone, Copy)]
enum Front {
    Socks,
    Http,
}

/// How a request ends, told to the local program in its proxy's terms.
#[derive(Clone, Copy)]
enum Outcome {
    Open,
    Failed,
    Refused,
    Ruled,
    Late,
}

fn post(seal: &mut Seal, link: &mut TcpStream, cells: &[Cell]) -> io::Result<()> {
    cells.iter().try_for_each(|cell| seal.send(link, &Message::Cell(Box::new(cell.encode())).encode()))
}

/// Whether `said` is the guard named `name` saying who it is: its key's signature over the link's name.
fn shown(said: &[u8], seal: &Seal, name: &[u8; 32]) -> bool {
    let Some(Message::Am(key, signature, _)) = Message::decode(said) else { return false };
    keys::node_name(&key) == *name && keys::node_verify(&key, seal.name(), &signature)
}

/// A node's place and name, as `<place>=<name>`.
fn pinned(text: &str) -> io::Result<(&str, [u8; 32])> {
    let (place, named) = text.split_once('=').ok_or(ErrorKind::InvalidInput)?;
    Ok((place, name(named)?))
}

/// The relays' notices the node at `place` named `name` knows, over a link of their own that ends after.
fn ask(place: &str, name: &[u8; 32], settings: &Settings) -> io::Result<Vec<Notice>> {
    let (mut link, mut seal, mut open) = linked(place, name, settings)?;
    seal.send(&mut link, &Message::GetRelays.encode())?;
    relays(&mut open, &mut link)
}

/// The encrypted link to the node at `place`, which must sign the link's name as the node named `name`. Reads on it
/// wait 30 s at most; the guard's link waits for ever, since the guard says something every 5 minutes.
fn linked(place: &str, name: &[u8; 32], settings: &Settings) -> io::Result<(TcpStream, Seal, Open)> {
    let mut link = proxy::connect(place, settings.proxy.as_ref())?;
    link.set_nodelay(true)?;
    link.set_read_timeout(Some(Duration::from_secs(30)))?;
    let (mut seal, mut open) = link::connect(&mut link, random())?;
    if !shown(&open.receive(&mut link)?, &seal, name) {
        return Err(io::Error::new(ErrorKind::PermissionDenied, format!("{place} is not the node named")));
    }
    // A client, not a node: a relay gives it a place apart from its peers' and tells it nothing of the chain.
    seal.send(&mut link, &Message::Client.encode())?;
    Ok((link, seal, open))
}

/// The fewest nodes a client asks for the relays, and the fewest that must be left once those that leave relays out
/// are not counted: one dropped still leaves enough. The public test network has three servers at public addresses,
/// all run by the project, so its build asks three and needs two (provisional).
const ASKED: usize = if cfg!(feature = "public-test-network") { 3 } else { 4 };
const LEFT: usize = ASKED - 1;

/// The exit and the nodes a build for the public test network starts with when none are named: the network's three
/// servers, each pinned by its name, the third its exit to the open web (`docs/network.md`, section 8).
#[rustfmt::skip]
const BUILT_IN: &[&str] = if cfg!(feature = "public-test-network") { &[
    "9488cda017da1892e635a222aae5f7530e86e25dd82743f212171dcac37b4c79",
    "5.180.151.214:18445=9d8623d35a3aed44bb54378f34a5e84fc16ceae79493b3d0ecbbbc8ab75769e3",
    "77.216.251.212:18445=1f054ba6578664a6ce990f6e838b4fa08568ead6eefc97f11ed18c2242070029",
    "68.164.5.219:18445=9488cda017da1892e635a222aae5f7530e86e25dd82743f212171dcac37b4c79",
] } else { &[] };

/// The relays that count among those the nodes asked know, and which nodes are not counted: those that left out
/// more than a quarter of what most of the others agree on.
fn counted(heard: &[Vec<Notice>]) -> (Vec<Notice>, Vec<usize>) {
    let first = agreed(heard.iter());
    let named = |notice: &Notice| keys::node_name(&notice.key);
    let short: Vec<usize> = (0..heard.len())
        .filter(|at| {
            let listed: HashSet<[u8; 32]> = heard[*at].iter().map(named).collect();
            4 * first.iter().filter(|notice| !listed.contains(&named(notice))).count() > first.len()
        })
        .collect();
    let kept = heard.iter().enumerate().filter(|(at, _)| !short.contains(at)).map(|(_, notices)| notices);
    (agreed(kept), short)
}

/// The relays more than half the nodes asked know, each by the latest of their notices of it.
fn agreed<'a>(heard: impl Iterator<Item = &'a Vec<Notice>> + Clone) -> Vec<Notice> {
    let mut known: BTreeMap<[u8; 32], Vec<&Notice>> = BTreeMap::new();
    for notices in heard.clone() {
        let mut seen = HashSet::new();
        for notice in notices.iter().filter(|notice| seen.insert(keys::node_name(&notice.key))) {
            known.entry(keys::node_name(&notice.key)).or_default().push(notice);
        }
    }
    let asked = heard.count();
    let most = known.into_values().filter(|all| 2 * all.len() > asked);
    most.filter_map(|all| all.into_iter().max_by_key(|notice| notice.time).cloned()).collect()
}

/// The relays' notices a node sends, those whose signatures hold.
fn relays(open: &mut Open, link: &mut TcpStream) -> io::Result<Vec<Notice>> {
    loop {
        if let Some(Message::Relays(notices)) = Message::decode(&open.receive(link)?) {
            let signed = |notice: &Notice| keys::notice_verify(&notice.key, &notice.signed(), &notice.signature);
            return Ok(notices.into_iter().filter(signed).collect());
        }
    }
}

/// The guard, a middle and the exit, by their notices (`docs/network.md`, "Choosing a path"): three relays, none
/// twice, no two in one part of the network but on this machine's own addresses.
fn path(notices: &[Notice], guard: &[u8; 32], middle: Option<&[u8; 32]>, exit: &[u8; 32]) -> io::Result<[Notice; 3]> {
    let named = |name: &[u8; 32]| {
        let found = notices.iter().find(|notice| keys::node_name(&notice.key) == *name).cloned();
        found.ok_or_else(|| io::Error::new(ErrorKind::NotFound, format!("no current notice of {}", hex(name))))
    };
    let (guard, exit) = (named(guard)?, named(exit)?);
    let middle = if let Some(middle) = middle {
        named(middle)?
    } else {
        let open: Vec<&Notice> = notices.iter().filter(|n| apart(n, &guard) && apart(n, &exit)).collect();
        // Drawn from 64 bits, so no relay is favoured by more than its count over 2^64 (audit #131).
        let draw = u64::from_le_bytes(random()) % u64::try_from(open.len().max(1)).unwrap_or(1);
        let none = || {
            io::Error::new(ErrorKind::NotFound, "no relay is left for the middle, apart from the guard and the exit")
        };
        (*open.get(usize::try_from(draw).unwrap_or(0)).ok_or_else(none)?).clone()
    };
    if !apart(&guard, &exit) || !apart(&guard, &middle) || !apart(&middle, &exit) {
        return Err(io::Error::new(ErrorKind::InvalidInput, "two relays of the path are one or too near"));
    }
    Ok([guard, middle, exit])
}

/// Reads a SOCKS5 greeting and `CONNECT` and gives the place asked for as `host:port`, and the user name and
/// password if the program gave them (RFC 1929). Any login is taken: it only keeps streams apart, as in Tor
/// (`IsolateSOCKSAuth`), and one is chosen when offered, so a program that sets one gets its isolation.
fn asked(local: &mut (impl Read + Write)) -> io::Result<(String, Option<Vec<u8>>)> {
    let mut head = [0; 2];
    local.read_exact(&mut head)?;
    // What a program set up for another proxy sends first: SOCKS4's version, or an HTTP request's first letter.
    if head[0] == 4 {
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
        socks(local, 7)?;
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
            socks(local, 8)?;
            return Err(ErrorKind::InvalidData.into());
        }
    };
    let mut port = [0; 2];
    local.read_exact(&mut port)?;
    Ok((format!("{host}:{}", u16::from_be_bytes(port)), auth))
}

/// The words a person reads in the terminal (the designs' `router.*`), apart from the log's.
const UNDER: &str = "NLZ Router";
const DNS: &str = "Turn on the browser's setting that sends name lookups through the proxy.";
const NONE: &str = "No relays reachable.\nNLZ Router has stopped. It never uses relays it does not know.\n\nWhat to do:\n  \
1. Check that this computer is online.\n  2. Wait a minute and start NLZ Router again.\n  \
3. If it goes on, get the latest version from null0z.org.";
/// What is logged of a program that spoke to the proxy in a way it does not take.
pub const WRONG: &str = "A program spoke to the proxy in a way it does not take.";
/// What to do about it, before the port.
pub const WRONG_DO: &str = "In the browser's proxy settings, choose SOCKS5 (or \"SOCKS v5\"), not HTTP, and type";

/// Says that another program holds the place to listen at, and how to start on the next port.
fn taken(at: SocketAddr) {
    let next = SocketAddr::new(at.ip(), at.port().wrapping_add(1));
    println!(
        "\nPort {} is taken.\nAnother program on this computer is using {at}. NLZ Router has stopped.\n",
        at.port()
    );
    println!("Close the other program and start NLZ Router again.\nOr start it on another port:\n  nlz-router {next}");
}

/// Says that no relay could be reached, and what to do: the start stops after.
fn none() {
    println!("\n{NONE}");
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

/// The SOCKS5 reply for `outcome`: 0 open, 1 failed, 2 not allowed by the rules, 5 refused, 6 too late.
fn reply(local: &mut TcpStream, outcome: Outcome) -> io::Result<()> {
    let code = match outcome {
        Outcome::Open => 0,
        Outcome::Failed => 1,
        Outcome::Ruled => 2,
        Outcome::Refused => 5,
        Outcome::Late => 6,
    };
    socks(local, code)
}

/// A SOCKS5 reply with its code; 7 is a command and 8 an address type the proxy does not take.
fn socks(local: &mut impl Write, code: u8) -> io::Result<()> {
    local.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
}

/// Reads an HTTP `CONNECT` request and gives the place asked for; anything else is answered 405 and refused.
fn tunnel(local: &mut (impl Read + Write)) -> io::Result<String> {
    let head = proxy::head(local)?;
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

/// The HTTP answer to a `CONNECT` for `outcome`.
fn answer(local: &mut TcpStream, outcome: Outcome) -> io::Result<()> {
    let status = match outcome {
        Outcome::Open => "200 OK",
        Outcome::Failed => "502 Bad Gateway",
        Outcome::Refused | Outcome::Ruled => "403 Forbidden",
        Outcome::Late => "504 Gateway Timeout",
    };
    local.write_all(format!("HTTP/1.0 {status}\r\n\r\n").as_bytes())
}

/// A relay's name from its 64 hex digits.
fn name(hex: &str) -> io::Result<[u8; 32]> {
    let bad = || io::Error::new(ErrorKind::InvalidInput, "a name is 64 hex digits");
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(bad());
    }
    let mut name = [0; 32];
    for (at, byte) in name.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).map_err(|_| bad())?;
    }
    Ok(name)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

/// Fresh randomness from the operating system. With none to be had nothing here is safe, so the program stops.
fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    if getrandom::fill(&mut bytes).is_err() {
        log::say(log::Severity::Err, "no randomness from the operating system");
        std::process::exit(1);
    }
    bytes
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_64_hex_digits() {
        let text = "9d8623d35a3aed44bb54378f34a5e84fc16ceae79493b3d0ecbbbc8ab75769e3";
        assert_eq!(hex(&name(text).unwrap()), text);
        assert!(name(&text[1..]).is_err() && name(&text.replace('9', "g")).is_err());
    }

    #[test]
    fn a_relay_counts_if_most_nodes_asked_know_it() {
        let notice = |n: u8, time: u64| Notice {
            key: Box::new(std::array::from_fn(|_| n)),
            bond: ([n; 64], 0),
            place: SocketAddr::from(([10, n, 0, 1], 18445)),
            hub: 18446,
            route: std::array::from_fn(|_| 0),
            time,
            signature: Box::new(std::array::from_fn(|_| 0)),
        };
        // Three honest nodes, one slow to hear of relay 4, and one that lists only its own relay 9.
        let honest = vec![notice(1, 5), notice(2, 5), notice(3, 5), notice(4, 5)];
        let late = vec![notice(3, 9), notice(1, 5), notice(2, 5)];
        let liar = vec![notice(9, 5), notice(1, 5)];
        let heard = [honest.clone(), honest, late, liar];
        let (agreed, short) = counted(&heard);
        let mut agreed: Vec<(u8, u64)> = agreed.iter().map(|n| (n.key[0], n.time)).collect();
        agreed.sort_unstable();
        assert_eq!(agreed, [(1, 5), (2, 5), (3, 9), (4, 5)], "most is enough; the later notice stands; 9 is out");
        assert_eq!(short, [3], "the node that left out half is not counted");
        // Of three, the one that lists only its own is still not counted.
        assert_eq!(counted(&heard[1..]).1, [2]);
    }

    #[test]
    fn a_socks5_connect_gives_the_place_asked_for() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let asker = thread::spawn(move || {
            let mut socks = TcpStream::connect(at).unwrap();
            socks.write_all(&[5, 1, 0]).unwrap();
            let mut chosen = [0; 2];
            socks.read_exact(&mut chosen).unwrap();
            assert_eq!(chosen, [5, 0], "no password");
            socks.write_all(&[5, 1, 0, 3, 9]).unwrap();
            socks.write_all(b"null0z.on").unwrap();
            socks.write_all(&443u16.to_be_bytes()).unwrap();
            // A command it does not take, on a second connection.
            let mut bound = TcpStream::connect(at).unwrap();
            bound.write_all(&[5, 1, 0, 5, 2, 0, 1, 127, 0, 0, 1, 0, 80]).unwrap();
            let mut answer = [0; 12];
            bound.read_exact(&mut answer).unwrap();
            assert_eq!(answer[..4], [5, 0, 5, 7], "the method, then the refusal");
            // A login, which a program offering both is asked for.
            let mut login = TcpStream::connect(at).unwrap();
            login.write_all(&[5, 2, 0, 2]).unwrap();
            login.read_exact(&mut chosen).unwrap();
            assert_eq!(chosen, [5, 2], "the login is chosen");
            login.write_all(&[1, 2, b'u', b'1', 1, b'p']).unwrap();
            login.read_exact(&mut chosen).unwrap();
            assert_eq!(chosen, [1, 0], "any login is taken");
            login.write_all(&[5, 1, 0, 1, 10, 0, 0, 1, 0, 80]).unwrap();
        });
        let (mut local, _) = listener.accept().unwrap();
        assert_eq!(asked(&mut local).unwrap(), ("null0z.on:443".into(), None));
        let (mut local, _) = listener.accept().unwrap();
        assert!(asked(&mut local).is_err());
        let (mut local, _) = listener.accept().unwrap();
        assert_eq!(asked(&mut local).unwrap(), ("10.0.0.1:80".into(), Some(b"\x02u1\x01p".to_vec())));
        asker.join().unwrap();
    }

    #[test]
    fn a_program_set_for_socks4_or_http_is_told_so() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let asker = thread::spawn(move || {
            let mut four = TcpStream::connect(at).unwrap();
            four.write_all(&[4, 1, 0, 80, 10, 0, 0, 1, 0]).unwrap();
            let mut answer = [0; 8];
            four.read_exact(&mut answer).unwrap();
            assert_eq!(answer[..2], [0, 91], "SOCKS4's refusal");
            let mut http = TcpStream::connect(at).unwrap();
            http.write_all(b"GET http://null0z.org/ HTTP/1.1\r\nHost: null0z.org\r\n\r\n").unwrap();
            let mut page = String::new();
            http.read_to_string(&mut page).unwrap();
            assert!(page.starts_with("HTTP/1.0 501 NLZ Router is not an HTTP proxy"));
        });
        for _ in 0..2 {
            let (mut local, _) = listener.accept().unwrap();
            assert_eq!(asked(&mut local).unwrap_err().kind(), ErrorKind::Unsupported);
        }
        asker.join().unwrap();
    }
}
