//! A relay's circuits in the node (`docs/network.md`, "Circuits in the node", "Streams and what they reach"): the
//! cells it sends, queued for each link, and its exits, the streams that circuits ending at this relay open: to the
//! places its operator lists, and to the open web on the ports its policy accepts. Exits are off unless the node is
//! given places or ports (`node --exits`).
//!
//! Each link has a queue of cells and a thread that writes them, so a peer that reads slowly holds up no other.
//! Cells go into the queues under the circuit table's lock, in the order their layers were put on: a hop's keys
//! move on with each cell, so one circuit's cells sent out of order would be noise. Within a link's queue each
//! circuit has a line of its own, and the writer takes a cell from each in turn (Tor's circuit scheduler, round
//! robin): a circuit that will not slow down (review finding N12) waits behind its own cells, not before others'.
//! A circuit has a share of a link's queue, its
//! window and some, which an honest one never fills; one that fills its share is closed. A queue that fills, or all
//! queues past what the relay keeps, close the circuit whose oldest queued cell has waited longest (review finding
//! N9). Never the link (N3: cutting a link for one circuit is a cheap way to cut a client off). A link whose peer
//! takes no bytes for `WAIT` fails its write and ends. Reading is never held back for a slow link (N8: that would
//! let one slow peer stall every link that carries a cell for it); the windows and the shares bound what is held.
//!
//! The circuit table says what a circuit asks ([`Ask`]); this opens and talks to what the stream reaches. Each
//! stream has a thread that reads what it reaches and sends it on as the circuit's windows let it, and one that
//! writes what the client sent and tells the table as each body goes on, so a slow reader there slows the client.
//!
//! An operator may limit what the relay sends for circuits (section 17, the relay's settings): a rate in bytes a
//! second with a burst, and an amount a calendar month past which the relay takes no new circuit until the month
//! ends. Circuits already made go on, and a client moves its streams to a new circuit within ten minutes, so the
//! month's amount is passed by at most that much. Chain traffic is not counted: it is small beside a circuit's.

use crate::{Link, Node, lock, random};
use circuit::ages::Ages;
use circuit::relay::{Ask, End, Relay};
use circuit::{Cell, Command, flow, message::DATA};
use peer::Message;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, Scope};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tx::Proved;

/// The streams an exit has open at once, and on one circuit (provisional): each takes two threads.
const EXITS: usize = 1024;
const EXITS_EACH: usize = 32;
/// The streams open at once to the relay's own node, and on one circuit (provisional): chain reads and probes. One
/// more ends the oldest, so streams held open keep nobody out.
const OWN: usize = 64;
const OWN_EACH: usize = 2;
/// How long this machine's own listener may take to answer: nothing but a wrong address makes it slow.
const HERE: Duration = Duration::from_secs(1);
/// How long a stream waits for its place to take the connection.
const CONNECT: Duration = Duration::from_secs(10);
/// How long a stream's reader waits before it looks again at a window that was shut.
const SHUT: Duration = Duration::from_millis(5);

/// How often the relay looks for padding due (`docs/network.md`, section 19): a middle's opening is 24 cells over 2 s,
/// one in about 80 ms, so they go out near their drawn times rather than together at each second's tick.
const PADDING: Duration = Duration::from_millis(20);

/// The cells one link's queue holds (provisional): about 16 MB.
const QUEUE: usize = 16_384;
/// The cells one circuit may have in one link's queue (provisional): its window, and room for the Sendmes and
/// handshakes beside it. An honest circuit has no more: its far end sends no more than its window unanswered.
const SHARE: usize = flow::CIRCUIT as usize + 64;
/// The cells all queues hold before the relay closes the circuit that has waited longest (provisional): about
/// 256 MB.
const QUEUED: usize = 262_144;
/// The bytes counted between writes of the month's count to its file, so a restart loses little of it.
const SAVED: u64 = 64 << 20;

/// A queued cell's place: its queue's number, the link, and its circuit's number on the link.
type Queued = (u64, SocketAddr, u32);

/// A stream, by its circuit's end toward the client and its number.
type Key = (SocketAddr, u32, u32);

/// The places this relay opens streams to, the ports it opens to the open web, what circuits asked and the
/// stream's writers.
pub(crate) struct Exits {
    places: Vec<SocketAddr>,
    /// Port ranges open to any address on the open web; never a private one, nor the relay's own.
    ports: Vec<(u16, u16)>,
    asked: Mutex<Sender<Ask<SocketAddr>>>,
    waiting: Mutex<Receiver<Ask<SocketAddr>>>,
    pub(crate) writers: Mutex<HashMap<Key, Sender<Vec<u8>>>>,
    /// Streams whose place is being looked up or connected to: a name's lookup has no time limit of its own, so they
    /// count against `EXITS` and `EXITS_EACH` with the open ones, or a flood of names that never resolve would make a
    /// thread each.
    opening: Mutex<HashSet<Key>>,
    /// The streams open to the relay's own node, at most `OWN`, the oldest first: each with the port on this machine
    /// it comes from, by which the node takes it as a client from outside (`Node::outside`), and its connection.
    pub(crate) own: Mutex<Vec<(Key, u16, TcpStream)>>,
    /// Each link's queue of cells, every queued cell by queue and circuit, the oldest first, and the queues made.
    queues: Mutex<HashMap<SocketAddr, Queue>>,
    ledger: Arc<Mutex<Ages<Queued>>>,
    made: AtomicU64,
    /// The cells all queues may hold (`QUEUED`, or the operator's `--queues`).
    queued: usize,
    pub(crate) meter: Arc<Meter>,
}

/// What an operator lets a relay send for circuits, from `node`'s flags: Tor's `RelayBandwidthRate`,
/// `RelayBandwidthBurst`, `AccountingMax` (by calendar month, UTC) and `MaxMemInQueues`.
#[derive(Clone, Copy, Default)]
pub struct Limits {
    /// Bytes a second, and the bytes that may go at once after a quiet spell (`--bandwidth <rate>[,<burst>]`).
    pub rate: Option<(u64, u64)>,
    /// Bytes a month, past which the relay takes no new circuit until the month ends (`--accounting <amount>`).
    pub month: Option<u64>,
    /// Bytes of cells all links' queues may hold before the circuit waiting longest is closed (`--queues <amount>`).
    pub queued: Option<u64>,
}

/// The bytes sent for circuits: paced to the rate, counted for the month.
pub(crate) struct Meter {
    limits: Limits,
    /// The file the month's count is kept in between starts.
    file: std::path::PathBuf,
    /// When the bytes sent so far are due at the rate, the month counted, and its bytes.
    state: Mutex<(Option<Instant>, u64, u64)>,
}

impl Meter {
    /// Counts `bytes` sent and waits as long as the rate asks: each byte is due `1 / rate` seconds after the one
    /// before, and a send waits only for what is due more than a burst's time ahead.
    fn send(&self, bytes: usize) {
        let bytes = bytes as u64;
        let wait = {
            let mut state = lock(&self.state);
            let month = month(SystemTime::now());
            if state.1 != month {
                *state = (state.0, month, 0);
            }
            let before = state.2 / SAVED;
            state.2 += bytes;
            // Saved every `SAVED` bytes, and as the month's amount is passed, so a restart keeps it spent.
            if let Some(most) = self.limits.month
                && (state.2 / SAVED != before || (state.2 >= most && state.2 - bytes < most))
            {
                _ = std::fs::write(&self.file, format!("{} {}", state.1, state.2));
            }
            self.limits.rate.map_or(Duration::ZERO, |(rate, burst)| {
                let now = Instant::now();
                let due = state.0.map_or(now, |due| due.max(now)) + at_rate(bytes, rate);
                state.0 = Some(due);
                due.saturating_duration_since(now + at_rate(burst, rate))
            })
        };
        thread::sleep(wait);
    }

    /// Whether the month's bytes are spent: the relay then takes no new circuit.
    pub(crate) fn spent(&self) -> bool {
        let state = lock(&self.state);
        self.limits.month.is_some_and(|most| state.1 == month(SystemTime::now()) && state.2 >= most)
    }
}

/// The time `bytes` take at `rate` bytes a second.
fn at_rate(bytes: u64, rate: u64) -> Duration {
    Duration::from_nanos(bytes.saturating_mul(1_000_000_000) / rate.max(1))
}

/// The calendar month (UTC) of `now`, counted as the year times 12 plus the month (the civil calendar from days,
/// after Howard Hinnant's `civil_from_days`).
fn month(now: SystemTime) -> u64 {
    let days = now.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs() / 86_400) + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let shifted = (5 * (day - (365 * year + year / 4 - year / 100)) + 2) / 153;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    (year + era * 400 + u64::from(month <= 2)) * 12 + month
}

/// A link's queue: its circuits' lines, a signal for the writer, and the queue's number.
struct Queue {
    lines: Arc<(Mutex<Lines>, Condvar)>,
    number: u64,
}

impl Drop for Queue {
    /// The link is gone: its writer stops.
    fn drop(&mut self) {
        lock(&self.lines.0).closed = true;
        self.lines.1.notify_one();
    }
}

/// The cells queued for one link, a line for each circuit by its number on the link, and the circuits with cells
/// in the order the writer serves them.
#[derive(Default)]
struct Lines {
    each: HashMap<u32, std::collections::VecDeque<Vec<u8>>>,
    turn: std::collections::VecDeque<u32>,
    count: usize,
    closed: bool,
}

impl Lines {
    /// Puts a cell at the end of its circuit's line: `false` if the queue holds `QUEUE` already or is closed.
    fn push(&mut self, circuit: u32, bytes: Vec<u8>) -> bool {
        if self.count >= QUEUE || self.closed {
            return false;
        }
        let line = self.each.entry(circuit).or_default();
        if line.is_empty() {
            self.turn.push_back(circuit);
        }
        line.push_back(bytes);
        self.count += 1;
        true
    }

    /// The next cell to write: the first of the line whose turn it is, which goes to the back if it has more.
    fn pop(&mut self) -> Option<(u32, Vec<u8>)> {
        let circuit = self.turn.pop_front()?;
        let line = self.each.get_mut(&circuit)?;
        let bytes = line.pop_front()?;
        if line.is_empty() {
            self.each.remove(&circuit);
        } else {
            self.turn.push_back(circuit);
        }
        self.count -= 1;
        Some((circuit, bytes))
    }
}

impl Exits {
    /// None: the node opens no stream.
    pub(crate) fn new() -> Self {
        let (asked, waiting) = channel();
        let (writers, queues, ledger) = (Mutex::default(), Mutex::default(), Arc::default());
        let (asked, waiting, made) = (Mutex::new(asked), Mutex::new(waiting), AtomicU64::new(0));
        let meter =
            Arc::new(Meter { limits: Limits::default(), file: std::path::PathBuf::default(), state: Mutex::default() });
        let (opening, own) = (Mutex::default(), Mutex::default());
        Self {
            places: vec![],
            ports: vec![],
            asked,
            waiting,
            writers,
            opening,
            own,
            queues,
            ledger,
            made,
            queued: QUEUED,
            meter,
        }
    }

    /// Whether the node opens streams.
    pub(crate) fn any(&self) -> bool {
        !self.places.is_empty() || !self.ports.is_empty()
    }
}

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// The node as a relay that opens streams from circuits ending here to `places`, and to no other (provisional:
    /// a list of places, no rules). An exit's address is the one blamed for what leaves it, so it is off unless
    /// its operator lists where.
    #[must_use]
    pub fn exits(mut self, places: Vec<SocketAddr>) -> Self {
        self.exits.places = places;
        self
    }

    /// The node as an exit to the open web: it opens streams to any address on these port ranges (`docs/network.md`,
    /// section 8, "Exits to the open web"), `node`'s `REDUCED` by default. A name is looked up here, and only a public
    /// address it gives is tried: never a private, loopback or link-local one, nor the relay's own, Tor's
    /// `ExitPolicyRejectPrivate`.
    #[must_use]
    pub fn open_web(mut self, ports: Vec<(u16, u16)>) -> Self {
        self.exits.ports = ports;
        self
    }

    /// The node as a relay that sends for circuits only as `limits` let it, its month's count kept in the file
    /// `accounting` of `dir` (`docs/network.md`, section 17).
    #[must_use]
    pub fn limited(mut self, limits: Limits, dir: &Path) -> Self {
        let file = dir.join("accounting");
        let kept = std::fs::read_to_string(&file).ok().and_then(|text| {
            let (month, sent) = text.trim().split_once(' ')?;
            Some((month.parse().ok()?, sent.parse().ok()?))
        });
        let (month, sent) = kept.unwrap_or_default();
        let queued = limits.queued.map(|bytes| usize::try_from(bytes / circuit::CELL as u64).unwrap_or(usize::MAX));
        self.exits.queued = queued.unwrap_or(QUEUED).max(1);
        self.exits.meter = Arc::new(Meter { limits, file, state: Mutex::new((None, month, sent)) });
        self
    }

    /// Sends the circuits' padding as it falls due, for as long as the node runs.
    pub(crate) fn padded(&self) {
        loop {
            thread::sleep(PADDING);
            if lock(&self.circuits).padding().is_some_and(|at| at <= Instant::now()) {
                self.circuited(|relay| relay.pad(Instant::now()));
            }
        }
    }

    /// Does `relay` to the circuit table and sends the cells it gives, under its lock, then hands on what the
    /// circuits asked; a place not listed is refused at once, before any thread or connection (review finding N4).
    pub(crate) fn circuited(&self, relay: impl FnOnce(&mut Relay<SocketAddr>) -> Vec<(SocketAddr, Cell)>) {
        let mut circuits = lock(&self.circuits);
        let out = relay(&mut circuits);
        self.asked(circuits, out);
    }

    /// Sends `out` and hands on what the circuits asked; a directory's answer goes back the same way.
    fn asked(&self, mut circuits: MutexGuard<Relay<SocketAddr>>, out: Vec<(SocketAddr, Cell)>) {
        self.cells(&mut circuits, out);
        let mut directory = vec![];
        for ask in circuits.asks() {
            match ask {
                Ask::Begin { circuit, stream, place } if !self.listed(&place) => {
                    let out = circuits.end(circuit, stream);
                    self.cells(&mut circuits, out);
                }
                Ask::Directory { circuit, message } => directory.push((circuit, message)),
                ask => _ = lock(&self.exits.asked).send(ask),
            }
        }
        // The directory reads the chain, which is not locked under the circuits.
        drop(circuits);
        for (circuit, message) in directory {
            let answer = self.directory(&message);
            let mut circuits = lock(&self.circuits);
            let out = circuits.answer(circuit, &answer);
            self.asked(circuits, out);
        }
    }

    /// The directory's answer to a `Publish` or a `Fetch`. A descriptor is kept under one of the last
    /// `service::RECENT` blocks, for an index of this relay's arc of the ring of relays registered two periods before
    /// this service period, in this period or the next once the next one's seed is on the chain.
    ///
    /// The chain's part is read once for each tip, and only when the chain is not locked: a block checked under its
    /// lock never holds up the circuits a link carries, and what was read for the tip before serves meanwhile. A
    /// `Fetch` reads none of it, and a `Publish` none before its stamp shows the work (audit #156).
    fn directory(&self, message: &circuit::message::Message) -> circuit::message::Message {
        use circuit::message::{Kind, Message};
        let (mut directory, now) = (lock(&self.directory), Instant::now());
        if message.kind != Kind::Publish {
            let found = directory.kept.fetch(&message.data, now).map_or_else(Vec::new, <[u8]>::to_vec);
            return Message { kind: Kind::Found, stream: 0, data: found };
        }
        if let Ok(forks) = self.forks.try_lock() {
            let tip = forks.at(usize::try_from(forks.state().height()).unwrap_or(0).wrapping_sub(1));
            if directory.chain.as_ref().is_none_or(|chain| chain.tip != tip) {
                directory.chain = Some(Chain::read(&forks, tip));
            }
        }
        let Directory { kept, chain } = &mut *directory;
        let Some(chain) = chain else {
            return Message { kind: Kind::Published, stream: 0, data: vec![service::NEVER] };
        };
        let own = keys::node_name(self.identity.key());
        let ours =
            |index: &[u8; 32]| chain.rings.iter().flatten().any(|(ring, seed)| service::keeps(index, &own, ring, seed));
        let code = kept.publish(&message.data, now, |id| chain.recent.contains(id), ours);
        Message { kind: Kind::Published, stream: 0, data: vec![code] }
    }

    /// Whether `place` is one the node opens streams to. A name is judged by its port here; what it resolves to, when
    /// the stream is opened. A `.nlz` name is the network's own and never goes to the open web's resolver.
    fn listed(&self, place: &[u8]) -> bool {
        let Ok(place) = std::str::from_utf8(place) else { return false };
        match place.parse() {
            Ok(at) => self.exits.places.contains(&at) || self.reaches(at) || self.relay == Some(at),
            Err(_) => place.rsplit_once(':').is_some_and(|(host, port)| {
                !host.is_empty() && !circuit::nlz(host) && port.parse().is_ok_and(|port| self.carries(port))
            }),
        }
    }

    /// Whether the open web's `at` is one the node's ports take it to.
    fn reaches(&self, at: SocketAddr) -> bool {
        self.carries(at.port()) && public(at.ip()) && self.relay.is_none_or(|own| own.ip() != at.ip())
    }

    /// Whether the node's policy accepts `port`.
    fn carries(&self, port: u16) -> bool {
        self.exits.ports.iter().any(|&(first, last)| (first..=last).contains(&port))
    }

    /// Queues each cell for its link; a circuit the node cannot carry is closed (see the head of this file).
    fn cells(&self, circuits: &mut Relay<SocketAddr>, out: Vec<(SocketAddr, Cell)>) {
        let mut out = std::collections::VecDeque::from(out);
        let mut queues = lock(&self.exits.queues);
        while let Some((to, cell)) = out.pop_front() {
            let queue = match queues.entry(to) {
                Entry::Occupied(queue) => queue.into_mut(),
                Entry::Vacant(free) => {
                    let Some(link) = self.link(to) else { continue };
                    let lines = Arc::<(Mutex<Lines>, Condvar)>::default();
                    let number = self.exits.made.fetch_add(1, Relaxed);
                    let (ledger, taken) = (Arc::clone(&self.exits.ledger), Arc::clone(&lines));
                    let meter = Arc::clone(&self.exits.meter);
                    thread::spawn(move || write(&link, (number, to), &taken, &ledger, &meter));
                    free.insert(Queue { lines, number })
                }
            };
            let key = (queue.number, to, cell.circuit);
            let mut ledger = lock(&self.exits.ledger);
            let mine = ledger.count(key);
            // A Destroy always goes if there is room: it frees what the circuit held at the next relay.
            let full = cell.command != Command::Destroy && (mine >= SHARE || ledger.len() >= self.exits.queued);
            if !full && lock(&queue.lines.0).push(cell.circuit, Message::Cell(Box::new(cell.encode())).encode()) {
                ledger.push(key);
                queue.lines.1.notify_one();
                continue;
            }
            if cell.command == Command::Destroy {
                continue;
            }
            // The circuit over its share goes; if it is not over, the one that has waited longest.
            let oldest = ledger.oldest().map(|(_, at, circuit)| (at, circuit));
            drop(ledger);
            let end = if mine >= SHARE { (to, cell.circuit) } else { oldest.unwrap_or((to, cell.circuit)) };
            out.extend(circuits.shut(end));
        }
    }

    /// The link to `at` is gone: its queue, and its circuits.
    pub(crate) fn unlinked(&self, at: SocketAddr) {
        lock(&self.exits.queues).remove(&at);
        self.circuited(|relay| relay.gone(at));
    }

    /// Takes what circuits ask of the exits, for as long as the node runs: a thread of its own. Places not listed
    /// were refused before they came here; a stream past `EXITS` at the relay, or `EXITS_EACH` on one circuit, is
    /// refused here, before a thread is made for it.
    pub(crate) fn exit(&self) {
        let waiting = lock(&self.exits.waiting);
        thread::scope(|streams| {
            while let Ok(ask) = waiting.recv() {
                match ask {
                    Ask::Begin { circuit, stream, place } => {
                        let (writers, mut opening) = (lock(&self.exits.writers), lock(&self.exits.opening));
                        let keys = writers.keys().chain(opening.iter());
                        let each = keys.filter(|key| (key.0, key.1) == circuit).count();
                        // A stream's number is opened once at a time: ended and begun again while its first
                        // opening still ran, it added nothing to the count, and each turn a thread (audit #121).
                        let key = (circuit.0, circuit.1, stream);
                        let twice = opening.contains(&key) || writers.contains_key(&key);
                        if twice || writers.len() + opening.len() >= EXITS || each >= EXITS_EACH {
                            drop((writers, opening));
                            self.circuited(|relay| relay.end(circuit, stream));
                            continue;
                        }
                        opening.insert(key);
                        drop((writers, opening));
                        streams.spawn(move || self.begin(streams, circuit, stream, &place));
                    }
                    Ask::Data { circuit, stream, data } => {
                        if let Some(writer) = lock(&self.exits.writers).get(&(circuit.0, circuit.1, stream)) {
                            _ = writer.send(data);
                        }
                    }
                    // Its writer goes, and with it the connection, which ends its reader.
                    Ask::End { circuit, stream } => {
                        _ = lock(&self.exits.writers).remove(&(circuit.0, circuit.1, stream));
                    }
                    // Answered as it came, in `circuited`.
                    Ask::Directory { .. } => {}
                }
            }
        });
    }

    /// Opens a stream to `place` if it is listed, then reads what it reaches for the client until it ends.
    fn begin<'scope, 'env>(
        &'env self,
        streams: &'scope Scope<'scope, 'env>,
        circuit: End<SocketAddr>,
        stream: u32,
        place: &[u8],
    ) {
        let key = (circuit.0, circuit.1, stream);
        let place = std::str::from_utf8(place).unwrap_or("");
        // A name is looked up here, at the exit, and only a public address it resolves to is tried, so a name made
        // to resolve to the exit's own network reaches nothing there.
        let at: Vec<SocketAddr> = match place.parse() {
            Ok(at) => [at].into_iter().filter(|at| self.exits.places.contains(at) || self.reaches(*at)).collect(),
            Err(_) => place.to_socket_addrs().map_or_else(|_| vec![], |at| at.filter(|at| self.reaches(*at)).collect()),
        };
        // An address of this machine's other than the one registered is known only once reached: a link from the
        // machine to itself has one address at both ends (audit #132). A listed place may be this machine's.
        let own = place.parse().ok().filter(|at| self.relay == Some(*at));
        let opened = own.map_or_else(
            || {
                at.iter().find_map(|at| {
                    let far = link::reached(at, CONNECT).ok()?;
                    (self.exits.places.contains(at) || !itself(&far)).then_some(far)
                })
            },
            |place| self.own(place, key),
        );
        lock(&self.exits.opening).remove(&key);
        let Some((mut far, near)) = opened.and_then(|far| far.try_clone().ok().map(|near| (far, near))) else {
            self.disown(key);
            self.circuited(|relay| relay.end(circuit, stream));
            return;
        };
        let (writer, written) = channel();
        lock(&self.exits.writers).insert(key, writer);
        let mut open = false;
        self.circuited(|relay| {
            let out = relay.connected(circuit, stream);
            open = !out.is_empty();
            out
        });
        if !open {
            // The client ended it, or the circuit went, while it was being opened.
            lock(&self.exits.writers).remove(&key);
            self.disown(key);
            _ = far.shutdown(Shutdown::Both);
            return;
        }
        // A place is a stranger's bytes: no space or line in it may break the record's lines.
        circuit::trace(
            "open",
            format_args!("{}/{}/{stream}", circuit.0, circuit.1),
            &place.replace(char::is_whitespace, "_"),
            0,
        );
        streams.spawn(move || self.write(near, &written, circuit, stream));
        let mut read = vec![0; 16 * DATA];
        'reading: loop {
            let room = lock(&self.circuits).room(circuit, stream);
            if room == 0 {
                if !lock(&self.exits.writers).contains_key(&key) {
                    break;
                }
                thread::sleep(SHUT);
                continue;
            }
            let count = match far.read(&mut read[..room.min(16 * DATA)]) {
                Ok(0) | Err(_) => break,
                Ok(count) => count,
            };
            circuit::trace("exit", format_args!("{}/{}/{stream}", circuit.0, circuit.1), "in", count);
            let mut at = 0;
            while at < count {
                let mut sent = 0;
                let Ok(fresh) = random::<32>() else { break 'reading };
                self.circuited(|relay| {
                    let out;
                    (out, sent) = relay.send(circuit, stream, &read[at..count], || *fresh);
                    out
                });
                if sent == 0 {
                    if !lock(&self.exits.writers).contains_key(&key) {
                        break 'reading;
                    }
                    thread::sleep(SHUT);
                }
                at += sent;
            }
        }
        // What it reaches is done, or the stream is gone: the client is told, if it was not the one to end it.
        lock(&self.exits.writers).remove(&key);
        self.disown(key);
        self.circuited(|relay| relay.end(circuit, stream));
        _ = far.shutdown(Shutdown::Both);
    }

    /// A stream to this relay's own node, which a wallet reads the chain by and a probe reaches it by: to the port the
    /// node listens at on this machine, else to its place. The port it comes from is kept before the node can take
    /// it, so the node takes it as a client from outside, never as one of this machine's.
    pub(crate) fn own(&self, place: SocketAddr, key: Key) -> Option<TcpStream> {
        let mut own = lock(&self.exits.own);
        if own.iter().filter(|((link, circuit, _), ..)| (*link, *circuit) == (key.0, key.1)).count() >= OWN_EACH {
            return None;
        }
        let here = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), self.port.load(Relaxed));
        let far = if let Ok(far) = link::reached(&here, HERE) {
            far
        } else {
            // Not under the lock, which each link the node takes waits on.
            drop(own);
            let far = link::reached(&place, CONNECT).ok()?;
            own = lock(&self.exits.own);
            far
        };
        let (port, held) = (far.local_addr().ok()?.port(), far.try_clone().ok()?);
        if own.len() >= OWN {
            // It fails only for one that is over already (`link::reached`).
            _ = own.remove(0).2.shutdown(Shutdown::Both);
        }
        own.push((key, port, held));
        Some(far)
    }

    /// The stream is over: its place among those to the relay's own node, if it had one, is free.
    pub(crate) fn disown(&self, key: Key) {
        lock(&self.exits.own).retain(|(stream, ..)| *stream != key);
    }

    /// Writes what the client sends on the stream to what it reaches, telling the table as each body goes on.
    fn write(&self, mut near: TcpStream, written: &Receiver<Vec<u8>>, circuit: End<SocketAddr>, stream: u32) {
        for data in written {
            if near.write_all(&data).is_err() {
                lock(&self.exits.writers).remove(&(circuit.0, circuit.1, stream));
                break;
            }
            circuit::trace("exit", format_args!("{}/{}/{stream}", circuit.0, circuit.1), "out", data.len());
            self.circuited(|relay| relay.handed(circuit, stream, 1));
        }
        _ = near.shutdown(Shutdown::Both);
    }
}

/// Answers every request at `listener` with the exit's notice, the page abuse handlers read at an exit's address
/// (section 8; Tor's `DirPortFrontPage`). One at a time, each given a second: the page is all there is to serve.
pub fn notice(listener: &TcpListener) {
    for mut asker in listener.incoming().flatten() {
        _ = asker.set_read_timeout(Some(Duration::from_secs(1)));
        _ = asker.set_write_timeout(Some(Duration::from_secs(1)));
        _ = asker.read(&mut [0; 1024]);
        let head = format!("{HEAD}Content-Length: {}\r\n\r\n", NOTICE.len());
        _ = asker.write_all(head.as_bytes()).and_then(|()| asker.write_all(NOTICE.as_bytes()));
        _ = asker.shutdown(Shutdown::Both);
    }
}

const HEAD: &str = "HTTP/1.0 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n";

/// The exit's notice. It names no person; an abuse contact is added once the network has one.
const NOTICE: &str = "<!DOCTYPE html>
<html lang=\"en\"><head><meta charset=\"utf-8\"><title>A Null0z exit</title></head><body>
<h1>This address is a Null0z exit</h1>
<p>The machine at this address is a relay of the Null0z network, one that carries the network's traffic to the open
web. What reached you from it was sent by a user of the network, not by the machine's operator.</p>
<p>A user's traffic passes through three relays under three layers of encryption, and each relay knows only the one
before it and the one after. The exit sees where traffic goes, never who sent it, and keeps no record of it: its
operator cannot see or identify the sender.</p>
<p>The exit refuses mail (port 25), Telnet, SSH, remote desktop and IRC's plain ports.</p>
<p>Null0z is open source: <a href=\"https://github.com/null0z-protocol/null0z\">github.com/null0z-protocol/null0z</a>.
Its design is at <a href=\"https://null0z.org\">null0z.org</a>.</p>
</body></html>
";

/// Whether `link` goes from this machine to itself: one address at both ends, or ends that cannot be told.
fn itself(link: &TcpStream) -> bool {
    link.local_addr().ok().zip(link.peer_addr().ok()).is_none_or(|(near, far)| near.ip() == far.ip())
}

/// Whether `ip` is on the open web: not private, loopback, link-local, unspecified or multicast, Tor's `private`
/// list (`policies.c`, `private_nets`) with the shared address space of carriers, 100.64.0.0/10, beside it.
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            // 192.0.0.0/24 holds protocol assignments (a cloud's metadata service among them), 198.18.0.0/15 test
            // networks, 240.0.0.0/4 the reserved block.
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || a == 0
                || (a == 100 && b & 0xc0 == 64)
                || (a, b, c) == (192, 0, 0)
                || (a == 198 && b & 0xfe == 18)
                || a >= 240)
        }
        // `::/8` holds the unspecified, loopback, IPv4-mapped and NAT64 (64:ff9b::/96, 64:ff9b:1::/48) addresses;
        // fc00::/7 the unique local; fe80::/9 the link-local and the old site-local; ff00::/8 multicast. A 6to4
        // address, 2002::/16, carries an IPv4 one, judged as itself.
        IpAddr::V6(ip) => {
            let (first, octets) = (ip.segments()[0], ip.octets());
            if first == 0x2002 {
                return public(IpAddr::from([octets[2], octets[3], octets[4], octets[5]]));
            }
            !(first >> 8 == 0 || first & 0xfe00 == 0xfc00 || first & 0xff80 == 0xfe80 || first >> 8 == 0xff)
        }
    }
}

/// What a relay keeps as a services' directory: the descriptors, and the part of the chain it judges them by.
#[derive(Default)]
pub(crate) struct Directory {
    kept: service::Directory,
    chain: Option<Chain>,
}

/// The part of the chain a directory judges a `Publish` by, read at one tip: the last `service::RECENT` blocks' IDs,
/// and this service period's ring and seed and the next one's, once its seed is on the chain.
struct Chain {
    tip: Option<hash::Digest>,
    recent: Vec<hash::Digest>,
    rings: [Option<(Vec<[u8; 32]>, hash::Digest)>; 2],
}

impl Chain {
    /// Reads the chain's part at `tip`, the active chain's last block.
    fn read(forks: &forks::Forks, tip: Option<hash::Digest>) -> Self {
        let height = forks.state().height();
        let at = |height: u64| forks.at(usize::try_from(height).ok()?);
        let recent = (height.saturating_sub(service::RECENT)..height).filter_map(at).collect();
        let relays: Vec<([u8; 32], u64)> = forks.state().relays_since().collect();
        // A period's ring: the relays registered two whole periods before it, so no name was ground for a place once
        // its seed was known (audit #153). Its seed is the ID of the block 12 before it.
        let ring = |period: u64| {
            let start = period * service::PERIOD;
            let fit = relays.iter().filter(|(_, since)| since + 2 * service::PERIOD <= start);
            Some((fit.map(|(name, _)| *name).collect(), at(start.saturating_sub(12))?))
        };
        let period = height / service::PERIOD;
        Chain { tip, recent, rings: [ring(period), ring(period + 1)] }
    }
}

/// Writes a link's queued cells, a circuit's in order and the circuits in turn, until the queue goes or the link
/// fails, each counted off as it goes.
fn write(
    link: &Link,
    (number, at): (u64, SocketAddr),
    lines: &(Mutex<Lines>, Condvar),
    ledger: &Mutex<Ages<Queued>>,
    meter: &Meter,
) {
    loop {
        let next = {
            let mut waiting = lock(&lines.0);
            loop {
                if waiting.closed {
                    break None;
                }
                if let Some(next) = waiting.pop() {
                    break Some(next);
                }
                waiting = lines.1.wait(waiting).unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        };
        let Some((circuit, bytes)) = next else { break };
        meter.send(bytes.len());
        let sent = {
            let (seal, stream) = &mut *lock(link);
            let sent = seal.send(stream, &bytes).is_ok();
            if !sent {
                _ = stream.shutdown(Shutdown::Both);
            }
            sent
        };
        lock(ledger).pop((number, at, circuit), 1);
        if !sent {
            break;
        }
        circuit::trace("link", at, "out", 1);
    }
    // What is left in the queue goes with it. Nothing is queued once it is closed, and a cell is counted under the
    // ledger's lock, so none is missed. Looking through the keys happens once, as the link ends.
    *lock(&lines.0) = Lines { closed: true, ..Lines::default() };
    let mut ledger = lock(ledger);
    let left: Vec<Queued> = ledger.keys().filter(|key| key.0 == number).copied().collect();
    for key in left {
        ledger.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::{Limits, Lines, Meter, itself, month, notice, public};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant, UNIX_EPOCH};

    #[test]
    fn an_exit_reaches_public_addresses_alone_and_no_nlz_name() {
        for private in [
            "10.1.2.3",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.168.0.1",
            "0.1.2.3",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.0.192",
            "198.19.1.1",
            "240.0.0.1",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::a00:1",
            "2002:c0a8:1::1",
            "2002:7f00:1::1",
        ] {
            assert!(!public(private.parse().unwrap()), "{private}");
        }
        for open in [
            "1.1.1.1",
            "104.21.27.250",
            "100.128.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "198.20.0.1",
            "2606:4700::6810:1bfa",
            "2002:808:808::1",
        ] {
            assert!(public(open.parse().unwrap()), "{open}");
        }
        // A link from this machine to an address of its own has that address at both ends (audit #132).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(itself(&TcpStream::connect(listener.local_addr().unwrap()).unwrap()));
    }

    #[test]
    fn the_notice_is_served_to_whoever_asks() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        std::thread::spawn(move || notice(&listener));
        let mut asker = TcpStream::connect(at).unwrap();
        asker.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut page = String::new();
        asker.read_to_string(&mut page).unwrap();
        assert!(page.starts_with("HTTP/1.0 200 OK\r\n") && page.contains("This address is a Null0z exit"));
        // One that says nothing is answered too, a second later.
        let mut asker = TcpStream::connect(at).unwrap();
        let mut page = String::new();
        asker.read_to_string(&mut page).unwrap();
        assert!(page.ends_with("</html>\n"));
    }

    #[test]
    fn a_month_is_the_calendar_month_and_the_rate_holds_a_relay_to_it() {
        let on = |days: u64| month(UNIX_EPOCH + Duration::from_secs(days * 86_400 + 3_600));
        assert_eq!((on(0), on(30), on(31), on(59)), (1970 * 12 + 1, 1970 * 12 + 1, 1970 * 12 + 2, 1970 * 12 + 3));
        assert_eq!((on(11_016), on(11_017), on(20_800)), (2000 * 12 + 2, 2000 * 12 + 3, 2026 * 12 + 12));
        // A megabyte at a megabyte a second, after a burst of 64 kB: about 0.94 s.
        let limits = Limits { rate: Some((1 << 20, 64 << 10)), month: Some(1 << 20), queued: None };
        let meter = Meter {
            limits,
            file: std::env::temp_dir().join(format!("coin-node-meter-{}", std::process::id())),
            state: std::sync::Mutex::default(),
        };
        let start = Instant::now();
        for _ in 0..64 {
            assert!(!meter.spent());
            meter.send(16 << 10);
        }
        let took = start.elapsed();
        assert!(took > Duration::from_millis(900) && took < Duration::from_millis(1_300), "{took:?}");
        assert!(meter.spent(), "a month's megabyte is spent");
        let kept = std::fs::read_to_string(&meter.file).unwrap();
        assert_eq!(kept, format!("{} {}", month(std::time::SystemTime::now()), 1 << 20), "kept as it was spent");
        std::fs::remove_file(&meter.file).unwrap();
    }

    #[test]
    fn a_circuit_that_will_not_slow_down_waits_behind_its_own_cells() {
        // One greedy circuit queues a whole window on a slow link; then two honest ones queue a few cells each.
        let mut lines = Lines::default();
        for n in 0..1_000u16 {
            assert!(lines.push(1, n.to_be_bytes().to_vec()));
        }
        for n in 0..4u16 {
            assert!(lines.push(2, n.to_be_bytes().to_vec()) && lines.push(3, n.to_be_bytes().to_vec()));
        }
        let first: Vec<u32> = (0..12).map(|_| lines.pop().unwrap().0).collect();
        assert_eq!(first, [1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3], "the honest ones wait a cell each, not a thousand");
        // Each circuit's cells keep their order.
        let greedy: Vec<Vec<u8>> = std::iter::from_fn(|| lines.pop()).map(|(_, bytes)| bytes).collect();
        assert_eq!(greedy.len(), 996);
        assert!(greedy.windows(2).all(|pair| pair[0] < pair[1]));
        lines.closed = true;
        assert!(!lines.push(1, vec![]), "a closed queue takes nothing");
    }
}
