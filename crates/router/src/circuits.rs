//! The client's circuits (`docs/network.md`, sections 16 and 17). Every circuit goes over the one link to the guard
//! and ends at the exit; the middle is drawn afresh for each. A stream takes a circuit of its isolation group that
//! is not yet dirty (`MaxCircuitDirtiness` since it was taken), else a clean one, else one built for it. One clean
//! circuit is kept ready while the client was used within `CircuitsAvailableTimeout`, and none once it has been
//! idle for `DormantClientTimeout`. A circuit that ends takes its streams with it and the client goes on; the
//! program ends when the link to the guard does.

use std::collections::{HashMap, HashSet};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use circuit::client::{Client, Event};
use circuit::message::DATA;
use circuit::pad;
use circuit::{BODY, Cell, Command};
use link::{Open, Seal};
use peer::{Message, Notice};

use crate::log::Severity::{Debug, Info, Notice as Told, Warn};
use crate::settings::{Isolate, Port, Settings};
use crate::{Front, Outcome, WRONG, WRONG_DO, answer, lock, log, path, post, proxy, random, reply};
use router::socks::{asked, tunnel};

/// What is logged of a stream asked for by address, let through or refused under `SafeSocks`.
const UNSAFE: &str = "A program asked for a site by number, not by name. If the number is what you typed, that is \
fine. If not, the browser may be looking up names by itself, where your provider can see them: turn on its setting \
that sends name lookups through the proxy.";
const UNSAFE_REFUSED: &str = "A program asked for a site by number, not by name: refused under SafeSocks. If the \
browser sent it, turn on its setting that sends name lookups through the proxy.";
/// The most isolation groups with circuits at once: a stream of one group more is refused.
const GROUPS: usize = 64;
/// How many more circuits a stream tries after one whose exit did not answer in `CircuitStreamTimeout`.
const RETRIES: u32 = 2;
/// The least time between two `SIGNAL NEWNYM`s that run, Tor's.
const NEWNYM: Duration = Duration::from_secs(10);
/// How long a stream whose window is shut waits before it looks again.
const WAIT: Duration = Duration::from_millis(5);

/// The link to the guard, the circuits on it, and what building more takes.
pub struct Router {
    out: Mutex<(Seal, TcpStream)>,
    circuits: Mutex<HashMap<u32, Arc<Circuit>>>,
    /// Held while a stream's circuit is chosen, in place of `circuits`: choosing reads each circuit's client, whose
    /// lock a stream holds while its cells go out, and a write the guard is slow to take must not stop `read`.
    choosing: Mutex<()>,
    relays: Vec<Notice>,
    ends: Ends,
    numbers: AtomicU32,
    building: AtomicUsize,
    used: Mutex<Instant>,
    dormant: AtomicBool,
    /// When the last `SIGNAL NEWNYM` ran, or the one waiting will.
    newnym: Mutex<Option<Instant>>,
    /// When a stream asked by address was last warned of (`WarnUnsafeSocks`).
    warned: Mutex<Option<Instant>>,
    /// The settings it runs under.
    pub settings: Settings,
}

/// The guard and the exit of every circuit, by name, and the middle if one is named (for testing).
pub struct Ends {
    /// The guard: the first hop, at the far end of the link.
    pub guard: [u8; 32],
    /// The middle, if named; drawn for each circuit if not.
    pub middle: Option<[u8; 32]>,
    /// The exit: the last hop, which opens the streams.
    pub exit: [u8; 32],
}

/// One circuit: its end of the layers, the queue of each open stream, and how it is used.
pub struct Circuit {
    client: Mutex<Client>,
    streams: Mutex<HashMap<u32, Sender<Event>>>,
    /// Where each `Built` goes while the circuit is being built.
    built: Mutex<Option<Sender<Event>>>,
    taken: Mutex<Use>,
    made: Instant,
    /// How long it is kept at least: drawn from `pad::LEAST` to twice it when it is made, so the end of a circuit
    /// used briefly is not marked by coming at one fixed time after its build.
    least: Duration,
}

/// How a circuit is used.
enum Use {
    /// Built ahead, no stream yet.
    Clean,
    /// Its group's since then.
    Taken(Group, Instant),
    /// No new streams: one timed out on it.
    Done,
}

/// What streams share to share a circuit (Tor's isolation). Held in memory only, never logged.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Group {
    session: i64,
    from: Option<IpAddr>,
    auth: Option<Vec<u8>>,
    host: Option<String>,
    port: Option<u16>,
}

impl Router {
    /// The client over its link to the guard, with no circuit yet.
    pub fn new(out: (Seal, TcpStream), relays: Vec<Notice>, ends: Ends, settings: Settings) -> Self {
        Self {
            out: Mutex::new(out),
            circuits: Mutex::default(),
            choosing: Mutex::default(),
            relays,
            ends,
            numbers: AtomicU32::new(1),
            building: AtomicUsize::new(0),
            used: Mutex::new(Instant::now()),
            dormant: AtomicBool::new(false),
            newnym: Mutex::default(),
            warned: Mutex::default(),
            settings,
        }
    }

    /// Builds a clean circuit, or one for a group: at most `MaxClientCircuitsPending` at once, each within
    /// `CircuitBuildTimeout`.
    ///
    /// # Errors
    /// If too many are being built, no path can be drawn, a hop is not made in time, or the link fails.
    pub fn build(self: &Arc<Self>) -> io::Result<Arc<Circuit>> {
        self.build_for(None)
    }

    fn build_for(self: &Arc<Self>, group: Option<&Group>) -> io::Result<Arc<Circuit>> {
        if self.building.fetch_add(1, SeqCst) >= self.settings.pending {
            self.building.fetch_sub(1, SeqCst);
            return Err(io::Error::other("as many circuits are being built as MaxClientCircuitsPending allows"));
        }
        let made = self.make(group);
        self.building.fetch_sub(1, SeqCst);
        made
    }

    fn make(self: &Arc<Self>, group: Option<&Group>) -> io::Result<Arc<Circuit>> {
        let Ends { guard, middle, exit } = &self.ends;
        let hops = path(&self.relays, guard, middle.as_ref(), exit)?;
        let number = self.numbers.fetch_add(1, SeqCst);
        let start = Instant::now();
        let deadline = start + self.settings.build_timeout;
        let created = Client::create(number, &keys::node_name(&hops[0].key), &hops[0].route, random);
        let (client, cells) = created.ok_or(ErrorKind::InvalidData)?;
        let (tell, told) = mpsc::channel();
        // A circuit built for a group is that group's from the start, so no other stream takes it as clean.
        let taken = group.map_or(Use::Clean, |group| Use::Taken(group.clone(), Instant::now()));
        let circuit = Arc::new(Circuit {
            client: Mutex::new(client),
            streams: Mutex::default(),
            built: Mutex::new(Some(tell)),
            taken: Mutex::new(taken),
            made: start,
            least: pad::LEAST
                + Duration::from_micros(u64::from_le_bytes(random()) % (pad::LEAST.as_secs() * 1_000_000)),
        });
        lock(&self.circuits).insert(number, Arc::clone(&circuit));
        let made = self.post(&cells).and_then(|()| {
            for hop in &hops[1..] {
                built(&told, deadline)?;
                let mut client = lock(&circuit.client);
                let cells = client.extend(&keys::node_name(&hop.key), &hop.route, random);
                self.post(&cells.ok_or(ErrorKind::InvalidData)?)?;
            }
            built(&told, deadline)
        });
        lock(&circuit.built).take();
        match made {
            Ok(()) => {
                let built = start.elapsed().as_secs_f64() * 1e3;
                log::say(
                    Info,
                    &format!("circuit {number} built in {built:.0} ms{}", if group.is_some() { "" } else { ", clean" }),
                );
                self.padded(&circuit);
                Ok(circuit)
            }
            Err(error) => {
                self.close(number);
                Err(error)
            }
        }
    }

    /// Takes what the guard sends until the link ends: each cell to its circuit, what that answers back to the
    /// guard, and each stream's events to that stream.
    pub fn read(&self, open: &mut Open, link: &mut TcpStream) -> io::Error {
        loop {
            let said = match open.receive(link) {
                Ok(said) => said,
                Err(error) => return error,
            };
            let Some(Message::Cell(cell)) = Message::decode(&said) else { continue };
            circuit::trace("link", "guard", "in", 1);
            let Some(cell) = Cell::decode(&cell[..]) else { continue };
            let Some(circuit) = lock(&self.circuits).get(&cell.circuit).cloned() else { continue };
            let mut client = lock(&circuit.client);
            let (out, events) = client.take(&cell);
            if let Err(error) = self.post(&out) {
                return error;
            }
            drop(client);
            for event in events {
                let stream = match &event {
                    Event::Connected(stream) | Event::Data(stream, _) | Event::End(stream) => *stream,
                    Event::Built => {
                        if let Some(tell) = lock(&circuit.built).as_ref() {
                            _ = tell.send(Event::Built);
                        }
                        continue;
                    }
                    // Whether a relay ended it or this client did, because the last hop broke the circuit's rules.
                    Event::Gone if cell.command == Command::Destroy => {
                        self.forget(cell.circuit, "a relay closed it");
                        continue;
                    }
                    Event::Gone => {
                        self.forget(cell.circuit, "the last hop broke its rules");
                        continue;
                    }
                    // The router asks no directory yet (services, `docs/network.md` section 9): passed over.
                    Event::Answer(_) => continue,
                    Event::Refused => {
                        log::say(Told, "a middle relay ran no padding on a circuit: it had no room this minute");
                        continue;
                    }
                };
                if let Some(queue) = lock(&circuit.streams).get(&stream) {
                    _ = queue.send(event);
                }
            }
        }
    }

    /// Takes local programs at `listener`, as `port` and `front` say, those `SocksPolicy` lets in, each on a thread.
    pub fn listen(self: &Arc<Self>, listener: &TcpListener, port: &Port, front: Front) {
        for local in listener.incoming().flatten() {
            if local.peer_addr().is_ok_and(|at| self.settings.allows(at.ip())) {
                let (router, port) = (Arc::clone(self), port.clone());
                thread::spawn(move || router.serve(local, &port, front));
            }
        }
    }

    /// Every `NewCircuitPeriod`: closes circuits no stream will use again, keeps one clean circuit ready while the
    /// client was used within `CircuitsAvailableTimeout`, goes dormant after `DormantClientTimeout`, and logs its
    /// state every `HeartbeatPeriod`.
    pub fn keep(self: &Arc<Self>) {
        let mut beat = Instant::now();
        loop {
            thread::sleep(self.settings.new_circuit_period);
            let idle = lock(&self.used).elapsed();
            let dormant = idle >= self.settings.dormant;
            if dormant && !self.dormant.swap(true, SeqCst) {
                log::say(Told, "dormant: no stream for DormantClientTimeout, so no circuit is kept until one comes");
            }
            let dirtiness = self.settings.dirtiness;
            let circuits = lock(&self.circuits);
            let spent: Vec<u32> =
                circuits.iter().filter(|(_, circuit)| circuit.spent(dirtiness, dormant)).map(|(at, _)| *at).collect();
            drop(circuits);
            for number in spent {
                self.close(number);
            }
            if idle < self.settings.available {
                self.ahead();
            }
            if !self.settings.heartbeat.is_zero() && beat.elapsed() >= self.settings.heartbeat {
                beat = Instant::now();
                log::say(Told, &self.state());
            }
        }
    }

    /// Says `message` on the link to the guard.
    ///
    /// # Errors
    /// If the link fails.
    pub fn say(&self, message: &Message) -> io::Result<()> {
        let mut out = lock(&self.out);
        let (seal, link) = &mut *out;
        seal.send(link, &message.encode())
    }

    /// `SIGNAL NEWNYM`: no circuit built so far takes a new stream, while the streams on them go on; the guard stays
    /// and a clean circuit is built at once. At most once in `NEWNYM`: one asked sooner runs when that is out, and
    /// one asked while that one waits is the same one.
    pub fn new_identity(self: &Arc<Self>) {
        let mut last = lock(&self.newnym);
        let now = Instant::now();
        if last.is_some_and(|last| last > now) {
            return;
        }
        let at = last.map_or(now, |last| (last + NEWNYM).max(now));
        *last = Some(at);
        drop(last);
        let router = Arc::clone(self);
        thread::spawn(move || {
            thread::sleep(at.saturating_duration_since(Instant::now()));
            let circuits: Vec<Arc<Circuit>> = lock(&router.circuits).values().cloned().collect();
            for circuit in circuits {
                *lock(&circuit.taken) = Use::Done;
            }
            log::say(Told, "new circuits for new streams (NEWNYM)");
            router.ahead();
        });
    }

    /// Whether the client is dormant: no stream for `DormantClientTimeout`.
    pub fn dormant(&self) -> bool {
        self.dormant.load(SeqCst)
    }

    /// The client's state in a line: circuits, clean ones, streams, isolation groups, and whether it is dormant.
    pub fn state(&self) -> String {
        let circuits = lock(&self.circuits);
        let clean = circuits.values().filter(|circuit| matches!(*lock(&circuit.taken), Use::Clean)).count();
        let streams: usize = circuits.values().map(|circuit| lock(&circuit.streams).len()).sum();
        let groups = groups(circuits.values()).len();
        let dormant = if self.dormant.load(SeqCst) { ", dormant" } else { "" };
        format!("{} circuits, {clean} clean, {streams} streams, {groups} isolation groups{dormant}", circuits.len())
    }

    /// Whether a SOCKS stream asked for `host` may go on: asked by name, or by address with `SafeSocks` off. One
    /// asked by address means the program looked the name up itself, outside the network: warned of at most once
    /// every five minutes (`WarnUnsafeSocks`), refused under `SafeSocks`, each logged under `TestSocks`.
    fn by_name(&self, host: &str) -> bool {
        let named = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_err();
        if self.settings.test_socks {
            log::say(
                Told,
                if named { "a SOCKS5 request by name: safe" } else { "a SOCKS5 request by address: unsafe" },
            );
        }
        if named {
            return true;
        }
        let now = Instant::now();
        let mut warned = lock(&self.warned);
        if self.settings.warn_unsafe && warned.is_none_or(|at| now >= at + Duration::from_mins(5)) {
            *warned = Some(now);
            log::say(Warn, if self.settings.safe_socks { UNSAFE_REFUSED } else { UNSAFE });
        }
        !self.settings.safe_socks
    }

    /// One local program's stream: asked for over SOCKS5 or HTTP `CONNECT`, opened on a circuit of its group, then
    /// carried both ways until either side ends it.
    fn serve(self: &Arc<Self>, mut local: TcpStream, port: &Port, front: Front) {
        let answer = |local: &mut TcpStream, outcome| match front {
            Front::Socks => reply(local, outcome),
            Front::Http => answer(local, outcome),
        };
        let deadline = Instant::now() + self.settings.socks_timeout;
        let mut until = Until(&local, Some(deadline));
        let asked = match front {
            Front::Socks => asked(&mut until),
            Front::Http => tunnel(&mut until).map(|place| (place, None)),
        };
        let (place, auth) = match asked {
            Ok(asked) => asked,
            Err(error) if error.kind() == ErrorKind::Unsupported => {
                let port = local.local_addr().map_or(0, |at| at.port());
                for line in [WRONG.to_string(), error.to_string(), format!("{WRONG_DO} {port}.")] {
                    log::say(Warn, &line);
                }
                return;
            }
            Err(_) => return,
        };
        // A place with no port is refused here, or its name would reach the exit untested (audit #158).
        let Ok((host, number)) = proxy::split(&place) else {
            _ = answer(&mut local, Outcome::Ruled);
            return;
        };
        // A `.nlz` name is the network's own: never asked of an exit, whose resolver is the open web's. Until names
        // are built none resolves (section 9: then the project's own alone, until registration opens).
        if circuit::nlz(host) {
            log::say(Told, "a stream to a .nlz name refused: names are not built yet");
            _ = answer(&mut local, Outcome::Ruled);
            return;
        }
        if matches!(front, Front::Socks) && !self.by_name(host) {
            _ = answer(&mut local, Outcome::Ruled);
            return;
        }
        // The port alone is logged, never the place: Tor's `SafeLogging`.
        if self.settings.reject.contains(&number) {
            log::say(Told, &format!("a stream to port {number} refused: RejectPlaintextPorts"));
            _ = answer(&mut local, Outcome::Ruled);
            return;
        }
        if self.settings.warn.contains(&number) {
            log::say(Warn, &format!("a stream to port {number}, which usually carries passwords in the clear"));
        }
        let group = Group {
            session: port.session,
            from: port.isolates(Isolate::ClientAddr).then(|| local.peer_addr().ok().map(|at| at.ip())).flatten(),
            auth: auth.filter(|_| port.isolates(Isolate::SocksAuth)),
            host: port.isolates(Isolate::DestAddr).then(|| host.to_string()),
            port: port.isolates(Isolate::DestPort).then_some(number),
        };
        let mut tries = 0;
        let (circuit, stream, events) = loop {
            let circuit = match self.circuit_for(&group) {
                Ok(circuit) => circuit,
                Err(error) => {
                    log::say(Warn, &format!("no circuit for a stream: {error}"));
                    _ = answer(&mut local, Outcome::Failed);
                    return;
                }
            };
            let wait = self.settings.stream_timeout.min(deadline.saturating_duration_since(Instant::now()));
            match self.open(&circuit, &place, wait) {
                Ok((stream, events)) => {
                    log::say(Debug, &format!("a stream on circuit {}", lock(&circuit.client).number()));
                    break (circuit, stream, events);
                }
                // `CircuitStreamTimeout`: this circuit takes no new streams, and the stream tries another, twice at
                // most, so a place that never answers does not cost a circuit every 10 s of the stream's wait.
                Err(Outcome::Late) if Instant::now() < deadline && tries < RETRIES => {
                    tries += 1;
                    *lock(&circuit.taken) = Use::Done;
                }
                Err(outcome) => {
                    _ = answer(&mut local, outcome);
                    return;
                }
            }
        };
        let Ok(mut back) = local.try_clone() else { return circuit.end(self, stream) };
        if answer(&mut local, Outcome::Open).and_then(|()| local.set_read_timeout(None)).is_err() {
            return circuit.end(self, stream);
        }
        thread::scope(|scope| {
            scope.spawn(|| {
                for event in events {
                    let Event::Data(_, bytes) = event else { break };
                    if back.write_all(&bytes).is_err() {
                        break;
                    }
                    _ = circuit.layered(self, |client| client.handed(stream, 1));
                }
                _ = back.shutdown(Shutdown::Both);
            });
            circuit.carry(self, stream, &mut local);
            circuit.end(self, stream);
        });
        // An open stream keeps the client awake, as Tor's `DormantTimeoutDisabledByIdleStreams` has it.
        *lock(&self.used) = Instant::now();
    }

    /// The circuit a stream of `group` goes on: its group's while not dirty, else a clean one (replaced at once),
    /// else one built for it.
    fn circuit_for(self: &Arc<Self>, group: &Group) -> io::Result<Arc<Circuit>> {
        *lock(&self.used) = Instant::now();
        if self.dormant.swap(false, SeqCst) {
            log::say(Told, "a stream came: no longer dormant");
        }
        let choosing = lock(&self.choosing);
        let circuits: Vec<Arc<Circuit>> = lock(&self.circuits).values().cloned().collect();
        let ready: Vec<&Arc<Circuit>> = circuits
            .iter()
            .filter(|circuit| lock(&circuit.built).is_none() && !lock(&circuit.client).is_gone())
            .collect();
        for circuit in &ready {
            if let Use::Taken(theirs, since) = &*lock(&circuit.taken)
                && theirs == group
                && since.elapsed() < self.settings.dirtiness
            {
                return Ok(Arc::clone(circuit));
            }
        }
        let others = groups(circuits.iter());
        if !others.contains(group) && others.len() >= GROUPS {
            return Err(io::Error::other(format!("streams of {GROUPS} isolation groups have circuits")));
        }
        let clean = ready.into_iter().find(|circuit| matches!(*lock(&circuit.taken), Use::Clean)).cloned();
        if let Some(circuit) = &clean {
            *lock(&circuit.taken) = Use::Taken(group.clone(), Instant::now());
        }
        drop(choosing);
        match clean {
            Some(circuit) => {
                self.ahead();
                Ok(circuit)
            }
            None => self.build_for(Some(group)),
        }
    }

    /// Starts the opening's padding on a circuit just built (`docs/network.md`, section 19, machine 1), and sends the client's
    /// padding cells as they fall due, on a thread of its own for the opening's two seconds.
    /// In a build with the feature `privacy-tests`, `NLZ_TEST_UNPADDED` set turns it off, for a test measuring what the
    /// padding is worth; a client without it is told apart by that, so it is no
    /// setting, and no release has it (audit #157).
    fn padded(self: &Arc<Self>, circuit: &Arc<Circuit>) {
        if cfg!(feature = "privacy-tests") && std::env::var_os("NLZ_TEST_UNPADDED").is_some() {
            return;
        }
        if circuit.layered(self, |client| client.machine(Instant::now(), random())).is_err() {
            return;
        }
        let (router, circuit) = (Arc::clone(self), Arc::clone(circuit));
        thread::spawn(move || {
            loop {
                // The lock ends with this line: the client is not held while the thread sleeps.
                let Some(at) = lock(&circuit.client).padding() else { break };
                thread::sleep(at.saturating_duration_since(Instant::now()));
                if circuit.layered(&router, |client| client.pad(Instant::now())).is_err() {
                    break;
                }
            }
        });
    }

    /// Builds a clean circuit on a thread of its own if none is ready or being built.
    fn ahead(self: &Arc<Self>) {
        let ready = lock(&self.circuits).values().any(|circuit| matches!(*lock(&circuit.taken), Use::Clean));
        if !ready && self.building.load(SeqCst) == 0 {
            let router = Arc::clone(self);
            thread::spawn(move || {
                if let Err(error) = router.build() {
                    log::say(Info, &format!("a circuit built ahead was not made: {error}"));
                }
            });
        }
    }

    /// Opens a stream to `place` on `circuit`, waiting at most `wait` for the exit to say it is open.
    fn open(&self, circuit: &Circuit, place: &str, wait: Duration) -> Result<(u32, Receiver<Event>), Outcome> {
        let (queue, events) = mpsc::channel();
        let mut client = lock(&circuit.client);
        let (stream, cells) = client.begin(place.as_bytes()).ok_or(Outcome::Failed)?;
        lock(&circuit.streams).insert(stream, queue);
        let posted = self.post(&cells);
        drop(client);
        let opened = match events.recv_timeout(wait) {
            _ if posted.is_err() => Outcome::Failed,
            Ok(Event::Connected(at)) if at == stream => return Ok((stream, events)),
            Err(RecvTimeoutError::Timeout) => Outcome::Late,
            Err(RecvTimeoutError::Disconnected) => Outcome::Failed,
            Ok(_) => Outcome::Refused,
        };
        circuit.end(self, stream);
        Err(opened)
    }

    /// Ends a circuit from this side.
    fn close(&self, number: u32) {
        let circuit = lock(&self.circuits).get(&number).cloned();
        if let Some(circuit) = circuit
            && !lock(&circuit.client).is_gone()
        {
            _ = self.post(&[Cell { circuit: number, command: Command::Destroy, body: Box::new([0; BODY]) }]);
        }
        self.forget(number, "closed by this client");
    }

    /// Drops a circuit that is over: its streams' queues close, and a build waiting on it stops.
    fn forget(&self, number: u32, why: &str) {
        let circuit = lock(&self.circuits).remove(&number);
        if let Some(circuit) = circuit {
            lock(&circuit.built).take();
            lock(&circuit.streams).clear();
            log::say(Info, &format!("circuit {number} ended: {why}"));
        }
    }

    fn post(&self, cells: &[Cell]) -> io::Result<()> {
        let mut out = lock(&self.out);
        let (seal, link) = &mut *out;
        post(seal, link, cells)
    }
}

impl Circuit {
    /// How many relays it reaches.
    pub fn hops(&self) -> usize {
        lock(&self.client).hops()
    }

    /// Whether no stream will use it again: done, or dirty, with no stream open; or clean while the client is
    /// dormant. One being built, or younger than its drawn `least`, is never spent.
    fn spent(&self, dirtiness: Duration, dormant: bool) -> bool {
        if lock(&self.built).is_some() || self.made.elapsed() < self.least {
            return false;
        }
        match &*lock(&self.taken) {
            Use::Clean => dormant,
            Use::Taken(_, since) if since.elapsed() < dirtiness => false,
            Use::Taken(..) | Use::Done => lock(&self.streams).is_empty(),
        }
    }

    /// Makes cells and sends them under the one lock: each hop's layer changes with every cell, so the relays
    /// take a circuit's cells only in the order they were made, and one sent after another thread's breaks it.
    fn layered(&self, router: &Router, make: impl FnOnce(&mut Client) -> Vec<Cell>) -> io::Result<()> {
        let mut client = lock(&self.client);
        let cells = make(&mut client);
        router.post(&cells)
    }

    /// Reads the local program and sends what it says as the windows let it.
    fn carry(&self, router: &Router, stream: u32, local: &mut TcpStream) {
        let mut read = vec![0; 16 * DATA];
        while let Ok(count @ 1..) = local.read(&mut read) {
            let mut sent = 0;
            while sent < count {
                let mut client = lock(&self.client);
                if client.is_gone() {
                    return;
                }
                let (cells, carried) = client.send(stream, &read[sent..count], random);
                if router.post(&cells).is_err() {
                    return;
                }
                drop(client);
                sent += carried;
                if carried == 0 {
                    thread::sleep(WAIT);
                }
            }
        }
    }

    fn end(&self, router: &Router, stream: u32) {
        _ = self.layered(router, |client| client.end(stream));
        lock(&self.streams).remove(&stream);
    }
}

/// A local connection read against one deadline, if it has one: `SocksTimeout` is for the whole request, not for
/// each read, so a program that sends a byte at a time keeps no thread past it.
pub struct Until<'a>(pub &'a TcpStream, pub Option<Instant>);

impl Read for Until<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let left = self.1.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        if left.is_some_and(|left| left.is_zero()) {
            return Err(ErrorKind::TimedOut.into());
        }
        let mut stream = self.0;
        stream.set_read_timeout(left)?;
        stream.read(bytes)
    }
}

impl Write for Until<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut stream = self.0;
        stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut stream = self.0;
        stream.flush()
    }
}

/// The isolation groups that have circuits.
fn groups<'a>(circuits: impl Iterator<Item = &'a Arc<Circuit>>) -> HashSet<Group> {
    circuits
        .filter_map(|circuit| match &*lock(&circuit.taken) {
            Use::Taken(group, _) => Some(group.clone()),
            Use::Clean | Use::Done => None,
        })
        .collect()
}

/// Waits for the hop asked for, until `deadline`.
fn built(told: &Receiver<Event>, deadline: Instant) -> io::Result<()> {
    match told.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Event::Built) => Ok(()),
        Err(RecvTimeoutError::Timeout) => Err(io::Error::new(ErrorKind::TimedOut, "CircuitBuildTimeout passed")),
        _ => Err(io::Error::new(ErrorKind::ConnectionAborted, "a hop was not made")),
    }
}
