//! A relay's check of another as a client's circuit (`docs/network.md`, section 11, the probes): the checker's
//! client end enters by one of its guards over a client's link, the relay checked is the middle, and the far end is a
//! relay whose own node is read for headers as a wallet reads the chain. What comes back is sealed under the far end's
//! layer and opens with its node's signature, so the relay checked passes the probe only by passing cells on.
//!
//! A probe that ends before the Extend to the relay checked is sent was not run: the checker's own side failed. Once
//! that Extend is sent, a refusal, a `Destroy` or silence fails it, so a relay cannot choose which probes count. The one
//! exception is the far end's own word that it ends the stream: only it can say so, and that it was heard shows the
//! relay checked passed the cells on, so a far end that has no place for the probe costs that relay nothing.

use crate::lock;
use circuit::Cell;
use circuit::client::{Client, Event};
use link::{Open, Seal};
use peer::{Message, Notice};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// How long each step may take: the guard's link and first hop, each hop after it, the stream's opening, and each
/// answer's next cell after the one before (the deadline per Sendme).
pub(crate) const WAIT: Duration = Duration::from_secs(30);

/// How long a probe may take in all, its linger apart: an answer that comes a cell at a time, or a guard that takes
/// one at a time, holds no thread for days.
const WHOLE: Duration = Duration::from_secs(600);

/// How a probe ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The far end's answer came through the relay checked, whole and in time.
    Passed,
    /// The relay checked, or the far end behind it, did not pass it on in time.
    Failed,
    /// The checker's side failed before the Extend to the relay checked (no guard, no randomness), or the far end
    /// ended the stream.
    NotRun,
}

/// Runs a probe through `hops`, the guard, the relay checked and the far end, reading headers from the far end's node
/// after the block `from` until `bytes` have come or its chain ends. Tells `done` how it went as soon as that is
/// known, then keeps the circuit `linger` more, as a client keeps a circuit it has used, and closes it.
pub(crate) fn probe(hops: &[Notice; 3], from: [u8; 64], bytes: usize, linger: Duration, done: impl FnOnce(Outcome)) {
    let Ok((link, limit)) = limited(hops[0].place, WHOLE) else { return done(Outcome::NotRun) };
    let Ok((way, events)) = Way::open(&hops[0], link) else { return done(Outcome::NotRun) };
    let outcome = run(&way, &events, hops, from, bytes);
    drop(limit);
    done(outcome);
    if outcome == Outcome::Passed {
        thread::sleep(linger);
    }
    way.close();
}

/// A link to the guard at `place` that is ended after `whole`, unless what comes with it is dropped before. A read or
/// write under way then may still wait out its own limit; none after it begins.
fn limited(place: SocketAddr, whole: Duration) -> io::Result<(TcpStream, Sender<()>)> {
    let link = link::reached(&place, WAIT)?;
    let end = link.try_clone()?;
    let (limit, over) = channel();
    thread::spawn(move || {
        if over.recv_timeout(whole) == Err(RecvTimeoutError::Timeout) {
            _ = end.shutdown(Shutdown::Both);
        }
    });
    Ok((link, limit))
}

/// The probe after its first hop is built.
fn run(way: &Arc<Way>, events: &Receiver<Event>, hops: &[Notice; 3], from: [u8; 64], bytes: usize) -> Outcome {
    // The relay checked is named, as the report names it, and the step; the guard and the far end are not.
    let failed = |step: &str| {
        eprintln!("the check of relay {} failed: {step}", crate::hex(&name(&hops[1])));
        Outcome::Failed
    };
    for (hop, step) in hops[1..].iter().zip(["the Extend to it", "the Extend past it"]) {
        let extended = way.layered(|client| client.extend(&name(hop), &hop.route, || way.fresh()).unwrap_or_default());
        if extended.is_err() || !next(events, |event| *event == Event::Built) {
            return failed(step);
        }
    }
    way.padded();
    let mut number = None;
    let place = hops[2].place.to_string();
    let begun = way.layered(|client| {
        let (stream, cells) = client.begin(place.as_bytes()).unwrap_or_default();
        number = Some(stream);
        cells
    });
    let Some(number) = number.filter(|_| begun.is_ok()) else { return failed("the Begin") };
    let mut refused = false;
    let answered = next(events, |event| {
        refused = *event == Event::End(number);
        refused || *event == Event::Connected(number)
    });
    if refused {
        return Outcome::NotRun;
    } else if !answered {
        return failed("the Begin");
    }
    let mut stream = Stream { way, events, number, held: vec![], ended: false };
    let read = read(&mut stream, &hops[2], from, bytes);
    let ended = stream.ended || events.try_iter().any(|event| event == Event::End(number));
    // The read is over, as a wallet's: the stream ends, and the circuit is kept a while.
    _ = way.layered(|client| client.end(number));
    match read {
        Ok(()) => Outcome::Passed,
        Err(_) if ended => Outcome::NotRun,
        Err(_) => failed("the read"),
    }
}

/// Reads the chain from the far end's node as a wallet does, as a peer that has no chain to give: the link, the node's
/// signature over it, then headers.
fn read(stream: &mut Stream, far: &Notice, mut from: [u8; 64], bytes: usize) -> io::Result<()> {
    let (mut seal, mut open) = link::connect(stream, *crate::random::<64>()?)?;
    if !shown(&open.receive(stream)?, &seal, &name(far)) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let mut got = 0;
    while got < bytes {
        seal.send(stream, &Message::GetHeaders(vec![from]).encode())?;
        let (said, headers) = loop {
            let said = open.receive(stream)?;
            if let Some(Message::Headers(headers)) = Message::decode(&said) {
                break (said.len(), headers);
            }
        };
        got += said;
        match headers.last() {
            Some(last) if peer::full(&headers) => from = last.id(),
            _ => return Ok(()),
        }
    }
    Ok(())
}

/// The client's link to the guard and its one circuit.
struct Way {
    client: Mutex<Client>,
    out: Mutex<(Seal, TcpStream)>,
    /// The link again, to end it by while a write holds `out`.
    end: TcpStream,
    /// Set when the operating system gave no randomness: nothing made after is sent.
    broke: AtomicBool,
}

impl Way {
    /// The `link` to `guard`, shown to be that relay, and the circuit's first hop.
    fn open(guard: &Notice, mut link: TcpStream) -> io::Result<(Arc<Way>, Receiver<Event>)> {
        link.set_nodelay(true)?;
        link.set_read_timeout(Some(WAIT))?;
        link.set_write_timeout(Some(WAIT))?;
        let (mut seal, mut open) = link::connect(&mut link, *crate::random::<64>()?)?;
        if !shown(&open.receive(&mut link)?, &seal, &name(guard)) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        // A client, not a node: the guard gives it a place apart from its peers'.
        seal.send(&mut link, &Message::Client.encode())?;
        let broke = AtomicBool::new(false);
        let created = Client::create(1, &name(guard), &guard.route, || fresh(&broke));
        let (client, cells) = created.ok_or(ErrorKind::InvalidData)?;
        if broke.load(Relaxed) {
            return Err(ErrorKind::Other.into());
        }
        // Reads wait for ever from here, ended by `close`; each step's own wait is on the events.
        link.set_read_timeout(None)?;
        let (reader, end) = (link.try_clone()?, link.try_clone()?);
        let way = Arc::new(Way { client: Mutex::new(client), out: Mutex::new((seal, link)), end, broke });
        way.post(&cells)?;
        let (tell, events) = channel();
        let reading = Arc::clone(&way);
        thread::spawn(move || reading.read(open, reader, &tell));
        if !next(&events, |event| *event == Event::Built) {
            way.close();
            return Err(ErrorKind::TimedOut.into());
        }
        Ok((way, events))
    }

    /// Takes what the guard sends until the link ends: each cell to the circuit, what that answers back, and each
    /// event to the probe.
    fn read(&self, mut open: Open, mut link: TcpStream, tell: &Sender<Event>) {
        while let Ok(said) = open.receive(&mut link) {
            let Some(Message::Cell(cell)) = Message::decode(&said) else { continue };
            let Some(cell) = Cell::decode(&cell[..]) else { continue };
            let mut events = vec![];
            if self
                .layered(|client| {
                    let (out, taken) = client.take(&cell);
                    events = taken;
                    out
                })
                .is_err()
            {
                return;
            }
            for event in events {
                _ = tell.send(event);
            }
        }
    }

    /// Makes cells under the client's lock and sends them before it is let go, so the circuit's cells go in the
    /// order their layers were put on.
    fn layered(&self, make: impl FnOnce(&mut Client) -> Vec<Cell>) -> io::Result<()> {
        let mut client = lock(&self.client);
        let cells = make(&mut client);
        if self.broke.load(Relaxed) {
            return Err(ErrorKind::Other.into());
        }
        self.post(&cells)
    }

    /// Sends the guard `cells`. A send that failed may have left part of a message, so it ends the link.
    fn post(&self, cells: &[Cell]) -> io::Result<()> {
        let mut out = lock(&self.out);
        let (seal, link) = &mut *out;
        for cell in cells {
            if let Err(error) = seal.send(link, &Message::Cell(Box::new(cell.encode())).encode()) {
                self.close();
                return Err(error);
            }
        }
        Ok(())
    }

    /// Starts the padding machine every client's circuit runs, and a thread that sends its cells when due.
    fn padded(self: &Arc<Self>) {
        let Ok(seed) = crate::random::<32>() else { return };
        if self.layered(|client| client.machine(Instant::now(), *seed)).is_err() {
            return;
        }
        let way = Arc::clone(self);
        thread::spawn(move || {
            loop {
                // The lock ends with this line: the client is not held while the thread sleeps.
                let Some(at) = lock(&way.client).padding() else { break };
                thread::sleep(at.saturating_duration_since(Instant::now()));
                if way.layered(|client| client.pad(Instant::now())).is_err() {
                    break;
                }
            }
        });
    }

    fn fresh(&self) -> [u8; 32] {
        fresh(&self.broke)
    }

    /// Ends the link, and with it the reader, the padding and the circuit at every hop.
    fn close(&self) {
        _ = self.end.shutdown(Shutdown::Both);
    }
}

/// The probe's stream to the far end's node, as a reader and writer: it reads as the far end sends and hands the
/// bodies on, and writes as the windows let it.
struct Stream<'a> {
    way: &'a Way,
    events: &'a Receiver<Event>,
    number: u32,
    held: Vec<u8>,
    /// The far end ended it.
    ended: bool,
}

impl Read for Stream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.held.is_empty() {
            match self.events.recv_timeout(WAIT) {
                Ok(Event::Data(number, data)) if number == self.number => {
                    self.held = data;
                    self.way.layered(|client| client.handed(number, 1))?;
                }
                Ok(Event::End(number)) if number == self.number => {
                    self.ended = true;
                    return Ok(0);
                }
                Ok(Event::Gone) | Err(_) => return Err(ErrorKind::TimedOut.into()),
                Ok(_) => {}
            }
        }
        let count = buf.len().min(self.held.len());
        buf[..count].copy_from_slice(&self.held[..count]);
        self.held.drain(..count);
        Ok(count)
    }
}

impl Write for Stream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let deadline = Instant::now() + WAIT;
        loop {
            let mut sent = 0;
            self.way.layered(|client| {
                let (cells, count) = client.send(self.number, buf, || self.way.fresh());
                sent = count;
                cells
            })?;
            if sent > 0 || buf.is_empty() {
                return Ok(sent);
            }
            // The window is shut until the far end's Sendme, which the reader takes in.
            if Instant::now() >= deadline {
                return Err(ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Waits `WAIT` at most for an event that `wanted` takes, past those it does not; false if the circuit ends first.
fn next(events: &Receiver<Event>, mut wanted: impl FnMut(&Event) -> bool) -> bool {
    let deadline = Instant::now() + WAIT;
    while let Ok(event) = events.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        if wanted(&event) {
            return true;
        }
        if event == Event::Gone {
            return false;
        }
    }
    false
}

/// Fresh secret randomness; on none, `broke` is set and the zeros made are never sent.
fn fresh(broke: &AtomicBool) -> [u8; 32] {
    crate::random::<32>().map_or_else(
        |_| {
            broke.store(true, Relaxed);
            [0; 32]
        },
        |bytes| *bytes,
    )
}

fn name(notice: &Notice) -> [u8; 32] {
    keys::node_name(&notice.key)
}

/// Whether the first thing a node said is its signature over the link's name, as the node named `name`.
fn shown(said: &[u8], seal: &Seal, name: &[u8; 32]) -> bool {
    let Some(Message::Am(key, signature, _)) = Message::decode(said) else { return false };
    keys::node_name(&key) == *name && keys::node_verify(&key, seal.name(), &signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn a_guard_that_stops_reading_or_answers_a_byte_at_a_time_holds_no_thread() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let place = listener.local_addr().unwrap();
        // One that takes the link and reads nothing after it: what is sent to it fills up, and the link still ends.
        let guard = thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            let held = link::accept(&mut first, [2; 32]).unwrap();
            let mut slow = listener.accept().unwrap().0;
            while slow.write_all(&[0]).is_ok() {
                thread::sleep(Duration::from_millis(50));
            }
            drop((first, held));
        });
        let (mut link, limit) = limited(place, WHOLE).unwrap();
        link.set_write_timeout(Some(WAIT)).unwrap();
        let (seal, _open) = link::connect(&mut link, [1; 64]).unwrap();
        let route = route::Keys::new([4; 64], [4; 32]).public();
        let (client, cells) = Client::create(1, &[4; 32], &route, || [5; 32]).unwrap();
        let (end, broke) = (link.try_clone().unwrap(), AtomicBool::new(false));
        let way = Arc::new(Way { client: Mutex::new(client), out: Mutex::new((seal, link)), end, broke });
        let (tell, sent) = channel();
        let posting = Arc::clone(&way);
        thread::spawn(move || while posting.post(&cells).is_ok() && tell.send(()).is_ok() {});
        // Every post takes far less than this until one waits on the guard.
        while sent.recv_timeout(Duration::from_secs(2)).is_ok() {}
        assert!(way.out.try_lock().is_err(), "a write waits, and holds the link's lock");
        let start = Instant::now();
        way.close();
        assert!(start.elapsed() < Duration::from_secs(1), "the end does not wait for the write");
        assert_eq!(sent.recv_timeout(WAIT + Duration::from_secs(5)), Err(RecvTimeoutError::Disconnected));
        drop(limit);
        // One that answers a byte at a time, so no read of it ever waits long: the limit ends the link.
        let (mut slow, _limit) = limited(place, Duration::from_millis(500)).unwrap();
        let start = Instant::now();
        assert!(link::connect(&mut slow, [1; 64]).is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
        guard.join().unwrap();
    }
}
