//! A link to a peer as it is written to (spec: "Network"): the messages queued for it and the one writer that sends
//! them, so a handler never waits for the network.

use crate::{AHEAD, AHEAD_MESSAGES, FLOOR, Link, WRITE, lock};
use link::Seal;
use peer::Message;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, ErrorKind};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Queues a message's bytes for each of `links`: never waits for a peer to read.
pub(crate) fn written(links: impl IntoIterator<Item = Link>, bytes: &[u8]) {
    for link in links {
        link.put(bytes);
    }
}

/// The messages dropped because their links held all they may, by what they are ([`Message::word`]): how many, and
/// their bytes together.
pub type Dropped = BTreeMap<&'static str, (u64, usize)>;

/// A link to a peer as it is written to: the key it is sealed under, the stream, and the messages waiting for its
/// writer. Handlers only queue, so a next hop that stops reading costs the link that hands to it nothing; the seal's
/// lock is never held while the stream is written, so who reads the seal never waits for the network.
pub(crate) struct Line {
    pub(crate) seal: Mutex<Seal>,
    pub(crate) stream: TcpStream,
    pub(crate) waiting: Mutex<Waiting>,
    pub(crate) ready: std::sync::Condvar,
    /// The node's count of what its lines dropped. Locked alone.
    pub(crate) dropped: Arc<Mutex<Dropped>>,
}

/// The messages a line holds for its writer.
#[derive(Default)]
pub(crate) struct Waiting {
    pub(crate) messages: VecDeque<Vec<u8>>,
    pub(crate) bytes: usize,
    pub(crate) writing: bool,
    pub(crate) closed: bool,
}

impl Line {
    /// A line on `stream` under `seal`, its writer not yet started, which counts what it drops in `dropped`.
    pub(crate) fn new(seal: Seal, stream: TcpStream, dropped: Arc<Mutex<Dropped>>) -> Link {
        let (seal, ready) = (Mutex::new(seal), std::sync::Condvar::new());
        Arc::new(Line { seal, stream, waiting: Mutex::default(), ready, dropped })
    }

    /// Queues a message, or drops it whole, and counts it, when `AHEAD` bytes or `AHEAD_MESSAGES` messages already
    /// wait: one message more than that at most, so a block larger than the limit still goes on an empty line.
    pub(crate) fn put(&self, bytes: &[u8]) {
        let mut waiting = lock(&self.waiting);
        if waiting.closed {
            return;
        }
        if waiting.messages.len() >= AHEAD_MESSAGES || waiting.bytes >= AHEAD {
            drop(waiting);
            let mut dropped = lock(&self.dropped);
            let (count, size) = dropped.entry(Message::word(bytes)).or_default();
            (*count, *size) = (*count + 1, *size + bytes.len());
            return;
        }
        waiting.bytes += bytes.len();
        waiting.messages.push_back(bytes.to_vec());
        self.ready.notify_all();
    }

    /// Queues padding, only behind nothing: cover never delays what is said.
    pub(crate) fn cover(&self, bytes: &[u8]) {
        if lock(&self.waiting).messages.is_empty() {
            self.put(bytes);
        }
    }

    /// Seals and writes one message whole, now, within `WRITE` and a second for each `FLOOR` bytes: the socket's
    /// timeout is one call's, and a peer that takes in a byte now and then would hold a long message for days. A
    /// message cut is never taken up again: the caller ends the link.
    pub(crate) fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let mut sealed = Vec::with_capacity(bytes.len() + 64);
        lock(&self.seal).send(&mut sealed, bytes)?;
        let until = Instant::now() + WRITE + Duration::from_secs(sealed.len() as u64 / FLOOR);
        let mut left = &sealed[..];
        while !left.is_empty() {
            if Instant::now() > until {
                return Err(ErrorKind::TimedOut.into());
            }
            match io::Write::write(&mut &self.stream, left) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(written) => left = &left[written..],
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Writes what is queued, in order, until the line is ended or a write fails, which ends it: a link's own thread.
    pub(crate) fn writer(&self) {
        loop {
            let next = {
                let mut waiting = lock(&self.waiting);
                loop {
                    if waiting.closed {
                        return;
                    }
                    if let Some(next) = waiting.messages.pop_front() {
                        waiting.bytes -= next.len();
                        waiting.writing = true;
                        break next;
                    }
                    waiting = self.ready.wait(waiting).unwrap_or_else(PoisonError::into_inner);
                }
            };
            if self.write(&next).is_err() {
                self.end();
                return;
            }
            lock(&self.waiting).writing = false;
            self.ready.notify_all();
        }
    }

    /// Ends the line once what waits is written, or after `WRITE`: a link that ends still says what it was told
    /// last, as a wallet's answer before the link closes under it.
    pub(crate) fn finish(&self) {
        let until = Instant::now() + WRITE;
        let mut waiting = lock(&self.waiting);
        while !waiting.closed && (waiting.writing || !waiting.messages.is_empty()) {
            let Some(left) = until.checked_duration_since(Instant::now()) else { break };
            waiting = self.ready.wait_timeout(waiting, left).unwrap_or_else(PoisonError::into_inner).0;
        }
        drop(waiting);
        self.end();
    }

    /// Ends the line: what waits is dropped, nothing more is written, and the stream is shut, which ends the thread
    /// reading it.
    pub(crate) fn end(&self) {
        *lock(&self.waiting) = Waiting { closed: true, ..Waiting::default() };
        self.ready.notify_all();
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}
