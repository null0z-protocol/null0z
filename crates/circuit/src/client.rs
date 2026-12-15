//! A client's end of one circuit (`docs/network.md`, "Circuits in the node", "Streams and what they reach"): it
//! builds the circuit one hop at a time and opens streams at its last hop, with no input or output of its own, so a
//! program runs it over its link to its first relay and a test over a queue.
//!
//! Only the last hop speaks to the client: a hop's `Extended` while it is the last, then the stream's messages. A
//! body from any other hop, an `Extended` not asked for, a Sendme not due or with the wrong digest, ends the circuit.

use crate::flow::Flow;
use crate::message::{DATA, Gather, Kind, Message};
use crate::pad::{self, Pad};
use crate::{BODY, Cell, Circuit, Command, KEY, Name, Pending, REPLY, create, parts};
use std::time::Instant;

/// A client's circuit, as it is built and used.
pub struct Client {
    number: u32,
    circuit: Circuit,
    pending: Option<Pending>,
    created: Vec<u8>,
    gather: Gather,
    flow: Flow,
    stream: u32,
    gone: bool,
    pad: Option<Pad>,
}

/// What came on the circuit.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The hop asked for is made: the circuit reaches one relay more.
    Built,
    /// The stream is open.
    Connected(u32),
    /// Bytes on the stream: hand them on, then say so with `handed`.
    Data(u32, Vec<u8>),
    /// The stream is over.
    End(u32),
    /// A directory's answer: a `Published` or a `Found`.
    Answer(Message),
    /// The middle relay runs no padding machine on this circuit: it had no room, or the machine was not one it knows.
    /// The circuit is used regardless, for building another through a different middle would let whoever spends a
    /// relay's budget steer clients to other middles (`docs/network.md`, section 19); the refusal is counted (audit
    /// #155).
    Refused,
    /// The circuit is over.
    Gone,
}

impl Client {
    /// A circuit numbered `number` on the link to its first relay, named `name` with onion key `key`: the client
    /// and the `Create` cells to send. `None` if `key` is not an ML-KEM-1024 key.
    pub fn create(
        number: u32,
        name: &Name,
        key: &[u8; KEY],
        random: impl FnMut() -> [u8; 32],
    ) -> Option<(Self, Vec<Cell>)> {
        let (pending, half) = create(name, key, random)?;
        let cells = parts(&half[..]).into_iter().map(|body| Cell { circuit: number, command: Command::Create, body });
        let client = Client {
            number,
            circuit: Circuit::default(),
            pending: Some(pending),
            created: vec![],
            gather: Gather::default(),
            flow: Flow::default(),
            stream: 0,
            gone: false,
            pad: None,
        };
        Some((client, cells.collect()))
    }

    /// Its number on the link to the first relay.
    #[must_use]
    pub fn number(&self) -> u32 {
        self.number
    }

    /// How many relays it reaches.
    #[must_use]
    pub fn hops(&self) -> usize {
        self.circuit.len()
    }

    /// Whether it is over.
    #[must_use]
    pub fn is_gone(&self) -> bool {
        self.gone
    }

    /// The cells that extend it to the relay named `name`. `None` while a hop is being made, or if it is over.
    pub fn extend(&mut self, name: &Name, key: &[u8; KEY], random: impl FnMut() -> [u8; 32]) -> Option<Vec<Cell>> {
        if self.pending.is_some() || self.gone {
            return None;
        }
        let (pending, bodies) = self.circuit.extend(name, key, random)?;
        self.pending = Some(pending);
        Some(bodies.into_iter().map(|body| self.cell(Command::Relay, body)).collect())
    }

    /// Asks the middle relay for the opening's padding and starts the client's own (`pad`): the cells to send.
    /// `seed` must be fresh and secret. Nothing on a circuit of fewer than three hops.
    pub fn machine(&mut self, now: Instant, seed: [u8; 32]) -> Vec<Cell> {
        if self.circuit.len() < 3 || self.pending.is_some() || self.gone {
            return vec![];
        }
        self.pad = Some(Pad::new(pad::OUT, now, seed));
        self.message_to(1, &Message { kind: Kind::Machine, stream: 0, data: vec![pad::SETUP] })
    }

    /// The padding cells due at `now`, for the middle relay to drop.
    pub fn pad(&mut self, now: Instant) -> Vec<Cell> {
        let Some(pad) = &mut self.pad else { return vec![] };
        let due = pad.due(now);
        if pad.next().is_none() {
            self.pad = None;
        }
        let drop = Message { kind: Kind::Drop, stream: 0, data: vec![] };
        (0..due).flat_map(|_| self.message_to(1, &drop)).collect()
    }

    /// When a padding cell is next due; `None` when none is.
    #[must_use]
    pub fn padding(&self) -> Option<Instant> {
        self.pad.as_ref().filter(|_| !self.gone)?.next()
    }

    /// Opens a stream at the last hop to `place`: its number and the cells. `None` while the circuit is not built,
    /// or if it has as many streams open as it may.
    pub fn begin(&mut self, place: &[u8]) -> Option<(u32, Vec<Cell>)> {
        if self.pending.is_some() || self.circuit.is_empty() || self.gone || place.len() > DATA {
            return None;
        }
        self.stream =
            (1..=u32::MAX).map(|n| self.stream.wrapping_add(n)).find(|n| *n != 0 && !self.flow.is_open(*n))?;
        let stream = self.stream;
        self.flow.open(stream).then_some(())?;
        Some((stream, self.message(&Message { kind: Kind::Begin, stream, data: place.to_vec() })))
    }

    /// Asks the last hop, a directory, to keep a sealed descriptor (`Publish`) or to give one (`Fetch`): the cells.
    /// `None` while the circuit is not built, or for any other message or one too long.
    pub fn directory(&mut self, message: &Message) -> Option<Vec<Cell>> {
        let asked = matches!(message.kind, Kind::Publish | Kind::Fetch) && message.stream == 0;
        if !asked || self.pending.is_some() || self.circuit.is_empty() || self.gone || message.bodies().is_none() {
            return None;
        }
        Some(self.message(message))
    }

    /// How many bytes the stream may send now.
    #[must_use]
    pub fn room(&self, stream: u32) -> usize {
        self.flow.room(stream) as usize * DATA
    }

    /// Bytes for the stream: the cells, and how many of the bytes they carry, as many as the windows let go.
    /// `random` must be fresh and secret: each body whose digest a Sendme is to carry ends in `NONCE` bytes of it
    /// (review finding N7).
    pub fn send(&mut self, stream: u32, data: &[u8], mut random: impl FnMut() -> [u8; 32]) -> (Vec<Cell>, usize) {
        let (mut out, mut sent) = (vec![], 0);
        while sent < data.len() && self.flow.room(stream) > 0 && !self.gone {
            let Some(last) = self.circuit.len().checked_sub(1) else { break };
            let Some((mut body, part)) = self.flow.body(stream, &data[sent..], &mut random) else { break };
            self.circuit.seal(last, &mut body);
            out.push(self.cell(Command::Relay, body));
            let Some(hop) = self.circuit.last() else { break };
            let digest = hop.forward.digest();
            self.flow.sent(stream, digest, Instant::now());
            sent += part;
        }
        if let Some(pad) = &mut self.pad {
            pad.real(out.len());
        }
        (out, sent)
    }

    /// `count` of the stream's bodies were handed on: the Sendmes that are due.
    pub fn handed(&mut self, stream: u32, count: u32) -> Vec<Cell> {
        let sendmes = self.flow.handed(stream, count);
        sendmes.iter().flat_map(|sendme| self.message(sendme)).collect()
    }

    /// Ends the stream: the cells that say so, none if it was not open.
    pub fn end(&mut self, stream: u32) -> Vec<Cell> {
        if !self.flow.close(stream) {
            return vec![];
        }
        let mut cells = self.message(&Message { kind: Kind::End, stream, data: vec![] });
        for sendme in self.flow.owed() {
            cells.extend(self.message(&sendme));
        }
        cells
    }

    /// Takes a cell that came on the circuit: the cells to send back and what happened.
    pub fn take(&mut self, cell: &Cell) -> (Vec<Cell>, Vec<Event>) {
        if self.gone {
            return (vec![], vec![]);
        }
        let mut body = cell.body.clone();
        let taken = match cell.command {
            Command::Created if self.circuit.is_empty() && self.pending.is_some() => self.created(&body),
            Command::Relay => match self.circuit.open(&mut body) {
                Some(hop) if hop + 1 == self.circuit.len() => match self.gather.take(&body) {
                    Ok(None) => Some((vec![], vec![])),
                    Ok(Some(message)) => self.message_in(&message),
                    Err(_) => None,
                },
                // The middle relay says only what padding asks: a `Drop`, or its answer to `Machine`, in one body.
                Some(1) => match Gather::default().take(&body) {
                    Ok(Some(Message { kind: Kind::Machine, data, .. })) if data == [0] => {
                        Some((vec![], vec![Event::Refused]))
                    }
                    Ok(Some(Message { kind: Kind::Drop | Kind::Machine, .. })) => Some((vec![], vec![])),
                    _ => None,
                },
                _ => None,
            },
            Command::Pad => Some((vec![], vec![])),
            _ => None,
        };
        taken.unwrap_or_else(|| {
            self.gone = true;
            let destroy = (cell.command != Command::Destroy).then(|| self.cell(Command::Destroy, Box::new([0; BODY])));
            (destroy.into_iter().collect(), vec![Event::Gone])
        })
    }

    /// A part of the first relay's half: the hop, once it is whole.
    fn created(&mut self, body: &[u8; BODY]) -> Option<(Vec<Cell>, Vec<Event>)> {
        self.created.extend(&body[..BODY.min(REPLY - self.created.len())]);
        if self.created.len() < REPLY {
            return Some((vec![], vec![]));
        }
        let reply = std::mem::take(&mut self.created);
        let hop = self.pending.take()?.finish(&reply.try_into().ok()?)?;
        self.circuit.push(hop);
        Some((vec![], vec![Event::Built]))
    }

    /// A whole message from the last hop.
    fn message_in(&mut self, message: &Message) -> Option<(Vec<Cell>, Vec<Event>)> {
        let stream = message.stream;
        let none = (vec![], vec![]);
        match message.kind {
            Kind::Extended => {
                // Never a hop not asked for: an answer with no handshake waiting ends the circuit.
                let hop = self.pending.take()?.finish(&message.data[..].try_into().ok()?)?;
                self.circuit.push(hop);
                Some((vec![], vec![Event::Built]))
            }
            Kind::Connected if self.flow.is_open(stream) => Some((vec![], vec![Event::Connected(stream)])),
            Kind::Data if message.data.len() <= DATA => {
                let digest = self.circuit.last()?.backward.digest();
                let sendmes = self.flow.taken(stream, digest).ok()?;
                let cells = sendmes.iter().flat_map(|sendme| self.message(sendme)).collect();
                let events = self.flow.is_open(stream).then(|| Event::Data(stream, message.data.clone()));
                Some((cells, events.into_iter().collect()))
            }
            Kind::End => {
                let ended = self.flow.close(stream).then_some(Event::End(stream));
                let sendmes = self.flow.owed();
                Some((sendmes.iter().flat_map(|sendme| self.message(sendme)).collect(), ended.into_iter().collect()))
            }
            Kind::Sendme => self.flow.sendme(message, Instant::now()).ok().map(|()| none),
            Kind::Published | Kind::Found => Some((vec![], vec![Event::Answer(message.clone())])),
            Kind::Drop | Kind::Connected => Some(none),
            _ => None,
        }
    }

    /// The cells that carry `message` to the last hop; real cells, which stand in for padding.
    fn message(&mut self, message: &Message) -> Vec<Cell> {
        let Some(last) = self.circuit.len().checked_sub(1) else { return vec![] };
        let cells = self.message_to(last, message);
        if let Some(pad) = &mut self.pad {
            pad.real(cells.len());
        }
        cells
    }

    /// The cells that carry `message` to hop `hop`.
    fn message_to(&mut self, hop: usize, message: &Message) -> Vec<Cell> {
        let bodies = message.bodies().expect("a client's messages fit");
        bodies
            .into_iter()
            .map(|mut body| {
                self.circuit.seal(hop, &mut body);
                self.cell(Command::Relay, body)
            })
            .collect()
    }

    fn cell(&self, command: Command, body: Box<[u8; BODY]>) -> Cell {
        Cell { circuit: self.number, command, body }
    }
}
