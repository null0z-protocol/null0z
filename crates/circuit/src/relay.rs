//! A relay's circuits (`docs/network.md`, "Circuits in the node"): what it does with each cell that comes on a link,
//! as cells to send on links. No input or output of its own, so the node runs it over its links and a test over
//! queues.
//!
//! A circuit has an end toward the client, where it was made, and once extended an end away from it, on the link
//! to the next relay; each end is a link and the circuit's number on it. A relay makes numbers only on links to
//! relays it extends to, with the top bit set when its name is the lesser of the two, so the two ends of a link
//! never pick the same number; a client makes them on its link to its first relay.
//!
//! At a circuit's last hop the client may open streams (`docs/network.md`, "Streams and what they reach"). What a
//! stream reaches is the node's to open and to talk to: the table says so as an [`Ask`], and the node answers with
//! [`Relay::connected`], [`Relay::send`], [`Relay::handed`] and [`Relay::end`].

use crate::ages::Ages;
use crate::flow::{self, Flow};
use crate::message::{DATA, Gather, Kind, Message};
use crate::pad::{self, Pad, Shape};
use crate::{BODY, Cell, Command, Hop, Keys, Name, ONION, REPLY, answer, parts};
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::time::Instant;

/// One end of a circuit: the link, as the node knows it, and the circuit's number on it.
pub type End<L> = (L, u32);

/// What a circuit whose last hop this relay is asks of the node, about one of its streams.
#[derive(Debug, PartialEq, Eq)]
pub enum Ask<L> {
    /// Open the stream to `place`, the `Begin`'s data, if the node will: then `connected`, or `end`.
    Begin {
        /// The circuit, by its end toward the client.
        circuit: End<L>,
        /// The stream.
        stream: u32,
        /// What the client named.
        place: Vec<u8>,
    },
    /// Hand these bytes, one body's, on to what the stream reaches: then `handed`.
    Data {
        /// The circuit.
        circuit: End<L>,
        /// The stream.
        stream: u32,
        /// The bytes.
        data: Vec<u8>,
    },
    /// The stream is over, by the client's word or the circuit's end: close what it reaches.
    End {
        /// The circuit.
        circuit: End<L>,
        /// The stream.
        stream: u32,
    },
    /// A `Publish` or `Fetch` for the node's directory: then `answer`.
    Directory {
        /// The circuit.
        circuit: End<L>,
        /// The message.
        message: Message,
    },
}

/// The most circuits a relay holds through it at once, made or being made (provisional): what one relay's memory
/// and cores afford.
pub const MOST: usize = 8192;
/// The most circuits one link may have through this relay, made or being made (provisional): so one link cannot
/// take every place of `MOST`.
pub const LINK: usize = 1024;
/// The most handshakes one link may have begun and not finished (provisional): a flood of first parts holds no more.
pub const PARTS: usize = 4;
/// The most relays a circuit may pass, Tor's eight `RELAY_EARLY` cells (audit #122): so one client's cell is not
/// carried round the same relays again and again, each pass a circuit with its own share of the queue. A relay that
/// extends writes in the last byte of the last part of the handshake it sends on how many relays come before the
/// next, a byte the handshake does not fill; the client's first relay reads 0 there. A relay of an older version
/// sends 0 on, so the count holds from the last such relay.
pub const LONGEST: u8 = 8;
// The byte is the handshake's last part's own: the handshake ends before it.
const _: () = assert!(!ONION.is_multiple_of(BODY));
/// The ticks (`Relay::tick`, one a second) a handshake may take to come whole: one left half sent holds its place no
/// longer.
pub const HALF: u64 = 30;

/// The directory messages a circuit carries to its last hop before the circuit ends (provisional): a service
/// publishes to one directory a circuit and a client fetches once or twice, and each costs the directory a hash of up
/// to a descriptor and a `Fetch` brings back up to sixteen cells for one (audit #156).
pub const DIRECTORY: u8 = 16;

/// The `Data` bodies a relay holds for all its circuits' streams before it lets go of the circuit whose oldest body
/// has waited longest (provisional: about 64 MB; review finding N9). Each circuit holds no more than its window, so this bounds what many circuits can make
/// a relay hold at once: Tor's out-of-memory handler does the same. Less in this crate's tests, to reach it.
pub const HOLD: usize = if cfg!(test) { 100 } else { 65_536 };

/// Padding cells a relay sends in a minute beyond a quarter of the cells it relayed the minute before
/// (provisional: sixty openings, 24 cells a second, less than two links at the steady rate's lowest step): so an idle
/// relay still pads, a busy one pads no more than a quarter of its traffic, and the floor costs whoever would spend
/// it a circuit a second.
pub const PADS: usize = 60 * pad::IN;

/// A relay's onion key, its name and its circuits.
pub struct Relay<L> {
    keys: Keys,
    name: Name,
    through: HashMap<End<L>, Through<L>>,
    away: HashMap<End<L>, End<L>>,
    making: HashMap<End<L>, (u64, Vec<u8>)>,
    /// How many circuits each link has through this relay, made or being made, by their ends toward the client.
    held: HashMap<L, usize>,
    /// `Data` bodies its circuits hold, taken and not yet handed on, by circuit and stream.
    ages: Ages<(End<L>, u32)>,
    /// Circuits closed because the relay or a link had no room for them.
    evicted: u64,
    taken: u64,
    ticks: u64,
    asks: Vec<Ask<L>>,
    /// Cells relayed toward clients the minute before and this minute, and padding cells promised this minute.
    relayed: [usize; 2],
    padded: usize,
}

/// A circuit through this relay, by its end toward the client.
struct Through<L> {
    hop: Hop,
    gather: Gather,
    next: Option<End<L>>,
    created: Vec<u8>,
    extended: bool,
    flow: Flow,
    pad: Option<Pad>,
    /// Whether the circuit has had its opening: one each, so one circuit cannot spend the relay's budget.
    opened: bool,
    /// Machine 3, and the cells toward the client it holds, without this relay's layer: a layer is put on as a cell
    /// goes, for each moves the layer's key on.
    shape: Option<(Shape, VecDeque<Box<[u8; BODY]>>)>,
    /// How many relays the circuit passed before this one.
    before: u8,
    /// The directory messages it has carried to this relay, its last hop.
    asked: u8,
}

impl<L: Copy + Ord + Hash> Relay<L> {
    /// A relay with this onion key and name.
    #[must_use]
    pub fn new(keys: Keys, name: Name) -> Self {
        let (through, away, making) = (HashMap::new(), HashMap::new(), HashMap::new());
        let held = HashMap::new();
        Self {
            keys,
            name,
            through,
            away,
            making,
            held,
            ages: Ages::default(),
            evicted: 0,
            taken: 0,
            ticks: 0,
            asks: vec![],
            relayed: [0; 2],
            padded: 0,
        }
    }

    /// Takes `keys` as its onion key: new circuits are made under it, those there are go on.
    pub fn rekey(&mut self, keys: Keys) {
        self.keys = keys;
    }

    /// How many circuits pass through it.
    #[must_use]
    pub fn len(&self) -> usize {
        self.through.len()
    }

    /// Whether none do.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.through.is_empty()
    }

    /// Takes a cell that came on link `from`, and gives the cells to send. `link` names the link to a relay by its
    /// name, if the node has one or can make one; `random` must be fresh and secret. The cell comes from a stranger:
    /// what is not as this protocol has it ends its circuit.
    ///
    /// # Panics
    /// Only if the relay's own record of a circuit's two ends fell out of step, which no cell can cause.
    pub fn take(
        &mut self,
        from: L,
        cell: &Cell,
        link: impl Fn(&Name) -> Option<L>,
        random: [u8; 32],
    ) -> Vec<(L, Cell)> {
        let end = (from, cell.circuit);
        let mut out = vec![];
        self.taken += 1;
        match cell.command {
            Command::Create => self.create(end, &cell.body, random, &mut out),
            Command::Created => self.created(end, &cell.body, &mut out),
            Command::Relay if self.through.contains_key(&end) => {
                self.forward(end, cell.body.clone(), &link, random, &mut out);
            }
            Command::Relay => {
                if let Some(&toward) = self.away.get(&end) {
                    let mut body = cell.body.clone();
                    let through = self.through.get_mut(&toward).expect("both ends are kept");
                    if let Some(pad) = &mut through.pad {
                        pad.real(1);
                    }
                    self.relayed[1] += 1;
                    if let Some((_, held)) = &mut through.shape {
                        // Held under stream 0, which no stream is, with what the relay holds for streams: so its
                        // limit bounds every shaped circuit together, and one holds no more than its window, all an
                        // honest end has on the way (audit #154).
                        held.push_back(body);
                        self.ages.push((toward, 0));
                        if held.len() > flow::CIRCUIT as usize {
                            self.close(toward, &mut out);
                        } else if self.ages.len() > HOLD {
                            self.shed(&mut out);
                        }
                    } else {
                        through.hop.back(&mut body);
                        out.push(sent(toward, Command::Relay, body));
                    }
                }
            }
            Command::Destroy => self.destroy(end, &mut out),
            Command::Pad => {}
        }
        out
    }

    /// What the circuits ended here have asked of the node since it last looked, the first first.
    pub fn asks(&mut self) -> Vec<Ask<L>> {
        std::mem::take(&mut self.asks)
    }

    /// The node opened the stream: the client is told.
    pub fn connected(&mut self, circuit: End<L>, stream: u32) -> Vec<(L, Cell)> {
        let Some(through) = self.through.get_mut(&circuit).filter(|through| through.flow.is_open(stream)) else {
            return vec![];
        };
        back(circuit, through, &Message { kind: Kind::Connected, stream, data: vec![] })
    }

    /// The node's directory answers a `Directory` ask with `message`, a `Published` or a `Found`: the client is
    /// told. Nothing if the circuit is gone or the message does not fit one.
    pub fn answer(&mut self, circuit: End<L>, message: &Message) -> Vec<(L, Cell)> {
        let Some(through) = self.through.get_mut(&circuit) else { return vec![] };
        if message.bodies().is_none() {
            return vec![];
        }
        back(circuit, through, message)
    }

    /// The stream is over at the node's side (it would not open it, or what it reaches closed): the client is told.
    pub fn end(&mut self, circuit: End<L>, stream: u32) -> Vec<(L, Cell)> {
        let Some(through) = self.through.get_mut(&circuit) else { return vec![] };
        if !through.flow.close(stream) {
            return vec![];
        }
        self.ages.remove((circuit, stream));
        let mut out = back(circuit, through, &Message { kind: Kind::End, stream, data: vec![] });
        for sendme in through.flow.owed() {
            out.extend(back(circuit, through, &sendme));
        }
        out
    }

    /// How many bytes the stream may send the client now: none once the circuit or stream is gone.
    #[must_use]
    pub fn room(&self, circuit: End<L>, stream: u32) -> usize {
        self.through.get(&circuit).map_or(0, |through| through.flow.room(stream) as usize * DATA)
    }

    /// Bytes from what the stream reaches, for the client: the cells, and how many of the bytes they carry, as
    /// many as the windows let go. `random` must be fresh and secret: each body whose digest a Sendme is to carry
    /// ends in `NONCE` bytes of it (review finding N7).
    pub fn send(
        &mut self,
        circuit: End<L>,
        stream: u32,
        data: &[u8],
        mut random: impl FnMut() -> [u8; 32],
    ) -> (Vec<(L, Cell)>, usize) {
        let Some(through) = self.through.get_mut(&circuit) else { return (vec![], 0) };
        let (mut out, mut sent) = (vec![], 0);
        while sent < data.len() && through.flow.room(stream) > 0 {
            let Some((mut body, part)) = through.flow.body(stream, &data[sent..], &mut random) else { break };
            through.hop.back(&mut body);
            out.push(self::sent(circuit, Command::Relay, body));
            through.flow.sent(stream, through.hop.backward.digest(), Instant::now());
            sent += part;
        }
        (out, sent)
    }

    /// `count` of the stream's bodies were handed on: the Sendmes that are due.
    pub fn handed(&mut self, circuit: End<L>, stream: u32, count: u32) -> Vec<(L, Cell)> {
        let Some(through) = self.through.get_mut(&circuit) else { return vec![] };
        let before = through.flow.holding();
        let sendmes = through.flow.handed(stream, count);
        self.ages.pop((circuit, stream), (before - through.flow.holding()) as usize);
        sendmes.iter().flat_map(|sendme| back(circuit, through, sendme)).collect()
    }

    /// How many circuits it has closed since it started because it, or a link, had no room for them: a count the
    /// operator watches, since honest circuits closed for room mean the windows let too much on the way.
    #[must_use]
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// How many cells it has taken since it started: what a relay can say of its own load, and no more.
    #[must_use]
    pub fn taken(&self) -> u64 {
        self.taken
    }

    /// A second has passed: a handshake begun more than `HALF` ticks ago and not whole ends, and its link is told;
    /// padding due is sent.
    pub fn tick(&mut self) -> Vec<(L, Cell)> {
        self.ticks += 1;
        if self.ticks.is_multiple_of(60) {
            self.relayed = [self.relayed[1], 0];
            self.padded = 0;
        }
        let late: Vec<_> =
            self.making.iter().filter(|(_, half)| half.0 + HALF < self.ticks).map(|(end, _)| *end).collect();
        let mut out = vec![];
        for end in late {
            self.close(end, &mut out);
        }
        out.extend(self.pad(Instant::now()));
        out
    }

    /// The padding cells due at `now` on every circuit, toward its client, and the cells a shape lets go. The node
    /// calls it more often than `tick` for padding spread over its window rather than once a second.
    pub fn pad(&mut self, now: Instant) -> Vec<(L, Cell)> {
        let mut out = vec![];
        let drop = Message { kind: Kind::Drop, stream: 0, data: vec![] };
        for (end, through) in &mut self.through {
            if let Some(pad) = &mut through.pad {
                let due = pad.due(now);
                if pad.next().is_none() {
                    through.pad = None;
                }
                for _ in 0..due {
                    out.extend(back(*end, through, &drop));
                }
            }
            let Some((shape, held)) = &mut through.shape else { continue };
            let (real, padding) = shape.due(now, held.len());
            let going: Vec<_> = held.drain(..real).collect();
            self.ages.pop((*end, 0), going.len());
            for mut body in going {
                through.hop.back(&mut body);
                out.push(sent(*end, Command::Relay, body));
            }
            for _ in 0..padding {
                out.extend(back(*end, through, &drop));
            }
        }
        out
    }

    /// When a padding cell is next due on any circuit: now, while a circuit is shaped.
    #[must_use]
    pub fn padding(&self) -> Option<Instant> {
        let shaped = self.through.values().any(|through| through.shape.is_some()).then(Instant::now);
        self.through.values().filter_map(|through| through.pad.as_ref()?.next()).chain(shaped).min()
    }

    /// The padding cells a relay sends in a minute before it refuses new machines: a quarter of what it relayed the
    /// minute before, and a floor.
    fn cap(&self) -> usize {
        self.relayed[0] / 4 + PADS
    }

    /// The link `link` is gone: every circuit with an end on it ends, and the relays at their other ends are told.
    pub fn gone(&mut self, link: L) -> Vec<(L, Cell)> {
        let ends: Vec<_> = self.through.keys().chain(self.away.keys()).filter(|end| end.0 == link).copied().collect();
        let mut out = vec![];
        for end in ends {
            self.destroy(end, &mut out);
        }
        self.making.retain(|end, _| end.0 != link);
        self.held.remove(&link);
        out.retain(|(to, _)| *to != link);
        out
    }

    /// A part of a client's half of a handshake: the hop, and the relay's half back, once all of it has come.
    fn create(&mut self, end: End<L>, body: &[u8; BODY], random: [u8; 32], out: &mut Vec<(L, Cell)>) {
        let taken = self.through.contains_key(&end) || self.away.contains_key(&end);
        let begun = self.making.contains_key(&end);
        let full = !begun
            && (self.through.len() + self.making.len() >= MOST
                || self.held.get(&end.0).is_some_and(|held| *held >= LINK)
                || self.making.keys().filter(|other| other.0 == end.0).count() >= PARTS);
        if taken || full {
            return self.close(end, out);
        }
        if !begun {
            *self.held.entry(end.0).or_default() += 1;
        }
        let ticks = self.ticks;
        let half = &mut self.making.entry(end).or_insert((ticks, vec![])).1;
        half.extend(&body[..BODY.min(ONION - half.len())]);
        if half.len() < ONION {
            return;
        }
        let half = self.making.remove(&end).expect("just gathered").1;
        let before = body[BODY - 1];
        let onion = <&[u8; ONION]>::try_from(&half[..]).expect("all of it");
        let Some((hop, reply)) = answer(&self.keys, &self.name, onion, random) else {
            self.let_go(end.0);
            return out.push(sent(end, Command::Destroy, Box::new([0; BODY])));
        };
        let (gather, flow) = (Gather::default(), Flow::default());
        self.through.insert(
            end,
            Through {
                hop,
                gather,
                next: None,
                created: vec![],
                extended: false,
                flow,
                pad: None,
                opened: false,
                shape: None,
                asked: 0,
                before,
            },
        );
        out.extend(parts(&reply[..]).into_iter().map(|part| sent(end, Command::Created, part)));
    }

    /// A circuit with its end toward the client on `link` is gone.
    fn let_go(&mut self, link: L) {
        if let Some(held) = self.held.get_mut(&link) {
            *held -= 1;
            if *held == 0 {
                self.held.remove(&link);
            }
        }
    }

    /// A part of the next relay's half: once all of it has come, it goes back to the client as `Extended`.
    fn created(&mut self, end: End<L>, body: &[u8; BODY], out: &mut Vec<(L, Cell)>) {
        let Some(&toward) = self.away.get(&end) else { return };
        let through = self.through.get_mut(&toward).expect("both ends are kept");
        if through.extended {
            // The next relay answered twice: what it says is no handshake the client began.
            return self.close(toward, out);
        }
        through.created.extend(&body[..BODY.min(REPLY - through.created.len())]);
        if through.created.len() < REPLY {
            return;
        }
        through.extended = true;
        let extended = Message { kind: Kind::Extended, stream: 0, data: std::mem::take(&mut through.created) };
        for mut body in extended.bodies().expect("a reply fits") {
            through.hop.back(&mut body);
            out.push(sent(toward, Command::Relay, body));
        }
    }

    /// A body from the client's side: this relay's if it is recognized, else the next relay's.
    fn forward(
        &mut self,
        end: End<L>,
        mut body: Box<[u8; BODY]>,
        link: &impl Fn(&Name) -> Option<L>,
        random: [u8; 32],
        out: &mut Vec<(L, Cell)>,
    ) {
        let through = self.through.get_mut(&end).expect("the caller checked");
        if !through.hop.forward(&mut body) {
            return match through.next {
                Some(next) => out.push(sent(next, Command::Relay, body)),
                // Noise with no relay after this one: a cell changed on the way.
                None => self.close(end, out),
            };
        }
        match through.gather.take(&body) {
            Ok(None) => {}
            Ok(Some(message)) => self.message(end, &message, link, random, out),
            Err(_) => self.close(end, out),
        }
    }

    /// A whole message for this relay.
    fn message(
        &mut self,
        end: End<L>,
        message: &Message,
        link: &impl Fn(&Name) -> Option<L>,
        random: [u8; 32],
        out: &mut Vec<(L, Cell)>,
    ) {
        let last = self.through[&end].next.is_none();
        match message.kind {
            Kind::Drop => {}
            Kind::Machine if !last => self.machine(end, message, random, out),
            Kind::Begin | Kind::Data | Kind::End | Kind::Sendme if last => self.stream(end, message, out),
            Kind::Publish | Kind::Fetch if last && self.through[&end].asked < DIRECTORY => {
                self.through.get_mut(&end).expect("the caller checked").asked += 1;
                self.asks.push(Ask::Directory { circuit: end, message: message.clone() });
            }
            Kind::Extend => {
                let to = message.data.split_first_chunk::<32>().filter(|(_, half)| half.len() == ONION);
                let Some(((name, half), next)) = to.zip(to.and_then(|(name, _)| link(name))) else {
                    return self.close(end, out);
                };
                // Not further than once, not with streams open here, which would be left with no circuit, not back
                // along the link it came by, and not past the `LONGEST` relays (audit #120, #122).
                let here = &self.through[&end];
                let before = here.before;
                if here.next.is_some()
                    || !here.flow.streams().is_empty()
                    || next == end.0
                    || before.saturating_add(2) > LONGEST
                {
                    return self.close(end, out);
                }
                let mine = u32::from(self.name < *name) << 31;
                // Numbers need not be secret: from a random start, the first unused on that link.
                let start = u32::from_le_bytes([random[0], random[1], random[2], random[3]]);
                let used = |number: &u32| {
                    self.away.contains_key(&(next, *number)) || self.through.contains_key(&(next, *number))
                };
                let Some(number) =
                    (0..=u32::MAX >> 1).map(|n| start.wrapping_add(n) & !(1 << 31) | mine).find(|n| !used(n))
                else {
                    return self.close(end, out);
                };
                self.away.insert((next, number), end);
                self.through.get_mut(&end).expect("checked").next = Some((next, number));
                let mut half = parts(half);
                if let Some(last) = half.last_mut() {
                    last[BODY - 1] = before + 1;
                }
                out.extend(half.into_iter().map(|part| sent((next, number), Command::Create, part)));
            }
            // Streams only at the last hop, and nothing a relay says: a circuit asking otherwise ends.
            _ => self.close(end, out),
        }
    }

    /// A client asks for a padding machine: the relay runs it if it is one it knows and its budget for the minute
    /// allows, and answers with its number, or 0. A shape is asked for once, as the circuit's first stream opens, and
    /// takes its whole budget from the minute's as the opening does, so shapes alone never pass the cap (audit #155).
    fn machine(&mut self, end: End<L>, message: &Message, seed: [u8; 32], out: &mut Vec<(L, Cell)>) {
        let cap = self.cap();
        let room = |padded: usize, cost: usize| padded + cost <= cap;
        let through = self.through.get_mut(&end).expect("the caller checked");
        let run = if message.data == [pad::SHAPE] {
            let shape = Shape::new(Instant::now(), seed);
            let cost = usize::try_from(shape.left()).unwrap_or(usize::MAX);
            let run = room(self.padded, cost) && through.shape.is_none();
            if run {
                self.padded += cost;
                through.shape = Some((shape, VecDeque::new()));
            }
            run
        } else {
            // What a stopped opening did not send goes back to the budget.
            self.padded = self.padded.saturating_sub(through.pad.take().map_or(0, |pad| pad.left()));
            let run = message.data == [pad::SETUP] && room(self.padded, pad::IN) && !through.opened;
            if run {
                (self.padded, through.opened) = (self.padded + pad::IN, true);
                through.pad = Some(Pad::new(pad::IN, Instant::now(), seed));
            }
            run
        };
        let number = if run { message.data[0] } else { 0 };
        out.extend(back(end, through, &Message { kind: Kind::Machine, stream: 0, data: vec![number] }));
    }

    /// A message about a stream, at the circuit's last hop.
    fn stream(&mut self, end: End<L>, message: &Message, out: &mut Vec<(L, Cell)>) {
        let through = self.through.get_mut(&end).expect("the caller checked");
        let stream = message.stream;
        let kept = match message.kind {
            Kind::Begin => {
                let open = through.flow.open(stream);
                open.then(|| self.asks.push(Ask::Begin { circuit: end, stream, place: message.data.clone() }));
                open
            }
            Kind::Data => match through.flow.taken(stream, through.hop.forward.digest()) {
                Ok(sendmes) => {
                    out.extend(sendmes.iter().flat_map(|sendme| back(end, through, sendme)));
                    let open = through.flow.is_open(stream);
                    if open {
                        self.ages.push((end, stream));
                        self.asks.push(Ask::Data { circuit: end, stream, data: message.data.clone() });
                    }
                    message.data.len() <= DATA
                }
                Err(_) => false,
            },
            Kind::End => {
                if through.flow.close(stream) {
                    self.ages.remove((end, stream));
                    self.asks.push(Ask::End { circuit: end, stream });
                }
                out.extend(through.flow.owed().iter().flat_map(|sendme| back(end, through, sendme)));
                true
            }
            _ => through.flow.sendme(message, Instant::now()).is_ok(),
        };
        if !kept {
            self.close(end, out);
        }
        if self.ages.len() > HOLD {
            self.shed(out);
        }
    }

    /// Ends the circuit whose end on its link is `end`, which the node can carry no longer: the cells that tell
    /// the relays at both its ends, none if there is no such circuit.
    pub fn shut(&mut self, end: End<L>) -> Vec<(L, Cell)> {
        let mut out = vec![];
        if self.through.contains_key(&end) || self.away.contains_key(&end) {
            self.evicted += 1;
            self.close(end, &mut out);
        }
        out
    }

    /// Lets go of the circuit whose oldest body has waited longest: the relay holds more than it may.
    fn shed(&mut self, out: &mut Vec<(L, Cell)>) {
        if let Some((end, _)) = self.ages.oldest() {
            self.evicted += 1;
            self.close(end, out);
        }
    }

    /// Ends the circuit with this end itself: tells the relays at both its ends.
    fn close(&mut self, end: End<L>, out: &mut Vec<(L, Cell)>) {
        out.push(sent(end, Command::Destroy, Box::new([0; BODY])));
        self.destroy(end, out);
    }

    /// Forgets the circuit with this end, and tells the relay at its other end.
    fn destroy(&mut self, end: End<L>, out: &mut Vec<(L, Cell)>) {
        if self.making.remove(&end).is_some() {
            self.let_go(end.0);
        }
        let other = if let Some(through) = self.through.remove(&end) {
            self.let_go(end.0);
            self.forget(end, &through);
            through.next.inspect(|next| {
                self.away.remove(next);
            })
        } else if let Some(toward) = self.away.remove(&end) {
            if let Some(through) = self.through.remove(&toward) {
                self.forget(toward, &through);
            }
            self.let_go(toward.0);
            Some(toward)
        } else {
            None
        };
        out.extend(other.map(|other| sent(other, Command::Destroy, Box::new([0; BODY]))));
    }

    /// Lets go of what the relay held for the circuit `through`, whose end toward the client is `end`, whichever
    /// side ended it: its padding owed, its waiting bodies' ages, and its streams, which the exit is asked to end.
    /// Ended from the far side it once kept these, and an exit's connections stayed open for good (audit #120).
    fn forget(&mut self, end: End<L>, through: &Through<L>) {
        self.padded = self.padded.saturating_sub(through.pad.as_ref().map_or(0, Pad::left));
        let unsent = through.shape.as_ref().map_or(0, |(shape, _)| usize::try_from(shape.left()).unwrap_or(0));
        self.padded = self.padded.saturating_sub(unsent);
        self.ages.remove((end, 0));
        let streams = through.flow.streams();
        for stream in &streams {
            self.ages.remove((end, *stream));
        }
        self.asks.extend(streams.into_iter().map(|stream| Ask::End { circuit: end, stream }));
    }
}

/// The cells that carry `message` back to the client from this relay.
fn back<L: Copy>(end: End<L>, through: &mut Through<L>, message: &Message) -> Vec<(L, Cell)> {
    let bodies = message.bodies().expect("the relay's messages fit");
    bodies
        .into_iter()
        .map(|mut body| {
            through.hop.back(&mut body);
            sent(end, Command::Relay, body)
        })
        .collect()
}

/// A cell to send at `end`.
fn sent<L>((link, circuit): End<L>, command: Command, body: Box<[u8; BODY]>) -> (L, Cell) {
    (link, Cell { circuit, command, body })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{Client, Event};
    use crate::flow::{EVERY, START, STREAM};
    use crate::message::{Gather, NONCE};
    use crate::{Circuit, Pending, create, recognized};
    use std::collections::VecDeque;

    type Link = u64;

    /// Three relays, 1 to 3, and a client, 0, with a link between each two that come one after the other: link `n`
    /// joins `n - 1` and `n`. Cells wait in one queue, each with the node it goes to.
    struct Net {
        relays: Vec<Relay<Link>>,
        names: Vec<Name>,
        keys: Vec<[u8; crate::KEY]>,
        queue: VecDeque<(usize, Link, Cell)>,
        count: u8,
    }

    impl Net {
        fn new() -> Self {
            let (mut relays, mut names, mut keys) = (vec![], vec![], vec![]);
            for at in 1..=3u8 {
                let onion = Keys::new([at; 64]);
                let name = [at; 32];
                keys.push(onion.public());
                relays.push(Relay::new(onion, name));
                names.push(name);
            }
            Self { relays, names, keys, queue: VecDeque::new(), count: 0 }
        }

        /// Sends `cell` from node `node` on link `link`: it goes to the node at the link's other end.
        fn send(&mut self, node: usize, link: Link, cell: Cell) {
            let to = if usize::try_from(link).unwrap() == node { node - 1 } else { node + 1 };
            self.queue.push_back((to, link, cell));
        }

        /// Runs the relays until the cells left are the client's, and gives those.
        fn run(&mut self) -> Vec<Cell> {
            let mut client = vec![];
            while let Some((to, link, cell)) = self.queue.pop_front() {
                if to == 0 {
                    client.push(cell);
                    continue;
                }
                let names = self.names.clone();
                // A relay's link to the relay of a name: the link between them, if they are neighbours.
                let links = move |name: &Name| {
                    let at = names.iter().position(|other| other == name)? + 1;
                    (at == to + 1).then_some(Link::try_from(at).unwrap())
                };
                self.count = self.count.wrapping_add(1);
                let random = [self.count; 32];
                for (link, cell) in self.relays[to - 1].take(link, &cell, links, random) {
                    self.send(to, link, cell);
                }
            }
            client
        }
    }

    /// The relay's half from the bodies that came back, opened by the circuit, from hop `from`.
    fn extended(circuit: &mut Circuit, cells: &[Cell], from: usize) -> Box<[u8; REPLY]> {
        let mut gather = Gather::default();
        let mut whole = None;
        for cell in cells {
            let mut body = cell.body.clone();
            assert_eq!(circuit.open(&mut body), Some(from));
            whole = gather.take(&body).unwrap();
        }
        let whole = whole.unwrap();
        assert_eq!(whole.kind, Kind::Extended);
        Box::new(whole.data.try_into().unwrap())
    }

    /// A circuit built through all three relays.
    fn built(net: &mut Net) -> Circuit {
        let mut circuit = Circuit::default();
        let (pending, half) = create(&net.names[0], &net.keys[0], || [40; 32]).unwrap();
        for part in parts(&half[..]) {
            net.send(0, 1, Cell { circuit: 9, command: Command::Create, body: part });
        }
        let created: Vec<u8> = net.run().iter().flat_map(|cell| cell.body.to_vec()).take(REPLY).collect();
        circuit.push(pending.finish(&created.try_into().unwrap()).unwrap());
        for at in 1..3 {
            let (pending, bodies): (Pending, _) = circuit.extend(&net.names[at], &net.keys[at], || [50; 32]).unwrap();
            for body in bodies {
                net.send(0, 1, Cell { circuit: 9, command: Command::Relay, body });
            }
            let back = net.run();
            let reply = extended(&mut circuit, &back, at - 1);
            circuit.push(pending.finish(&reply).unwrap());
        }
        circuit
    }

    /// Runs the relays and gives the client what comes back, sending its answers, until nothing moves.
    fn deliver(net: &mut Net, client: &mut Client) -> Vec<Event> {
        let mut events = vec![];
        loop {
            let back = net.run();
            if back.is_empty() {
                return events;
            }
            for cell in back {
                let (out, happened) = client.take(&cell);
                events.extend(happened);
                for cell in out {
                    net.send(0, 1, cell);
                }
            }
        }
    }

    /// Cells a relay gives, sent from it.
    fn from(net: &mut Net, relay: usize, out: Vec<(Link, Cell)>) {
        for (link, cell) in out {
            net.send(relay, link, cell);
        }
    }

    /// A client's circuit built through all three relays by `Client`.
    fn client(net: &mut Net) -> Client {
        numbered(net, 9)
    }

    /// The same, numbered `number` on the link to the first relay.
    fn numbered(net: &mut Net, number: u32) -> Client {
        let (mut client, cells) = Client::create(number, &net.names[0], &net.keys[0], || [40; 32]).unwrap();
        for cell in cells {
            net.send(0, 1, cell);
        }
        assert_eq!(deliver(net, &mut client), [Event::Built]);
        for at in 1..3 {
            for cell in client.extend(&net.names[at], &net.keys[at], || [50; 32]).unwrap() {
                net.send(0, 1, cell);
            }
            assert_eq!(deliver(net, &mut client), [Event::Built]);
        }
        assert_eq!(client.hops(), 3);
        client
    }

    #[test]
    fn a_circuit_with_a_stream_open_is_not_extended_and_its_end_lets_go_of_all_it_held() {
        // A circuit through relays 1 and 2, with a stream open at 2 and a body of it not yet handed on.
        let mut net = Net::new();
        let (mut client, cells) = Client::create(9, &net.names[0], &net.keys[0], || [40; 32]).unwrap();
        from(&mut net, 0, cells.into_iter().map(|cell| (1, cell)).collect());
        assert_eq!(deliver(&mut net, &mut client), [Event::Built]);
        let cells = client.extend(&net.names[1], &net.keys[1], || [50; 32]).unwrap();
        from(&mut net, 0, cells.into_iter().map(|cell| (1, cell)).collect());
        assert_eq!(deliver(&mut net, &mut client), [Event::Built]);
        let (stream, cells) = client.begin(b"place").unwrap();
        from(&mut net, 0, cells.into_iter().map(|cell| (1, cell)).collect());
        deliver(&mut net, &mut client);
        let [Ask::Begin { circuit, .. }] = net.relays[1].asks()[..] else { panic!("one stream asked for") };
        let out = net.relays[1].connected(circuit, stream);
        from(&mut net, 2, out);
        assert_eq!(deliver(&mut net, &mut client), [Event::Connected(stream)]);
        let (cells, _) = client.send(stream, b"held", || [5; 32]);
        from(&mut net, 0, cells.into_iter().map(|cell| (1, cell)).collect());
        deliver(&mut net, &mut client);
        assert_eq!(net.relays[1].asks().len(), 1);
        assert_eq!(net.relays[1].ages.len(), 1);
        // Extended now, the stream would be left with no circuit, and a Destroy from the far side once kept it open
        // at the exit for good (audit #120): the circuit ends, the node is told to end the stream, nothing stays.
        let cells = client.extend(&net.names[2], &net.keys[2], || [60; 32]).unwrap();
        from(&mut net, 0, cells.into_iter().map(|cell| (1, cell)).collect());
        net.run();
        assert_eq!(net.relays[1].asks(), [Ask::End { circuit, stream }]);
        assert!(net.relays[1].ages.is_empty() && net.relays.iter().all(Relay::<Link>::is_empty));
    }

    #[test]
    fn a_relay_holding_more_than_it_may_lets_go_of_the_circuit_that_waited_longest() {
        let mut net = Net::new();
        let opened = |net: &mut Net, number| {
            let mut client = numbered(net, number);
            let (stream, cells) = client.begin(b"place").unwrap();
            for cell in cells {
                net.send(0, 1, cell);
            }
            deliver(net, &mut client);
            let [Ask::Begin { circuit, .. }] = net.relays[2].asks()[..] else { panic!("one stream asked for") };
            let out = net.relays[2].connected(circuit, stream);
            from(net, 3, out);
            assert_eq!(deliver(net, &mut client), [Event::Connected(stream)]);
            (client, stream)
        };
        let (mut first, one) = opened(&mut net, 9);
        let (mut second, two) = opened(&mut net, 10);
        // The first holds its window at the last relay, which hands nothing on; then the second does.
        for cell in first.send(one, &vec![1; STREAM as usize * DATA], || [3; 32]).0 {
            net.send(0, 1, cell);
        }
        assert_eq!(deliver(&mut net, &mut first), []);
        for cell in second.send(two, &vec![2; STREAM as usize * DATA], || [3; 32]).0 {
            net.send(0, 1, cell);
        }
        // Past `HOLD` the first, whose bodies came first, goes; the second stays.
        assert_eq!(deliver(&mut net, &mut first), [Event::Gone]);
        let holding: Vec<u32> = net.relays[2].through.values().map(|through| through.flow.holding()).collect();
        assert_eq!(holding, [START]);
    }

    #[test]
    fn a_directory_at_the_last_hop_is_asked_and_its_answer_comes_back_to_the_client() {
        let mut net = Net::new();
        let mut client = client(&mut net);
        let publish = Message { kind: Kind::Publish, stream: 0, data: vec![3; crate::message::MOST] };
        for cell in client.directory(&publish).unwrap() {
            net.send(0, 1, cell);
        }
        assert_eq!(deliver(&mut net, &mut client), []);
        assert!(net.relays[0].asks().is_empty() && net.relays[1].asks().is_empty());
        let asks = net.relays[2].asks();
        let [Ask::Directory { circuit, message }] = &asks[..] else { panic!("{asks:?}") };
        assert_eq!(message, &publish);
        let found = Message { kind: Kind::Found, stream: 0, data: vec![4; 12_000] };
        let out = net.relays[2].answer(*circuit, &found);
        from(&mut net, 3, out);
        assert_eq!(deliver(&mut net, &mut client), [Event::Answer(found)]);
        // Those two alone, on the circuit itself, and none too long.
        assert!(client.directory(&Message { kind: Kind::Begin, stream: 0, data: vec![] }).is_none());
        assert!(client.directory(&Message { kind: Kind::Fetch, stream: 1, data: vec![0; 33] }).is_none());
        let long = Message { kind: Kind::Publish, stream: 0, data: vec![0; crate::message::MOST + 1] };
        assert!(client.directory(&long).is_none());
        // A circuit carries `DIRECTORY` of them, the one above among them; the next ends it.
        let fetch = Message { kind: Kind::Fetch, stream: 0, data: vec![0; 33] };
        for _ in 1..DIRECTORY {
            for cell in client.directory(&fetch).unwrap() {
                net.send(0, 1, cell);
            }
        }
        assert_eq!(deliver(&mut net, &mut client), []);
        assert_eq!(net.relays[2].asks().len(), usize::from(DIRECTORY) - 1);
        for cell in client.directory(&fetch).unwrap() {
            net.send(0, 1, cell);
        }
        assert_eq!(deliver(&mut net, &mut client), [Event::Gone], "past it the exit ends the circuit");
    }

    #[test]
    fn a_stream_carries_bytes_both_ways_within_its_windows() {
        let mut net = Net::new();
        let mut client = client(&mut net);
        let (stream, cells) = client.begin(b"127.0.0.1:80").unwrap();
        for cell in cells {
            net.send(0, 1, cell);
        }
        assert_eq!(deliver(&mut net, &mut client), []);
        let asks = net.relays[2].asks();
        let [Ask::Begin { circuit, stream: asked, place }] = &asks[..] else { panic!("{asks:?}") };
        assert_eq!((*asked, &place[..]), (stream, &b"127.0.0.1:80"[..]));
        let circuit = *circuit;
        let out = net.relays[2].connected(circuit, stream);
        from(&mut net, 3, out);
        assert_eq!(deliver(&mut net, &mut client), [Event::Connected(stream)]);
        // The client sends as much as the circuit's window lets go, and no more.
        let whole = STREAM as usize * DATA;
        let (cells, sent) = client.send(stream, &vec![7; whole], || [5; 32]);
        // Each sixteenth body carries `NONCE` random bytes in place of data.
        let keyed = (START / EVERY) as usize;
        let carried = START as usize * DATA - keyed * NONCE;
        assert_eq!((cells.len(), sent, client.room(stream)), (START as usize, carried, 0));
        for cell in cells {
            net.send(0, 1, cell);
        }
        // Nothing comes back until the bytes go on: then the stream's Sendmes and the circuit's come together.
        assert_eq!(deliver(&mut net, &mut client), []);
        let asks = net.relays[2].asks();
        assert_eq!(asks.len(), START as usize);
        assert!(asks.iter().all(|ask| matches!(ask, Ask::Data { data, .. } if data.iter().all(|byte| *byte == 7))));
        let short = asks.iter().filter(|ask| matches!(ask, Ask::Data { data, .. } if data.len() == DATA - NONCE));
        assert_eq!(short.count(), keyed);
        assert_eq!(client.room(stream), 0);
        let out = net.relays[2].handed(circuit, stream, START);
        from(&mut net, 3, out);
        assert_eq!(deliver(&mut net, &mut client), []);
        assert_eq!(client.room(stream), 2 * START as usize * DATA, "in slow start the window doubles");
        // Bytes the other way.
        let (out, sent) = net.relays[2].send(circuit, stream, b"answer", || [4; 32]);
        assert_eq!(sent, 6);
        from(&mut net, 3, out);
        assert_eq!(deliver(&mut net, &mut client), [Event::Data(stream, b"answer".to_vec())]);
        // The client ends the stream; the circuit stays.
        for cell in client.end(stream) {
            net.send(0, 1, cell);
        }
        assert_eq!(deliver(&mut net, &mut client), []);
        assert_eq!(net.relays[2].asks(), [Ask::End { circuit, stream }]);
        assert!(net.relays.iter().all(|relay| relay.len() == 1));
        // A stream the node ends: the client hears it. A circuit that ends: the node is told of its streams.
        let (second, cells) = client.begin(b"x").unwrap();
        for cell in cells {
            net.send(0, 1, cell);
        }
        deliver(&mut net, &mut client);
        let out = net.relays[2].end(circuit, second);
        from(&mut net, 3, out);
        assert_eq!(deliver(&mut net, &mut client), [Event::End(second)]);
        let (third, cells) = client.begin(b"y").unwrap();
        for cell in cells {
            net.send(0, 1, cell);
        }
        deliver(&mut net, &mut client);
        net.relays[2].asks();
        let out = net.relays[2].gone(3);
        assert_eq!(net.relays[2].asks(), [Ask::End { circuit, stream: third }]);
        from(&mut net, 3, out);
        assert_eq!(deliver(&mut net, &mut client), []);
    }

    #[test]
    fn an_extended_the_client_did_not_ask_for_is_never_taken_as_a_hop() {
        let mut net = Net::new();
        let mut client = client(&mut net);
        // The last relay says it extended the circuit, with a half of its own making.
        let circuit = *net.relays[2].through.keys().next().unwrap();
        let through = net.relays[2].through.get_mut(&circuit).unwrap();
        let out = back(circuit, through, &Message { kind: Kind::Extended, stream: 0, data: vec![5; REPLY] });
        from(&mut net, 3, out);
        assert_eq!(deliver(&mut net, &mut client), [Event::Gone]);
        assert_eq!(client.hops(), 3);
        assert!(net.relays.iter().all(Relay::<Link>::is_empty), "the client's Destroy ended it everywhere");
    }

    #[test]
    fn a_client_builds_a_circuit_through_three_relays_and_each_knows_only_its_neighbours() {
        let mut net = Net::new();
        let mut circuit = built(&mut net);
        assert_eq!(circuit.len(), 3);
        assert!(net.relays.iter().all(|relay| relay.len() == 1));
        // Each relay holds the link it came by and, but the last, the link on: no more of the path.
        assert_eq!(net.relays[0].through.keys().next(), Some(&(1, 9)));
        assert_eq!(net.relays[1].through.keys().next().unwrap().0, 2);
        assert!(net.relays[2].through.values().all(|through| through.next.is_none()));
        // A body for the last relay passes the first two as noise and is dropped there, as asked.
        let drop = Message { kind: Kind::Drop, stream: 0, data: vec![1; 100] };
        let mut body = drop.bodies().unwrap().remove(0);
        circuit.seal(2, &mut body);
        net.send(0, 1, Cell { circuit: 9, command: Command::Relay, body });
        assert_eq!(net.run(), []);
        assert!(net.relays.iter().all(|relay| relay.len() == 1));
        // An extension from the last relay to one it has no link to: the circuit ends at every relay.
        for body in circuit.extend(&[9; 32], &net.keys[0], || [60; 32]).unwrap().1 {
            net.send(0, 1, Cell { circuit: 9, command: Command::Relay, body });
        }
        let back = net.run();
        assert_eq!(back.iter().map(|cell| cell.command).collect::<Vec<_>>(), [Command::Destroy]);
        assert!(net.relays.iter().all(Relay::<Link>::is_empty));
    }

    #[test]
    fn a_client_is_told_its_middle_runs_no_padding() {
        let mut net = Net::new();
        let mut client = numbered(&mut net, 1);
        net.relays[1].padded = PADS;
        for cell in client.machine(Instant::now(), [60; 32]) {
            net.send(0, 1, cell);
        }
        assert_eq!(deliver(&mut net, &mut client), [Event::Refused], "counted, and the circuit kept (audit #155)");
        assert!(!client.is_gone());
    }

    #[test]
    fn the_middle_relay_pads_the_opening_and_padding_goes_no_further() {
        let mut net = Net::new();
        let mut client = numbered(&mut net, 1);
        let now = Instant::now();
        for cell in client.machine(now, [60; 32]) {
            net.send(0, 1, cell);
        }
        assert_eq!(deliver(&mut net, &mut client), [], "the middle's answer is no event");
        assert!(net.relays[1].padding().is_some() && net.relays[2].padding().is_none());
        let later = now + pad::WINDOW + std::time::Duration::from_secs(1);
        let out = net.relays[1].pad(later);
        assert_eq!(out.len(), pad::IN, "the opening's count, all toward the client");
        from(&mut net, 2, out);
        assert_eq!(deliver(&mut net, &mut client), []);
        assert!(!client.is_gone(), "the client takes the middle's padding");
        let exit = net.relays[2].taken();
        let cells = client.pad(later);
        assert_eq!(cells.len(), pad::OUT);
        for cell in cells {
            net.send(0, 1, cell);
        }
        assert_eq!(deliver(&mut net, &mut client), []);
        assert_eq!(net.relays[2].taken(), exit, "the middle drops the client's padding; the exit sees none");
        assert_eq!((net.relays[1].padding(), client.padding()), (None, None), "the opening is over");
    }

    #[test]
    fn a_shaped_middle_holds_cells_toward_the_client_lets_them_go_at_its_rate_and_no_more_than_a_window() {
        let mut net = Net::new();
        let mut circuit = built(&mut net);
        net.relays[1].relayed[0] = 4 * usize::try_from(pad::BUDGET).unwrap(); // room for any budget a shape draws
        let mut body = Message { kind: Kind::Machine, stream: 0, data: vec![pad::SHAPE] }.bodies().unwrap().remove(0);
        circuit.seal(1, &mut body);
        net.send(0, 1, Cell { circuit: 9, command: Command::Relay, body });
        let mut answer = net.run()[0].body.clone();
        assert_eq!(circuit.open(&mut answer), Some(1));
        assert_eq!(Gather::default().take(&answer).unwrap().unwrap().data, [pad::SHAPE], "the middle shapes");
        let middle = &mut net.relays[1];
        let away = *middle.away.keys().next().unwrap();
        let now = Instant::now();
        let held = |middle: &mut Relay<Link>, count: usize| {
            for _ in 0..count {
                let cell = Cell { circuit: away.1, command: Command::Relay, body: Box::new([5; BODY]) };
                assert_eq!(middle.take(away.0, &cell, |_| None, [1; 32]), [], "held");
            }
        };
        held(middle, 2 * HOLD / 3);
        assert_eq!(middle.ages.len(), 2 * HOLD / 3, "held with what the relay holds for streams (audit #154)");
        assert!(middle.padding().is_some());
        assert_eq!(middle.pad(now).len(), 0, "a surge begins");
        let out = middle.pad(now + std::time::Duration::from_secs(1) / 4);
        assert_eq!((out.len(), middle.ages.len()), (34, 2 * HOLD / 3 - 34), "a quarter second at the surge's rate");
        // Each cell goes with the middle's layer on, in the order it goes, so the client's keys keep step: an answer
        // the middle sends after them opens as the middle's.
        let mut ask = Message { kind: Kind::Machine, stream: 0, data: vec![pad::SHAPE] }.bodies().unwrap().remove(0);
        circuit.seal(1, &mut ask);
        from(&mut net, 2, out);
        net.send(0, 1, Cell { circuit: 9, command: Command::Relay, body: ask });
        let back = net.run();
        assert_eq!(back.len(), 34 + 1);
        for cell in &back[..34] {
            assert_eq!(circuit.open(&mut cell.body.clone()), None, "not the middle's own");
        }
        let mut last = back[34].body.clone();
        assert_eq!(circuit.open(&mut last), Some(1));
        assert_eq!(Gather::default().take(&last).unwrap().unwrap().data, [0], "one shape a circuit");
        // Past what the relay may hold in all, the circuit that has waited longest ends; one circuit alone ends past
        // its window (`flow::CIRCUIT`), which is more than this crate's tests let a relay hold.
        let middle = &mut net.relays[1];
        let room = HOLD - middle.ages.len();
        held(middle, room);
        let cell = Cell { circuit: away.1, command: Command::Relay, body: Box::new([5; BODY]) };
        let out = middle.take(away.0, &cell, |_| None, [1; 32]);
        assert!(out.iter().all(|(_, cell)| cell.command == Command::Destroy) && !out.is_empty());
    }

    #[test]
    fn a_machine_not_known_or_past_the_budget_is_answered_0() {
        let mut net = Net::new();
        let mut circuit = built(&mut net);
        let mut ask = |net: &mut Net, number: u8| {
            let mut body = Message { kind: Kind::Machine, stream: 0, data: vec![number] }.bodies().unwrap().remove(0);
            circuit.seal(1, &mut body);
            net.send(0, 1, Cell { circuit: 9, command: Command::Relay, body });
            let back = net.run();
            let mut body = back[0].body.clone();
            assert_eq!(circuit.open(&mut body), Some(1), "the middle answers");
            Gather::default().take(&body).unwrap().unwrap().data
        };
        assert_eq!(ask(&mut net, 7), [0], "no machine 7");
        net.relays[1].padded = PADS;
        assert_eq!(ask(&mut net, pad::SHAPE), [0], "a shape takes its budget whole, and none is left (audit #155)");
        net.relays[1].padded = 0;
        assert_eq!(net.relays[1].padding(), None);
        net.relays[1].padded = PADS;
        assert_eq!(ask(&mut net, pad::SETUP), [0], "an idle relay pads no more than its floor in a minute");
        for _ in 0..60 {
            net.relays[1].tick();
        }
        assert_eq!(ask(&mut net, pad::SETUP), [pad::SETUP], "a new minute, a new budget");
        assert_eq!(net.relays[1].padded, pad::IN);
        assert_eq!(ask(&mut net, 0), [0], "0 stops it");
        assert_eq!((net.relays[1].padding(), net.relays[1].padded), (None, 0), "what was not sent is given back");
        assert_eq!(ask(&mut net, pad::SETUP), [0], "one opening a circuit");
        assert_eq!(net.relays[1].padded, 0);
        // At the exit, a machine is no message the client sends: the circuit ends.
        let mut body = Message { kind: Kind::Machine, stream: 0, data: vec![1] }.bodies().unwrap().remove(0);
        circuit.seal(2, &mut body);
        net.send(0, 1, Cell { circuit: 9, command: Command::Relay, body });
        net.run();
        assert!(net.relays.iter().all(Relay::<Link>::is_empty));
    }

    #[test]
    fn a_circuit_passes_no_more_than_longest_relays_and_each_tells_the_next_its_place() {
        // A relay told `before` relays came first, asked to extend to relay 2 over link 2: what it sends.
        let extend = |before: u8| {
            let (name, onion) = ([1; 32], Keys::new([1; 64]));
            let key = onion.public();
            let mut relay = Relay::<Link>::new(onion, name);
            let (pending, half) = create(&name, &key, || [40; 32]).unwrap();
            let mut half = parts(&half[..]);
            half.last_mut().unwrap()[BODY - 1] = before;
            let created: Vec<u8> = half
                .into_iter()
                .flat_map(|body| relay.take(1, &Cell { circuit: 9, command: Command::Create, body }, |_| None, [2; 32]))
                .flat_map(|(_, cell)| cell.body.to_vec())
                .take(REPLY)
                .collect();
            let mut circuit = Circuit::default();
            circuit.push(pending.finish(&created.try_into().unwrap()).unwrap());
            let next = Keys::new([2; 64]).public();
            let (_, bodies) = circuit.extend(&[2; 32], &next, || [50; 32]).unwrap();
            let links = |name: &Name| (*name == [2; 32]).then_some(2);
            let out: Vec<(Link, Cell)> = bodies
                .into_iter()
                .flat_map(|body| relay.take(1, &Cell { circuit: 9, command: Command::Relay, body }, links, [3; 32]))
                .collect();
            out
        };
        // The client's first relay, told 0, tells the next it comes after one.
        let out = extend(0);
        assert!(out.iter().all(|(link, cell)| *link == 2 && cell.command == Command::Create));
        assert_eq!(out.last().unwrap().1.body[BODY - 1], 1);
        // The seventh may extend to an eighth; the eighth may not extend at all.
        assert_eq!(extend(LONGEST - 2).last().unwrap().1.body[BODY - 1], LONGEST - 1);
        let out = extend(LONGEST - 1);
        assert!(out.iter().all(|(link, cell)| *link == 1 && cell.command == Command::Destroy) && !out.is_empty());
    }

    #[test]
    fn a_flood_of_first_parts_holds_a_few_and_ends_the_rest() {
        let mut relay = Relay::<Link>::new(Keys::new([1; 64]), [1; 32]);
        let part = Box::new([0; BODY]);
        let mut ended = 0;
        for circuit in 0..100 {
            let out = relay.take(1, &Cell { circuit, command: Command::Create, body: part.clone() }, |_| None, [2; 32]);
            ended += out.iter().filter(|(_, cell)| cell.command == Command::Destroy).count();
        }
        assert_eq!((relay.making.len(), ended), (PARTS, 100 - PARTS));
        // Another link has places of its own, and a link gone frees its own.
        assert_eq!(relay.take(2, &Cell { circuit: 0, command: Command::Create, body: part }, |_| None, [2; 32]), []);
        assert_eq!(relay.gone(1), []);
        assert_eq!(relay.making.len(), 1);
    }

    #[test]
    fn a_handshake_left_half_sent_ends_after_its_time() {
        let mut relay = Relay::<Link>::new(Keys::new([1; 64]), [1; 32]);
        let part = Cell { circuit: 3, command: Command::Create, body: Box::new([0; BODY]) };
        assert_eq!(relay.take(1, &part, |_| None, [2; 32]), []);
        for _ in 0..HALF {
            assert_eq!(relay.tick(), []);
        }
        let ended = relay.tick();
        assert_eq!(
            ended.iter().map(|(link, cell)| (*link, cell.circuit, cell.command)).collect::<Vec<_>>(),
            [(1, 3, Command::Destroy)]
        );
        assert!(relay.making.is_empty());
    }

    #[test]
    fn one_link_holds_no_more_than_its_share_of_circuits() {
        let mut net = Net::new();
        let _circuit = built(&mut net);
        let relay = &mut net.relays[0];
        assert_eq!(relay.held[&1], 1);
        // The link's other places are taken, as if by circuits made already.
        relay.held.insert(1, LINK);
        let create = |circuit| Cell { circuit, command: Command::Create, body: Box::new([0; BODY]) };
        let out = relay.take(1, &create(5), |_| None, [2; 32]);
        assert_eq!(out.iter().map(|(_, cell)| cell.command).collect::<Vec<_>>(), [Command::Destroy]);
        // Another link still has room, and a circuit that ends frees its place.
        assert_eq!(relay.take(2, &create(5), |_| None, [2; 32]), []);
        relay.take(1, &Cell { circuit: 9, command: Command::Destroy, body: Box::new([0; BODY]) }, |_| None, [2; 32]);
        assert_eq!(relay.held[&1], LINK - 1);
        assert_eq!(relay.take(1, &create(6), |_| None, [2; 32]), []);
        assert_eq!(relay.held[&1], LINK);
        relay.gone(1);
        assert!(!relay.held.contains_key(&1));
    }

    #[test]
    fn a_relay_that_answers_an_extend_twice_ends_the_circuit() {
        let mut net = Net::new();
        let _circuit = built(&mut net);
        // The third relay says its half once more: the second ends the circuit both ways.
        let number = net.relays[1].through.values().next().unwrap().next.unwrap().1;
        for part in parts(&[5; REPLY]) {
            net.send(3, 3, Cell { circuit: number, command: Command::Created, body: part });
        }
        let back = net.run();
        assert_eq!(back.iter().map(|cell| cell.command).collect::<Vec<_>>(), [Command::Destroy]);
        assert!(net.relays.iter().all(Relay::<Link>::is_empty));
    }

    #[test]
    fn a_link_gone_ends_its_circuits_at_both_sides() {
        let mut net = Net::new();
        let _circuit = built(&mut net);
        // The link between the second and third relays goes: the second tells the first, which tells the client.
        let told = net.relays[1].gone(3);
        assert_eq!(told.iter().map(|(link, cell)| (*link, cell.command)).collect::<Vec<_>>(), [(2, Command::Destroy)]);
        for (link, cell) in told {
            net.send(2, link, cell);
        }
        assert_eq!(net.run().iter().map(|cell| cell.command).collect::<Vec<_>>(), [Command::Destroy]);
        assert!(net.relays[0].is_empty() && net.relays[1].is_empty());
        assert_eq!(net.relays[2].gone(3), []);
        assert!(net.relays[2].is_empty());
    }

    #[test]
    fn a_cell_changed_by_the_first_relay_ends_the_circuit_at_the_last() {
        let mut net = Net::new();
        let mut circuit = built(&mut net);
        let mut body = Message { kind: Kind::Drop, stream: 0, data: vec![] }.bodies().unwrap().remove(0);
        circuit.seal(2, &mut body);
        // What the first relay would send on is changed before the second takes it.
        let out = net.relays[0].take(1, &Cell { circuit: 9, command: Command::Relay, body }, |_| None, [1; 32]);
        let (link, mut cell) = out.into_iter().next().unwrap();
        cell.body[500] ^= 0x40;
        net.send(1, link, cell);
        let back = net.run();
        assert_eq!(back.iter().map(|cell| cell.command).collect::<Vec<_>>(), [Command::Destroy]);
        assert!(net.relays.iter().all(Relay::<Link>::is_empty));
    }

    #[test]
    fn what_is_not_the_protocol_ends_a_circuit_and_nothing_else() {
        let mut net = Net::new();
        let _circuit = built(&mut net);
        // A second Create on a circuit that exists, a Relay or Created on one that does not, and junk bodies.
        net.send(0, 1, Cell { circuit: 9, command: Command::Create, body: Box::new([7; BODY]) });
        net.send(0, 1, Cell { circuit: 77, command: Command::Relay, body: Box::new([7; BODY]) });
        net.send(0, 1, Cell { circuit: 78, command: Command::Created, body: Box::new([7; BODY]) });
        let back = net.run();
        assert_eq!(back.iter().map(|cell| (cell.circuit, cell.command)).collect::<Vec<_>>(), [(9, Command::Destroy)]);
        assert!(net.relays.iter().all(Relay::<Link>::is_empty));
        // A client's half whose fresh key is not one: refused at once.
        let mut half = create(&net.names[0], &net.keys[0], || [3; 32]).unwrap().1;
        half[crate::KEY..].fill(0xff);
        for part in parts(&half[..]) {
            net.send(0, 1, Cell { circuit: 5, command: Command::Create, body: part });
        }
        let back = net.run();
        assert_eq!(back.iter().map(|cell| cell.command).collect::<Vec<_>>(), [Command::Destroy]);
        assert!(!back.iter().any(|cell| recognized(&cell.body) && cell.body[32..].iter().any(|byte| *byte != 0)));
    }
}
