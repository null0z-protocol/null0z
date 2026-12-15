//! Circuits through relays (spec: "Network", "A general post-quantum network"; `docs/network.md`): two-way paths
//! a client builds one hop at a time, keyed with ML-KEM-1024 at every hop, over which cells of one size pass.
//!
//! A circuit is built by a handshake with each relay in turn ([`create`], [`answer`]): the first over the link to
//! it, each later one inside the circuit as far as it reaches, so a relay learns only the relays before and after
//! it. Each hop then holds two [`Layer`]s, one each way. A cell's body is enciphered under every layer between the
//! client and the hop it is for, each a wide-block cipher, so a byte changed anywhere on the way turns the whole
//! body to noise for every hop after it: a relay cannot mark a cell for another to see (the tagging attack that
//! Tor's first relay cipher allows). A body is for a hop when, under that hop's layer, its first 32 bytes are zero.
//!
//! What passes inside the cells is in [`message`]: messages to the hops and streams to what the circuit reaches.

pub mod ages;
pub mod client;
pub mod flow;
mod handshake;
mod layer;
pub mod message;
pub mod pad;
pub mod relay;
mod trace;

pub use handshake::{KEY, Keys, ONION, Pending, REPLY, answer, create};
pub use layer::{BODY, Layer, recognized};
pub use trace::trace;

/// A relay's name: the first half of the hash of its lasting ML-DSA-87 key, as the chain registered it and as it
/// shows itself on a link (`keys::node_name`).
pub type Name = [u8; 32];

/// The suite: which primitives a cell and a handshake are under. 1 is ML-KEM-1024, SHAKE256 (TupleHash256) and
/// AES-256. Every cell says it, so a second suite (a hybrid KEM) can run beside the first and replace it.
pub const SUITE: u8 = 1;

/// Bytes of a cell on a link: the circuit's number on the link, the suite, the command and the body.
pub const CELL: usize = 4 + 1 + 1 + BODY;

/// What a cell asks of the relay it comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// A part of the client's half of a handshake ([`ONION`]), in order.
    Create,
    /// A part of the relay's half ([`REPLY`]), in order.
    Created,
    /// A body under the circuit's layers, either way.
    Relay,
    /// The circuit is over: forget it and pass the word on.
    Destroy,
    /// Nothing: a cell that keeps the link's rate when there is nothing to send.
    Pad,
}

/// A cell as it passes on one link.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Cell {
    /// The circuit's number on this link, chosen by the side that made it there.
    pub circuit: u32,
    /// What the relay is asked to do.
    pub command: Command,
    /// The body: a part of a handshake, or bytes under layers.
    pub body: Box<[u8; BODY]>,
}

impl Cell {
    /// The cell's bytes on a link.
    #[must_use]
    pub fn encode(&self) -> [u8; CELL] {
        let mut bytes = [0; CELL];
        bytes[..4].copy_from_slice(&self.circuit.to_le_bytes());
        bytes[4] = SUITE;
        bytes[5] = self.command as u8;
        bytes[6..].copy_from_slice(&self.body[..]);
        bytes
    }

    /// The cell in `bytes`: `None` if they are not one of this suite. They come from strangers.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (circuit, rest) = bytes.split_first_chunk::<4>()?;
        let [suite, command, body @ ..] = rest else { return None };
        #[rustfmt::skip]
        let command = match command {
            0 => Command::Create,
            1 => Command::Created,
            2 => Command::Relay,
            3 => Command::Destroy,
            4 => Command::Pad,
            _ => return None,
        };
        let body = Box::new(<[u8; BODY]>::try_from(body).ok()?);
        (*suite == SUITE).then_some(Cell { circuit: u32::from_le_bytes(*circuit), command, body })
    }
}

/// Whether `host` is the network's own: its last label, after any trailing dots and space, is `nlz`. Such a name never
/// goes to the open web's resolver, at a client or an exit, so the test is this one at both (audit #158).
#[must_use]
pub fn nlz(host: &str) -> bool {
    let host = host.trim().trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    host.rsplit('.').next().is_some_and(|label| label.trim().eq_ignore_ascii_case("nlz"))
}

/// The cells' bodies that carry `bytes` (a half of a handshake) in order, the last filled with zeros.
#[must_use]
pub fn parts(bytes: &[u8]) -> Vec<Box<[u8; BODY]>> {
    let filled = |part: &[u8]| {
        let mut body = Box::new([0; BODY]);
        body[..part.len()].copy_from_slice(part);
        body
    };
    bytes.chunks(BODY).map(filled).collect()
}

/// A client's circuit: a hop for each relay it reaches, the first first.
#[derive(Default)]
pub struct Circuit(Vec<Hop>);

/// The two layers a client and one relay share: toward the relay and back.
pub struct Hop {
    /// The layer of cells going away from the client.
    pub forward: Layer,
    /// The layer of cells coming back.
    pub backward: Layer,
}

impl Circuit {
    /// Adds the hop just made, the circuit's last.
    pub fn push(&mut self, hop: Hop) {
        self.0.push(hop);
    }

    /// How many relays the circuit reaches.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it reaches none yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The circuit's last hop, if it reaches one.
    #[must_use]
    pub fn last(&self) -> Option<&Hop> {
        self.0.last()
    }

    /// The bodies of an `Extend` to the relay named `name` whose onion key is `key`, sealed for the circuit's last
    /// hop, and what to keep for the relay's half that comes back in `Extended`. `random` gives fresh secret bytes.
    /// `None` if the circuit reaches no relay yet or `key` is not an ML-KEM-1024 key.
    pub fn extend(
        &mut self,
        name: &Name,
        key: &[u8; KEY],
        random: impl FnMut() -> [u8; 32],
    ) -> Option<(Pending, Vec<Box<[u8; BODY]>>)> {
        let last = self.0.len().checked_sub(1)?;
        let (pending, half) = create(name, key, random)?;
        let extend = message::Message { kind: message::Kind::Extend, stream: 0, data: [&name[..], &half[..]].concat() };
        let mut bodies = extend.bodies()?;
        for body in &mut bodies {
            self.seal(last, body);
        }
        Some((pending, bodies))
    }

    /// Enciphers `body`, whose first 32 bytes are zero, for the hop at `to` (0 is the first): under its layer and
    /// then each before it, so each relay on the way takes one off.
    ///
    /// # Panics
    /// If the circuit does not reach `to`.
    pub fn seal(&mut self, to: usize, body: &mut [u8; BODY]) {
        for hop in self.0[..=to].iter_mut().rev() {
            hop.forward.seal(body);
        }
    }

    /// Takes the layers off a body that came back, the first hop's first, until it is recognized: the hop it came
    /// from. `None` if no hop's is: the body was changed on the way, and the circuit must end.
    pub fn open(&mut self, body: &mut [u8; BODY]) -> Option<usize> {
        for (at, hop) in self.0.iter_mut().enumerate() {
            hop.backward.open(body);
            if recognized(body) {
                return Some(at);
            }
        }
        None
    }
}

impl Hop {
    /// What a relay does with a body coming from the client: takes its layer off. `true` if the body is now for
    /// this relay; else it goes on to the next, or, with no next, the circuit ends.
    pub fn forward(&mut self, body: &mut [u8; BODY]) -> bool {
        self.forward.open(body);
        recognized(body)
    }

    /// What a relay does with a body going back to the client, its own or one from the hop after it: puts its
    /// layer on.
    pub fn back(&mut self, body: &mut [u8; BODY]) {
        self.backward.seal(body);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_of_the_network_s_own_is_told_however_it_ends() {
        for own in ["null0z.nlz", "A.NLZ", "x.nlz.", "x.nlz ", "x.nlz\t", "x.nlz..", "x.nlz . ", "nlz", " x.nLz"] {
            assert!(nlz(own), "{own:?}");
        }
        for open in ["null0z.org", "x.nlz.org", "nlz.org", ".nl", "é", "aénlz", "xnlz", ""] {
            assert!(!nlz(open), "{open:?}");
        }
    }

    /// Three relays, a client that builds a circuit through them as a client would, a cell each way.
    fn built() -> (Circuit, Vec<Hop>) {
        let relays = [1, 2, 3].map(|seed| (Keys::new([seed; 64]), [seed; 32]));
        let (mut circuit, mut hops, mut count) = (Circuit::default(), vec![], 0u8);
        let mut random = || {
            count += 1;
            [count; 32]
        };
        for (relay, name) in &relays {
            let (pending, onion) = create(name, &relay.public(), &mut random).unwrap();
            let (hop, reply) = answer(relay, name, &onion, random()).unwrap();
            circuit.push(pending.finish(&reply).unwrap());
            hops.push(hop);
        }
        (circuit, hops)
    }

    /// A body for a hop: zeros, then `fill`.
    fn body(fill: u8) -> Box<[u8; BODY]> {
        let mut body = Box::new([fill; BODY]);
        body[..32].fill(0);
        body
    }

    #[test]
    fn a_cell_reaches_the_hop_it_is_for_and_comes_back_from_it() {
        let (mut circuit, mut hops) = built();
        for to in [2, 0, 1, 2, 2] {
            let (sent, mut body) = (body(u8::try_from(to).unwrap() + 7), body(u8::try_from(to).unwrap() + 7));
            circuit.seal(to, &mut body);
            // Each relay before it sees noise and passes it on; it sees the body as sent.
            for hop in &mut hops[..to] {
                assert!(!hop.forward(&mut body));
            }
            assert!(hops[to].forward(&mut body));
            assert_eq!(body, sent);
            // Its answer gets a layer from it and from each before it, and the client knows whose it is.
            let mut back = body.clone();
            for hop in hops[..=to].iter_mut().rev() {
                hop.back(&mut back);
            }
            assert!(!recognized(&back));
            assert_eq!(circuit.open(&mut back), Some(to));
            assert_eq!(back, sent);
        }
    }

    #[test]
    fn a_byte_changed_on_the_way_turns_the_whole_body_to_noise() {
        let (mut circuit, mut hops) = built();
        let mut body = body(5);
        circuit.seal(2, &mut body);
        assert!(!hops[0].forward(&mut body));
        // The first relay marks the cell for the last to see: the last finds nothing it was sent, not a mark.
        body[BODY - 1] ^= 1;
        assert!(!hops[1].forward(&mut body));
        assert!(!hops[2].forward(&mut body));
        // The last hop has no hop to pass noise on to, so it ends the circuit: the mark is seen as an end, which
        // a relay can cause on any circuit by dropping it, and no more.
        assert!(body.iter().map(|byte| u32::from(*byte == 5)).sum::<u32>() < 20);
    }

    #[test]
    fn a_cell_replayed_or_sent_back_opens_to_nothing() {
        let (mut circuit, mut hops) = built();
        let mut first = body(1);
        circuit.seal(0, &mut first);
        let copy = first.clone();
        assert!(hops[0].forward(&mut first));
        let mut again = copy.clone();
        assert!(!hops[0].forward(&mut again), "the layer's key moved on with the first cell");
        // A cell going one way cannot be turned back the other: the two ways have keys of their own.
        let mut turned = copy;
        assert_eq!(circuit.open(&mut turned), None);
    }

    #[test]
    fn a_cell_is_its_bytes() {
        let cell = Cell { circuit: 7, command: Command::Relay, body: body(3) };
        let bytes = cell.encode();
        assert_eq!(Cell::decode(&bytes), Some(cell));
        let mut other = bytes;
        other[4] = SUITE + 1;
        assert_eq!(Cell::decode(&other), None, "a suite this node does not run");
        other[4] = SUITE;
        other[5] = 9;
        assert_eq!(Cell::decode(&other), None, "a command there is none of");
        assert_eq!(Cell::decode(&bytes[1..]), None);
        assert_eq!(parts(&[1; ONION]).len(), 4);
        assert_eq!(parts(&[1; REPLY]).len(), 2);
    }
}
