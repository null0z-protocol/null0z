//! How much a circuit's end may send before the other end says it took it (`docs/network.md`, "Circuits in the
//! node", flow control): Tor's congestion control (proposal 324, Vegas) over its authenticated Sendme (proposal 289).
//!
//! Each end packs a stream's bytes into `Data` messages, one body each. A circuit may have its congestion window of
//! them on the way, and a stream `STREAM`. The window starts at `START`, doubles each round trip until the path
//! shows a queue (slow start), then grows or shrinks by `EVERY` a window as the queue the round trips show stays
//! under `ALPHA` or passes `BETA`, and falls at once past `DELTA`: so a slow path is kept from filling the queues
//! of the relays on it (review finding N11). It never passes `CIRCUIT`, which the far end holds the sender to. The end that takes them answers each `EVERY` a circuit has handed on with a `Sendme`
//! that carries the digest of its layer at the `EVERY`th body taken ([`Layer::digest`](crate::Layer::digest)), a
//! hash of the key and of every body the layer carried, so it can answer only for bodies that came: a Sendme for
//! bodies not taken, which would let a sender run without limit, ends the circuit. Answering only once bodies are
//! handed on keeps what an end holds within the circuit's window, and a sender past it ends the circuit. A stream's
//! Sendme comes each `STREAM_EVERY` bodies the end has handed on to what the stream reaches, so a slow reader there
//! slows the sender.

use crate::BODY;
use crate::message::{Broken, DATA, Kind, Message, NONCE};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// The most `Data` bodies a circuit may have on the way: the far end ends a circuit past it.
pub const CIRCUIT: u32 = 1000;
/// The congestion window at first, and the least it falls to: Tor's 124 cells of half the size (provisional).
pub const START: u32 = 64;
/// The queue on the path, in bodies, under which the window grows, past which it shrinks, past which slow start
/// ends, and past which it falls at once: Tor's exit values, 6, 8, 6 and 10 of its increment, scaled (provisional).
const ALPHA: u32 = 6 * EVERY;
const BETA: u32 = 8 * EVERY;
const GAMMA: u32 = 6 * EVERY;
const DELTA: u32 = 10 * EVERY;
/// Those a stream may.
pub const STREAM: u32 = 500;
/// A circuit's Sendme comes each so many bodies handed on: Tor's 31 cells of half the size.
pub const EVERY: u32 = 16;
/// A stream's each so many handed on.
pub const STREAM_EVERY: u32 = 50;
/// The most streams one circuit has open (provisional).
pub const STREAMS: usize = 256;

/// One end's windows on a circuit and its streams.
pub struct Flow {
    /// The congestion window, the bodies on the way, and whether the window is still in slow start.
    window: u32,
    flight: u32,
    slow: bool,
    /// The least round trip seen, its smoothed value, and the bodies answered since the window last moved.
    least: Option<Duration>,
    smooth: Option<Duration>,
    answered: u32,
    /// Bodies sent, and the digests their Sendmes are to carry with when each went, the first first.
    sent: u32,
    due: VecDeque<([u8; 32], Instant)>,
    /// Bodies taken since the last digest kept, and the digests the circuit's Sendmes are to carry, the first first.
    taken: u32,
    owed: VecDeque<[u8; 32]>,
    /// Bodies taken and not yet handed on, and those handed on and not yet answered.
    holding: u32,
    freed: u32,
    streams: HashMap<u32, Stream>,
}

/// One stream's window at one end.
struct Stream {
    room: u32,
    /// Bodies taken and not yet handed on, then handed on and not yet answered.
    held: u32,
    handed: u32,
}

impl Default for Flow {
    fn default() -> Self {
        Self {
            window: START,
            flight: 0,
            slow: true,
            least: None,
            smooth: None,
            answered: 0,
            sent: 0,
            due: VecDeque::new(),
            taken: 0,
            owed: VecDeque::new(),
            holding: 0,
            freed: 0,
            streams: HashMap::new(),
        }
    }
}

impl Flow {
    /// Opens stream `stream`: `false` if it is open already, is 0, or the circuit has `STREAMS` open.
    pub fn open(&mut self, stream: u32) -> bool {
        let free = stream != 0 && !self.streams.contains_key(&stream) && self.streams.len() < STREAMS;
        if free {
            self.streams.insert(stream, Stream { room: STREAM, held: 0, handed: 0 });
        }
        free
    }

    /// Closes it: `false` if it was not open. What it held is dropped, which counts as handed on: see [`owed`].
    ///
    /// [`owed`]: Flow::owed
    pub fn close(&mut self, stream: u32) -> bool {
        let Some(open) = self.streams.remove(&stream) else { return false };
        self.holding -= open.held;
        self.freed += open.held;
        true
    }

    /// The bodies taken and not yet handed on.
    #[must_use]
    pub fn holding(&self) -> u32 {
        self.holding
    }

    /// Whether it is open.
    #[must_use]
    pub fn is_open(&self, stream: u32) -> bool {
        self.streams.contains_key(&stream)
    }

    /// The streams open.
    #[must_use]
    pub fn streams(&self) -> Vec<u32> {
        self.streams.keys().copied().collect()
    }

    /// How many `Data` bodies may go on `stream` now: none if it is not open.
    #[must_use]
    pub fn room(&self, stream: u32) -> u32 {
        self.streams.get(&stream).map_or(0, |open| open.room.min(self.window.saturating_sub(self.flight)))
    }

    /// The congestion window.
    #[must_use]
    pub fn window(&self) -> u32 {
        self.window
    }

    /// The next `Data` body for `stream`, carrying the first of `data`, and how many bytes of it: one whose digest a
    /// Sendme is to carry ends in `NONCE` bytes of `random` in place of data. `None` if `data` is empty.
    pub fn body(
        &self,
        stream: u32,
        data: &[u8],
        random: &mut impl FnMut() -> [u8; 32],
    ) -> Option<(Box<[u8; BODY]>, usize)> {
        let keyed = (self.sent + 1).is_multiple_of(EVERY);
        let part = data.len().min(if keyed { DATA - NONCE } else { DATA });
        let message =
            Message { kind: Kind::Data, stream, data: data.get(..part).filter(|part| !part.is_empty())?.to_vec() };
        let mut body = message.bodies()?.pop()?;
        if keyed {
            body[BODY - NONCE..].copy_from_slice(&random()[..NONCE]);
        }
        Some((body, part))
    }

    /// A `Data` body went on `stream` (with room for it), sealed so that `digest` is its layer's digest after it.
    pub fn sent(&mut self, stream: u32, digest: [u8; 32], now: Instant) {
        if let Some(open) = self.streams.get_mut(&stream) {
            open.room -= 1;
        }
        self.flight += 1;
        self.sent += 1;
        if self.sent.is_multiple_of(EVERY) {
            self.due.push_back((digest, now));
        }
    }

    /// A `Data` body came on `stream`, opened so that `digest` is its layer's digest after it: the circuit's
    /// Sendmes now due. `Broken` if the sender went past a window. A body for a stream not open (one just ended)
    /// counts for the circuit and is dropped, as if handed on.
    ///
    /// # Errors
    /// `Broken` as said: the circuit must end.
    pub fn taken(&mut self, stream: u32, digest: [u8; 32]) -> Result<Vec<Message>, Broken> {
        self.taken += 1;
        if self.taken == EVERY {
            self.taken = 0;
            self.owed.push_back(digest);
        }
        if let Some(open) = self.streams.get_mut(&stream) {
            open.held += 1;
            self.holding += 1;
            if open.held + open.handed > STREAM || self.holding + self.freed > CIRCUIT {
                return Err(Broken);
            }
        } else {
            self.freed += 1;
        }
        Ok(self.owed())
    }

    /// The circuit's Sendmes due: one for each `EVERY` bodies handed on or dropped.
    pub fn owed(&mut self) -> Vec<Message> {
        let mut sendmes = vec![];
        while self.freed >= EVERY
            && let Some(digest) = self.owed.pop_front()
        {
            self.freed -= EVERY;
            sendmes.push(Message { kind: Kind::Sendme, stream: 0, data: digest.to_vec() });
        }
        sendmes
    }

    /// `count` bodies of `stream` were handed on to what it reaches: its Sendmes and the circuit's, if due.
    pub fn handed(&mut self, stream: u32, count: u32) -> Vec<Message> {
        let Some(open) = self.streams.get_mut(&stream) else { return vec![] };
        let count = count.min(open.held);
        open.held -= count;
        open.handed += count;
        self.holding -= count;
        self.freed += count;
        let due = open.handed / STREAM_EVERY;
        open.handed %= STREAM_EVERY;
        let mut sendmes: Vec<Message> =
            (0..due).map(|_| Message { kind: Kind::Sendme, stream, data: vec![] }).collect();
        sendmes.extend(self.owed());
        sendmes
    }

    /// A Sendme came: the window it opens. `Broken` if it answers bodies not sent, or the circuit's carries another
    /// digest than the one its bodies left.
    ///
    /// # Errors
    /// `Broken` as said: the circuit must end.
    pub fn sendme(&mut self, message: &Message, now: Instant) -> Result<(), Broken> {
        if message.stream == 0 {
            let (due, at) = self.due.pop_front().ok_or(Broken)?;
            if message.data[..] != due {
                return Err(Broken);
            }
            self.flight = self.flight.checked_sub(EVERY).ok_or(Broken)?;
            self.adjust(now.saturating_duration_since(at));
            return Ok(());
        }
        let Some(open) = self.streams.get_mut(&message.stream) else { return Ok(()) };
        open.room += STREAM_EVERY;
        if open.room > STREAM || !message.data.is_empty() {
            return Err(Broken);
        }
        Ok(())
    }

    /// Moves the congestion window for a Sendme that came `trip` after its body went (proposal 324's Vegas): the
    /// window over the least round trip, against the smoothed one, says how many bodies wait in queues on the path.
    fn adjust(&mut self, trip: Duration) {
        let least = self.least.map_or(trip, |least| least.min(trip));
        let smooth = self.smooth.map_or(trip, |smooth| (smooth * 3 + trip) / 4);
        (self.least, self.smooth) = (Some(least), Some(smooth));
        let through = u128::from(self.window) * least.as_nanos() / smooth.as_nanos().max(1);
        let through = u32::try_from(through).unwrap_or(self.window);
        let queue = self.window.saturating_sub(through);
        if self.slow {
            if queue > GAMMA {
                self.slow = false;
                self.window = through + GAMMA;
            } else {
                self.window += EVERY;
            }
        } else {
            self.answered += EVERY;
            if self.answered >= self.window {
                self.answered = 0;
                if queue > DELTA {
                    self.window = through + DELTA - EVERY;
                } else if queue > BETA {
                    self.window -= EVERY;
                } else if queue < ALPHA {
                    self.window += EVERY;
                }
            }
        }
        self.window = self.window.clamp(START, CIRCUIT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_closes_when_full_and_opens_only_for_a_sendme_with_the_right_digest() {
        let (mut sender, mut taker) = (Flow::default(), Flow::default());
        assert!(sender.open(1) && taker.open(1) && !sender.open(1) && !sender.open(0));
        let digest = |n: u32| [u8::try_from(n % 251).unwrap(); 32];
        let (now, mut n) = (Instant::now(), 0);
        while sender.room(1) > 0 {
            sender.sent(1, digest(n), now);
            assert!(taker.taken(1, digest(n)).unwrap().is_empty(), "nothing is answered before it is handed on");
            n += 1;
        }
        assert_eq!((n, taker.holding()), (START, START), "the window at first");
        // Handed on, the circuit's Sendmes come for every sixteen and the stream's for every fifty.
        let (circuit, stream): (Vec<Message>, Vec<Message>) =
            taker.handed(1, START).into_iter().partition(|sendme| sendme.stream == 0);
        assert_eq!((circuit.len(), stream.len()), ((START / EVERY) as usize, (START / STREAM_EVERY) as usize));
        // A Sendme with another digest ends the circuit; the right ones open it, and in slow start widen it.
        let mut forged = circuit[0].clone();
        forged.data[0] ^= 1;
        assert_eq!(Flow::default().sendme(&forged, now), Err(Broken));
        for sendme in &circuit {
            sender.sendme(sendme, now + Duration::from_millis(10)).unwrap();
        }
        assert_eq!(sender.window(), 2 * START, "slow start doubles the window each round trip");
        assert_eq!(sender.sendme(&circuit[0], now), Err(Broken), "no Sendme is due");
        for sendme in &stream {
            sender.sendme(sendme, now).unwrap();
        }
        assert_eq!(sender.room(1), 2 * START);
        assert_eq!(sender.sendme(&stream[0], now), Err(Broken), "past the stream's window");
        // A body past a stream's window, with none handed on, is the sender breaking the rules.
        for n in 0..STREAM - START % STREAM_EVERY {
            taker.taken(1, digest(n)).unwrap();
        }
        assert_eq!(taker.taken(1, digest(0)), Err(Broken));
    }

    #[test]
    fn on_a_slow_path_the_window_keeps_the_queue_short_and_the_path_busy() {
        // A path that carries a body each 0.1 ms, 10 ms back for the Sendme. A fixed window of a thousand would keep
        // nearly all of it waiting at the slow link; the congestion window keeps it near what the path holds.
        let (mut sender, mut taker) = (Flow::default(), Flow::default());
        for stream in 1..=4 {
            sender.open(stream);
            taker.open(stream);
        }
        let start = Instant::now();
        let (mut link, mut back, mut n, mut carried, mut longest) = (VecDeque::new(), VecDeque::new(), 0u32, 0, 0);
        for step in 0..40_000u32 {
            let now = start + Duration::from_micros(u64::from(step) * 100);
            while let Some((due, sendme)) = back.front().cloned() {
                if due > step {
                    break;
                }
                back.pop_front();
                sender.sendme(&sendme, now).unwrap();
            }
            loop {
                let stream = 1 + n % 4;
                if sender.room(stream) == 0 {
                    break;
                }
                sender.sent(stream, [u8::try_from(n % 251).unwrap(); 32], now);
                link.push_back((stream, n));
                n += 1;
            }
            longest = longest.max(link.len());
            if let Some((stream, k)) = link.pop_front() {
                carried += 1;
                taker.taken(stream, [u8::try_from(k % 251).unwrap(); 32]).unwrap();
                for sendme in taker.handed(stream, 1) {
                    back.push_back((step + 100, sendme));
                }
            }
        }
        println!("carried {carried} of 40,000; longest queue {longest}; window {}", sender.window());
        assert!(carried > 38_000, "the path stays busy: {carried} of 40,000");
        assert!(longest < 400, "the queue stays short: at most {longest}");
        assert!(sender.window() < CIRCUIT / 2, "the window is {}", sender.window());
    }

    #[test]
    fn one_who_knows_the_data_but_not_the_random_bytes_cannot_make_the_digest() {
        use crate::layer::Layer;
        let data = vec![7; EVERY as usize * DATA];
        // The sender, the end that takes the bodies, and one who knows the data and steps a copy of the key over
        // the bodies it expects, all but the random bytes of the last.
        let (mut sender, mut on, mut off, mut guess) =
            (Flow::default(), Layer::new(&[1; 32]), Layer::new(&[1; 32]), Layer::new(&[1; 32]));
        sender.open(1);
        let mut at = 0;
        for n in 0..EVERY {
            let (mut body, part) = sender.body(1, &data[at..], &mut || [9; 32]).unwrap();
            let mut expected = body.clone();
            if n == EVERY - 1 {
                assert_eq!(body[BODY - NONCE..], [9; NONCE], "the last ends in random bytes");
                expected[BODY - NONCE..].fill(0);
            }
            on.seal(&mut body);
            off.open(&mut body);
            guess.seal(&mut expected);
            sender.sent(1, on.digest(), Instant::now());
            at += part;
        }
        assert_eq!(at, data.len() - NONCE);
        assert_eq!(off.digest(), on.digest());
        assert_ne!(guess.digest(), on.digest());
    }

    #[test]
    fn a_circuit_that_holds_more_than_its_window_ends() {
        let mut taker = Flow::default();
        for stream in 1..=3 {
            taker.open(stream);
        }
        // Three streams within their windows, none handed on: the circuit's window is what bounds them.
        for n in 0..CIRCUIT {
            taker.taken(1 + n % 3, [0; 32]).unwrap();
        }
        assert_eq!(taker.taken(1, [0; 32]), Err(Broken));
        // Bodies of a stream that ends are dropped, and answered as if handed on.
        let mut taker = Flow::default();
        taker.open(1);
        for _ in 0..EVERY {
            taker.taken(1, [0; 32]).unwrap();
        }
        assert!(taker.close(1));
        assert_eq!((taker.holding(), taker.owed().len()), (0, 1));
    }
}
