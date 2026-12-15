//! Padding between a client and its middle relay (`docs/network.md`, section 19): machine 1,
//! the opening every circuit shows its guard, whatever the circuit is for, and machine 3, the shape of what it
//! carries.
//!
//! Once its last hop is made, a client asks the middle relay for machine 1 with a `Machine` message, and each end
//! then sends at least so many cells within `WINDOW`: its real cells count, and `Drop` messages for the other end
//! fill what they do not. The numbers are fixed here, not sent, so no client's circuits are told apart by them.
//! Only the machine's number travels; a relay answers with the number it runs, or 0.

use aes::Aes256;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use std::time::{Duration, Instant};

/// Machine 1: the opening.
pub const SETUP: u8 = 1;
/// Cells the client sends in the opening, at least (provisional).
pub const OUT: usize = 8;
/// Cells the middle relay sends back in it, at least (provisional).
pub const IN: usize = 24;
/// How long the opening lasts (provisional).
pub const WINDOW: Duration = Duration::from_micros(SPAN);
/// `WINDOW` in microseconds, the steps a cell's time is drawn in.
const SPAN: u64 = 2_000_000;
/// How long a client keeps a circuit at least (provisional): one closed at once after one message is what marks a
/// service's introduction in Tor without its own padding.
pub const LEAST: Duration = Duration::from_secs(30);

/// One end's padding: the times its cells are due, the earliest last, and the real cells sent that stand in for them.
pub struct Pad {
    due: Vec<Instant>,
    real: usize,
}

impl Pad {
    /// `count` cells due at times drawn evenly over `WINDOW` from `now`, from a fresh secret `seed`.
    #[must_use]
    pub fn new(count: usize, now: Instant, seed: [u8; 32]) -> Self {
        let mut bytes = vec![0; 8 * count];
        Ctr128BE::<Aes256>::new(&seed.into(), &[0; 16].into()).apply_keystream(&mut bytes);
        let at = |word: &[u8; 8]| now + Duration::from_micros(u64::from_le_bytes(*word) % SPAN);
        let mut due: Vec<Instant> = bytes.as_chunks::<8>().0.iter().map(at).collect();
        due.sort_unstable_by(|a, b| b.cmp(a));
        Pad { due, real: 0 }
    }

    /// Real cells were sent: each stands in for one padding cell.
    pub fn real(&mut self, cells: usize) {
        self.real += cells;
    }

    /// How many padding cells to send at `now`: those due, less the real cells that stand in for them.
    pub fn due(&mut self, now: Instant) -> usize {
        let mut send = 0;
        while self.due.last().is_some_and(|at| *at <= now) {
            self.due.pop();
            match self.real.checked_sub(1) {
                Some(real) => self.real = real,
                None => send += 1,
            }
        }
        send
    }

    /// Cells not yet due: what a relay's budget gets back when the opening ends early.
    #[must_use]
    pub fn left(&self) -> usize {
        self.due.len()
    }

    /// When the next cell is due; `None` once the opening is over.
    #[must_use]
    pub fn next(&self) -> Option<Instant> {
        self.due.last().copied()
    }
}

/// Machine 3: what a circuit carries, shaped as Holland and Hopper's defence of 2022 shapes it, at its heavy setting.
/// Toward the client the middle sends at a rate that starts high when a surge of cells comes and decays after,
/// padding when no real cell waits and holding real cells back past the rate; the client sends one cell for every
/// `RATIO` it takes. Counts are half the paper's, for a cell here carries twice a Tor cell's body (provisional).
pub const SHAPE: u8 = 3;
/// Cells a second toward the client as a surge begins (the paper's R, 277 packets).
pub const RATE: f64 = 138.5;
/// What the rate keeps of itself each second (D).
pub const DECAY: f64 = 0.94;
/// A surge begins when more cells wait than this many seconds' worth at the rate (T).
pub const SURGE: f64 = 3.55;
/// The most padding a circuit's middle sends; each circuit draws its own below it (N, 3,550 packets).
pub const BUDGET: u64 = 1_775;
/// Cells the client takes for each it sends (U).
pub const RATIO: f64 = 3.95;
/// The longest a client's cell waits for its turn (C).
pub const WAIT: Duration = Duration::from_millis(1_770);

/// The middle's side of machine 3: when the cells toward the client go.
pub struct Shape {
    surge: Option<Instant>,
    last: Instant,
    owed: f64,
    budget: u64,
}

impl Shape {
    /// The shape of a circuit from `now`, its padding budget drawn from a fresh secret `seed`.
    #[must_use]
    pub fn new(now: Instant, seed: [u8; 32]) -> Self {
        let word = u64::from_le_bytes(seed[..8].try_into().unwrap_or_default());
        Shape { surge: None, last: now, owed: 0.0, budget: 1 + word % BUDGET }
    }

    /// The padding it may still send.
    #[must_use]
    pub fn left(&self) -> u64 {
        self.budget
    }

    /// The cells to send at `now` with `waiting` real cells held: how many of those, and how many of padding.
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)] // small counts
    pub fn due(&mut self, now: Instant, waiting: usize) -> (usize, u64) {
        let since = |surge: Instant, at: Instant| at.duration_since(surge).as_secs_f64();
        if let Some(surge) = self.surge {
            self.owed += sent(since(surge, now)) - sent(since(surge, self.last));
        }
        self.last = now;
        let rate = |surge: Instant| (RATE * DECAY.powf(since(surge, now))).max(1.0);
        if waiting > 0 && self.surge.is_none_or(|surge| waiting as f64 > SURGE * rate(surge)) {
            self.surge = Some(now);
        }
        let send = self.owed.floor() as u64;
        let owed = self.owed - send as f64;
        self.owed = owed;
        let real = usize::try_from(send).unwrap_or(usize::MAX).min(waiting);
        let padding = (send - real as u64).min(self.budget);
        self.budget -= padding;
        (real, padding)
    }
}

/// The cells a shape lets go in the `t` seconds after a surge begins: the rate's integral, the rate falling by
/// `DECAY` each second to one a second.
fn sent(t: f64) -> f64 {
    let fall = -DECAY.ln();
    let floor = RATE.ln() / fall;
    RATE * (1.0 - DECAY.powf(t.min(floor))) / fall + (t - floor).max(0.0)
}

/// The client's side of machine 3: one cell up for every `RATIO` down.
#[derive(Default)]
pub struct Follow {
    owed: f64,
    begun: bool,
}

impl Follow {
    /// Cells came down the circuit.
    #[allow(clippy::cast_precision_loss)] // a small count
    pub fn took(&mut self, cells: usize) {
        let more = cells as f64 / RATIO;
        self.owed += more;
        self.begun = true;
    }

    /// The cells to send now with `waiting` real cells held, the first held since `oldest`: how many of those, and
    /// how many of padding. Until the first cell comes down a real cell goes at once; after, one that has waited
    /// `WAIT` goes at once.
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)] // small counts
    pub fn due(&mut self, now: Instant, waiting: usize, oldest: Option<Instant>) -> (usize, usize) {
        if !self.begun {
            return (waiting, 0);
        }
        let send = self.owed.floor() as usize;
        let owed = self.owed - send as f64;
        self.owed = owed;
        let late = oldest.is_some_and(|oldest| now.duration_since(oldest) >= WAIT);
        let real = if late { waiting } else { send.min(waiting) };
        (real, send.saturating_sub(real))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_opening_sends_its_count_within_the_window_and_real_cells_stand_in() {
        let now = Instant::now();
        let mut pad = Pad::new(IN, now, [7; 32]);
        assert_eq!(pad.due(now + WINDOW), IN, "all of it by the window's end");
        assert_eq!(pad.next(), None);
        let mut pad = Pad::new(OUT, now, [8; 32]);
        assert!(pad.next().is_some_and(|at| at < now + WINDOW));
        pad.real(5);
        assert_eq!(pad.due(now + WINDOW), OUT - 5, "five real cells, three of padding");
        let mut busy = Pad::new(OUT, now, [9; 32]);
        busy.real(100);
        assert_eq!(busy.due(now + WINDOW), 0, "a busy circuit is not padded");
    }

    #[test]
    fn the_times_differ_by_seed_and_spread_over_the_window() {
        let now = Instant::now();
        let (a, b) = (Pad::new(IN, now, [1; 32]), Pad::new(IN, now, [2; 32]));
        assert_ne!(a.due, b.due);
        let half = a.due.iter().filter(|at| **at < now + WINDOW / 2).count();
        assert!((4..=20).contains(&half), "{half} of {IN} in the first half");
    }

    #[test]
    fn a_shape_sends_at_its_rate_from_a_surge_pads_the_gaps_and_holds_cells_past_it() {
        let now = Instant::now();
        let mut seed = [0; 32];
        seed[..8].copy_from_slice(&(BUDGET - 1).to_le_bytes());
        let mut shape = Shape::new(now, seed);
        assert_eq!(shape.due(now + Duration::from_secs(5), 0), (0, 0), "nothing before the first cell");
        let start = now + Duration::from_secs(5);
        assert_eq!(shape.due(start, 1000), (0, 0), "a surge begins, its rate from now");
        let (real, padding) = shape.due(start + Duration::from_secs(1), 1000);
        assert_eq!((real, padding), (134, 0), "a second at the rate, the rest held");
        let (real, padding) = shape.due(start + Duration::from_secs(2), 0);
        assert_eq!(real, 0);
        assert!((120..=135).contains(&padding), "the gap padded at the decayed rate: {padding}");
        // The rate falls to one a second and stays there, so the budget ends the padding.
        let later = (3..4_000).map(|second| shape.due(start + Duration::from_secs(second), 0).1);
        assert_eq!(padding + later.sum::<u64>(), BUDGET, "its whole budget and no more");
    }

    #[test]
    fn the_client_sends_one_cell_for_every_ratio_it_takes_and_none_waits_past_its_hold() {
        let now = Instant::now();
        let mut follow = Follow::default();
        assert_eq!(follow.due(now, 3, Some(now)), (3, 0), "before anything comes down, at once");
        follow.took(40);
        assert_eq!(follow.due(now, 3, Some(now)), (3, 7), "ten owed: three real, seven of padding");
        follow.took(4);
        assert_eq!(follow.due(now, 5, Some(now)), (1, 0), "one owed, four held");
        assert_eq!(follow.due(now + WAIT, 4, Some(now)), (4, 0), "held past its wait, they go");
    }
}
