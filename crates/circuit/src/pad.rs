//! Padding between a client and its middle relay (`design/padding.md`; `docs/network.md`, section 21, P5): machine 1,
//! the opening every circuit shows its guard, whatever the circuit is for.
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
}
