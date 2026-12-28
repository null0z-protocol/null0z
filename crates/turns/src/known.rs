//! The links that were hashed (spec: "Relays make the blocks"). One shown after a long silence costs as many hashes as
//! places have passed since that relay's last one, and it comes again in each block that carries it.

use super::Link;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// The most remembered. One place is open at a time, and who sends a false link sends no other.
pub(crate) const KEPT: usize = 64;

/// The relay a link is of, the link, how many hashes it lies below the last one shown, and that one.
pub(crate) type Way = ([u8; 32], Link, u64, Link);

/// A way, and whether it leads there once that is hashed.
type Led = (Way, Arc<OnceLock<bool>>);

/// What the last [`KEPT`] links came to, for every copy of a course: that one leads to another is so on every branch,
/// and is no part of what a course is.
#[derive(Clone, Default, Debug)]
pub(crate) struct Known(Arc<Mutex<VecDeque<Led>>>);

impl PartialEq for Known {
    fn eq(&self, _: &Known) -> bool {
        true
    }
}

impl Eq for Known {}

impl Known {
    /// Whether the `way` leads there, which `hashes` says the first time. Who asks meanwhile waits for that.
    pub fn leads(&self, way: Way, hashes: impl FnOnce() -> bool) -> bool {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let had = known.iter().find(|(had, _)| *had == way).map(|(_, leads)| leads.clone());
        let leads = had.unwrap_or_else(|| {
            if known.len() == KEPT {
                known.pop_front();
            }
            let new = Arc::default();
            known.push_back((way, Arc::clone(&new)));
            new
        });
        drop(known);
        *leads.get_or_init(hashes)
    }
}
