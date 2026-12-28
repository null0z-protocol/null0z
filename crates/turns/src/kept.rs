//! A relay's own links, so that each is at hand when its place opens (spec: "Relays make the blocks"). The whole chain
//! is hashed once, and any link of it is a few thousand hashes from there.

use super::{LINKS, Link, hashed};
use zeroize::Zeroizing;

/// How many links lie from one that is kept to the next.
pub(crate) const APART: u64 = 4_096;

/// Every [`APART`]th link of the chain that a relay makes from its seed, that one first. They are as secret as the
/// seed: wiped, and shown in no output.
pub struct Kept(Vec<Zeroizing<Link>>);

impl Kept {
    /// Those of the chain that the relay `name` makes from `seed`. It hashes every link: seconds on the main network.
    #[must_use]
    pub fn new(name: &[u8; 32], seed: &Link) -> Kept {
        Kept::of(name, seed, LINKS)
    }

    /// Those up to the link so many `links` above the seed.
    pub(crate) fn of(name: &[u8; 32], seed: &Link, links: u64) -> Kept {
        // With room for all of them, or growing would leave copies behind.
        let mut kept = Vec::with_capacity(usize::try_from(links / APART + 1).unwrap_or(0));
        let mut link = Zeroizing::new(*seed);
        for _ in 0..links / APART {
            let next = hashed(name, &link, APART);
            kept.push(std::mem::replace(&mut link, next));
        }
        kept.push(link);
        Kept(kept)
    }

    /// The link `down` below the end of the chain, as [`super::link`] has it.
    #[must_use]
    pub fn link(&self, name: &[u8; 32], down: u64) -> Zeroizing<Link> {
        let up = LINKS.saturating_sub(down);
        let at = usize::try_from(up / APART).unwrap_or(usize::MAX).min(self.0.len() - 1);
        hashed(name, &self.0[at], up - at as u64 * APART)
    }
}
