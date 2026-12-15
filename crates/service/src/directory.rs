//! A directory's part (`docs/network.md` section 9): the sealed descriptors it keeps for each index, at most `KEPT`
//! an index and `MOST` in all, ranked by the work their stamps show, each for `HOLD`.
//!
//! A directory cannot open a descriptor, so it cannot tell a service's from one made up for the same index. The
//! stamp makes a made-up one cost work: one that would push a service's out must show more work than it, and
//! the client takes the highest revision that opens, so one that cannot open costs it only a fetch.
//!
//! - The stamp covers the hash of the sealed bytes, the index among them, so it is good for that index alone;
//!   hashing them once, not at each try, keeps finding it as quick for a full descriptor as for an empty one.
//! - It covers the ID of one of the last `RECENT` blocks too, so no stamp is made before its hour or kept for
//!   use again later (review finding 152): the contest for an index is live work against live work.
//! - A directory keeps only the indexes of its arc of the ring (`keeps`), and a refusal says the work that would
//!   be kept now, so a flood raises the price for the flooder as well as the service, and does not end the
//!   service at a fixed price (review finding 153).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use hash::{Digest, Tag, hash};

use crate::descriptor;

/// Descriptors kept for one index (provisional): the service's own and a few that might be another's.
pub const KEPT: usize = 4;
/// Descriptors kept in all (provisional): about 50 MB at the longest.
pub const MOST: usize = 4_096;
/// How long a descriptor is kept: the time a descriptor is good for (`descriptor::FRESH`). One kept already and
/// published again is not kept longer: a service publishes a new revision before then.
pub const HOLD: Duration = Duration::from_hours(3);
/// The least work a stamp shows, in leading zero bits of its hash (provisional; a transaction's stamp is 20).
pub const WORK: u32 = 20;
/// Blocks back a stamp's block may be (provisional): an hour of blocks on the main network.
pub const RECENT: u64 = 12;
/// `Published`'s answer when no work would keep the descriptor: its block is not recent, the index is not this
/// directory's, or the message is not a descriptor.
pub const NEVER: u8 = u8::MAX;

/// The descriptors a directory keeps.
#[derive(Default)]
pub struct Directory {
    kept: HashMap<[u8; 32], Vec<Kept>>,
}

struct Kept {
    revision: u64,
    work: u32,
    at: Instant,
    blob: Vec<u8>,
}

impl Directory {
    /// Takes a `Publish`'s data, the stamp, a block's ID and the sealed descriptor: 0 if it is kept, else the work
    /// in bits a stamp must show for it to be kept now, or `NEVER`. `recent` says whether an ID is one of the
    /// active chain's last `RECENT` blocks, `ours` whether an index is of this directory's arc.
    pub fn publish(
        &mut self,
        data: &[u8],
        now: Instant,
        recent: impl Fn(&Digest) -> bool,
        ours: impl Fn(&[u8; 32]) -> bool,
    ) -> u8 {
        let Some((stamp, rest)) = data.split_first_chunk::<8>() else { return NEVER };
        let Some((id, blob)) = rest.split_first_chunk::<64>() else { return NEVER };
        let Some((index, revision)) = parts(blob) else { return NEVER };
        if blob.len() > descriptor::MOST {
            return NEVER;
        }
        // The stamp's work first, one hash: the chain and the ring are read only for a stamp that shows it (audit
        // #156).
        let work = shown(*stamp, id, &hash(Tag::Publish, &[blob]));
        if work < WORK {
            return u8::try_from(WORK).unwrap_or(NEVER);
        }
        if !recent(id) || !ours(&index) {
            return NEVER;
        }
        self.expire(now);
        if self.kept.get(&index).is_some_and(|list| list.iter().any(|kept| kept.blob == blob)) {
            return 0;
        }
        // Room: a place free for the index and in all, or the one with least work given up for more.
        let full = self.kept.get(&index).is_some_and(|list| list.len() >= KEPT);
        let least = (full || self.len() >= MOST)
            .then(|| {
                self.kept
                    .iter()
                    .filter(|(at, _)| !full || **at == index)
                    .flat_map(|(at, list)| list.iter().enumerate().map(move |(place, kept)| (kept.work, *at, place)))
                    .min()
            })
            .flatten();
        let needed = least.map_or(WORK, |(work, ..)| work + 1);
        if work < needed {
            return u8::try_from(needed).unwrap_or(NEVER);
        }
        if let Some((_, at, place)) = least {
            self.remove(at, place);
        }
        let list = self.kept.entry(index).or_default();
        list.push(Kept { revision, work, at: now, blob: blob.to_vec() });
        list.sort_by(|a, b| b.revision.cmp(&a.revision).then(b.work.cmp(&a.work)));
        0
    }

    /// Answers a `Fetch`'s data, the index and the place: the descriptor kept there, the highest revision at place
    /// 0, if one is.
    #[must_use]
    pub fn fetch(&self, data: &[u8], now: Instant) -> Option<&[u8]> {
        let [index @ .., place] = data else { return None };
        let list = self.kept.get(<&[u8; 32]>::try_from(index).ok()?)?;
        let fresh = list.iter().filter(|kept| now.duration_since(kept.at) < HOLD);
        fresh.map(|kept| &kept.blob[..]).nth(usize::from(*place))
    }

    /// Descriptors kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.kept.values().map(Vec::len).sum()
    }

    /// Whether none is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    fn remove(&mut self, index: [u8; 32], place: usize) {
        if let Some(list) = self.kept.get_mut(&index) {
            list.remove(place);
            if list.is_empty() {
                self.kept.remove(&index);
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        self.kept.retain(|_, list| {
            list.retain(|kept| now.duration_since(kept.at) < HOLD);
            !list.is_empty()
        });
    }
}

/// A stamp for `blob` under the block `id` that shows `bits` of work: what a service publishes with them, at
/// `WORK` first and at what a directory answers if it refuses.
#[must_use]
pub fn stamp(blob: &[u8], id: &Digest, bits: u32) -> [u8; 8] {
    let digest = hash(Tag::Publish, &[blob]);
    (0..=u64::MAX).map(u64::to_le_bytes).find(|stamp| shown(*stamp, id, &digest) >= bits).unwrap_or_default()
}

/// The work a stamp shows under the block `id` for the blob of hash `digest`: the leading zero bits of their hash
/// together.
fn shown(stamp: [u8; 8], id: &Digest, digest: &Digest) -> u32 {
    let all = hash(Tag::Publish, &[&stamp, id, digest]);
    u64::from_be_bytes(all[..8].try_into().unwrap_or_default()).leading_zeros()
}

/// A sealed descriptor's index and revision, which it carries in the open.
fn parts(blob: &[u8]) -> Option<([u8; 32], u64)> {
    let (index, rest) = blob.split_first_chunk::<32>()?;
    let (revision, _) = rest.split_first_chunk::<8>()?;
    Some((*index, u64::from_le_bytes(*revision)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: Digest = [6; 64];

    fn blob(index: u8, revision: u64, fill: u8) -> Vec<u8> {
        let mut blob = vec![index; 32];
        blob.extend(revision.to_le_bytes());
        blob.extend([fill; 64]);
        blob
    }

    /// A `Publish`'s data for `blob` with a stamp of exactly `bits`, found by trying.
    fn published(blob: &[u8], bits: u32) -> Vec<u8> {
        let digest = hash(Tag::Publish, &[blob]);
        let stamp = (0..=u64::MAX).map(u64::to_le_bytes).find(|s| shown(*s, &ID, &digest) == bits).unwrap();
        [&stamp[..], &ID, blob].concat()
    }

    fn put(directory: &mut Directory, data: &[u8], now: Instant) -> u8 {
        directory.publish(data, now, |id| *id == ID, |index| index[0] != 9)
    }

    #[test]
    fn a_kept_descriptor_is_fetched_by_index_and_place_highest_revision_first() {
        let (mut directory, now) = (Directory::default(), Instant::now());
        let (old, new) = (blob(1, 3, 0), blob(1, 4, 0));
        assert_eq!(put(&mut directory, &published(&old, WORK), now), 0);
        assert_eq!(put(&mut directory, &published(&new, WORK), now), 0);
        assert_eq!(put(&mut directory, &published(&new, WORK), now), 0, "the same again is kept, once");
        assert_eq!(directory.len(), 2);
        let ask = |place: u8| [[1; 32].as_slice(), &[place]].concat();
        assert_eq!(directory.fetch(&ask(0), now), Some(&new[..]));
        assert_eq!(directory.fetch(&ask(1), now), Some(&old[..]));
        assert_eq!(directory.fetch(&ask(2), now), None);
        assert_eq!(directory.fetch(&[[2; 32].as_slice(), &[0]].concat(), now), None);
        assert_eq!(directory.fetch(&[1; 32], now), None, "no place");
        assert_eq!(directory.fetch(&ask(0), now + HOLD), None, "gone after the hold");
    }

    #[test]
    fn a_stamp_short_of_the_work_for_other_bytes_or_an_old_block_is_refused() {
        let (mut directory, now) = (Directory::default(), Instant::now());
        let one = blob(1, 1, 0);
        assert_eq!(put(&mut directory, &published(&one, WORK - 1), now), 20, "the work it needs");
        // A stamp good for one descriptor shows no work for another, its index another.
        let other = blob(2, 1, 0);
        let (of_one, of_other) = (hash(Tag::Publish, &[&one]), hash(Tag::Publish, &[&other]));
        let good = |s: &[u8; 8]| shown(*s, &ID, &of_one) >= WORK && shown(*s, &ID, &of_other) < WORK;
        let only = (0..=u64::MAX).map(u64::to_le_bytes).find(good).unwrap();
        assert_eq!(put(&mut directory, &[&only[..], &ID, &other].concat(), now), 20);
        assert_eq!(put(&mut directory, &[&only[..], &ID, &one].concat(), now), 0);
        // Made under a block that is not recent: no work keeps it.
        let (three, mut old) = (blob(3, 1, 0), ID);
        old[0] = 7;
        let under_old = [&stamp(&three, &old, WORK)[..], &old, &three].concat();
        assert_eq!(put(&mut directory, &under_old, now), NEVER);
        assert_eq!(put(&mut directory, &published(&blob(9, 1, 0), WORK), now), NEVER, "not this directory's");
        assert_eq!(put(&mut directory, &[0; 8 + 64 + 39], now), NEVER, "too short for an index and revision");
        let long = [vec![1; 32], vec![0; descriptor::MOST]].concat();
        assert_eq!(put(&mut directory, &[&[0; 8][..], &ID, &long].concat(), now), NEVER, "longer than a descriptor");
    }

    #[test]
    fn a_full_index_gives_up_its_least_work_only_for_more_and_says_how_much() {
        let (mut directory, now) = (Directory::default(), Instant::now());
        for fill in 0..u8::try_from(KEPT).unwrap() {
            assert_eq!(put(&mut directory, &published(&blob(1, 1, fill), WORK), now), 0);
        }
        let more = blob(1, 9, 10);
        assert_eq!(put(&mut directory, &published(&more, WORK), now), 21, "one bit more than the least kept");
        assert_eq!(put(&mut directory, &published(&more, WORK + 1), now), 0);
        assert_eq!(directory.len(), KEPT);
        assert_eq!(directory.fetch(&[[1; 32].as_slice(), &[0]].concat(), now), Some(&more[..]));
    }

    #[test]
    fn a_stamp_found_for_bits_shows_them() {
        let one = blob(1, 1, 0);
        let stamp = stamp(&one, &ID, WORK);
        assert!(shown(stamp, &ID, &hash(Tag::Publish, &[&one])) >= WORK);
    }
}
