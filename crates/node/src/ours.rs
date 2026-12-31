//! Whom a relay votes with on the public test network while final blocks are tried there (spec: "Network", final
//! blocks): those in the file `ours` of its directory. In a decision whose list has others it signs only while their
//! coins change no count of votes, and their turns to propose pass by. This is a setting of the relay's own and no rule
//! of the chain: no block is judged by it.

use crate::{Node, hex, lock, unhex};
use finality::Said;
use forks::{Forks, Last};
use peer::Vote;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::time::{Duration, Instant};
use tx::Proved;
use wallet::coins;

/// A relay's name, and one with the coins it counts.
type Name = [u8; 32];
type Weight = (Name, u64);

/// How often the log says again that this relay signs nothing.
const AGAIN: Duration = Duration::from_secs(3_600);

/// The most relays of the file on a list for which every set of them is counted ([`Ours::beside`]).
const COUNTED: usize = 12;

/// The relays that this one votes with, and what the log was told of others.
pub(crate) struct Ours {
    /// Those in the file, or what is wrong with it.
    names: Result<BTreeSet<Name>, String>,
    /// The others on the list when the log last told of it, whether this relay signs beside them, and when that was.
    told: Option<(BTreeSet<Name>, bool, Instant)>,
    /// The others that have a bond, once it was looked.
    posted: Option<BTreeSet<Name>>,
    /// Those in the file that had a bond and no links for the draw when the log last told of it.
    bare: Option<BTreeSet<Name>>,
}

impl Ours {
    /// As the file in `dir` has them, while final blocks are tried (`money::TRIAL`). Else a relay votes with every one.
    pub(crate) fn of(dir: &Path) -> Option<Ours> {
        money::TRIAL.then(|| Ours::read(dir))
    }

    pub(crate) fn read(dir: &Path) -> Ours {
        Ours { names: named(&dir.join("ours")), told: None, posted: None, bare: None }
    }

    /// As a file with these `names` has them.
    #[cfg(test)]
    pub(crate) fn naming(names: impl IntoIterator<Item = Name>) -> Ours {
        Ours { names: Ok(names.into_iter().collect()), told: None, posted: None, bare: None }
    }

    /// What the log says of the file when the relay starts.
    pub(crate) fn begins(&self) -> String {
        let after = "It is read at the start alone: after a change this relay is to be started again";
        match &self.names {
            Ok(names) => {
                let count = names.len();
                format!(
                    "the file `ours` names {count} relays: beside others it votes only if they change no count. {after}"
                )
            }
            Err(why) => format!("this relay signs no votes: the file `ours` {why}. {after}"),
        }
    }

    fn has(&self, name: &Name) -> bool {
        self.names.as_ref().is_ok_and(|names| names.contains(name))
    }

    /// Whether this relay may sign in a decision of these `voters`: all of them are in the file, or the coins of the
    /// others change no count of votes. A set of voters counts for something when it has more than a third of all coins
    /// or more than two; whatever set of those in the file it is, both must come out the same with all the others in it
    /// as with none.
    fn beside(&self, voters: &[Weight]) -> bool {
        let (ours, others): (Vec<&Weight>, Vec<&Weight>) = voters.iter().partition(|(name, _)| self.has(name));
        if others.is_empty() {
            return true;
        }
        if ours.len() > COUNTED {
            return false;
        }
        let sum = |of: &[&Weight]| of.iter().map(|(_, coins)| u128::from(*coins)).sum::<u128>();
        let (theirs, all) = (sum(&others), sum(&ours) + sum(&others));
        let sets = ours.iter().fold(BTreeSet::from([0]), |sets: BTreeSet<u128>, (_, coins)| {
            sets.iter().flat_map(|set| [*set, set + u128::from(*coins)]).collect()
        });
        sets.iter()
            .all(|set| [1, 2].iter().all(|thirds| (3 * set > thirds * all) == (3 * (set + theirs) > thirds * all)))
    }

    /// What the log is to say at the time `at`, if anything: of those who vote after the final block `last`, when they
    /// or an hour have changed, and once of each bond among the `posted` that is no named relay's, with what part of
    /// all bonds the named ones have. `left` is for how long votes may still go on from that block, and `soon` how long
    /// a bond stands before it counts, both in seconds.
    fn says(&mut self, last: Option<&Last>, posted: &[Weight], (left, soon): (u64, u64), at: Instant) -> Vec<String> {
        let Ok(names) = &self.names else { return vec![] };
        let mut says = vec![];
        let new = |name: &Name| !names.contains(name) && self.posted.as_ref().is_none_or(|had| !had.contains(name));
        for (name, held) in posted.iter().filter(|(name, _)| new(name)) {
            let (name, held, soon) = (hex(name), coins(*held), hours(soon));
            says.push(format!(
                "{name} has a bond of {held} NLZ and is not in `ours`: it counts in {soon} at the earliest"
            ));
        }
        if !says.is_empty() || self.posted.is_none() {
            says.push(format!("of the bonds there are now, the relays in `ours` have {}", share(posted, names)));
        }
        self.posted = Some(posted.iter().map(|(name, _)| *name).filter(|name| !names.contains(name)).collect());
        let Some(Last { at: (number, _), voters, .. }) = last else { return says };
        let others: BTreeSet<Name> =
            voters.iter().map(|(name, _)| *name).filter(|name| !names.contains(name)).collect();
        let signs = self.beside(voters);
        let again = |when: &Instant| !others.is_empty() && at.duration_since(*when) >= AGAIN;
        if self.told.as_ref().is_some_and(|(told, did, when)| *told == others && *did == signs && !again(when)) {
            return says;
        }
        if self.told.is_none() {
            let on = |name: &&Name| voters.iter().chain(posted).any(|(held, _)| held == *name);
            let bare = names.iter().filter(|name| !on(name));
            says.extend(bare.map(|name| format!("{} is in `ours` and has no bond", hex(name))));
        }
        says.push(if others.is_empty() {
            format!("every relay that votes after block {number} is in `ours`: this relay votes")
        } else if signs {
            let (who, share) = (listed(&others), share(voters, names));
            format!(
                "this relay votes, beside others with too little to change a count: not in `ours`, and voting after \
                block {number}, is {who}. Those in it have {share}"
            )
        } else {
            let (who, share, left) = (listed(&others), share(voters, names), hours(left));
            format!(
                "this relay signs nothing: not in `ours`, and voting after block {number}, is {who}. Those in it have \
                {share}. Votes can go on from that block for {left} yet"
            )
        });
        self.told = Some((others, signs, at));
        says
    }

    /// What the log is to say once those in the file change that have a bond and no links for the draw, `bare` being
    /// all relays that have none.
    fn links(&mut self, bare: impl Iterator<Item = Name>) -> Option<String> {
        let names = self.names.as_ref().ok()?;
        let bare: BTreeSet<Name> = bare.filter(|name| names.contains(name)).collect();
        (self.bare.as_ref() != Some(&bare)).then(|| {
            let says = if bare.is_empty() {
                "every relay in `ours` that has a bond has links for the draw".into()
            } else {
                format!("in `ours`, with a bond and no links for the draw: {}. Their places pass by", listed(&bare))
            };
            self.bare = Some(bare);
            says
        })
    }
}

/// What part of the coins in `all` the relays of these `names` have, and whether that makes blocks final by itself.
fn share(all: &[Weight], names: &BTreeSet<Name>) -> String {
    let sum = |of: &dyn Fn(&Name) -> bool| all.iter().filter(|(name, _)| of(name)).map(|(_, held)| held).sum::<u64>();
    let (ours, all) = (sum(&|name| names.contains(name)), sum(&|_| true));
    let enough = if 3 * ours > 2 * all { "enough" } else { "TOO FEW" };
    let (part, ours, all) = (100 * ours / all.max(1), coins(ours), coins(all));
    format!("{ours} of {all} NLZ, {part} in 100, {enough} to make blocks final without the rest")
}

fn listed(names: &BTreeSet<Name>) -> String {
    names.iter().map(|name| hex(name)).collect::<Vec<_>>().join(", ")
}

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// Whether this relay may sign in the decision after the last final block of `forks` ([`Ours::beside`]), or nobody
    /// asks.
    pub(crate) fn among(&self, forks: &Forks) -> bool {
        let beside = |ours: &Ours| forks.last().is_some_and(|last| ours.beside(&last.voters));
        lock(&self.ours).as_ref().is_none_or(beside)
    }

    /// Whether `vote` proposes a block for a relay that this one signs beside and does not name: it is not taken, and
    /// that relay's turn passes by as one in which nothing was proposed. It is let go unjudged, its signature too, so
    /// whoever sent it is not blamed for that.
    pub(crate) fn passes(&self, forks: &Forks, vote: &Vote) -> bool {
        let other = || lock(&self.ours).as_ref().is_some_and(|ours| !ours.has(&vote.relay));
        self.relay.is_some() && matches!(vote.message.said, Said::Proposal(..)) && other() && self.among(forks)
    }

    /// Has the log say who else has a bond or votes, as [`Ours::says`] has it.
    pub(crate) fn watches(&self, forks: &Forks) {
        let mut ours = lock(&self.ours);
        let Some(ours) = ours.as_mut().filter(|_| self.relay.is_some()) else { return };
        let last = forks.last();
        let time = last.and_then(|last| forks.header(&last.at.1)).map_or(0, |last| last.time);
        let left = (time + money::HELD * chain::TARGET).saturating_sub(self.now());
        let places = turns::STOOD * turns::PLACE;
        let soon = if forks.state().course().is_some() { places } else { money::BACK * chain::TARGET };
        let bonds = forks.state().bonds();
        let mut says = ours.says(last, &bonds.counts(), (left, soon), Instant::now());
        if money::RELAYS_FROM != u64::MAX {
            let registered = bonds.registered();
            let bare = registered.iter().filter(|(_, held)| held.links.is_none()).map(|(_, held)| held.name);
            says.extend(ours.links(bare));
        }
        for line in says {
            eprintln!("{line}");
        }
    }
}

/// The relays that `file` names, each in a line of its own as a node's name is written ([`Node::name`]), or what is
/// wrong with it: then it names none.
fn named(file: &Path) -> Result<BTreeSet<Name>, String> {
    let mut file = File::open(file).map_err(|e| match e.kind() {
        ErrorKind::NotFound => "is not there".into(),
        _ => format!("cannot be read: {e}"),
    })?;
    #[cfg(unix)]
    if file.metadata().map_or(true, |file| std::os::unix::fs::PermissionsExt::mode(&file.permissions()) & 0o077 != 0) {
        return Err("is open to other users".into());
    }
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|e| format!("cannot be read: {e}"))?;
    let name = |(at, line): (usize, &str)| {
        let name = unhex(line).filter(|name| hex(name) == line);
        name.ok_or_else(|| format!("has no relay's name in line {}", at + 1))
    };
    let names = text.lines().enumerate().filter(|(_, line)| !line.is_empty()).map(name);
    let names = names.collect::<Result<BTreeSet<Name>, String>>()?;
    if names.is_empty() { Err("names no relay".into()) } else { Ok(names) }
}

fn hours(seconds: u64) -> String {
    format!("{}.{} hours", seconds / 3_600, seconds % 3_600 / 360)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// The last final block, the 7th, with these who vote after it.
    fn after(voters: &[Weight]) -> Last {
        Last { at: (7, [7; 64]), voters: voters.to_vec(), proof: vec![] }
    }

    #[test]
    fn a_file_with_anything_but_names_in_it_or_that_others_may_read_names_no_relay() {
        let dir = std::env::temp_dir().join(format!("coin-node-{}-ours", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (one, two) = (hex(&[0xa1; 32]), hex(&[0xb2; 32]));
        let read = |text: &[u8]| {
            fs::write(dir.join("ours"), text).unwrap();
            #[cfg(unix)]
            fs::set_permissions(dir.join("ours"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
            Ours::read(&dir).names
        };
        assert_eq!(Ours::read(&dir).names, Err("is not there".into()));
        assert_eq!(read(format!("{one}\r\n\n{two}").as_bytes()), Ok([[0xa1; 32], [0xb2; 32]].into()));
        for line in
            [&one[1..], &one.to_uppercase(), &format!(" {one}"), &format!("{one} {two}"), &format!("+1{}", &one[2..])]
        {
            assert_eq!(read(format!("{two}\n{line}\n").as_bytes()), Err("has no relay's name in line 2".into()));
        }
        assert_eq!([read(b""), read(b"\n\n")], [Err("names no relay".into()), Err("names no relay".into())]);
        assert!(read(&[0xff; 64]).unwrap_err().starts_with("cannot be read"));
        #[cfg(unix)]
        for mode in [0o604, 0o640, 0o620] {
            read(one.as_bytes()).unwrap();
            fs::set_permissions(dir.join("ours"), std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
            assert_eq!(Ours::read(&dir).names, Err("is open to other users".into()));
        }
        fs::remove_file(dir.join("ours")).unwrap();
        fs::create_dir(dir.join("ours")).unwrap();
        assert!(Ours::read(&dir).names.is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Red if the others may have one coin more or one less than those that change no count.
    #[test]
    fn a_relay_votes_beside_others_up_to_the_last_coin_that_changes_no_count() {
        let name = |n: usize| [u8::try_from(n).unwrap(); 32];
        let beside = |ours: &[u64], others: &[u64]| {
            let list: Vec<Weight> = ours.iter().chain(others).enumerate().map(|(n, coins)| (name(n), *coins)).collect();
            Ours::naming((0..ours.len()).map(name)).beside(&list)
        };
        // The most that others may have, and with none of them named it is nothing.
        for (ours, most) in [
            (&[20, 20, 20, 20, 1][..], 8),
            (&[20, 20, 20, 20], 9),
            (&[20, 20, 20, 1], 0),
            (&[20, 20, 20], 0),
            (&[20, 20, 1], 18),
            (&[25, 20, 20, 20, 1], 3),
            (&[], 0),
        ] {
            assert!(beside(ours, &[]) && beside(ours, &[most]), "{ours:?}");
            assert!((most + 1..200).all(|more| !beside(ours, &[more])), "{ours:?}");
            assert!(!beside(ours, &[most, 1]) && beside(ours, &[most / 2, most - most / 2]), "all of them together");
        }
        // As it says: whoever votes, in the file or not, the count is the one of those in it.
        let (four, two, all) = ([7, 7, 2, 1], [1, 1], 19);
        assert!(beside(&four, &two));
        for set in 0..64u32 {
            let coins = |from: usize, of: &[u64]| {
                of.iter().enumerate().filter(|(n, _)| set >> (from + n) & 1 == 1).map(|(_, coins)| coins).sum::<u64>()
            };
            let (ours, theirs) = (coins(0, &four), coins(4, &two));
            assert!([1, 2].iter().all(|n| (3 * ours > n * all) == (3 * (ours + theirs) > n * all)), "{set}");
        }
        // Coins that a sum of 64 bits could not hold, and more names than are counted.
        assert!(!beside(&[u64::MAX, u64::MAX], &[u64::MAX]) && beside(&[u64::MAX, u64::MAX], &[1]));
        assert!(beside(&[1_000; COUNTED - 1], &[1]) && !beside(&[1_000; COUNTED + 1], &[1]));
        assert!(beside(&[1_000; COUNTED + 1], &[]));
        let unread = Ours { names: Err(String::new()), told: None, posted: None, bare: None };
        assert!(!unread.beside(&[(name(1), 1)]));
    }

    /// The log says which it is, and at once when it turns from one to the other.
    #[test]
    fn the_log_tells_votes_beside_others_from_none() {
        let [one, two, other] = [1, 2, 3].map(|n| [n; 32]);
        let mut ours = Ours::naming([one, two]);
        let at = Instant::now();
        let mut says = |coins: u64| {
            let list = [(one, 20), (two, 20), (other, coins)];
            ours.says(Some(&after(&list)), &list, (36_000, 5_400), at)
        };
        assert!(says(19).pop().unwrap().starts_with("this relay votes, beside others"));
        assert_eq!(says(18), Vec::<String>::new());
        assert!(says(20).pop().unwrap().starts_with("this relay signs nothing"));
        assert!(says(19).pop().unwrap().contains(&hex(&other)));
    }

    #[test]
    fn another_relay_s_bond_is_told_of_before_it_counts_and_once_and_its_vote_each_hour() {
        let [one, two, other, unknown] = [1, 2, 3, 4].map(|n| [n; 32]);
        let (mut ours, start) = (Ours::naming([one, two, unknown]), Instant::now());
        let mut says = |voters: Option<&[Weight]>, posted: &[Weight], hour: u32| {
            ours.says(voters.map(after).as_ref(), posted, (36_000, 5_400), start + hour * AGAIN)
        };
        let (known, all) = ([(one, money::COIN), (two, money::COIN)], [(one, 1), (two, 1), (other, 1)]);
        let share = says(None, &known, 0);
        assert!(share.len() == 1 && share[0].contains("have 2 of 2 NLZ, 100 in 100, enough"), "{share:?}");
        assert!(says(None, &known, 0).is_empty(), "at the start alone");
        let first = says(Some(&known), &known, 0);
        assert!(first[0].starts_with(&hex(&unknown)) && first[1].ends_with("this relay votes") && first.len() == 2);
        assert!(says(Some(&known), &known, 9).is_empty(), "no news");
        let posted = [known.as_slice(), &[(other, 2 * money::COIN)]].concat();
        let bond = says(Some(&known), &posted, 9);
        assert!(bond.len() == 2 && bond[0].contains("a bond of 2 NLZ") && bond[0].contains("in 1.5 hours"), "{bond:?}");
        assert!(bond[1].contains("have 2 of 4 NLZ, 50 in 100, TOO FEW"), "{bond:?}");
        assert!(says(Some(&known), &posted, 9).is_empty(), "told once");
        let stops = says(Some(&all), &posted, 9);
        assert!(stops.len() == 1 && stops[0].contains(&hex(&other)), "{stops:?}");
        assert!(stops[0].contains("66 in 100") && stops[0].contains("TOO FEW"), "two thirds are not more than that");
        assert!(stops[0].contains("for 10.0 hours"));
        assert_eq!(says(Some(&all), &posted, 9), Vec::<String>::new());
        assert_eq!(says(Some(&all), &posted, 10), stops, "an hour later");
        let more = says(Some(&[(one, 2), (two, 1), (other, 1)]), &posted, 11);
        assert!(more[0].contains("75 in 100") && more[0].contains("enough"));
        // Its bond is gone and it is off the list; a new one is told of again.
        assert!(says(Some(&known), &known, 11)[0].ends_with("this relay votes"));
        assert_eq!(says(Some(&known), &posted, 11), bond);
    }

    #[test]
    fn a_relay_in_the_file_without_links_is_told_of_until_each_has_them() {
        let [one, two, other] = [1, 2, 3].map(|n| [n; 32]);
        let mut ours = Ours::naming([one, two]);
        let mut says = |bare: &[Name]| ours.links(bare.iter().copied());
        let first = says(&[one, two, other]).unwrap();
        assert!(first.contains(&hex(&one)) && first.contains(&hex(&two)) && !first.contains(&hex(&other)));
        assert_eq!(says(&[one, two]), None, "told once");
        assert!(!says(&[two, other]).unwrap().contains(&hex(&one)));
        assert!(says(&[other]).unwrap().starts_with("every relay in `ours`"));
        assert_eq!(says(&[]), None);
        assert!(says(&[one]).unwrap().contains(&hex(&one)), "one that came later");
    }
}
