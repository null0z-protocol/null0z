//! Whom a relay votes with on the public test network while final blocks are tried there (spec: "Network", final
//! blocks): it signs nothing in a decision whose list has a relay that is not in the file `ours` of its directory. This
//! is a setting of the relay's own and no rule of the chain: no block is judged by it.

use crate::{Node, hex, lock, unhex};
use forks::{Forks, Last};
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

/// The relays that this one votes with, and what the log was told of others.
pub(crate) struct Ours {
    /// Those in the file, or what is wrong with it.
    names: Result<BTreeSet<Name>, String>,
    /// The others on the list when the log last told of it, and when that was.
    told: Option<(BTreeSet<Name>, Instant)>,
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
                format!("the file `ours` names {} relays, and this one votes with no other. {after}", names.len())
            }
            Err(why) => format!("this relay signs no votes: the file `ours` {why}. {after}"),
        }
    }

    fn has(&self, name: &Name) -> bool {
        self.names.as_ref().is_ok_and(|names| names.contains(name))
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
        let again = |when: &Instant| !others.is_empty() && at.duration_since(*when) >= AGAIN;
        if self.told.as_ref().is_some_and(|(told, when)| *told == others && !again(when)) {
            return says;
        }
        if self.told.is_none() {
            let on = |name: &&Name| voters.iter().chain(posted).any(|(held, _)| held == *name);
            let bare = names.iter().filter(|name| !on(name));
            says.extend(bare.map(|name| format!("{} is in `ours` and has no bond", hex(name))));
        }
        says.push(if others.is_empty() {
            format!("every relay that votes after block {number} is in `ours`: this relay votes")
        } else {
            let (who, share, left) = (listed(&others), share(voters, names), hours(left));
            format!(
                "this relay signs nothing: not in `ours`, and voting after block {number}, is {who}. Those in it have \
                {share}. Votes can go on from that block for {left} yet"
            )
        });
        self.told = Some((others, at));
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
    /// Whether this relay may sign in the decision after the last final block of `forks`: whoever votes in it is named,
    /// or nobody asks.
    pub(crate) fn among(&self, forks: &Forks) -> bool {
        let named = |ours: &Ours| forks.last().is_some_and(|last| last.voters.iter().all(|(name, _)| ours.has(name)));
        lock(&self.ours).as_ref().is_none_or(named)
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
