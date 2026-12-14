//! The client's guards (`docs/network.md`, section 2 rule 5 and section 15 rule 3): three relays kept in the file
//! `state` of the data directory, each for 60 days from when it was drawn, and the first that counts, is apart from
//! the exit and answers is the one used. A guard is dropped sooner only when the network's word on it changes: its
//! relay no longer among those most nodes list, for 20 days, or `ExcludeNodes` naming it. Being down is no reason:
//! a party that can cut a client's link to its guard would otherwise make it draw again, and again, until it draws
//! one of the party's. The time a guard was drawn is kept moved back by up to a tenth of its term, so the file does
//! not say when the client first ran. While the launch rule holds (`peer::launch`) a guard is drawn from the launch
//! guards alone and any other is dropped, so a client whose launch guards do not answer stops (fails closed).

use std::collections::HashSet;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use peer::Notice;

use crate::log::Severity::{Info, Notice as Told};
use crate::{apart, hex, log, name, random, store};

/// How many guards are kept.
const KEPT: usize = 3;
/// How long a guard is kept from when it was drawn: 60 days.
const TERM: u64 = 60 * 86_400;
/// How long a guard whose relay is not listed is kept, Tor's `REMOVE_UNLISTED_GUARDS_AFTER`: 20 days.
const UNLISTED: u64 = 20 * 86_400;

/// A guard: its relay's name, when it was drawn (moved back), and when its relay was last among those that count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    /// The relay's name.
    pub name: [u8; 32],
    added: u64,
    listed: u64,
}

/// The guards in `file`, in the order they are tried; none if there is no file yet.
///
/// # Errors
/// If the file cannot be read, or a line is not a guard.
pub fn load(file: &Path) -> io::Result<Vec<Guard>> {
    let text = match fs::read_to_string(file) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        text => text?,
    };
    let lines = text.lines().enumerate().filter(|(_, line)| !line.trim().is_empty());
    lines
        .map(|(at, line)| {
            let why = format!("{}: line {}: not a guard", file.display(), at + 1);
            guard(line).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, why))
        })
        .collect()
}

/// Writes the guards to `file`, whole or not at all.
///
/// # Errors
/// If the file cannot be written.
pub fn save(file: &Path, guards: &[Guard]) -> io::Result<()> {
    let line = |guard: &Guard| format!("Guard {} added={} listed={}\n", hex(&guard.name), guard.added, guard.listed);
    store(file, guards.iter().map(line).collect::<String>().as_bytes())
}

/// The guards to keep at `now` among the relays that count: those listed marked so; those past their term, unlisted
/// for 20 days or `excluded` dropped; and new ones drawn to fill the list, each apart from those kept.
#[must_use]
pub fn kept(mut guards: Vec<Guard>, notices: &[Notice], excluded: &[[u8; 32]], now: u64) -> Vec<Guard> {
    let listed: HashSet<[u8; 32]> = notices.iter().map(|notice| keys::node_name(&notice.key)).collect();
    for guard in &mut guards {
        if listed.contains(&guard.name) {
            guard.listed = now;
        }
    }
    guards.retain(|guard| {
        let why = if excluded.contains(&guard.name) {
            "ExcludeNodes names it"
        } else if peer::launch::on(now) && !peer::launch::listed(&guard.name) {
            "it is not a launch guard"
        } else if now >= guard.added.saturating_add(TERM) {
            "its 60 days are out"
        } else if now >= guard.listed.saturating_add(UNLISTED) {
            "its relay has not been listed for 20 days"
        } else {
            return true;
        };
        log::say(Told, &format!("a guard was dropped: {why}"));
        false
    });
    while guards.len() < KEPT {
        let held: Vec<&Notice> = notices.iter().filter(|notice| had(&guards, notice)).collect();
        let open: Vec<&Notice> = notices
            .iter()
            .filter(|notice| !had(&guards, notice) && !excluded.contains(&keys::node_name(&notice.key)))
            .filter(|notice| held.iter().all(|guard| apart(notice, guard)))
            .collect();
        if open.is_empty() {
            break;
        }
        let lot = u64::from_le_bytes(random());
        let drawn = if peer::launch::on(now) {
            let names: Vec<[u8; 32]> = open.iter().map(|notice| keys::node_name(&notice.key)).collect();
            let Some(name) = peer::launch::drawn(&names, lot) else { break };
            let Some(drawn) = open.iter().find(|notice| keys::node_name(&notice.key) == name) else { break };
            *drawn
        } else {
            open[usize::try_from(lot % open.len() as u64).unwrap_or_default()]
        };
        let back = u64::from_le_bytes(random()) % (TERM / 10);
        guards.push(Guard { name: keys::node_name(&drawn.key), added: now.saturating_sub(back), listed: now });
        log::say(Info, "a guard was drawn");
    }
    guards
}

/// The time now, in seconds since 1970.
#[must_use]
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// Whether `notice` is one of the guards'.
fn had(guards: &[Guard], notice: &Notice) -> bool {
    guards.iter().any(|guard| guard.name == keys::node_name(&notice.key))
}

/// A line of the file: `Guard <name> added=<time> listed=<time>`.
fn guard(line: &str) -> Option<Guard> {
    let mut words = line.split_whitespace();
    if words.next()? != "Guard" {
        return None;
    }
    let name = name(words.next()?).ok()?;
    let added = words.next()?.strip_prefix("added=")?.parse().ok()?;
    let listed = words.next()?.strip_prefix("listed=")?.parse().ok()?;
    words.next().is_none().then_some(Guard { name, added, listed })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    const NOW: u64 = 2_000_000_000;
    const DAY: u64 = 86_400;

    fn relay(key: u8, ip: [u8; 4]) -> Notice {
        Notice {
            key: Box::new(std::array::from_fn(|_| key)),
            bond: ([key; 64], 0),
            place: SocketAddr::from((ip, 18445)),
            hub: 18446,
            route: std::array::from_fn(|_| key),
            time: NOW,
            signature: Box::new(std::array::from_fn(|_| key)),
        }
    }

    fn relays() -> Vec<Notice> {
        (1..=6).map(|at| relay(at, [10, at, 0, 1])).collect()
    }

    #[test]
    fn three_guards_are_drawn_apart_and_kept() {
        let notices = relays();
        let guards = kept(Vec::new(), &notices, &[], NOW);
        assert_eq!(guards.len(), KEPT);
        let mut names: Vec<[u8; 32]> = guards.iter().map(|guard| guard.name).collect();
        names.dedup();
        assert_eq!(names.len(), KEPT);
        assert!(guards.iter().all(|guard| guard.added <= NOW && guard.added > NOW - TERM / 10));
        let again: Vec<[u8; 32]> =
            kept(guards.clone(), &notices, &[], NOW + DAY).iter().map(|guard| guard.name).collect();
        assert_eq!(again, guards.iter().map(|guard| guard.name).collect::<Vec<_>>());
        let near = [relay(1, [10, 9, 0, 1]), relay(2, [10, 9, 0, 2]), relay(3, [10, 9, 0, 3])];
        assert_eq!(kept(Vec::new(), &near, &[], NOW).len(), 1);
    }

    #[test]
    fn a_guard_goes_at_its_term_unlisted_or_excluded_never_for_being_down() {
        let notices = relays();
        let guards = kept(Vec::new(), &notices, &[], NOW);
        let first = guards[0].name;
        let later = kept(guards.clone(), &notices, &[], NOW + TERM);
        assert!(later.iter().all(|guard| !guards.contains(guard)));
        let without: Vec<Notice> =
            relays().into_iter().filter(|notice| keys::node_name(&notice.key) != first).collect();
        assert_eq!(kept(guards.clone(), &without, &[], NOW + 19 * DAY)[0].name, first);
        assert!(kept(guards.clone(), &without, &[], NOW + 21 * DAY).iter().all(|guard| guard.name != first));
        let excluded = kept(guards.clone(), &notices, &[first], NOW + DAY);
        assert!(excluded.iter().all(|guard| guard.name != first));
        assert_eq!(excluded.len(), KEPT);
    }

    #[test]
    fn while_the_launch_rule_holds_only_launch_guards_are_kept_or_drawn() {
        let during = peer::launch::END - DAY;
        if !peer::launch::on(during) {
            return;
        }
        let guards = kept(Vec::new(), &relays(), &[], NOW);
        assert_eq!(guards.len(), KEPT);
        assert_eq!(kept(guards, &relays(), &[], during), Vec::new());
    }

    #[test]
    fn the_state_file_reads_back() {
        let file = std::env::temp_dir().join(format!("nlz-state-{}", std::process::id()));
        let guards = kept(Vec::new(), &relays(), &[], NOW);
        save(&file, &guards).unwrap();
        assert_eq!(load(&file).unwrap(), guards);
        fs::write(&file, "Guard 00 added=1 listed=1\n").unwrap();
        assert!(load(&file).is_err());
        fs::remove_file(&file).unwrap();
        assert_eq!(load(&file).unwrap(), Vec::new());
    }
}
