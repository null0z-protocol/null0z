//! Checks that a relay relays (spec: "Who judges a relay down").
//!
//! At the first block of each stretch of `money::STRETCH` blocks, every registered relay draws one of the others to
//! check, by a lot only it can draw: its next step down the chain of checks its word to hold the bond carries
//! (`keys::Identity::step`), mixed with that block's ID. No one else knows the pair until the checker's report, in a
//! block of the next stretch, opens that step; the chain hashes it up to the last step it knows of the checker, and
//! draws the lot again. No miner can grind a lot from a secret it does not know.
//!
//! When the reports' stretch closes, each counts: for the relay checked, a pass if its checker said it passed; for
//! the checker, the report it owed. A relay's pay of a period follows that count ([`Checks::earned`]): 90% or more
//! the whole pay, less that share of it, and a relay no report judged nothing. The period keeps too the least each
//! relay counted as its blocks came ([`Checks::hold`]), which the pay is reckoned on.
//!
//! Wire format of a report, little-endian: key 2,592 | stretch u64 | step 32 | name 32 | passed u8 | signature 4,627.

use hash::{Digest, Tag, hash};
use keys::{STEPS, T_KEY, T_SIGNATURE, check_step};
use std::collections::BTreeMap;
use tx::take;

/// A relay's name: the first half of its lasting key's hash (`keys::node_name`).
pub type Name = [u8; 32];

/// The stretches whose checks a period counts: a relay registered the whole period owes a report in each.
pub const STRETCHES: u64 = money::WEEK / money::STRETCH;

/// The most steps a report may hash up to the checker's last known one: a relay silent longer takes a word with a new
/// chain (`tx::Bond::Rename`). It bounds what a block's reports cost to check.
pub const SKIPS: u64 = 2 * STRETCHES;

/// A checker's word on the relay its lot drew in one stretch.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Report {
    /// The checker's lasting key: its name is the first half of this key's hash.
    pub key: Box<[u8; T_KEY]>,
    /// The stretch the check was made in: the first block's height divided by `money::STRETCH`.
    pub stretch: u64,
    /// The checker's step for that stretch, which drew its lot.
    pub step: [u8; 32],
    /// The relay checked.
    pub name: Name,
    /// Whether its answer came.
    pub passed: bool,
    /// The lasting key's signature over [`Report::signed`].
    pub signature: Box<[u8; T_SIGNATURE]>,
}

impl Report {
    /// What the lasting key signs: the stretch, the step and what was found, and the network.
    #[must_use]
    pub fn signed(&self) -> Digest {
        let found = [&self.name[..], &[u8::from(self.passed)]].concat();
        hash(Tag::Report, &[tx::NETWORK, &self.stretch.to_le_bytes(), &self.step, &found])
    }

    /// The wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let found = [&self.name[..], &[u8::from(self.passed)]].concat();
        [&self.key[..], &self.stretch.to_le_bytes(), &self.step, &found, &self.signature[..]].concat()
    }

    /// A report from exactly its wire bytes.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Report> {
        let b = &mut b;
        let (key, stretch) = (Box::new(*take(b)?), u64::from_le_bytes(*take(b)?));
        let (step, name, passed, signature) = (*take(b)?, *take(b)?, flag(b)?, Box::new(*take(b)?));
        b.is_empty().then_some(Report { key, stretch, step, name, passed, signature })
    }
}

/// A relay's chain of checks as the chain knows it: the top its word carried, the word's time, which seeds it
/// (`keys::Identity::step`), the stretch it was first in a field at, and the last step a report opened.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Chain {
    /// The top, `c_STEPS`.
    pub top: [u8; 32],
    /// The word's time.
    pub until: u64,
    /// The stretch it was first in a field at: its step for a stretch `k` is `c_(STEPS - 1 - (k - from))`.
    pub from: u64,
    /// The last step opened and its index, the top at first.
    pub last: (u32, [u8; 32]),
}

impl Chain {
    /// The index of the step that draws the lot of `stretch`, or `None` before its first or past its last.
    #[must_use]
    pub fn index(&self, stretch: u64) -> Option<u32> {
        let down = u32::try_from(stretch.checked_sub(self.from)?).ok()?;
        (STEPS - 1).checked_sub(down)
    }

    /// Whether a report may open `step` at `index`: below the last opened by at most [`SKIPS`], and hashing up to it.
    fn opens(&self, name: &Name, index: u32, step: &[u8; 32]) -> bool {
        let Some(skip) = self.last.0.checked_sub(index).filter(|skip| (1..=SKIPS).contains(&u64::from(*skip))) else {
            return false;
        };
        (0..skip).fold(*step, |c, _| check_step(name, &c)) == self.last.1
    }
}

/// The relay the lot of `step` draws, in the stretch whose first block's ID is `id`, from `field`, the relays registered
/// at that block in order of name, for the checker `by`: one of the others, or none if there is no other.
#[must_use]
pub fn lot(step: &[u8; 32], id: &Digest, field: &[Name], by: &Name) -> Option<Name> {
    let others: Vec<&Name> = field.iter().filter(|name| *name != by).collect();
    let lot = u64::from_le_bytes(*hash(Tag::Lot, &[step, id]).first_chunk()?);
    let pick = usize::try_from(lot.checked_rem(others.len() as u64)?).ok()?;
    (others.len() < field.len()).then(|| *others[pick])
}

/// What the chain knows of the checks: the field of this stretch and of the one before, whose reports blocks take
/// now, each relay's chain of checks, and each relay's count of the period.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Checks {
    /// This stretch: its first block's ID and its field, the relays registered then in order of name.
    now: (Digest, Vec<Name>),
    /// The stretch before: its first block's ID and field, and each report taken of it, by checker, of the relay
    /// checked and whether it passed.
    before: (Digest, Vec<Name>, Vec<(Name, Name, bool)>),
    /// Each relay's chain of checks.
    chains: BTreeMap<Name, Chain>,
    /// The chain a relay's later word replaced at this stretch's first block: its report of the stretch before is
    /// still to come by it.
    retired: BTreeMap<Name, Chain>,
    /// Each relay's count of the period.
    tally: BTreeMap<Name, Count>,
    /// The least each relay held as a block of the period came ([`Checks::hold`]).
    least: BTreeMap<Name, u64>,
}

impl Default for Checks {
    fn default() -> Self {
        let (chains, retired, tally, least) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
        Checks { now: ([0; 64], vec![]), before: ([0; 64], vec![], vec![]), chains, retired, tally, least }
    }
}

/// A relay's count of a period: what its pay follows ([`Checks::earned`]).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Count {
    /// Checks of it its checkers reported passed.
    pub passed: u64,
    /// Checks of it its checkers reported.
    pub judged: u64,
    /// Stretches it was in a field of two or more at.
    pub stretches: u64,
    /// Reports it made as a checker.
    pub made: u64,
    /// Reports it owed as a checker: one a stretch it was in such a field at.
    pub owed: u64,
}

impl Checks {
    /// Takes block `height`, whose ID is `id`, with its `reports`, while the relays `relays` are registered, each by
    /// name with the top and time of its word ([`crate::Bonds::chains`]). Says whether every report counts
    /// ([`Checks::count`]) and is signed by its checker.
    pub fn take(&mut self, height: u64, id: &Digest, relays: &[(Name, [u8; 32], u64)], reports: &[Report]) -> bool {
        self.turn(height, id, relays);
        reports.iter().all(|report| self.reported(height, report))
    }

    /// Whether `report`, in a block at `height`, counts ([`Checks::count`]) and is signed by its checker.
    pub fn reported(&mut self, height: u64, report: &Report) -> bool {
        self.count(height, report) && keys::report_verify(&report.key, &report.signed(), &report.signature)
    }

    /// The first step of [`Checks::take`]: a new period starts its tally again, and a new stretch closes the
    /// reports of the one two before and takes its field.
    pub fn turn(&mut self, height: u64, id: &Digest, relays: &[(Name, [u8; 32], u64)]) {
        if height % money::WEEK == 1 {
            // The block before paid the period.
            self.tally.clear();
            self.least.clear();
        }
        if height == 0 || !height.is_multiple_of(money::STRETCH) {
            return;
        }
        // A stretch is counted whole when it closes, so a period counts each pass with the check it passes. A report
        // left out counts against its checker's reports, not the relay's passes: checkers or miners leaving reports
        // out cut no honest relay's pay.
        let mut field: Vec<Name> = relays.iter().map(|(name, ..)| *name).collect();
        field.sort_unstable();
        field.dedup();
        let (id_before, field_before) = std::mem::replace(&mut self.now, (*id, field));
        let (_, closed, taken) = std::mem::replace(&mut self.before, (id_before, field_before, vec![]));
        if closed.len() > 1 {
            for name in &closed {
                let count = self.tally.entry(*name).or_default();
                (count.stretches, count.owed) = (count.stretches + 1, count.owed + 1);
            }
        }
        for (by, checked, passed) in taken {
            self.tally.entry(by).or_default().made += 1;
            let of = self.tally.entry(checked).or_default();
            (of.passed, of.judged) = (of.passed + u64::from(passed), of.judged + 1);
        }
        // A chain is the one its first field saw until a word of a later time brings another: a step once opened
        // opens every one above it, so an older word's chain is never taken again, and none is drawn by twice.
        let stretch = height / money::STRETCH;
        self.retired.clear();
        for &(name, top, until) in relays {
            if self.chains.get(&name).is_none_or(|chain| until > chain.until) {
                let chain = Chain { top, until, from: stretch, last: (STEPS, top) };
                if let Some(old) = self.chains.insert(name, chain) {
                    self.retired.insert(name, old);
                }
            }
        }
    }

    /// The second step of [`Checks::take`], but for the signature: counts `report` in block `height`. It counts if
    /// it is of the stretch before, its checker was in that stretch's field, its step is the checker's for that
    /// stretch and hashes up to the last it opened, and the lot of that step drew the relay it names. Says whether it
    /// counts; one that does not changes nothing.
    pub fn count(&mut self, height: u64, report: &Report) -> bool {
        let by = keys::node_name(&report.key);
        let (id, field, taken) = &mut self.before;
        let newer = self.chains.get(&by).is_some_and(|chain| chain.from > report.stretch);
        let Some(chain) = (if newer { self.retired.get_mut(&by) } else { self.chains.get_mut(&by) }) else {
            return false;
        };
        let Some(index) = chain.index(report.stretch) else { return false };
        let fits = (height / money::STRETCH).checked_sub(1) == Some(report.stretch)
            && field.binary_search(&by).is_ok()
            && chain.opens(&by, index, &report.step)
            && lot(&report.step, id, field, &by) == Some(report.name);
        if fits {
            chain.last = (index, report.step);
            taken.push((by, report.name, report.passed));
        }
        fits
    }

    /// Whether `report` would count in block `height`, but for its signature: what a node holds for the blocks it
    /// mines.
    #[must_use]
    pub fn fits(&self, height: u64, report: &Report) -> bool {
        let mut checks = self.clone();
        checks.turn(height, &[0; 64], &[]);
        checks.count(height, report)
    }

    /// This stretch's first block's ID and its field: what a relay draws its lot from.
    #[must_use]
    pub fn stretch(&self) -> (&Digest, &[Name]) {
        (&self.now.0, &self.now.1)
    }

    /// The relay `name`'s chain of checks.
    #[must_use]
    pub fn chain(&self, name: &Name) -> Option<&Chain> {
        self.chains.get(name)
    }

    /// The relay `name`'s count of the period.
    #[must_use]
    pub fn tally(&self, name: &Name) -> Count {
        self.tally.get(name).copied().unwrap_or_default()
    }

    /// Whether any relay passed a check this period. If none did it says nothing of a relay: the checks themselves are
    /// at fault, by a release or by a way that carries no packet.
    #[must_use]
    pub fn any_passed(&self) -> bool {
        self.tally.values().any(|count| count.passed > 0)
    }

    /// Takes `registered`, each relay registered as a block comes with what it counts ([`crate::Bonds::counts`]), after
    /// [`Checks::take`] of block `height`: each one's least of the period is what it counts now if that is less, and
    /// a relay not registered now counts nothing. A relay registered after the period's first block counts nothing
    /// in it: starting from what it brought, a name registered for a period's last block and freed through a channel
    /// after it counted as a relay that held its bond all period, in the bond's controller and in the total the
    /// others' pay is scaled by. Pay and the bond's controller follow the least ([`crate::counted`]).
    pub fn hold(&mut self, height: u64, registered: &[(Name, u64)]) {
        let now: BTreeMap<Name, u64> = registered.iter().copied().collect();
        for (name, least) in &mut self.least {
            *least = (*least).min(now.get(name).copied().unwrap_or(0));
        }
        let first = height % money::WEEK == 1;
        for (name, value) in now {
            self.least.entry(name).or_insert(if first { value } else { 0 });
        }
    }

    /// The least the relay `name` counted as each block of the period came ([`Checks::hold`]); nothing if it was not
    /// registered through all of it.
    #[must_use]
    pub fn least(&self, name: &Name) -> u64 {
        self.least.get(name).copied().unwrap_or(0)
    }

    /// Of `each`, what the relay `name` has earned this period: `each` times three shares, each whole at 90% or
    /// more (provisional): the checks of it reported that it passed; the reports it owed that it made, whole if it
    /// owed none; and the stretches it was in a field at out of a whole period's (`STRETCHES`), so a bond held two
    /// stretches is paid for two. A relay no report judged earns nothing: silence is not work. With every checker
    /// reporting, a relay is judged by none in a stretch about once in e, and by none in a whole period of 24 less than
    /// once in 10^10.
    #[must_use]
    pub fn earned(&self, name: &Name, each: u64) -> u64 {
        let count = self.tally(name);
        let share = |done: u64, of: u64| if done * 10 >= of * 9 { (1, 1) } else { (u128::from(done), u128::from(of)) };
        let shares =
            [share(count.passed, count.judged), share(count.made, count.owed), share(count.stretches, STRETCHES)];
        let (num, den) = shares.iter().fold((u128::from(each), 1), |(num, den), (n, d)| (num * n, den * d));
        if count.judged == 0 { 0 } else { u64::try_from(num / den).unwrap_or(0) }
    }

    /// The checks as bytes, for a node or wallet to save.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let names = |names: &[Name]| [&(names.len() as u64).to_le_bytes()[..], &names.concat()].concat();
        let mut b = [&self.now.0[..], &names(&self.now.1), &self.before.0, &names(&self.before.1)].concat();
        b.extend((self.before.2.len() as u64).to_le_bytes());
        for (by, checked, passed) in &self.before.2 {
            b.extend([&by[..], checked, &[u8::from(*passed)]].concat());
        }
        for chains in [&self.chains, &self.retired] {
            b.extend((chains.len() as u64).to_le_bytes());
            for (name, chain) in chains {
                let numbers = [chain.until.to_le_bytes(), chain.from.to_le_bytes()].concat();
                b.extend([&name[..], &chain.top, &numbers, &chain.last.0.to_le_bytes(), &chain.last.1].concat());
            }
        }
        b.extend((self.tally.len() as u64).to_le_bytes());
        for (name, count) in &self.tally {
            b.extend(name);
            for n in [count.passed, count.judged, count.stretches, count.made, count.owed] {
                b.extend(n.to_le_bytes());
            }
        }
        b.extend((self.least.len() as u64).to_le_bytes());
        self.least.iter().for_each(|(name, least)| b.extend([&name[..], &least.to_le_bytes()].concat()));
        b
    }

    /// The checks [`Checks::encode`] wrote, taken from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Checks> {
        let number = |b: &mut &[u8]| Some(u64::from_le_bytes(*take(b)?));
        let names = |b: &mut &[u8]| (0..number(b)?).map(|_| take(b).copied()).collect::<Option<Vec<Name>>>();
        let now = (*take(b)?, names(b)?);
        let (id, field) = (*take(b)?, names(b)?);
        let taken = (0..number(b)?).map(|_| Some((*take(b)?, *take(b)?, flag(b)?))).collect::<Option<_>>()?;
        let chain = |b: &mut &[u8]| {
            let (top, until, from) = (*take(b)?, number(b)?, number(b)?);
            Some(Chain { top, until, from, last: (u32::from_le_bytes(*take(b)?), *take(b)?) })
        };
        let chains = (0..number(b)?).map(|_| Some((*take(b)?, chain(b)?))).collect::<Option<_>>()?;
        let retired = (0..number(b)?).map(|_| Some((*take(b)?, chain(b)?))).collect::<Option<_>>()?;
        let count = |b: &mut &[u8]| {
            Some(Count {
                passed: number(b)?,
                judged: number(b)?,
                stretches: number(b)?,
                made: number(b)?,
                owed: number(b)?,
            })
        };
        let tally = (0..number(b)?).map(|_| Some((*take(b)?, count(b)?))).collect::<Option<_>>()?;
        let least = (0..number(b)?).map(|_| Some((*take(b)?, number(b)?))).collect::<Option<_>>()?;
        Some(Checks { now, before: (id, field, taken), chains, retired, tally, least })
    }
}

/// One byte that is 0 or 1.
fn flag(b: &mut &[u8]) -> Option<bool> {
    match take::<1>(b)? {
        [0] => Some(false),
        [1] => Some(true),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use money::STRETCH;

    const UNTIL: u64 = 100;

    fn relay(seed: u8) -> (keys::Identity, Name) {
        let identity = keys::Identity::new([seed; 32]);
        let name = keys::node_name(identity.key());
        (identity, name)
    }

    /// The relays as a block's registry gives them: each with the top of its word's chain and the word's time.
    pub(crate) fn chains(relays: &[&keys::Identity]) -> Vec<(Name, [u8; 32], u64)> {
        relays.iter().map(|by| (keys::node_name(by.key()), *by.step(UNTIL, STEPS), UNTIL)).collect()
    }

    fn signed(by: &keys::Identity, stretch: u64, step: [u8; 32], name: Name, passed: bool) -> Report {
        let (key, signature) = (Box::new(*by.key()), Box::new([0; T_SIGNATURE]));
        let mut report = Report { key, stretch, step, name, passed, signature };
        report.signature = Box::new(by.report(&report.signed(), [7; 32]));
        report
    }

    /// The report `by` makes on the relay its lot drew in `stretch`, which `checks` is at the start of.
    pub(crate) fn report(checks: &Checks, by: &keys::Identity, stretch: u64, passed: bool) -> Report {
        let name = keys::node_name(by.key());
        let chain = checks.chain(&name).unwrap();
        let step = *by.step(chain.until, chain.index(stretch).unwrap());
        let (id, field) = checks.stretch();
        signed(by, stretch, step, lot(&step, id, field, &name).unwrap(), passed)
    }

    #[test]
    fn a_checker_draws_by_a_step_of_its_own_that_its_report_opens() {
        let ((a, na), (b, nb), (c, nc)) = (relay(1), relay(2), relay(3));
        let relays = chains(&[&a, &b, &c]);
        let mut checks = Checks::default();
        checks.turn(STRETCH, &[9; 64], &relays);
        let made = report(&checks, &a, 1, true);
        assert!([nb, nc].contains(&made.name), "one of the others");
        assert_eq!(Report::decode(&made.encode()), Some(made.clone()));
        let before = checks.clone();
        assert!(!checks.clone().take(STRETCH + 1, &[0; 64], &relays, std::slice::from_ref(&made)), "not yet");
        assert!(checks.fits(2 * STRETCH, &made) && !checks.fits(3 * STRETCH, &made), "in the stretch after only");
        let other = if made.name == nb { nc } else { nb };
        let step = *a.step(UNTIL, STEPS - 2);
        let refused = [
            signed(&a, 1, made.step, other, true),   // a relay its lot did not draw
            signed(&a, 1, made.step, na, true),      // itself
            signed(&a, 1, [5; 32], made.name, true), // a step of no chain of its
            signed(&a, 1, step, lot(&step, &[9; 64], &checks.now.1, &na).unwrap(), true), // a step not its stretch's
            signed(&a, 0, made.step, made.name, true), // another stretch
            Report { passed: false, ..made.clone() }, // signed for another finding
        ];
        let later = 2 * STRETCH;
        for bad in refused {
            assert!(!checks.clone().take(later, &[0; 64], &relays, &[bad]));
        }
        assert!(checks.take(later, &[3; 64], &relays, std::slice::from_ref(&made)));
        assert!(!checks.clone().take(later + 1, &[0; 64], &relays, &[made]), "a step opens once");
        assert_eq!(Checks::decode(&mut &before.encode()[..]), Some(before));
        assert_eq!(Checks::decode(&mut &checks.encode()[..]), Some(checks));
    }

    #[test]
    fn a_step_opens_only_within_the_skips_and_a_new_word_starts_a_new_chain() {
        let ((a, na), (b, _)) = (relay(1), relay(2));
        let relays = chains(&[&a, &b]);
        let mut checks = Checks::default();
        let mut last = None;
        for stretch in 1..=SKIPS + 1 {
            checks.turn(stretch * STRETCH, &[stretch.to_le_bytes()[0]; 64], &relays);
            last = Some(report(&checks, &a, stretch, true));
        }
        // Silent through every stretch but the last: its step is one more than the skips below the top.
        let stretch = SKIPS + 1;
        let late = last.unwrap();
        assert!(!checks.fits((stretch + 1) * STRETCH, &late), "past the skips, no step opens");
        // A rename to itself with a new word: a new chain, from the stretch it is first seen at.
        let anew = vec![(na, *a.step(UNTIL + 1, STEPS), UNTIL + 1), relays[1]];
        checks.turn((stretch + 1) * STRETCH, &[1; 64], &anew);
        let made = report(&checks, &a, stretch + 1, true);
        assert_eq!(checks.chain(&na).unwrap().index(stretch + 1), Some(STEPS - 1));
        assert!(checks.take((stretch + 2) * STRETCH, &[2; 64], &anew, &[made]));
        assert_eq!(checks.chain(&na).unwrap().last.0, STEPS - 1);
        // A newer word at a stretch's first block leaves the report of the stretch before to its old chain.
        let mut renamed = checks.clone();
        let made = report(&renamed, &a, stretch + 2, true);
        let newer = vec![(na, *a.step(UNTIL + 2, STEPS), UNTIL + 2), relays[1]];
        assert!(renamed.take((stretch + 3) * STRETCH, &[3; 64], &newer, std::slice::from_ref(&made)));
        assert_eq!(Checks::decode(&mut &renamed.encode()[..]), Some(renamed.clone()));
        let fresh = report(&renamed, &a, stretch + 3, true);
        assert!(renamed.take((stretch + 4) * STRETCH, &[4; 64], &newer, &[fresh]), "and the next to the new");
        // The older word again: its chain stays closed, and the newer one goes on.
        checks.turn((stretch + 3) * STRETCH, &[3; 64], &relays);
        assert_eq!(checks.chain(&na).map(|chain| (chain.until, chain.last.0)), Some((UNTIL + 1, STEPS - 1)));
    }

    #[test]
    fn a_relay_that_comes_back_by_a_word_no_later_goes_on_with_the_chain_it_had() {
        let ((a, na), (b, _)) = (relay(1), relay(2));
        let both = chains(&[&a, &b]);
        let mut checks = Checks::default();
        checks.turn(STRETCH, &[9; 64], &both);
        let made = report(&checks, &a, 1, true);
        assert!(checks.take(2 * STRETCH, &[3; 64], &both[1..], &[made]), "its bond has another name by then");
        let had = *checks.chain(&na).unwrap();
        assert_eq!((had.from, had.last.0), (1, STEPS - 1));
        for (until, anew) in [(UNTIL - 1, false), (UNTIL, false), (UNTIL + 1, true)] {
            let mut back = checks.clone();
            back.turn(3 * STRETCH, &[4; 64], &[(na, *a.step(until, STEPS), until), both[1]]);
            assert_eq!(back.chain(&na) != Some(&had), anew);
        }
    }

    #[test]
    fn two_relays_check_each_other_and_one_alone_draws_nothing() {
        let ((a, na), (b, nb)) = (relay(1), relay(2));
        let mut checks = Checks::default();
        checks.turn(STRETCH, &[9; 64], &chains(&[&a, &b]));
        let (made, other) = (report(&checks, &a, 1, true), report(&checks, &b, 1, false));
        assert_eq!((made.name, other.name), (nb, na));
        assert!(checks.take(2 * STRETCH, &[3; 64], &chains(&[&a, &b]), &[made, other]));
        checks.turn(3 * STRETCH, &[4; 64], &chains(&[&a]));
        let count = |passed, judged, stretches, made, owed| Count { passed, judged, stretches, made, owed };
        assert_eq!((checks.tally(&na), checks.tally(&nb)), (count(0, 1, 1, 1, 1), count(1, 1, 1, 1, 1)));
        let name = keys::node_name(a.key());
        let step = *a.step(UNTIL, checks.chain(&name).unwrap().index(3).unwrap());
        let (id, field) = checks.stretch();
        assert_eq!(lot(&step, id, field, &name), None, "a relay alone has no one to check");
    }

    #[test]
    fn relay_design_8_pay_follows_the_checks_passed_and_the_reports_made() {
        let ((_, na), (_, nb)) = (relay(1), relay(2));
        let mut checks = Checks::default();
        let count = |passed, judged, stretches, made, owed| Count { passed, judged, stretches, made, owed };
        // A whole period: a passed every check and made every report; b made half of those it owed.
        let s = STRETCHES;
        checks.tally.insert(na, count(s, s, s, s, s));
        checks.tally.insert(nb, count(s, s, s, s / 2, s));
        assert_eq!((checks.earned(&na, 700), checks.earned(&nb, 700)), (700, 700 * (s / 2) / s));
        // Two relays at the floor's bond, past the launch year, the pool large: each is paid its yield, b less half.
        let b = money::BOND;
        let bonds = [([1; 64], na, b), ([2; 64], nb, b)];
        let (height, pool) = (60 * money::WEEK, 1_000_000 * money::COIN);
        let (paid, kept) = crate::relay_pay(height, pool, b, &bonds, &checks);
        let values: Vec<_> = paid.iter().map(|(_, name, value)| (*value, *name)).collect();
        let full = b * money::YIELD / 1_000_000;
        assert_eq!(values, [(full, na), (checks.earned(&nb, full), nb)], "own's cap: the yield of each one's bond");
        assert_eq!(kept, pool - full - checks.earned(&nb, full), "what is not earned stays in the pool");
        // A small pool: approved, shrunk to the payout and split by bond.
        let small = 2_000;
        let (paid, _) = crate::relay_pay(height, small, b, &bonds, &checks);
        let values: Vec<u64> = paid.iter().map(|(.., value)| *value).collect();
        let part = money::payout(small, height) / 2;
        assert_eq!(values, [part, checks.earned(&nb, part)], "the payout of a small pool, split");
        // At 90% a relay earns all; below, its share. A bond held a third of the period is paid a third.
        checks.tally.insert(na, count(4, 10, s, 0, 0));
        checks.tally.insert(nb, count(9, 10, s, 0, 0));
        assert_eq!((checks.earned(&na, 700), checks.earned(&nb, 700)), (280, 700));
        checks.tally.insert(nb, count(1, 1, s / 3, 0, 0));
        assert_eq!(checks.earned(&nb, 700), 700 * (s / 3) / s);
        checks.turn(money::WEEK + 1, &[5; 64], &[]);
        assert_eq!(checks.earned(&na, 700), 0, "a new period counts from nothing, and nothing counted earns nothing");
    }

    #[test]
    fn a_relay_counts_the_least_it_held_through_the_period() {
        let relay = |name: u8, value: u64| ([name; 32], value);
        let (a, b) = ([1; 32], [2; 32]);
        let mut checks = Checks::default();
        checks.turn(1, &[0; 64], &[]);
        checks.hold(1, &[relay(1, 10)]);
        checks.hold(2, &[relay(1, 4), relay(2, 7)]);
        checks.hold(3, &[relay(1, 20), relay(2, 9)]);
        assert_eq!(checks.least(&a), 4, "raised late, it counts what it held throughout");
        assert_eq!(checks.least(&b), 0, "registered after the period's first block, it counts nothing in it");
        checks.hold(4, &[relay(2, 9)]);
        checks.hold(5, &[relay(1, 20), relay(2, 9)]);
        assert_eq!(checks.least(&a), 0, "a block it was not registered counts nothing");
        assert_eq!(Checks::decode(&mut &checks.encode()[..]), Some(checks.clone()));
        checks.turn(money::WEEK + 1, &[0; 64], &[]);
        checks.hold(money::WEEK + 1, &[relay(1, 20), relay(2, 9)]);
        assert_eq!((checks.least(&a), checks.least(&b)), (20, 9), "a new period starts from what each holds");
    }

    #[test]
    fn audit_65_a_relay_never_checked_or_whose_checker_is_silent_earns_nothing() {
        let (a, b) = (keys::Identity::new([1; 32]), keys::Identity::new([2; 32]));
        let na = keys::node_name(a.key());
        // The only relay: no one is drawn to check it.
        let mut alone = Checks::default();
        for stretch in 1..=4 {
            alone.turn(stretch * STRETCH, &[9; 64], &chains(&[&a]));
        }
        assert_eq!(alone.earned(&na, 700), 0);
        // Two relays, and neither reports: each made none of the reports it owed, so each earns nothing.
        let mut silent = Checks::default();
        for stretch in 1..=4 {
            silent.turn(stretch * STRETCH, &[9; 64], &chains(&[&a, &b]));
        }
        assert_eq!((silent.tally(&na).owed, silent.tally(&na).made, silent.earned(&na, 700)), (2, 0, 0));
    }

    /// Theorem 10 of the economics as the economics model runs it: to year 10 at 10, 100, 600
    /// and 6,000 relays, half at the launch year's last bond, half at four times it, the bond paused through the launch
    /// year and stepped after it, every relay earning its whole pay. The pool never pays more than it holds, nor
    /// `2 ρ Q`; no coin bonded earns more than `Y`; and the small relays' pay holds across the year's end.
    #[test]
    fn the_relays_pool_never_pays_more_than_it_holds_or_its_payout_in_integers() {
        let inflow = |w: u64| ((w - 1) * money::WEEK + 1..=w * money::WEEK).map(money::relay_share).sum::<u64>();
        for relays in [10u64, 100, 600, 6_000] {
            let (mut checks, mut pool, mut bond, mut seen) = (Checks::default(), 0u64, money::BOND, vec![]);
            let mut bonds: Vec<crate::Counted> = (0..relays)
                .map(|i| {
                    let name = hash::hash(hash::Tag::Relay, &[&i.to_le_bytes()])[..32].try_into().unwrap();
                    let s = STRETCHES;
                    checks.tally.insert(name, Count { passed: s, judged: s, stretches: s, made: s, owed: s });
                    ([1; 64], name, 0)
                })
                .collect();
            for w in 1..=10 * 52 {
                let height = w * money::WEEK;
                pool += inflow(w);
                if w <= money::LAUNCH {
                    // Relays hold the bond of the period they joined in; here, the launch year's, as it ends.
                    for (i, relay) in (0..).zip(&mut bonds) {
                        relay.2 = if i < relays / 2 { bond } else { 4 * bond };
                    }
                }
                let (paid, kept) = crate::relay_pay(height, pool, bond, &bonds, &checks);
                let total: u64 = paid.iter().map(|(.., value)| value).sum();
                let most = money::payout(pool, height) * 2 + relays;
                assert!(total <= most && kept == pool - total, "{relays} relays, period {w}");
                for ((.., value), relay) in paid.iter().zip(&bonds) {
                    let cap = u128::from(money::YIELD) * u128::from(relay.2) / 1_000_000;
                    assert!(u128::from(*value) <= cap, "{relays} relays, period {w}: at most Y a coin");
                }
                if w <= money::LAUNCH {
                    // The launch year pays by own's rule and nothing else, at 600 relays least.
                    let y = |b: u64| u128::from(money::YIELD) * u128::from(b) / 1_000_000;
                    let payout = u128::from(money::payout(pool, height));
                    let approved: u128 = bonds.iter().map(|relay| y(relay.2.min(bond))).sum();
                    let share = payout / u128::from(relays.max(600));
                    for ((.., value), relay) in paid.iter().zip(&bonds) {
                        let floor = y(relay.2.min(bond)) * payout.min(approved) / approved.max(1);
                        assert_eq!(u128::from(*value), floor.max(share.min(y(relay.2))), "period {w}");
                    }
                }
                if (52..=54).contains(&w) {
                    seen.push(paid[0].2);
                }
                bond = crate::next_bond(height, bond, &bonds);
                pool = kept;
            }
            // The small relays' pay holds across the year's end, at every count: no step of more than 2% a period. Up
            // to 600 relays it is the yield of the year's last bond, 0.0600 a period, where the model has 0.061: a
            // period's bond is set as it starts, from the supply before it, so the last is 51/52 of the model's. At
            // 6,000 the pool's payout binds, and pay rises with the pool.
            assert!(seen.windows(2).all(|two| two[0].abs_diff(two[1]) * 50 <= two[0]), "{relays}: {seen:?}");
            // The test networks' periods are shorter, and the bond of a year of them another.
            if relays <= 600 {
                assert!(seen.iter().all(|v| *v == seen[0]), "{relays}: {seen:?}");
                assert!(money::WEEK != 2_016 || seen[0] / (money::COIN / 10_000) == 599, "{relays}");
            }
        }
    }
}
