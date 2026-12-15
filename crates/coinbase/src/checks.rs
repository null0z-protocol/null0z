//! Checks that a relay relays (spec: "Who judges a relay down").
//!
//! At the first block of each stretch of `money::STRETCH` blocks the lot, by that block's ID, draws for every
//! registered relay one of the others to check it. The checker sends it a packet that asks for an answer
//! (`crates/route`) at a time of its choosing in the stretch, and in the next stretch puts in a block a report,
//! signed with its lasting key, of whether each answer came. When the reports' stretch closes, each pair drawn
//! counts: for the relay checked, a pass only if its checker reported one; for the checker, the report it owed.
//! A relay's pay of a period follows that count ([`Checks::earned`]): 90% or more the whole pay, less that share
//! of it, and a relay with nothing counted (never drawn to be checked) nothing (protocol 14; audit #65). The period
//! keeps too the least each relay counted as its blocks came ([`Checks::hold`]), which the pay is reckoned on.
//!
//! Wire format of a report, little-endian: key 2,592 | stretch u64 | entries u16 | (name 32 | passed u8) each |
//! signature 4,627.

use hash::{Digest, Tag, hash};
use keys::{T_KEY, T_SIGNATURE};
use std::collections::BTreeMap;
use tx::take;

/// A relay's name: the first half of its lasting key's hash (`keys::node_name`).
pub type Name = [u8; 32];

/// The most relays one report names.
pub const ENTRIES: usize = 256;

/// The stretches whose checks a period counts: a relay registered the whole period is drawn to be checked once in
/// each.
pub const STRETCHES: u64 = money::WEEK / money::STRETCH;

/// A checker's word on the relays the lot drew for it in one stretch.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Report {
    /// The checker's lasting key: its name is the first half of this key's hash.
    pub key: Box<[u8; T_KEY]>,
    /// The stretch the checks were made in: the first block's height divided by `money::STRETCH`.
    pub stretch: u64,
    /// Each relay checked, and whether its answer came.
    pub checked: Vec<(Name, bool)>,
    /// The lasting key's signature over [`Report::signed`].
    pub signature: Box<[u8; T_SIGNATURE]>,
}

impl Report {
    /// What the lasting key signs: the stretch and what was found, and the network.
    #[must_use]
    pub fn signed(&self) -> Digest {
        hash(Tag::Report, &[tx::NETWORK, &self.stretch.to_le_bytes(), &self.entries()])
    }

    /// The wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let count = u16::try_from(self.checked.len()).unwrap_or(u16::MAX).to_le_bytes();
        [&self.key[..], &self.stretch.to_le_bytes(), &count, &self.entries(), &self.signature[..]].concat()
    }

    /// A report from exactly its wire bytes, naming at least one relay and at most [`ENTRIES`].
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Report> {
        let b = &mut b;
        let (key, stretch) = (Box::new(*take(b)?), u64::from_le_bytes(*take(b)?));
        let count = usize::from(u16::from_le_bytes(*take(b)?));
        let checked = (0..count).map(|_| Some((*take(b)?, flag(b)?))).collect::<Option<Vec<_>>>()?;
        let signature = Box::new(*take(b)?);
        (b.is_empty() && (1..=ENTRIES).contains(&count)).then_some(Report { key, stretch, checked, signature })
    }

    fn entries(&self) -> Vec<u8> {
        self.checked.iter().flat_map(|(name, passed)| [&name[..], &[u8::from(*passed)]].concat()).collect()
    }
}

/// What the chain knows of the checks: who checks whom now and in the stretch before, and each relay's count of
/// the period.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Checks {
    /// The pairs drawn for the stretch before, which reports name now: the relay checked, its checker, whether a
    /// report named it, and whether that report said it passed.
    due: Vec<(Name, Name, bool, bool)>,
    /// The pairs drawn for this stretch: the relay checked and its checker.
    drawn: Vec<(Name, Name)>,
    /// Each relay's count of the period.
    tally: BTreeMap<Name, Count>,
    /// The least each relay held as a block of the period came ([`Checks::hold`]).
    least: BTreeMap<Name, u64>,
    /// The height each relay has been registered since, with no block between unregistered (audit #153): a name
    /// that falls under what it must keep, even for one block, starts again. Not cleared with the period.
    since: BTreeMap<Name, u64>,
}

/// A relay's count of a period: what its pay follows ([`Checks::earned`]).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Count {
    /// Checks of it its checkers reported passed.
    pub passed: u64,
    /// Checks of it its checkers reported.
    pub judged: u64,
    /// Checks of it drawn, reported or not.
    pub drawn: u64,
    /// Reports it made as a checker.
    pub made: u64,
    /// Reports it owed as a checker.
    pub owed: u64,
}

impl Checks {
    /// Takes block `height`, whose ID is `id`, with its `reports`, while the relays named `relays` are registered.
    /// Says whether every report counts: names only pairs drawn for its checker in the stretch before and not yet
    /// named, and is signed by the checker.
    pub fn take(&mut self, height: u64, id: &Digest, relays: &[Name], reports: &[Report]) -> bool {
        self.turn(height, id, relays);
        reports.iter().all(|report| {
            self.count(height, report) && keys::report_verify(&report.key, &report.signed(), &report.signature)
        })
    }

    /// The first step of [`Checks::take`]: a new period starts its tally again, and a new stretch closes the
    /// reports of the one two before and draws its pairs by `id`.
    pub fn turn(&mut self, height: u64, id: &Digest, relays: &[Name]) {
        if height % money::WEEK == 1 {
            // The block before paid the period.
            self.tally.clear();
            self.least.clear();
        }
        if height == 0 || !height.is_multiple_of(money::STRETCH) {
            return;
        }
        // A check is counted whole when its stretch closes, so a period counts each pass with the check it passes. A
        // check not reported counts against its checker's reports, not the relay's passes: checkers or miners
        // leaving reports out cut no honest relay's pay (audit #73).
        for (checked, checker, made, passed) in std::mem::take(&mut self.due) {
            let by = self.tally.entry(checker).or_default();
            (by.made, by.owed) = (by.made + u64::from(made), by.owed + 1);
            let of = self.tally.entry(checked).or_default();
            of.drawn += 1;
            (of.passed, of.judged) = (of.passed + u64::from(made && passed), of.judged + u64::from(made));
        }
        self.due = self.drawn.iter().map(|&(checked, checker)| (checked, checker, false, false)).collect();
        self.drawn = draw(id, relays);
    }

    /// The second step of [`Checks::take`], but for the signature: counts `report` in block `height`. Says whether
    /// it counts; one that does not changes nothing.
    pub fn count(&mut self, height: u64, report: &Report) -> bool {
        let checker = keys::node_name(&report.key);
        let mut due = self.due.clone();
        for (name, passed) in &report.checked {
            match due.iter_mut().find(|(checked, by, made, _)| checked == name && *by == checker && !made) {
                Some(pair) => (pair.2, pair.3) = (true, *passed),
                None => return false,
            }
        }
        if (height / money::STRETCH).checked_sub(1) != Some(report.stretch) {
            return false;
        }
        self.due = due;
        true
    }

    /// Whether `report` would count in block `height`, but for its signature: what a node holds for the blocks it
    /// mines.
    #[must_use]
    pub fn fits(&self, height: u64, report: &Report) -> bool {
        let mut checks = self.clone();
        checks.turn(height, &[0; 64], &[]);
        checks.count(height, report)
    }

    /// The relays the relay `checker` checks in this stretch.
    #[must_use]
    pub fn checks(&self, checker: &Name) -> Vec<Name> {
        self.drawn.iter().filter(|(_, by)| by == checker).map(|(checked, _)| *checked).collect()
    }

    /// The relay `name`'s count of the period.
    #[must_use]
    pub fn tally(&self, name: &Name) -> Count {
        self.tally.get(name).copied().unwrap_or_default()
    }

    /// Takes `registered`, the relays registered as a block comes with what each counts (`crate::registered`), after
    /// [`Checks::take`] of block `height`: each one's least of the period is what it counts now if that is less, and
    /// a relay not registered now counts nothing. A relay registered after the period's first block counts nothing
    /// in it: starting from what it brought, a name registered for a period's last block and freed through a channel
    /// after it counted as a relay that held its bond all period, in the bond's controller and in the total the
    /// others' pay is scaled by (audit #151). Pay and the bond's controller follow the least ([`crate::bonds`]).
    pub fn hold(&mut self, height: u64, registered: &[(crate::Registration, u64)]) {
        let now: BTreeMap<Name, u64> = registered.iter().map(|((_, name, ..), value)| (*name, *value)).collect();
        self.since.retain(|name, _| now.contains_key(name));
        for name in now.keys() {
            self.since.entry(*name).or_insert(height);
        }
        for (name, least) in &mut self.least {
            *least = (*least).min(now.get(name).copied().unwrap_or(0));
        }
        let first = height % money::WEEK == 1;
        for (name, value) in now {
            self.least.entry(name).or_insert(if first { value } else { 0 });
        }
    }

    /// The height the relay `name` has been registered since without a break, if it is registered: what a services'
    /// directory ring goes by, so a name kept dormant under its bond cannot be raised onto it at once (audit #153).
    #[must_use]
    pub fn since(&self, name: &Name) -> Option<u64> {
        self.since.get(name).copied()
    }

    /// The least the relay `name` counted as each block of the period came ([`Checks::hold`]); nothing if it was not
    /// registered through all of it.
    #[must_use]
    pub fn least(&self, name: &Name) -> u64 {
        self.least.get(name).copied().unwrap_or(0)
    }

    /// Of `each`, what the relay `name` has earned this period: `each` times three shares, each whole at 90% or
    /// more (provisional): the checks of it reported that it passed; the reports it owed that it made, whole if it
    /// owed none; and the checks of it drawn out of a whole period's (`STRETCHES`), so a bond held two stretches is
    /// paid for two (audit #127). Its own reports no longer stand for passes (#128). A relay no check of which was
    /// reported earns nothing: silence is not work.
    #[must_use]
    pub fn earned(&self, name: &Name, each: u64) -> u64 {
        let count = self.tally(name);
        let share = |done: u64, of: u64| if done * 10 >= of * 9 { (1, 1) } else { (u128::from(done), u128::from(of)) };
        let shares = [share(count.passed, count.judged), share(count.made, count.owed), share(count.drawn, STRETCHES)];
        let (num, den) = shares.iter().fold((u128::from(each), 1), |(num, den), (n, d)| (num * n, den * d));
        if count.judged == 0 { 0 } else { u64::try_from(num / den).unwrap_or(0) }
    }

    /// The checks as bytes, for a node or wallet to save.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = (self.due.len() as u64).to_le_bytes().to_vec();
        for (checked, by, made, passed) in &self.due {
            b.extend([&checked[..], by, &[u8::from(*made), u8::from(*passed)]].concat());
        }
        b.extend((self.drawn.len() as u64).to_le_bytes());
        self.drawn.iter().for_each(|(checked, by)| b.extend([*checked, *by].concat()));
        b.extend((self.tally.len() as u64).to_le_bytes());
        for (name, count) in &self.tally {
            b.extend(name);
            for n in [count.passed, count.judged, count.drawn, count.made, count.owed] {
                b.extend(n.to_le_bytes());
            }
        }
        b.extend((self.least.len() as u64).to_le_bytes());
        self.least.iter().for_each(|(name, least)| b.extend([&name[..], &least.to_le_bytes()].concat()));
        b.extend((self.since.len() as u64).to_le_bytes());
        self.since.iter().for_each(|(name, since)| b.extend([&name[..], &since.to_le_bytes()].concat()));
        b
    }

    /// The checks [`Checks::encode`] wrote, taken from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Checks> {
        let number = |b: &mut &[u8]| Some(u64::from_le_bytes(*take(b)?));
        let due = (0..number(b)?).map(|_| Some((*take(b)?, *take(b)?, flag(b)?, flag(b)?))).collect::<Option<_>>()?;
        let drawn = (0..number(b)?).map(|_| Some((*take(b)?, *take(b)?))).collect::<Option<_>>()?;
        let count = |b: &mut &[u8]| {
            Some(Count {
                passed: number(b)?,
                judged: number(b)?,
                drawn: number(b)?,
                made: number(b)?,
                owed: number(b)?,
            })
        };
        let tally = (0..number(b)?).map(|_| Some((*take(b)?, count(b)?))).collect::<Option<_>>()?;
        let least = (0..number(b)?).map(|_| Some((*take(b)?, number(b)?))).collect::<Option<_>>()?;
        let since = (0..number(b)?).map(|_| Some((*take(b)?, number(b)?))).collect::<Option<_>>()?;
        Some(Checks { due, drawn, tally, least, since })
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

/// For each of `relays`, one of the others by the lot of `id`, or none if there is no other.
fn draw(id: &Digest, relays: &[Name]) -> Vec<(Name, Name)> {
    let mut drawn = vec![];
    for (i, checked) in relays.iter().enumerate() {
        let others = relays.len().saturating_sub(1) as u64;
        let lot = u64::from_le_bytes(*hash(Tag::Lot, &[id, checked]).first_chunk().unwrap_or(&[0; 8]));
        if let Some(pick) = lot.checked_rem(others).and_then(|pick| usize::try_from(pick).ok()) {
            drawn.push((*checked, relays[if pick < i { pick } else { pick + 1 }]));
        }
    }
    drawn
}

#[cfg(test)]
mod tests {
    use super::*;
    use money::STRETCH;

    fn report(by: &keys::Identity, stretch: u64, checked: Vec<(Name, bool)>) -> Report {
        let (key, signature) = (Box::new(*by.key()), Box::new([0; T_SIGNATURE]));
        let mut report = Report { key, stretch, checked, signature };
        report.signature = Box::new(by.report(&report.signed(), [7; 32]));
        report
    }

    #[test]
    fn relay_design_8_each_relay_is_checked_by_another_drawn_by_lot() {
        let relays: Vec<Name> = (1..=5).map(|i| [i; 32]).collect();
        let mut checks = Checks::default();
        checks.turn(STRETCH, &[9; 64], &relays);
        for relay in &relays {
            let by: Vec<_> = checks.drawn.iter().filter(|(of, _)| of == relay).map(|(_, by)| by).collect();
            assert!(by.len() == 1 && by[0] != relay && relays.contains(by[0]));
        }
        let mut again = Checks::default();
        again.turn(STRETCH, &[8; 64], &relays);
        assert_ne!(again.drawn, checks.drawn, "another block's ID, another draw");
        let mut alone = Checks::default();
        alone.turn(STRETCH, &[9; 64], &relays[..1]);
        assert!(alone.drawn.is_empty(), "a relay alone has no one to check it");
        assert_eq!(Checks::decode(&mut &checks.encode()[..]), Some(checks));
    }

    #[test]
    fn relay_design_8_pay_follows_the_checks_passed_and_the_reports_made() {
        let (a, b) = (keys::Identity::new([1; 32]), keys::Identity::new([2; 32]));
        let (na, nb) = (keys::node_name(a.key()), keys::node_name(b.key()));
        let mut checks = Checks::default();
        checks.turn(STRETCH, &[9; 64], &[na, nb]);
        assert_eq!((checks.checks(&na), checks.checks(&nb)), (vec![nb], vec![na]), "two relays check each other");
        let made = report(&a, 1, vec![(nb, true)]);
        assert_eq!(Report::decode(&made.encode()), Some(made.clone()));
        assert!(
            !checks.clone().take(STRETCH + 1, &[0; 64], &[na, nb], std::slice::from_ref(&made)),
            "not before the stretch ends"
        );
        let later = 2 * STRETCH;
        assert!(checks.fits(later, &made) && !checks.fits(3 * STRETCH, &made), "in the stretch after it only");
        let refused = [
            report(&a, 1, vec![(na, true)]),                          // a relay does not check itself
            report(&a, 0, vec![(nb, true)]),                          // another stretch
            report(&b, 1, vec![(nb, true)]),                          // not drawn for b
            Report { stretch: 1, ..report(&a, 2, vec![(nb, true)]) }, // signed for another stretch
            report(&a, 1, vec![(nb, true), (nb, true)]),              // named twice
        ];
        for bad in refused {
            assert!(!checks.clone().take(later, &[0; 64], &[na, nb], &[bad]));
        }
        assert!(checks.take(later, &[3; 64], &[na, nb], std::slice::from_ref(&made)));
        assert!(!checks.clone().take(later + 1, &[0; 64], &[na, nb], &[made]), "named once");
        // a reported on b, which answered; b reported nothing. When the reports' stretch closes, a made the report
        // it owed, and the check of it b did not report is no pass and no fail of a's (audit #73), but a's own
        // report stands for none (#128): with no check of it reported, a earns nothing. b passed and made none of
        // the report it owed: nothing either.
        checks.turn(3 * STRETCH, &[4; 64], &[na, nb]);
        let count = |passed, judged, drawn, made, owed| Count { passed, judged, drawn, made, owed };
        assert_eq!((checks.tally(&na), checks.tally(&nb)), (count(0, 0, 1, 1, 1), count(1, 1, 1, 0, 1)));
        assert_eq!((checks.earned(&na, 700), checks.earned(&nb, 700)), (0, 0));
        // A whole period: a passed every check and made every report; b made half of those it owed.
        let s = STRETCHES;
        checks.tally.insert(na, count(s, s, s, s, s));
        checks.tally.insert(nb, count(s, s, s, s / 2, s));
        assert_eq!((checks.earned(&na, 700), checks.earned(&nb, 700)), (700, 700 * (s / 2) / s));
        // Two relays at the floor's bond, past the launch year, the pool large: each is paid its yield, b less half.
        let (b, w) = (money::BOND, crate::weight(money::TERM));
        let bonds = [(([1; 64], 0), na, [1; keys::T_ADDR], w, b), (([2; 64], 0), nb, [2; keys::T_ADDR], w, b)];
        let (height, pool) = (60 * money::WEEK, 1_000_000 * money::COIN);
        let (paid, kept) = crate::relay_pay(height, pool, b, &bonds, &checks);
        let values: Vec<_> = paid.iter().map(|((_, out), name)| (out.value, *name)).collect();
        let full = b * money::YIELD / 1_000_000;
        assert_eq!(values, [(full, na), (checks.earned(&nb, full), nb)], "own's cap: the yield of each one's bond");
        assert_eq!(kept, pool - full - checks.earned(&nb, full), "what is not earned stays in the pool");
        // A small pool: approved, shrunk to the payout and split by weight times bond.
        let small = 2_000;
        let (paid, _) = crate::relay_pay(height, small, b, &bonds, &checks);
        let values: Vec<u64> = paid.iter().map(|((_, out), _)| out.value).collect();
        let part = money::payout(small, height) / 2;
        assert_eq!(values, [part, checks.earned(&nb, part)], "the payout of a small pool, split");
        // A year's bond weighs 2: twice the part.
        let year = [bonds[0], (bonds[1].0, nb, bonds[1].2, crate::weight(3 * money::TERM), b)];
        let (paid, _) = crate::relay_pay(height, 3 * small, b, &year, &checks);
        let values: Vec<u64> = paid.iter().map(|((_, out), _)| out.value).collect();
        let all = money::payout(3 * small, height);
        assert_eq!(values, [all / 3, checks.earned(&nb, all * 2 / 3)], "a third and two thirds of the payout");
        // At 90% a relay earns all; below, its share. A bond held a third of the period is paid a third (#127).
        checks.tally.insert(na, count(4, 10, s, 0, 0));
        checks.tally.insert(nb, count(9, 10, s, 0, 0));
        assert_eq!((checks.earned(&na, 700), checks.earned(&nb, 700)), (280, 700));
        checks.tally.insert(nb, count(1, 1, s / 3, 0, 0));
        assert_eq!(checks.earned(&nb, 700), 700 * (s / 3) / s);
        checks.turn(money::WEEK + 1, &[5; 64], &[na, nb]);
        assert_eq!(checks.earned(&na, 700), 0, "a new period counts from nothing, and nothing counted earns nothing");
    }

    #[test]
    fn a_relay_counts_the_least_it_held_through_the_period() {
        let relay = |name: u8, value: u64| ((([0; 64], 0), [name; 32], 0, [0; keys::T_ADDR], 0, 0), value);
        let (a, b) = ([1; 32], [2; 32]);
        let mut checks = Checks::default();
        checks.turn(1, &[0; 64], &[]);
        checks.hold(1, &[relay(1, 10)]);
        checks.hold(2, &[relay(1, 4), relay(2, 7)]);
        checks.hold(3, &[relay(1, 20), relay(2, 9)]);
        assert_eq!(checks.least(&a), 4, "raised late, it counts what it held throughout");
        assert_eq!(checks.least(&b), 0, "registered after the period's first block, it counts nothing in it (#151)");
        checks.hold(4, &[relay(2, 9)]);
        checks.hold(5, &[relay(1, 20), relay(2, 9)]);
        assert_eq!(checks.least(&a), 0, "a block it was not registered counts nothing");
        assert_eq!(Checks::decode(&mut &checks.encode()[..]), Some(checks.clone()));
        checks.turn(money::WEEK + 1, &[0; 64], &[]);
        checks.hold(money::WEEK + 1, &[relay(1, 20), relay(2, 9)]);
        assert_eq!((checks.least(&a), checks.least(&b)), (20, 9), "a new period starts from what each holds");
    }

    #[test]
    fn audit_153_a_relay_is_registered_since_its_last_break() {
        let relay = |name: u8| ((([0; 64], 0), [name; 32], 0, [0; keys::T_ADDR], 0, 0), 1);
        let (a, b) = ([1; 32], [2; 32]);
        let mut checks = Checks::default();
        checks.hold(5, &[relay(1)]);
        checks.hold(6, &[relay(1), relay(2)]);
        checks.turn(money::WEEK + 1, &[0; 64], &[]);
        checks.hold(money::WEEK + 1, &[relay(1), relay(2)]);
        assert_eq!((checks.since(&a), checks.since(&b)), (Some(5), Some(6)), "kept through a new period");
        checks.hold(money::WEEK + 2, &[relay(2)]);
        assert_eq!(checks.since(&a), None, "a block under what it must keep is a break");
        checks.hold(money::WEEK + 3, &[relay(1), relay(2)]);
        assert_eq!(checks.since(&a), Some(money::WEEK + 3), "and it starts again from the block it returns");
        assert_eq!(Checks::decode(&mut &checks.encode()[..]), Some(checks.clone()));
    }

    #[test]
    fn audit_65_a_relay_never_checked_or_whose_checker_is_silent_earns_nothing() {
        let (a, b) = (keys::Identity::new([1; 32]), keys::Identity::new([2; 32]));
        let (na, nb) = (keys::node_name(a.key()), keys::node_name(b.key()));
        // The only relay: no one is drawn to check it.
        let mut alone = Checks::default();
        for stretch in 1..=4 {
            alone.turn(stretch * STRETCH, &[9; 64], &[na]);
        }
        assert_eq!(alone.earned(&na, 700), 0);
        // Two relays, and neither reports: each made none of the reports it owed, so each earns nothing.
        let mut silent = Checks::default();
        for stretch in 1..=4 {
            silent.turn(stretch * STRETCH, &[9; 64], &[na, nb]);
        }
        assert_eq!((silent.tally(&na).owed, silent.tally(&na).made, silent.earned(&na, 700)), (2, 0, 0));
    }

    /// Theorem 10 of the economics as the economics model runs it: to year 10 at 10, 100, 600
    /// and 6,000 relays, half at the launch year's last bond with weight 1, half at four times it with weight 2, the
    /// bond paused through the launch year and stepped after it, every relay earning its whole pay. The pool never
    /// pays more than it holds, nor `2 ρ Q`; no coin bonded earns more than `Y w`; and the small relays' pay holds
    /// across the year's end.
    #[test]
    fn the_relays_pool_never_pays_more_than_it_holds_or_its_payout_in_integers() {
        let inflow = |w: u64| ((w - 1) * money::WEEK + 1..=w * money::WEEK).map(money::relay_share).sum::<u64>();
        for relays in [10u64, 100, 600, 6_000] {
            let (mut checks, mut pool, mut bond, mut seen) = (Checks::default(), 0u64, money::BOND, vec![]);
            let mut bonds: Vec<crate::Bond> = (0..relays)
                .map(|i| {
                    let name = hash::hash(hash::Tag::Relay, &[&i.to_le_bytes()])[..32].try_into().unwrap();
                    let s = STRETCHES;
                    checks.tally.insert(name, Count { passed: s, judged: s, drawn: s, made: s, owed: s });
                    let term = if i < relays / 2 { money::TERM } else { 2 * money::TERM };
                    (([1; 64], 0), name, [2; keys::T_ADDR], crate::weight(term), 0)
                })
                .collect();
            for w in 1..=10 * 52 {
                let height = w * money::WEEK;
                pool += inflow(w);
                if w <= money::LAUNCH {
                    // Relays hold the bond of the period they joined in; here, the launch year's, as it ends.
                    for (i, relay) in (0..).zip(&mut bonds) {
                        relay.4 = if i < relays / 2 { bond } else { 4 * bond };
                    }
                }
                let (paid, kept) = crate::relay_pay(height, pool, bond, &bonds, &checks);
                let total: u64 = paid.iter().map(|((_, out), _)| out.value).sum();
                let most = money::payout(pool, height) * 2 + relays;
                assert!(total <= most && kept == pool - total, "{relays} relays, period {w}");
                for (((_, out), _), relay) in paid.iter().zip(&bonds) {
                    let cap = u128::from(money::YIELD) * u128::from(relay.3) * u128::from(relay.4) / 1_000_000_000;
                    assert!(u128::from(out.value) <= cap, "{relays} relays, period {w}: at most Y w a coin");
                }
                if w <= money::LAUNCH {
                    // The launch year pays by own's rule and nothing else, at 600 relays least.
                    let y = |w: u64, b: u64| u128::from(money::YIELD) * u128::from(w) * u128::from(b) / 1_000_000_000;
                    let payout = u128::from(money::payout(pool, height));
                    let approved: u128 = bonds.iter().map(|relay| y(relay.3, relay.4.min(bond))).sum();
                    let share = payout / u128::from(relays.max(600));
                    for (((_, out), _), relay) in paid.iter().zip(&bonds) {
                        let floor = y(relay.3, relay.4.min(bond)) * payout.min(approved) / approved.max(1);
                        assert_eq!(u128::from(out.value), floor.max(share.min(y(relay.3, relay.4))), "period {w}");
                    }
                }
                if (52..=54).contains(&w) {
                    seen.push(paid[0].0.1.value);
                }
                bond = crate::next_bond(height, bond, &bonds);
                pool = kept;
            }
            // The small relays' pay holds across the year's end, at every count: no step of more than 2% a period. Up
            // to 600 relays it is the yield of the year's last bond, 0.0600 a period, where the model has 0.061: a
            // period's bond is set as it starts, from the supply before it, so the last is 51/52 of the model's. At
            // 6,000 the pool's payout binds, and pay rises with the pool.
            assert!(seen.windows(2).all(|two| two[0].abs_diff(two[1]) * 50 <= two[0]), "{relays}: {seen:?}");
            if relays <= 600 {
                assert!(seen.iter().all(|v| *v == seen[0]) && seen[0] / (money::COIN / 10_000) == 599, "{relays}");
            }
        }
    }
}
