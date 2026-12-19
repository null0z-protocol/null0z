//! A relay's checks of another (`docs/network.md`, section 3), made of what wallets send. Three kinds are tried,
//! which a relay can tell apart and could drop one by one: a question about the chain, a private payment's packet,
//! which waits at each relay, and a public payment's, which does not. Each enters by one of the checker's guards, over
//! a client's link, so none of the relays it passes learns that a checker sent it.
//!
//! A kind is tried twice at most, the second time by another guard and another helper where there are others, so one
//! relay that only helps cannot fail the one checked. A kind that fails twice by tries that shared no helper fails the
//! relay; all three passed pass it; anything else says nothing.

use crate::{lot, random};
use link::{Open, Seal};
use peer::{Asking, Message, Notice};
use route::Name;
use std::io::{self, ErrorKind};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long each step of a link to a guard may take, and how long a packet may take beyond its waits.
pub(crate) const WAIT: Duration = Duration::from_secs(60);

/// The most seconds a try waits after its block, so it does not start as the block comes.
const AFTER: u64 = money::STRETCH * chain::TARGET / 8;

/// The block of the next stretch, the first of them 0, at which a stretch's checks are judged: a private packet's waits
/// may take it past its own stretch, and the report must still be in a block of the next.
pub(crate) const JUDGED: u64 = money::STRETCH * 5 / 8;

/// One public packet in this many is of the largest size, a payment with many coins.
const LARGE: u64 = 5;

/// The blocks an answer is compared below: the last few may differ between two honest relays.
pub(crate) const DEEP: usize = 10;

/// What is tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Question,
    /// A private payment's packet, in its size and with its waits.
    Private,
    /// A public payment's packet, of the index of `route::SIZES`: the same at both tries, or a relay that dropped only
    /// the large ones would fail both by chance alone.
    Public(usize),
}

impl Kind {
    /// What a packet of this kind carries home, so that it takes its size: `id`, then zeros.
    pub(crate) fn message(self, id: &[u8; 32]) -> Vec<u8> {
        let size = if let Kind::Public(size) = self { size } else { 2 };
        let mut message = id.to_vec();
        message.resize(route::SIZES[size - 1], 0);
        message
    }
}

/// How a try ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Passed,
    Failed,
    /// The checker's side failed before the relay checked was asked, or a relay after it did: it is tried again.
    NotRun,
    /// There were not enough relays for a path: so too.
    NoPath,
}

/// One try: what its packet is known by when it comes home, the relays that help, until when it may take, and how it
/// ended. Written by its thread and by the packet's coming home.
pub(crate) struct Try {
    pub(crate) id: [u8; 32],
    pub(crate) helpers: Vec<Name>,
    pub(crate) by: Option<Instant>,
    pub(crate) ended: Option<Outcome>,
}

impl Try {
    /// How it stands: one not home by its time failed.
    fn stands(&self, now: Instant) -> Option<Outcome> {
        self.ended.or_else(|| self.by.is_some_and(|by| by <= now).then_some(Outcome::Failed))
    }
}

pub(crate) type Shared = Arc<Mutex<Try>>;

/// One kind's tries of a check: when the next start, each a height and, once that block is here, a time; those begun;
/// the relays the next ones go by only if there are no others; and whether there was ever no path.
struct Tries {
    kind: Kind,
    starts: Vec<(u64, Option<Instant>)>,
    begun: Vec<Shared>,
    spent: Vec<Name>,
    none: bool,
}

impl Tries {
    /// The tries of `kind` from block `height` to block `end`: the first at a block drawn evenly, and for a private
    /// packet, whose waits leave no time for a second once the first failed, both.
    fn new(kind: Kind, height: u64, end: u64) -> Self {
        let count = if kind == Kind::Private { 2 } else { 1 };
        let starts = (0..count).map(|_| (height + lot(end - height), None)).collect();
        Self { kind, starts, begun: vec![], spent: vec![], none: false }
    }

    /// The try that starts now, if one does.
    fn due(&mut self, height: u64, now: Instant) -> Option<Shared> {
        let again = || now + Duration::from_secs(lot(AFTER));
        // What was not run is drawn again, by other helpers if it can be.
        for shared in self
            .begun
            .extract_if(.., |shared| matches!(crate::lock(shared).stands(now), Some(Outcome::NotRun | Outcome::NoPath)))
        {
            let lost = crate::lock(&shared);
            self.none |= lost.ended == Some(Outcome::NoPath);
            self.spent.extend(&lost.helpers);
            self.starts.push((height, Some(again())));
        }
        let failed = |shared: &Shared| crate::lock(shared).stands(now) == Some(Outcome::Failed);
        if self.starts.is_empty() && self.begun.len() == 1 && failed(&self.begun[0]) {
            self.starts.push((height, Some(again())));
        }
        let at = self.starts.iter_mut().position(|(block, at)| {
            *block <= height && *at.get_or_insert_with(|| now + Duration::from_secs(lot(AFTER))) <= now
        })?;
        let id = *random().ok()?;
        self.starts.swap_remove(at);
        let begun = Arc::new(Mutex::new(Try { id, helpers: vec![], by: None, ended: None }));
        self.begun.push(Arc::clone(&begun));
        Some(begun)
    }

    /// The relays whose help the next try does without if it can.
    fn helped(&self) -> Vec<Name> {
        let begun = self.begun.iter().flat_map(|shared| crate::lock(shared).helpers.clone());
        self.spent.iter().copied().chain(begun).collect()
    }

    /// What the tries say together: `NotRun` for nothing yet, `NoPath` where there were not enough relays to try.
    /// Two failed tries fail only if no relay helped both: on a network too small for another, one relay that drops
    /// what it carries would otherwise fail every relay it helped to check.
    fn verdict(&self, now: Instant) -> Outcome {
        let ended: Vec<_> = self.begun.iter().map(|shared| crate::lock(shared)).collect();
        let count = |outcome| ended.iter().filter(|ended| ended.stands(now) == Some(outcome)).count();
        let failed: Vec<&[Name]> = ended
            .iter()
            .filter(|ended| ended.stands(now) == Some(Outcome::Failed))
            .map(|ended| &ended.helpers[..])
            .collect();
        let apart = failed
            .iter()
            .enumerate()
            .any(|(at, one)| failed[at + 1..].iter().any(|other| one.iter().all(|helper| !other.contains(helper))));
        match (count(Outcome::Passed), count(Outcome::Failed)) {
            (1.., _) => Outcome::Passed,
            (_, 2..) if apart => Outcome::Failed,
            (_, 0) if self.none => Outcome::NoPath,
            _ => Outcome::NotRun,
        }
    }
}

/// One check a relay makes in a stretch (`coinbase::checks`): of which relay, and the tries of each kind.
pub(crate) struct Check {
    pub(crate) name: Name,
    tries: [Tries; 3],
}

/// A try to start: of which relay, of what kind, without which helpers if it can, and where to say how it ended.
pub(crate) struct Due {
    pub(crate) name: Name,
    pub(crate) kind: Kind,
    pub(crate) but: Vec<Name>,
    pub(crate) begun: Shared,
}

impl Check {
    /// A check of `name` from block `height` to the stretch's end at block `end`.
    pub(crate) fn new(name: Name, height: u64, end: u64) -> Self {
        let size = if lot(LARGE) == 0 { 3 } else { 1 };
        Self {
            name,
            tries: [Kind::Question, Kind::Private, Kind::Public(size)].map(|kind| Tries::new(kind, height, end)),
        }
    }

    /// The tries that start now, with the chain at `height`.
    fn due(&mut self, height: u64, now: Instant) -> impl Iterator<Item = Due> {
        let name = self.name;
        self.tries.iter_mut().filter_map(move |tries| {
            let but = tries.helped();
            Some(Due { name, kind: tries.kind, but, begun: tries.due(height, now)? })
        })
    }

    /// What the report says of it: passed, failed, or nothing. With too few relays for a packet's path home, the
    /// question alone is judged by.
    pub(crate) fn verdict(&self, now: Instant) -> Option<bool> {
        let [question, packets @ ..] = self.tries.each_ref().map(|tries| tries.verdict(now));
        if question == Outcome::Failed || packets.contains(&Outcome::Failed) {
            return Some(false);
        }
        let passed = packets.iter().all(|said| matches!(said, Outcome::Passed | Outcome::NoPath));
        (passed && question == Outcome::Passed).then_some(true)
    }
}

/// The checks of the stretch there is, and of the one before until they are judged.
#[derive(Default)]
pub(crate) struct Checking {
    pub(crate) stretch: u64,
    checks: Vec<Check>,
    before: Vec<Check>,
}

impl Checking {
    /// Goes on to `stretch`, whose checks `drawn` gives: the one before waits to be judged.
    pub(crate) fn turn(&mut self, stretch: u64, checks: Vec<Check>) {
        self.before = std::mem::replace(&mut self.checks, checks);
        // After a run of blocks that came at once, the ones held are of no stretch a report may name.
        if self.stretch + 1 != stretch {
            self.before.clear();
        }
        self.stretch = stretch;
    }

    /// The checks of the stretch before, once they are to be judged.
    pub(crate) fn judged(&mut self, height: u64) -> Vec<Check> {
        if height % money::STRETCH < JUDGED { vec![] } else { std::mem::take(&mut self.before) }
    }

    /// The tries that start now, with the chain at `height`.
    pub(crate) fn due(&mut self, height: u64, now: Instant) -> Vec<Due> {
        self.checks.iter_mut().chain(&mut self.before).flat_map(|check| check.due(height, now)).collect()
    }

    /// Takes a packet that came home, and says whether it was one of a check's. In time, its try passed.
    pub(crate) fn home(&self, message: &[u8], now: Instant) -> bool {
        let Some(id) = message.first_chunk::<32>() else { return false };
        let checks = self.checks.iter().chain(&self.before);
        for shared in checks.flat_map(|check| &check.tries).flat_map(|tries| &tries.begun) {
            let mut begun = crate::lock(shared);
            if begun.id == *id {
                begun.ended = begun.stands(now).or(Some(Outcome::Passed));
                return true;
            }
        }
        false
    }
}

/// A link to `guard` as a wallet's: shown to be that relay, and a client's, which takes no peer's place.
fn entered(guard: &Notice) -> io::Result<(TcpStream, Seal, Open)> {
    let mut link = link::reached(&guard.place, WAIT)?;
    link.set_nodelay(true)?;
    link.set_read_timeout(Some(WAIT))?;
    link.set_write_timeout(Some(WAIT))?;
    let (mut seal, mut open) = link::connect(&mut link, *random::<64>()?)?;
    let Some(Message::Am(key, signature, protocol)) = Message::decode(&open.receive(&mut link)?) else {
        return Err(ErrorKind::InvalidData.into());
    };
    if key != guard.key || !keys::node_verify(&key, seal.name(), &signature) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    if protocol >= peer::PADS {
        seal.pad();
    }
    if protocol >= peer::STEPS {
        seal.steps();
    }
    seal.send(&mut link, &Message::Client.encode())?;
    Ok((link, seal, open))
}

/// Hands `packet` to `guard`, and waits until it has read it.
///
/// # Errors
/// If the guard is not reached, or says it has no room: the packet is then on no way.
pub(crate) fn hand(guard: &Notice, packet: Vec<u8>) -> io::Result<()> {
    let (mut link, mut seal, mut open) = entered(guard)?;
    seal.send(&mut link, &Message::Packet(packet).encode())?;
    seal.send(&mut link, &Message::GetBlock([0; 64]).encode())?;
    loop {
        match Message::decode(&open.receive(&mut link)?) {
            Some(Message::Missing(_)) => return Ok(()),
            Some(Message::Refused(..)) => return Err(ErrorKind::ResourceBusy.into()),
            _ => {}
        }
    }
}

/// Asks by `path`, whose first is `guard`, what a wallet behind asks: the headers after the block `from`, then some of
/// those blocks. `deep` are the IDs this relay's own chain has there, none of its last `DEEP`, and `last` says whether
/// the relay checked is the path's last, which alone answers for what the answer says.
pub(crate) fn question(guard: &Notice, path: &[route::Hop], from: [u8; 64], deep: &[[u8; 64]], last: bool) -> Outcome {
    let Ok((mut link, mut seal, mut open)) = entered(guard) else { return Outcome::NotRun };
    let mut ask = |asks: &[Message]| -> io::Result<Vec<Message>> {
        let (mut asking, packet) = Asking::new(path, asks, &*random()?).ok_or(ErrorKind::InvalidData)?;
        seal.send(&mut link, &packet.encode())?;
        loop {
            let said = Message::decode(&open.receive(&mut link)?).ok_or(ErrorKind::InvalidData)?;
            if let Some(answers) = asking.take(said)? {
                return Ok(answers);
            }
        }
    };
    let wrong = if last { Outcome::Failed } else { Outcome::NotRun };
    match ask(&[Message::GetHeaders(vec![from])]).as_deref() {
        Err(_) => return Outcome::Failed,
        Ok([Message::Headers(headers)])
            if deep.iter().eq(headers.iter().map(chain::Header::id).collect::<Vec<_>>().iter().take(deep.len())) => {}
        Ok(_) => return wrong,
    }
    let Some(id) = deep.get(crate::draw(deep.len())) else { return Outcome::Passed };
    match ask(&[Message::GetLight(*id)]).as_deref() {
        Err(_) => Outcome::Failed,
        Ok([Message::Light(block)]) if block.header.id() == *id && block.rooted() => Outcome::Passed,
        Ok(_) => wrong,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A try that ended so.
    fn ended(outcome: Outcome) -> Shared {
        Arc::new(Mutex::new(Try { id: [0; 32], helpers: vec![], by: None, ended: Some(outcome) }))
    }

    #[test]
    fn two_failed_tries_through_one_helper_say_nothing() {
        let by = |helpers: &[u8]| {
            let helpers = helpers.iter().map(|helper| [*helper; 32]).collect();
            Arc::new(Mutex::new(Try { id: [0; 32], helpers, by: None, ended: Some(Outcome::Failed) }))
        };
        let mut tries = Tries::new(Kind::Private, 0, money::STRETCH);
        tries.begun = vec![by(&[2, 3]), by(&[4, 3])];
        assert_eq!(tries.verdict(Instant::now()), Outcome::NotRun, "relay 3 may have dropped both");
        tries.begun = vec![by(&[2, 3]), by(&[4, 5])];
        assert_eq!(tries.verdict(Instant::now()), Outcome::Failed, "no relay carried both");
    }

    #[test]
    fn a_relay_passes_on_every_kind_fails_on_one_that_failed_twice_and_is_left_out_between() {
        use Outcome::{Failed, NoPath, NotRun, Passed};
        let says = |tries: [&[Outcome]; 3]| {
            let mut check = Check::new([1; 32], 0, money::STRETCH);
            for (kind, outcomes) in check.tries.iter_mut().zip(tries) {
                kind.begun = outcomes.iter().copied().map(ended).collect();
                kind.none = outcomes.contains(&NoPath);
            }
            check.verdict(Instant::now())
        };
        assert_eq!(says([&[Passed], &[Failed, Passed], &[Passed]]), Some(true), "one way of two lost it");
        assert_eq!(says([&[Passed], &[Failed, Failed], &[Passed]]), Some(false), "it drops private packets");
        assert_eq!(says([&[Passed], &[Passed], &[Failed, Failed]]), Some(false), "or public ones");
        assert_eq!(says([&[Passed], &[Failed], &[Passed]]), None, "failed once and not tried again in time");
        assert_eq!(says([&[Passed], &[Passed], &[NotRun]]), None, "the checker's own side failed");
        assert_eq!(says([&[Passed], &[NoPath], &[NoPath]]), Some(true), "too few relays for a packet home");
        assert_eq!(says([&[NotRun], &[NoPath], &[NoPath]]), None);
    }

    #[test]
    fn a_try_not_run_is_begun_again_by_other_relays_and_one_that_failed_once_more() {
        let later = |step: u64| Duration::from_secs(step * (AFTER + 1));
        let (mut tries, now) = (Tries::new(Kind::Question, 3, 4), Instant::now());
        assert!(tries.due(2, now).is_none(), "not before its block");
        assert!(tries.due(3, now).is_none_or(|_| AFTER > 0));
        let first = tries.begun.first().cloned().or_else(|| tries.due(3, now + later(1))).expect("in time after it");
        assert!(tries.due(9, now + later(2)).is_none(), "one at a time");
        (crate::lock(&first).helpers, crate::lock(&first).ended) = (vec![[2; 32]], Some(Outcome::NotRun));
        assert!(tries.due(9, now + later(2)).is_none() || AFTER == 0, "it waits again");
        let second = tries.due(9, now + later(3)).expect("drawn again");
        assert_eq!(tries.helped(), [[2; 32]], "by others");
        (crate::lock(&second).helpers, crate::lock(&second).ended) = (vec![[3; 32]], Some(Outcome::Failed));
        _ = tries.due(9, now + later(3));
        let third =
            tries.begun.get(1).cloned().or_else(|| tries.due(9, now + later(4))).expect("a failed one once more");
        assert_eq!(tries.helped(), [[2; 32], [3; 32]]);
        crate::lock(&third).ended = Some(Outcome::Failed);
        assert!(tries.due(99, now + later(9)).is_none(), "and no more");
        assert_eq!(tries.verdict(now), Outcome::Failed);
    }

    #[test]
    fn a_packet_home_in_time_passes_its_try_and_a_late_one_does_not() {
        let now = Instant::now();
        let on_way = |id: u8| Try { id: [id; 32], helpers: vec![], by: Some(now + WAIT), ended: None };
        let mut check = Check::new([1; 32], 0, money::STRETCH);
        check.tries[1].begun = vec![Arc::new(Mutex::new(on_way(5))), Arc::new(Mutex::new(on_way(6)))];
        let mut checking = Checking::default();
        checking.turn(1, vec![check]);
        assert!(!checking.home(&Kind::Private.message(&[7; 32]), now), "another's packet");
        assert!(checking.home(&Kind::Private.message(&[5; 32]), now) && checking.home(&[6; 32], now + WAIT));
        let ended: Vec<_> = checking.checks[0].tries[1].begun.iter().map(|shared| crate::lock(shared).ended).collect();
        assert_eq!(ended, [Some(Outcome::Passed), Some(Outcome::Failed)]);
        for kind in [Kind::Private, Kind::Public(1), Kind::Public(3)] {
            let size = if let Kind::Public(size) = kind { size } else { 2 };
            assert_eq!(kind.message(&[5; 32]).len(), route::SIZES[size - 1]);
        }
    }

    #[test]
    fn a_stretchs_checks_are_judged_once_and_late_enough_for_a_private_packet_to_come_home() {
        let mut checking = Checking::default();
        checking.turn(1, vec![Check::new([1; 32], money::STRETCH, 2 * money::STRETCH)]);
        checking.turn(2, vec![Check::new([2; 32], 2 * money::STRETCH, 3 * money::STRETCH)]);
        let (early, time) = (2 * money::STRETCH + JUDGED - 1, 2 * money::STRETCH + JUDGED);
        assert_eq!(checking.judged(early).len(), 0);
        assert_eq!(checking.judged(time).iter().map(|check| check.name).collect::<Vec<_>>(), [[1; 32]]);
        assert_eq!(checking.judged(time).len(), 0, "once");
        checking.turn(5, vec![]);
        assert_eq!(checking.judged(6 * money::STRETCH - 1).len(), 0, "no block takes a report of a stretch long past");
    }
}
