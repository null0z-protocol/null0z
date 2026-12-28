//! A relay's checks of another (`docs/network.md`, section 3), made of what wallets send. Three kinds are tried,
//! which a relay can tell apart and could drop one by one: a question about the chain, a private payment's packet,
//! which waits at each relay, and a public payment's, which does not. Each enters by one of the checker's guards, over
//! a client's link, so none of the relays it passes learns that a checker sent it.
//!
//! A kind is tried twice at most, the second time by another guard and another helper where there are others, so one
//! relay that only helps cannot fail the one checked. A kind that fails twice by tries that shared no helper fails the
//! relay; all three passed pass it; anything else says nothing.

use crate::{lot, named, random};
use link::{Open, Seal};
use peer::{Message, Notice};
use route::Name;
use state::Block;
use std::io::{self, ErrorKind};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// How long each step of a link to a guard may take, and how long a packet may take beyond its waits.
pub(crate) const WAIT: Duration = Duration::from_secs(60);

/// The most seconds a try waits after its block, so it does not start as the block comes.
const AFTER: u64 = money::STRETCH * chain::TARGET / 8;

/// The block of the next stretch, the first of them 0, at which a stretch's checks are judged: a private packet's waits
/// may take it past its own stretch, and the report must still be in a block of the next.
pub(crate) const JUDGED: u64 = money::STRETCH * 5 / 8;

/// How long a question's reading may take: a second one, begun once the first failed, is then over when the check is
/// judged, each begun up to `AFTER` after its block. A minute at least.
pub(crate) const READ: Duration = {
    let left = (JUDGED * chain::TARGET - 2 * AFTER) / 2;
    Duration::from_secs(if left < 60 { 60 } else { left })
};

/// How long before its try's time is over a question's reading ends: more than its last answer may take to come.
pub(crate) const ENDS: Duration = Duration::from_secs(10);

/// One question in this many reads on from anywhere in what every relay keeps, as a wallet long away does. None can
/// tell which before it is over, so a relay that serves short readings alone fails. Provisional.
const LONG: u64 = 8;

/// The most blocks back a question reads on from: those a relay that is no archive node keeps, but for as many as may
/// come before the check is judged.
const KEPT: u64 = forks::KEEP as u64 - JUDGED;

/// The addresses a check tries each note for: as many as the wallet program watches.
const WATCHED: u32 = 4;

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

    /// Ends it with `outcome`, unless it ended before or its time is over.
    pub(crate) fn ends(&mut self, outcome: Outcome, now: Instant) {
        self.ended = self.stands(now).or(Some(outcome));
    }
}

pub(crate) type Shared = Arc<Mutex<Try>>;

/// One kind's tries of a check: when the next start, each a height and, once that block is here, a time; those begun;
/// the relays the next ones go by only if there are no others; whether there was ever no path; and how many were not
/// run and drawn again.
struct Tries {
    kind: Kind,
    starts: Vec<(u64, Option<Instant>)>,
    begun: Vec<Shared>,
    spent: Vec<Name>,
    none: bool,
    unrun: u32,
}

impl Tries {
    /// The tries of `kind` from block `height` to block `end`: the first at a block drawn evenly, and for a private
    /// packet, whose waits leave no time for a second once the first failed, both.
    fn new(kind: Kind, height: u64, end: u64) -> Self {
        let count = if kind == Kind::Private { 2 } else { 1 };
        let starts = (0..count).map(|_| (height + lot(end - height), None)).collect();
        Self { kind, starts, begun: vec![], spent: vec![], none: false, unrun: 0 }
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
            self.unrun += 1;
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

    /// How its tries ended, in words for this node's log: each kind's in the order they began, and how many were not
    /// run and drawn again. It names no relay.
    pub(crate) fn told(&self, now: Instant) -> String {
        let said = |tries: &Tries| {
            let kind = match tries.kind {
                Kind::Question => "question",
                Kind::Private => "private",
                Kind::Public(_) => "public",
            };
            let ended = tries.begun.iter().map(|shared| match crate::lock(shared).stands(now) {
                Some(Outcome::Passed) => " passed",
                Some(Outcome::Failed) => " failed",
                Some(Outcome::NotRun | Outcome::NoPath) => " not run",
                None => " open",
            });
            let again = if tries.unrun == 0 { String::new() } else { format!(" ({} drawn again)", tries.unrun) };
            format!("{kind}{}{again}", ended.collect::<String>())
        };
        self.tries.iter().map(said).collect::<Vec<_>>().join(", ")
    }
}

/// The check of the stretch there is, and of the one before until it is judged, each with the step that drew it: a
/// secret until the report opens it, since whoever knows it knows whom this relay checks.
#[derive(Default)]
pub(crate) struct Checking {
    pub(crate) stretch: u64,
    checks: Vec<Check>,
    before: Vec<Check>,
    steps: [Zeroizing<[u8; 32]>; 2],
}

impl Checking {
    /// Goes on to `stretch`, whose check `drawn` gives, drawn by `step`: the one before waits to be judged.
    pub(crate) fn turn(&mut self, stretch: u64, drawn: Option<Check>, step: Zeroizing<[u8; 32]>) {
        self.before = std::mem::replace(&mut self.checks, drawn.into_iter().collect());
        self.steps.swap(0, 1);
        self.steps[0] = step;
        // After a run of blocks that came at once, the ones held are of no stretch a report may name.
        if self.stretch + 1 != stretch {
            self.before.clear();
        }
        self.stretch = stretch;
    }

    /// The check of the stretch before and the step that drew it, once it is to be judged.
    pub(crate) fn judged(&mut self, height: u64) -> Option<(Check, [u8; 32])> {
        let check = if height % money::STRETCH < JUDGED { None } else { self.before.pop() };
        check.map(|check| (check, *self.steps[1]))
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
                begun.ends(Outcome::Passed, now);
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

/// Asks `guard` for its relays, as a wallet does, where this relay holds no notice of the one it checks, `name`. One
/// that is not listed failed: no wallet that asks there finds it. One that is was not tried, and neither was any if the
/// list may be short: it is full, or the guard, just started, is not on it.
pub(crate) fn listed(guard: &Notice, name: &Name) -> Outcome {
    let said = || -> io::Result<Vec<Notice>> {
        let (mut link, mut seal, mut open) = entered(guard)?;
        seal.send(&mut link, &Message::GetRelays.encode())?;
        loop {
            match Message::decode(&open.receive(&mut link)?) {
                Some(Message::Relays(notices)) => return Ok(notices),
                Some(_) => {}
                None => return Err(ErrorKind::InvalidData.into()),
            }
        }
    };
    let Ok(notices) = said() else { return Outcome::NotRun };
    let lists = |name: &Name| notices.iter().any(|notice| named(notice) == *name);
    let whole = notices.len() < peer::RELAYS && lists(&named(guard));
    if whole && !lists(name) { Outcome::Failed } else { Outcome::NotRun }
}

/// The height of the block a question reads on from, with the chain's last at `last`: that of a wallet which was up to
/// date as many of the period's last blocks ago, few often and many seldom, or, opened again since, of the view it
/// saved then; one in `LONG`, of any saved view in what every relay keeps. With it whether it asks as before a payment,
/// which from far behind reads no block: a long one does not.
pub(crate) fn start(last: u64) -> (u64, bool) {
    if lot(LONG) == 0 {
        let read = last.saturating_sub(lot(KEPT));
        let first = last.saturating_sub(KEPT).next_multiple_of(wallet::STEP);
        return (wallet::saved_at(read).unwrap_or(0).max(first).min(last), false);
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "a week of blocks to the power of at most one, far below 2^52"
    )]
    let behind = (money::WEEK as f64).powf(lot(1_001) as f64 / 1_000.0) as u64 - 1;
    let read = last.saturating_sub(behind);
    let saved = wallet::saved_at(read).filter(|_| lot(2) == 0);
    (saved.map_or(read, |saved| saved.max(last.saturating_sub(money::WEEK))), lot(2) == 0)
}

/// What a question reads.
#[derive(Clone, Copy)]
pub(crate) struct Reading<'a> {
    /// The ID and height of the block it reads on from.
    pub(crate) from: ([u8; 64], u64),
    /// This relay's IDs after it, but for its last `DEEP`.
    pub(crate) deep: &'a [[u8; 64]],
    /// Whether it asks as a wallet about to pay does.
    pub(crate) paying: bool,
    /// When it ends, wherever it is.
    pub(crate) by: Instant,
}

/// The chain a check reads, held against this relay's own as a wallet's view is built: each block is tried for notes
/// of a key drawn for the check, and nothing is kept.
struct Against<'a> {
    end: ([u8; 64], u64),
    /// This relay's IDs from the next block on, but for its last `DEEP`.
    deep: &'a [[u8; 64]],
    viewer: wallet::Viewer,
    /// When the reading ends, and whether it did so.
    by: Instant,
    over: bool,
}

impl wallet::Reads for Against<'_> {
    fn end(&self) -> ([u8; 64], u64) {
        self.end
    }

    fn total(&self) -> u128 {
        0
    }

    fn take(&mut self, block: Block, _: u64, work: Option<&impl Fn(&[u8; 32], &[u8]) -> [u8; 32]>) -> bool {
        self.over = Instant::now() >= self.by;
        if self.over {
            return false;
        }
        let (header, (last, height)) = (&block.header, self.end);
        if let Some(work) = work {
            chain::work_of(header, &[0; 32], work);
        }
        let rewards = block.coinbase.rewards.iter().map(|reward| &reward.output);
        let outputs = rewards.chain(block.txs.iter().flat_map(|tx| &tx.outputs));
        _ = self.viewer.scan((0..).zip(outputs));
        let id = header.id();
        let ours = self.deep.split_off_first();
        self.end = (id, height + 1);
        header.prev == last && header.height == height && block.rooted() && ours.is_none_or(|ours| *ours == id)
    }

    fn chain(&self) -> Option<chain::End> {
        None
    }

    fn voters(&self, _: u64) -> Vec<([u8; 32], u64)> {
        vec![]
    }

    fn view(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::default()
    }
}

/// Makes `reading` by `path`, whose first is `guard`, with the wallet's own reader ([`read`]), on as many threads as
/// `pace` says, a work hash taking the time it says. `last` says whether the relay checked is the path's last, which
/// alone answers for what the answers say.
pub(crate) fn question(
    guard: &Notice,
    path: &[route::Hop],
    reading: Reading<'_>,
    last: bool,
    (threads, pace): (usize, Duration),
) -> Outcome {
    let entered = || -> io::Result<_> {
        let stream = link::reached(&guard.place, WAIT)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(WAIT))?;
        stream.set_write_timeout(Some(WAIT))?;
        let mut node = wallet::Node::connect(stream, *random::<64>()?)?.pinned(&named(guard))?;
        node.client()?;
        // By this path alone, and no longer waited for than a wallet waits: another way round a relay that stalls, or a
        // long wait for it, would pass it.
        (node.path, node.checkpoint) = (path.to_vec(), None);
        node.arrives = Some(wallet::arrives);
        (node.once, node.checkers) = (true, threads);
        Ok((node, wallet::Viewer::new(&*random()?, WATCHED)))
    };
    let Ok((mut node, viewer)) = entered() else { return Outcome::NotRun };
    let work = |_: &[u8; 32], _: &[u8]| {
        std::thread::sleep(pace);
        [0; 32]
    };
    match read(&mut node, viewer, reading, work) {
        Ok(true) => Outcome::Passed,
        // The guard has no room for a question, whoever comes after it.
        Err(e) if e.kind() == ErrorKind::ResourceBusy => Outcome::NotRun,
        Err(e) if !answered(&e) => Outcome::Failed,
        _ if last => Outcome::Failed,
        _ => Outcome::NotRun,
    }
}

/// Whether a reading that ended with `e` had answers, and they were at fault: only the path's last can have made them.
fn answered(e: &io::Error) -> bool {
    let kind = matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::NotFound | ErrorKind::WouldBlock);
    // A stream's own wait ends as `WouldBlock` too on some systems.
    kind && e.raw_os_error().is_none() && e.to_string() != wallet::SPOILT
}

/// Reads the chain on by `node` as a wallet does, whose own reader it is, so that a relay which answers checks answers
/// wallets: if it is `paying`, how far behind it is and the relays, as before a payment, and no more unless a wallet
/// about to pay would read on from there; then every block after it, and the relays. Says whether the answers are
/// right: each header after the one before, those of `deep` first, the IDs this relay's own chain has there but for its
/// last `DEEP`. One whose time is over is judged by the blocks it took, one at least.
///
/// # Errors
/// As [`wallet::Node::follow`]: if a question gets no answer, or one that is wrong or comes slower than a wallet waits
/// for. `TimedOut` too if the time is over with no block taken.
pub(crate) fn read<S: io::Read + io::Write>(
    node: &mut wallet::Node<S>,
    viewer: wallet::Viewer,
    Reading { from: (from, height), deep, paying, by }: Reading<'_>,
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync,
) -> io::Result<bool> {
    if paying {
        let Some((headers, Some(_))) = node.level(from)? else { return Ok(false) };
        let ids: Vec<[u8; 64]> = headers.iter().map(chain::Header::id).collect();
        let follows = headers.iter().zip([from].iter().chain(&ids)).all(|(header, before)| header.prev == *before);
        let (ours, more) = (&deep[..deep.len().min(ids.len())], peer::full(&headers));
        if !follows || !ids.starts_with(ours) || !(more || ours.len() == deep.len()) {
            return Ok(false);
        }
        // A wallet about to pay reads on by this link only from a few blocks behind: further behind it reads by
        // another, and up to date it pays. Reading on from further would tell a check at its second question.
        if more || !(1..=wallet::SETTLED).contains(&ids.len()) {
            return Ok(true);
        }
    }
    let mut against = Against { end: (from, height + 1), deep, viewer, by, over: false };
    let followed = node.follow(&mut against, wallet::clock, work);
    // What it read it read no slower than a wallet needs: a slower relay has failed the reading before.
    if against.over {
        return if against.end.1 > height + 1 { Ok(true) } else { Err(ErrorKind::TimedOut.into()) };
    }
    followed?;
    // A chain that ends under this relay's own is short.
    let whole = against.deep.is_empty();
    node.notices()?;
    Ok(whole)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A try that ended so.
    fn ended(outcome: Outcome) -> Shared {
        Arc::new(Mutex::new(Try { id: [0; 32], helpers: vec![], by: None, ended: Some(outcome) }))
    }

    #[test]
    fn a_check_of_four_layers_is_of_the_size_a_payment_of_three_takes() {
        let path: Vec<route::Hop> = (1..=4)
            .map(|seed| route::Keys::new([seed; 64], [seed; 32]))
            .map(|keys| (*keys.name(), keys.public()))
            .collect();
        for kind in [Kind::Private, Kind::Public(1), Kind::Public(2), Kind::Public(3)] {
            let size = if let Kind::Public(size) = kind { size } else { 2 };
            let message = kind.message(&[7; 32]);
            let wrapped = |path| route::wrap(path, &[], &message, route::Kind::Packet, || [5; 32]).unwrap().0.len();
            assert_eq!((wrapped(&path[..3]), wrapped(&path)), (route::SIZES[size], route::SIZES[size]));
        }
    }

    #[test]
    fn a_question_reads_on_from_where_wallets_do() {
        let last = 5_000;
        let drawn: Vec<(u64, bool)> = (0..4_000).map(|_| start(last)).collect();
        let starts: Vec<u64> = drawn.iter().map(|(at, _)| *at).collect();
        let kept = last - forks::KEEP as u64;
        assert!(starts.iter().all(|at| (kept..=last).contains(at)), "no block a relay may have dropped");
        // Evenly over what is kept, one in eight: about 250 in its older half, and none of them as before a payment.
        let far = |at: u64| at < last - forks::KEEP as u64 / 2;
        assert!(starts.iter().filter(|at| far(**at)).count() > 120, "a wallet long away");
        if money::WEEK < forks::KEEP as u64 / 2 {
            assert!(drawn.iter().all(|(at, paying)| !far(*at) || !paying && at % wallet::STEP == 0));
        }
        let near = starts.iter().filter(|at| last - **at < 10).count();
        let saved = starts.iter().filter(|at| *at % wallet::STEP == 0).count();
        assert!(near > 350, "an open wallet is a few blocks behind: {near}");
        assert!(saved > 1_200, "one opened again reads from a view it saved: {saved}");
        assert_eq!((start(0).0, start(1).0 <= 1), (0, true), "a chain's first blocks");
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
    fn a_log_says_how_each_try_of_a_check_ended() {
        let (mut check, now) = (Check::new([1; 32], 0, money::STRETCH), Instant::now());
        let open = Arc::new(Mutex::new(Try { id: [0; 32], helpers: vec![], by: Some(now + WAIT), ended: None }));
        check.tries[0].begun = vec![ended(Outcome::Passed)];
        check.tries[1].begun = vec![ended(Outcome::Failed), open];
        check.tries[2].unrun = 2;
        assert_eq!(check.told(now), "question passed, private failed open, public (2 drawn again)");
        assert_eq!(
            check.told(now + WAIT),
            "question passed, private failed failed, public (2 drawn again)",
            "too late"
        );
    }

    #[test]
    fn a_try_not_run_is_begun_again_by_other_relays_and_one_that_failed_once_more() {
        let later = |step: u64| Duration::from_secs(step * (AFTER + 1));
        let mut waited = 0;
        for _ in 0..64 {
            let (mut tries, now) = (Tries::new(Kind::Question, 3, 4), Instant::now());
            assert!(tries.due(2, now).is_none(), "not before its block");
            assert!(tries.due(3, now).is_none_or(|_| AFTER > 0));
            let first =
                tries.begun.first().cloned().or_else(|| tries.due(3, now + later(1))).expect("in time after it");
            assert!(tries.due(9, now + later(2)).is_none(), "one at a time");
            (crate::lock(&first).helpers, crate::lock(&first).ended) = (vec![[2; 32]], Some(Outcome::NotRun));
            // The wait is drawn, and none is one of its lengths.
            let at_once = tries.due(9, now + later(2));
            waited += u32::from(at_once.is_none());
            let second = at_once.or_else(|| tries.due(9, now + later(3))).expect("drawn again");
            assert_eq!((tries.helped(), tries.unrun), (vec![[2; 32]], 1), "by others");
            (crate::lock(&second).helpers, crate::lock(&second).ended) = (vec![[3; 32]], Some(Outcome::Failed));
            _ = tries.due(9, now + later(3));
            let third =
                tries.begun.get(1).cloned().or_else(|| tries.due(9, now + later(4))).expect("a failed one once more");
            assert_eq!(tries.helped(), [[2; 32], [3; 32]]);
            crate::lock(&third).ended = Some(Outcome::Failed);
            assert!(tries.due(99, now + later(9)).is_none(), "and no more");
            assert_eq!(tries.verdict(now), Outcome::Failed);
        }
        assert!(waited > 0, "it waits again");
    }

    #[test]
    fn a_packet_home_in_time_passes_its_try_and_a_late_one_does_not() {
        let now = Instant::now();
        let on_way = |id: u8| Try { id: [id; 32], helpers: vec![], by: Some(now + WAIT), ended: None };
        let mut check = Check::new([1; 32], 0, money::STRETCH);
        check.tries[1].begun = vec![Arc::new(Mutex::new(on_way(5))), Arc::new(Mutex::new(on_way(6)))];
        let mut checking = Checking::default();
        checking.turn(1, Some(check), Zeroizing::default());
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
        let check = |name: u8, stretch: u64| {
            Some(Check::new([name; 32], stretch * money::STRETCH, (stretch + 1) * money::STRETCH))
        };
        checking.turn(1, check(1, 1), Zeroizing::new([5; 32]));
        checking.turn(2, check(2, 2), Zeroizing::new([6; 32]));
        let (early, time) = (2 * money::STRETCH + JUDGED - 1, 2 * money::STRETCH + JUDGED);
        assert!(checking.judged(early).is_none());
        assert_eq!(checking.judged(time).map(|(check, step)| (check.name, step)), Some(([1; 32], [5; 32])));
        assert!(checking.judged(time).is_none(), "once");
        checking.turn(5, None, Zeroizing::default());
        assert!(checking.judged(6 * money::STRETCH - 1).is_none(), "no block takes a report of a stretch long past");
    }
}
