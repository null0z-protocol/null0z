//! A relay's part as the chain registers it (spec: "Network"): its notice told to every peer while its bond holds,
//! the notices of others taken in and kept, the relays it checks each stretch and the reports of what they did, and
//! the guards its checks go by.

use crate::check;
use crate::{GUARD, GUARDS, NOTICE, Node, SENT, draw, hex, lock, lot, named, now, random, unhex};
use coinbase::checks::Chain;
use coinbase::wrong::Proof;
use forks::Forks;
use hash::Digest;
use peer::{Message, Notice};
use state::{Report, Wrong};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::thread;
use std::time::{Duration, Instant};
use tx::Proved;
use zeroize::Zeroizing;

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// The bond the chain registers for this node's name, if any.
    pub(crate) fn bond(&self) -> Option<tx::Entry> {
        let name = keys::node_name(self.identity.key());
        self.chain().state().bonds().iter().find(|(_, bond)| bond.live() && bond.name == name).map(|(at, _)| *at)
    }

    /// Signs a notice that this relay takes connections at `place`, under `bond`, and tells every peer. Says
    /// whether it did.
    pub(crate) fn announce(&self, place: SocketAddr, bond: Option<tx::Entry>) -> bool {
        let (Some(bond), Ok(lot)) = (bond, random::<32>()) else { return false };
        let (key, route, signature) = (Box::new(*self.identity.key()), self.hop().1, Box::new([0; peer::AM_SIGNATURE]));
        let mut last = lock(&self.signed.1);
        let time = self.now().max(*last + 1);
        // Kept on disk before signing: a notice is never signed for a time one was signed for before.
        if std::fs::write(&self.signed.0, time.to_le_bytes()).is_err() {
            return false;
        }
        *last = time;
        drop(last);
        let mut notice = Notice { key, bond, place, route, time, signature };
        notice.signature = Box::new(self.identity.notice(&notice.signed(), *lot));
        self.noticed(notice, None)
    }

    /// Whether `notice` is a registered relay's as the chain stands here, and said lately: its bond live
    /// there, the bond's name its key's, the signature its key's.
    pub(crate) fn registered(&self, notice: &Notice, now: u64) -> bool {
        let fresh = notice.time <= now + 600 && notice.time + 3 * NOTICE >= now;
        fresh && self.bonded(notice) && keys::notice_verify(&notice.key, &notice.signed(), &notice.signature)
    }

    /// Whether the bond `notice` names is live as the chain stands here, and its relay the notice's key's.
    pub(crate) fn bonded(&self, notice: &Notice) -> bool {
        let name = keys::node_name(&notice.key);
        self.chain().state().bonds().get(&notice.bond).is_some_and(|bond| bond.live() && bond.name == name)
    }

    /// Whether `notice` of the relay `name` is later than the one held, by a minute or more or under another bond, and
    /// later than one set aside. The first after its link ended may come within the minute: a relay started again has
    /// another key for packets.
    pub(crate) fn later(&self, name: &[u8; 32], notice: &Notice) -> bool {
        let (notices, gone) = (lock(&self.notices), lock(&self.gone));
        let aside = gone.iter().find(|(of, _)| of == name).map(|(_, last)| last.time);
        let held = notices.iter().find(|n| keys::node_name(&n.key) == *name);
        let held = held.map(|n| if aside.is_some() || n.bond != notice.bond { n.time + 1 } else { n.time + 60 });
        aside.is_none_or(|time| notice.time > time) && held.is_none_or(|time| notice.time >= time)
    }

    /// Whether `notice` names another relay's key for packets (`claimed`), one whose notice was set aside with its
    /// last link among them: it keeps its key for as long as that notice would have stood, and no longer, or one that
    /// named another's key and left would keep the other out for good.
    pub(crate) fn copies(&self, notice: &Notice) -> bool {
        let (notices, gone) = (lock(&self.notices), lock(&self.gone));
        let aside = gone.iter().map(|(_, last)| last).filter(|last| last.time + 3 * NOTICE >= self.now());
        claimed(notices.iter().chain(aside), notice)
    }

    /// Takes a relay's notice, and if it is a registered relay's and a minute or more later than the one held,
    /// or under another bond, keeps it in that one's place and tells every peer but the one at `from`. Says whether it
    /// did. One whose key for packets is none is not taken, since no packet can be wrapped for it. What is cheap to check
    /// is checked before the signature.
    pub(crate) fn noticed(&self, notice: Notice, from: Option<SocketAddr>) -> bool {
        let name = keys::node_name(&notice.key);
        // Another notice of the same key for the same time that says something else is a wrong: kept for a block.
        let twin = lock(&self.notices).iter().find(|n| n.key == notice.key && n.time == notice.time).cloned();
        if let Some(twin) = twin.filter(|twin| twin.signed() != notice.signed() && self.registered(&notice, self.now()))
        {
            let wrong = Wrong { key: notice.key.clone(), proof: Proof::Notices([twin.said(), notice.said()]) };
            let hold = coinbase::bonds::hold(self.chain().state().height());
            let mut wrongs = lock(&self.wrongs);
            // Those too old to prove are dropped here too, or on a node that mines nothing an old one would keep a
            // name's place for good.
            let recent = |at: u64| self.now().saturating_sub(at) <= hold * chain::TARGET;
            wrongs.retain(|wrong| wrong.time().is_none_or(recent));
            if !wrongs.iter().any(|known| known.name() == name) {
                wrongs.push(wrong);
            }
            return false;
        }
        let usable = || !self.copies(&notice) && route::is_key(&notice.route);
        if !self.later(&name, &notice) || !usable() || !self.registered(&notice, self.now()) {
            let forks = self.chain();
            // Not on a chain that has caught up, where a made-up notice would have every peer asked at each block.
            if !late(&forks, self.now()) && forks.state().bonds().get(&notice.bond).is_none() {
                self.unknown.store(true, Relaxed);
            }
            return false;
        }
        let mut notices = lock(&self.notices);
        notices.retain(|n| keys::node_name(&n.key) != name);
        notices.push(notice.clone());
        lock(&self.gone).retain(|(of, _)| *of != name);
        drop(notices);
        let mut registered: Vec<[u8; 32]> = self.chain().state().bonded().iter().map(|(name, _)| *name).collect();
        registered.extend(lock(&self.votes).relays_of());
        let mut known = lock(&self.known);
        self.missed.fetch_or(known.iter().all(|(of, _)| *of != name), Relaxed);
        known.retain(|(of, _)| *of != name && registered.contains(of));
        known.push((name, notice.key.clone()));
        drop(known);
        self.tell(from, &Message::Relay(Box::new(notice)).encode());
        true
    }

    /// Makes this relay's checks (`check`): the relay the lot of its step drew for it in this stretch is tried with
    /// what wallets send, at times drawn over the stretch; in the next, once every packet is home that will be, what
    /// the tries say is signed as a report and told to every peer, for a miner to put in a block. Sends cover beside.
    pub(crate) fn check(&self) {
        let me = keys::node_name(self.identity.key());
        let forks = self.chain();
        let state = forks.state();
        let last = state.height().saturating_sub(1);
        let stretch = last / money::STRETCH;
        let (chain, (id, field)) = (state.checks().chain(&me).copied(), state.checks().stretch());
        let (id, field) = (*id, field.to_vec());
        drop(forks);
        if lock(&self.checking).stretch != stretch {
            let (drawn, step) = self.drawn(chain, stretch, &id, &field);
            let check = drawn.map(|name| check::Check::new(name, last, (stretch + 1) * money::STRETCH));
            lock(&self.checking).turn(stretch, check, step);
        }
        let (now, mut checking) = (Instant::now(), lock(&self.checking));
        let (judged, due) = (checking.judged(last), checking.due(last, now));
        drop(checking);
        if let Some((check, step)) = judged {
            self.report(stretch.saturating_sub(1), &check, step);
        }
        for due in due {
            self.tried(due);
        }
        if lot(SENT) == 0 {
            self.decoy();
        }
    }

    /// Starts the try `due` on a thread of its own, how it ended told there.
    pub(crate) fn tried(&self, due: check::Due) {
        let check::Due { name, kind, but, begun } = due;
        let Some(path) = self.path(Some(&name), &but).filter(|path| path.len() == 3 || kind == check::Kind::Question)
        else {
            // No path leads to a relay that is switched off, whose notice went with its link: a guard is asked for it
            // instead, or it would go unjudged.
            let guard = self.path(None, &but).filter(|_| kind == check::Kind::Question);
            let Some(guard) = guard.map(|path| path[0].clone()) else {
                lock(&begun).ended = Some(check::Outcome::NoPath);
                return;
            };
            lock(&begun).helpers = vec![named(&guard)];
            thread::spawn(move || {
                let ended = check::listed(&guard, &name);
                lock(&begun).ended = Some(ended);
            });
            return;
        };
        lock(&begun).helpers = path.iter().map(named).filter(|relay| *relay != name).collect();
        let hops: Vec<route::Hop> = path.iter().map(|relay| (named(relay), relay.route)).collect();
        let guard = path[0].clone();
        if kind == check::Kind::Question {
            // The relay checked is the second or the last, as the lot has it.
            let (mut hops, forks) = (hops, lock(&self.forks));
            if lot(2) == 0 {
                hops[1..].reverse();
            }
            let end = forks.mined();
            let (start, paying) = check::start(end.saturating_sub(1));
            let from = forks.mined_at(start).zip(forks.mined_tip());
            let Some((from, tip)) = from else { return lock(&begun).ended = Some(check::Outcome::NotRun) };
            let tip = forks.header(&tip).cloned().zip(forks.end(&tip));
            let end = end.saturating_sub(check::DEEP as u64);
            let deep: Vec<[u8; 64]> = (start + 1..end).filter_map(|height| forks.mined_at(height)).collect();
            drop(forks);
            // A wallet takes no block before its header's work is hashed: a hash of this computer's gives that time, and
            // the check makes no more of them. On one thread as a phone does, or on more, by lot for each reading: read at
            // one pace alone, checks would leave a relay free to fail the wallets of any other.
            let began = Instant::now();
            _ = tip.map(|(tip, end)| chain::work_of(&tip, &end.key(), &self.work));
            let pace = (1 + draw(wallet::checkers()), began.elapsed());
            let (last, asked) = (hops.last().is_some_and(|(hop, _)| *hop == name), Instant::now());
            lock(&begun).by = Some(asked + check::READ);
            let by = asked + check::READ.saturating_sub(check::ENDS);
            thread::spawn(move || {
                let from = (from, start);
                let reading = check::Reading { from, deep: &deep, paying, by };
                let ended = check::question(&guard, &hops, reading, last, pace);
                lock(&begun).ends(ended, Instant::now());
            });
            return;
        }
        let Some((packet, held)) = self.sent(&hops, kind, &lock(&begun).id) else {
            lock(&begun).ended = Some(check::Outcome::NotRun);
            return;
        };
        lock(&begun).by = Some(Instant::now() + held + check::WAIT);
        thread::spawn(move || {
            if check::hand(&guard, packet).is_err() {
                lock(&begun).ended = Some(check::Outcome::NotRun);
            }
        });
    }

    /// A packet of `kind` by the relays `hops` and home to this one, with what it says there, and how long its waits
    /// hold it: to each relay on its way it is a payment's.
    pub(crate) fn sent(&self, hops: &[route::Hop], kind: check::Kind, id: &[u8; 32]) -> Option<(Vec<u8>, Duration)> {
        let seeds = random::<192>().ok()?;
        // `wrap` asks once a layer and once more; the last seed draws the waits.
        let (seeds, _) = seeds.as_chunks::<32>();
        let waits = if kind == check::Kind::Private { route::waits(&seeds[5]) } else { [0; 3] };
        let (path, mut fresh) = ([hops, &[self.hop()]].concat(), seeds[..5].iter().copied());
        let packet =
            route::wrap(&path, &waits, &kind.message(id), route::Kind::Packet, || fresh.next().unwrap_or_default())?;
        Some((packet.0, Duration::from_secs(waits.iter().copied().map(u64::from).sum())))
    }

    /// Sends a packet that nobody but this relay knows is no payment, by its guard, two relays drawn as a wallet draws
    /// them, and home: the payments that pass a relay leave among such packets.
    pub(crate) fn decoy(&self) {
        let Some(path) = self.path(None, &[]).filter(|path| path.len() == 3) else { return };
        let hops: Vec<route::Hop> = path.iter().map(|relay| (named(relay), relay.route)).collect();
        let Some((packet, _)) = self.sent(&hops, check::Kind::Private, &[0; 32]) else { return };
        thread::spawn(move || check::hand(&path[0], packet));
    }

    /// A path as a wallet's: one of this relay's three guards, then the relay `through`, or one drawn, then one drawn;
    /// only the first two where there is no third. No two are near (`peer::apart`), none is this relay, and one of `but`
    /// is there only if there is no other. The guards are kept on disk, so what this relay sends enters by three that
    /// carry clients too, and not by three more each start.
    pub(crate) fn path(&self, through: Option<&[u8; 32]>, but: &[[u8; 32]]) -> Option<Vec<Notice>> {
        let me = keys::node_name(self.identity.key());
        let registered: Vec<[u8; 32]> =
            self.chain().state().bonds().registered().iter().map(|(_, bond)| bond.name).collect();
        let mut relays = lock(&self.notices).clone();
        relays.retain(|relay| named(relay) != me && registered.contains(&named(relay)));
        let open: Vec<[u8; 32]> = relays.iter().map(named).collect();
        let mut guards = lock(&self.guards.1);
        if guarded(&mut guards, &registered, &open) {
            let lines =
                guards.iter().fold(String::new(), |all, (name, drawn)| all + &format!("{} {drawn}\n", hex(name)));
            // If the disk fails they are kept until it stops, and drawn again after. Whole or not there, so a crash
            // leaves no short file.
            let new = self.guards.0.with_extension("new");
            _ = std::fs::write(&new, lines).and_then(|()| std::fs::rename(&new, &self.guards.0));
        }
        let kept = guards.clone();
        drop(guards);
        // One of `from` that is apart from each on the `path`, and not of `but` if there is another.
        let drawn = |from: Vec<&Notice>, path: &[&Notice]| -> Option<Notice> {
            let apart = from.into_iter().filter(|relay| path.iter().all(|on| peer::apart(relay, on)));
            let (spent, new): (Vec<&Notice>, Vec<&Notice>) = apart.partition(|relay| but.contains(&named(relay)));
            let from = if new.is_empty() { spent } else { new };
            from.get(draw(from.len())).map(|relay| (*relay).clone())
        };
        let checked = match through {
            Some(name) => Some(relays.iter().find(|relay| named(relay) == *name)?),
            None => None,
        };
        let usable = relays.iter().filter(|relay| kept.iter().any(|(guard, _)| *guard == named(relay))).collect();
        let guard = drawn(usable, checked.as_slice())?;
        let second = match checked {
            Some(relay) => relay.clone(),
            None => drawn(relays.iter().collect(), &[&guard])?,
        };
        let third = drawn(relays.iter().collect(), &[&guard, &second]);
        Some([guard, second].into_iter().chain(third).collect())
    }

    /// The relay this one checks in `stretch`, whose first block's ID is `id` and whose field is `field`, by the lot of
    /// its step down `chain`, and that step. None while the chain has not seen its word, or once the step is further
    /// below the last opened than a report may reach: then only a new word, with a new chain, counts its reports.
    fn drawn(
        &self,
        chain: Option<Chain>,
        stretch: u64,
        id: &Digest,
        field: &[[u8; 32]],
    ) -> (Option<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let Some(chain) = chain else { return (None, Zeroizing::default()) };
        let index = chain.index(stretch).filter(|index| u64::from(chain.last.0 - index) <= coinbase::checks::SKIPS);
        let Some(index) = index else {
            eprintln!("this relay's checks no longer count: its word needs a new chain (node --word)");
            return (None, Zeroizing::default());
        };
        let step = self.identity.step(chain.until, index);
        (coinbase::checks::lot(&step, id, field, &keys::node_name(self.identity.key())), step)
    }

    /// Signs the report of `check`, of `stretch`, drawn by `step`, and tells every peer. A relay too few of whose
    /// tries were run to judge is left out, which the chain counts against this relay's reports made and not against
    /// it.
    pub(crate) fn report(&self, stretch: u64, check: &check::Check, step: [u8; 32]) {
        let now = Instant::now();
        *lock(&self.ended) = Some(format!("check of stretch {stretch}: {}", check.told(now)));
        let Some(passed) = check.verdict(now) else { return };
        let Ok(lot) = random::<32>() else { return };
        let made = (stretch, 1, usize::from(passed));
        let (key, signature) = (Box::new(*self.identity.key()), Box::new([0; keys::T_SIGNATURE]));
        let mut report = Report { key, stretch, step, name: check.name, passed, signature };
        report.signature = Box::new(self.identity.report(&report.signed(), *lot));
        *lock(&self.made) = made;
        self.reported(report, None);
    }

    /// Takes a relay's report, and if it is new and could go in the next block, holds it for the blocks this node
    /// mines and tells every peer but the one at `from`. Says whether it did. The signature is checked last.
    pub(crate) fn reported(&self, report: Report, from: Option<SocketAddr>) -> bool {
        let (fits, stretch) = {
            let forks = self.chain();
            let height = forks.state().height();
            (forks.state().checks().fits(height, &report), height / money::STRETCH)
        };
        // One report a checker a stretch, as a relay makes: a signature is new each time it is made, so a checker
        // signing one report over and over would have every node hold and send on each copy.
        let new = |held: &[Report]| !held.iter().any(|held| held.stretch == report.stretch && held.key == report.key);
        if !new(&lock(&self.reports)) || !fits || !keys::report_verify(&report.key, &report.signed(), &report.signature)
        {
            return false;
        }
        let mut held = lock(&self.reports);
        // Those of stretches past are dropped here too: a node that mines nothing builds no block to drop them in.
        held.retain(|held| held.stretch + 1 >= stretch);
        if !new(&held) {
            return false;
        }
        held.push(report.clone());
        drop(held);
        self.tell(from, &Message::Report(Box::new(report)).encode());
        true
    }

    /// The notices of the relays registered now, said lately, at most `peer::RELAYS`.
    pub(crate) fn relays(&self) -> Vec<Notice> {
        let (now, notices) = (self.now(), lock(&self.notices).clone());
        let live = |n: &&Notice| n.time + 3 * NOTICE >= now && self.bonded(n);
        notices.iter().filter(live).take(peer::RELAYS).cloned().collect()
    }
}

/// A relay whose link this relay's checks and cover enter by: its name, and when it was drawn.
pub(crate) type Guard = ([u8; 32], u64);

/// Whether the chain's last block is a late one at the time `now`, so that the chain has caught up with the network's.
pub(crate) fn late(forks: &Forks, now: u64) -> bool {
    last(forks) + chain::WAIT >= now
}

/// The time of the last block of `forks`: the last mined one, or the last that runs code if that is later.
pub(crate) fn last(forks: &Forks) -> u64 {
    let time = |id: &[u8; 64]| forks.header(id).map_or(0, |header| header.time);
    forks.mined_tip().map_or(0, |tip| time(&tip)).max(time(&forks.state().tip()))
}

/// The guards the file of `dir` keeps: none if it is not there, and a line that is not a guard is passed over.
pub(crate) fn guards(dir: &Path) -> Vec<Guard> {
    let lines = std::fs::read_to_string(dir.join("guards")).unwrap_or_default();
    let guard = |line: &str| {
        let (name, drawn) = line.split_once(' ')?;
        // One drawn later than now was kept by a clock that ran fast: it is not kept longer for that.
        Some((unhex(name)?, drawn.parse::<u64>().ok()?.min(now())))
    };
    lines.lines().filter_map(guard).take(GUARDS).collect()
}

/// Drops the guards that are over `GUARD` old or no longer `registered`, and draws others from `open` in their place.
/// Says whether it changed them. One whose notice is not here is kept: after a start no notice is, and another drawn
/// for each guard that is away would let whoever can stop them choose the next.
pub(crate) fn guarded(guards: &mut Vec<Guard>, registered: &[[u8; 32]], open: &[[u8; 32]]) -> bool {
    let before = guards.clone();
    guards.retain(|(name, drawn)| registered.contains(name) && now().saturating_sub(*drawn) < GUARD);
    while guards.len() < GUARDS {
        let open: Vec<_> = open.iter().filter(|name| !guards.iter().any(|(guard, _)| guard == *name)).collect();
        let Some(drawn) = open.get(draw(open.len())) else { break };
        guards.push((**drawn, now()));
    }
    *guards != before
}

/// The time of the last notice the relay in `dir` signed: 0 if it never signed one.
pub(crate) fn noticed_at(dir: &Path) -> u64 {
    std::fs::read(dir.join("notice-time")).ok().and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes)
}

/// Whether another relay's notice already names `notice`'s key for packets. Only its holder can open what is sealed
/// to it, and packets are handed on by that key: a relay naming another's would pass its checks on the other's
/// answers, or, once its notice came first, take the other's packets and drop them. The first to name a key keeps
/// it; a relay's key is new each time it starts, so a copy comes after the notice it copies.
pub(crate) fn claimed<'a>(mut notices: impl Iterator<Item = &'a Notice>, notice: &Notice) -> bool {
    let name = keys::node_name(&notice.key);
    notices.any(|n| n.route == notice.route && keys::node_name(&n.key) != name)
}
