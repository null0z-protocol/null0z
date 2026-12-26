//! A relay's word on a public payment (spec: "Network", relay locks; `locks`): the words this node signs as a relay,
//! those it takes from others, and which peers read them.

use crate::locks::Payment;
use crate::{FORGED, Node, WORDS, lock, now, random};
use peer::{Lock, Message};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use tx::Proved;

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// Sends the words held to each peer that is to have them all, at most every `WORDS` seconds, and asks for
    /// theirs when some may have been dropped for a key that came since.
    pub(crate) fn words(&self) {
        let now = now();
        let mut due = vec![];
        for (at, wants, when) in lock(&self.reads).iter_mut().filter(|(_, wants, when)| *wants && *when + WORDS <= now)
        {
            (*wants, *when) = (false, now);
            due.push(*at);
        }
        let all = if due.is_empty() { vec![] } else { lock(&self.locks).all() };
        for word in all {
            self.send(|to| due.contains(to), &Message::Lock(Box::new(Lock::clone(&word))).encode());
        }
        if self.missed.swap(false, Relaxed) {
            self.send(|to| self.reads(to), &Message::GetLocks.encode());
        }
    }

    /// Whether the peer at `at` reads relays' words.
    pub(crate) fn reads(&self, at: &SocketAddr) -> bool {
        lock(&self.reads).iter().any(|(peer, ..)| peer == at)
    }

    /// Signs, as a relay, for the waiting public payments that are the first it sees of their coins, all in one word
    /// and at most one a second (spec: "Network", relay locks). Only once every node may know of a payment
    /// (`Mempool::opens`): a word on one still on its first leg would show where it came in.
    pub(crate) fn sign(&self) {
        if !lock(&self.locks).rested() || !self.reads_back() {
            return;
        }
        let me = keys::node_name(self.identity.key());
        let forks = self.chain();
        let state = forks.state();
        let mut payments: Vec<Payment> = lock(&self.pool).public();
        if payments.is_empty() || state.bonded().iter().all(|(name, _)| *name != me) {
            return;
        }
        let height = state.height();
        let mut locks = lock(&self.locks);
        crate::chained::newest(&mut locks, &forks);
        // Those it has no room for are signed a second later.
        let mut room = peer::COINS;
        payments.retain(|payment| {
            let coins = payment.1.len();
            let signs = coins <= room && locks.free(payment, height) && locks.deep(&payment.1);
            room -= if signs { coins } else { 0 };
            signs
        });
        payments.truncate(peer::PAID);
        let Ok(lot) = random::<32>() else { return };
        // Another thread may have signed since it was asked.
        if payments.is_empty() || !locks.rested() || locks.sign(&payments, height).is_err() {
            return;
        }
        drop(locks);
        drop(forks);
        let mut word = Lock { relay: me, height, payments, signature: Box::new([0; keys::T_SIGNATURE]) };
        word.signature = Box::new(self.identity.lock(&word.signed(), *lot));
        let _ = self.signed_by(word, None);
    }

    /// Whether this relay knows what it signed before. If its file could not be read, the height from which it signs
    /// is set once its last block is a late one: on a chain still being fetched, the end of its words is yet to come.
    fn reads_back(&self) -> bool {
        if !lock(&self.locks).unread() {
            return true;
        }
        let forks = self.chain();
        let last = forks.header(&forks.state().tip()).map_or(0, |last| last.time);
        if last + chain::WAIT >= self.now() {
            let from = lock(&self.locks).bars(forks.state().height());
            eprintln!("as a relay, this node signs payments from block {from}");
        }
        false
    }

    /// Takes a relay's word, for those of its payments that are new and spend coins unspent here, and tells every
    /// other peer that reads one, if it was said lately. A payment locked and not held here is asked for: what waits
    /// and spends its coins makes way once it has come and passed every rule ([`Mempool::replace`]), never for the
    /// words alone. One held here on its first leg is treated as one that is not, as for `Message::Have`: a relay
    /// further along that leg could else tell who holds it by a word that names other coins. The signature is checked
    /// last.
    ///
    /// # Errors
    /// If the signature is not the relay's: no honest node passes one on.
    pub(crate) fn signed_by(&self, word: Lock, from: Option<SocketAddr>) -> io::Result<()> {
        let hidden = self.stemming();
        let forks = self.chain();
        let (state, bonded) = (forks.state(), forks.state().bonded());
        let unspent = |(_, coins): &&Payment| coins.iter().all(|(tx, index)| state.unspent(tx, *index).is_some());
        // One of the newest blocks may still be locked by words that come after it (`Locks::add`).
        let mined = |(id, _): &&Payment| lock(&self.locks).mined(id);
        let unspent = |payment: &&Payment| unspent(payment) || mined(payment);
        // One held here that spends other coins than the word names: no word on it at all, and no fault of the peer's.
        let pool = lock(&self.pool);
        let right =
            |(id, coins): &&Payment| hidden.contains(id) || pool.spends(id).is_none_or(|spends| spends == *coins);
        let live: Vec<Payment> = word.payments.iter().filter(unspent).filter(right).cloned().collect();
        drop(pool);
        let here = state.height();
        let holds = word.holds(here);
        drop(forks);
        let new = !lock(&self.locks).takes(&word.relay, word.height, &live).is_empty();
        if !new || !holds || bonded.iter().all(|(name, _)| *name != word.relay) {
            return Ok(());
        }
        let key = if word.relay == keys::node_name(self.identity.key()) {
            Some(Box::new(*self.identity.key()))
        } else {
            lock(&self.known).iter().find(|(name, _)| *name == word.relay).map(|(_, key)| key.clone())
        };
        let Some(key) = key else { return Ok(()) };
        if !keys::lock_verify(&key, &word.signed(), &word.signature) {
            return from.map_or(Ok(()), |at| Err(self.blame(at, FORGED)));
        }
        let (relay, height, bytes) = (word.relay, word.height, Message::Lock(Box::new(word.clone())).encode());
        // Counted once it is known to be the relay's: forgeries in its name must not use up its share.
        let mut locks = lock(&self.locks);
        let new = if locks.counts(&word.relay, now()) {
            locks.add(&Arc::new(word), &bonded, |payment| live.contains(payment))
        } else {
            vec![]
        };
        let on = !new.is_empty() && locks.goes_on(&relay, height, here);
        drop(locks);
        if new.is_empty() {
            return Ok(()); // It came by another link meanwhile, or all it names was locked: no node needs it.
        }
        for ((tx, _), locked) in new {
            // One mined is not asked for: its block holds it.
            if lock(&self.locks).mined(&tx) {
                continue;
            }
            lock(&self.pool).hastens(&tx);
            if locked && (hidden.contains(&tx) || !lock(&self.pool).locks(&tx)) {
                // It may have been refused here for another of its coins, which makes way once this one is checked.
                lock(&self.refused).retain(|(id, ..)| *id != tx);
                if let Some(from) = from {
                    self.wait(tx, from);
                }
            }
        }
        self.ask();
        if on {
            self.send(|to| Some(*to) != from && self.reads(to), &bytes);
        }
        Ok(())
    }

    /// Notes that the peer at `at` asked for the relays' words: it is sent new ones from then on too, as a wallet
    /// waiting for a payment asks once.
    pub(crate) fn reads_words(&self, at: SocketAddr) {
        let mut reads = lock(&self.reads);
        match reads.iter_mut().find(|(peer, ..)| *peer == at) {
            Some(reader) => reader.1 = true,
            None => reads.push((at, true, 0)),
        }
    }
}
