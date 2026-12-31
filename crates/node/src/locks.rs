//! Public payments confirmed by the relays (spec: "Network", relay locks): which relays have signed which waiting
//! payment, and what this node, as a relay, has signed itself.
//!
//! A relay signs the first payment it sees of a coin, and no other of that coin until its word has ended. A payment
//! signed for more than two thirds of the coins bonded is locked: this node keeps it over one that spends the same
//! coin. No block is refused for a lock.

use hash::Digest;
pub use peer::{Coin, Payment};
use peer::{ENDS, Lock, enough};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Blocks a coin has over it, its own among them, before a relay signs a payment of it.
pub const DEEP: u64 = peer::AHEAD;
/// A relay's words are this far apart at least.
const APART: Duration = Duration::from_secs(1);
/// Words a peer that asks for all is sent at most, the newest.
pub const MOST: usize = 256;
/// Words taken of one relay in a minute: as many as a peer just linked may bring at once, of hours past.
const SAID: u32 = 256;
/// Words of one relay passed on in a minute, and how near this node's height the one they name must be: what a
/// relay says now goes on, and an old word goes only to who asks.
const ON: u32 = 75;
const NEAR: u64 = 2;
/// Payments one relay's words are held for: more than may wait, so only a relay that makes payments up is cut.
const EACH: usize = 1_024;
/// Bytes of a coin this relay signed for, as the file keeps it: the coin, the payment and the height.
const KEPT: usize = 64 + 4 + 64 + 8;

/// The locks a node holds.
pub struct Locks {
    /// The words held on each payment. A word may name several, and is held once.
    held: HashMap<Payment, Vec<Arc<Lock>>>,
    /// The payments whose coins left the chain while they were locked, or that were locked by words that came after
    /// their block, with the height: their own outputs may be signed for at once, for `DEEP` blocks.
    passed: VecDeque<(Digest, u64)>,
    /// The transactions of the last blocks, by the block's ID: what they made is not yet deep.
    young: Vec<(Digest, Vec<Digest>)>,
    /// Each relay's words in the minute that began at the time beside the counts: those taken and those passed on.
    said: HashMap<[u8; 32], (u64, u32, u32)>,
    /// What this relay signed, while its word holds: each coin, the payment and the height.
    mine: Vec<(Coin, Digest, u64)>,
    /// The height below which it signs nothing: none yet if the file of what it signed could not be read.
    barred: Option<u64>,
    /// When it last did.
    last: Option<Instant>,
    file: PathBuf,
}

impl Locks {
    /// The locks of the node whose directory is `dir`: none but what it signed itself before. If the file of that is
    /// there and cannot be read, it signs nothing until [`Locks::bars`] has been told of a height and every word said
    /// before it has ended: it could sign a coin twice.
    #[must_use]
    pub fn open(dir: &Path) -> Locks {
        let file = dir.join("locks");
        let read = |mut b: &[u8]| {
            let b = &mut b;
            let coin = (*tx::take(b)?, u32::from_le_bytes(*tx::take(b)?));
            Some((coin, *tx::take(b)?, u64::from_le_bytes(*tx::take(b)?)))
        };
        let mine = match std::fs::read(&file) {
            Err(e) if e.kind() == ErrorKind::NotFound => Some(vec![]),
            bytes => bytes.ok().and_then(|bytes| bytes.chunks(KEPT).map(read).collect()),
        };
        let barred = mine.is_some().then_some(0);
        let (held, passed, young, said) = Default::default();
        Locks { held, passed, young, said, mine: mine.unwrap_or_default(), barred, last: None, file }
    }

    /// Whether the file of what this relay signed could not be read, and no height is set from which it signs.
    #[must_use]
    pub fn unread(&self) -> bool {
        self.barred.is_none()
    }

    /// Sets the height from which this relay signs after its file could not be read, and returns it. `height` is the
    /// network's, not that of a chain still being fetched, where the words it may have said are yet to come.
    pub fn bars(&mut self, height: u64) -> u64 {
        *self.barred.insert(height + ENDS + DEEP)
    }

    /// Those of `payments` on which a word of `relay` said at `height` could be taken: new or later than the one
    /// held, for a payment of no coin that relay's words held here give to another, and the relay within its share.
    /// What is left to check is the signature, so what is held is gone over once, however many a word names.
    #[must_use]
    pub fn takes<'a>(&self, relay: &[u8; 32], height: u64, payments: &'a [Payment]) -> Vec<&'a Payment> {
        let (mut given, mut room) = (HashMap::new(), EACH);
        for (held, by) in &self.held {
            if let Some(word) = by.iter().find(|word| word.relay == *relay) {
                given.extend(held.1.iter().map(|coin| (*coin, (held, word.height))));
                room = room.saturating_sub(1);
            }
        }
        let takes = |payment: &&Payment| {
            let mut words = payment.1.iter().filter_map(|coin| given.get(coin)).peekable();
            if words.peek().is_some() {
                return words.all(|(held, at)| *held == *payment && *at < height);
            }
            let fits = room > 0;
            room = room.saturating_sub(1);
            fits
        };
        payments.iter().filter(takes).collect()
    }

    /// Counts a word of `relay` at the time `now`, and says whether it is within `SAID` this minute.
    pub fn counts(&mut self, relay: &[u8; 32], now: u64) -> bool {
        let said = self.said.entry(*relay).or_default();
        if said.0 + 60 <= now {
            *said = (now, 0, 0);
        }
        said.1 += 1;
        said.1 <= SAID
    }

    /// Whether a new word of `relay`, said at `height`, goes on to other nodes from one at the height `here`.
    pub fn goes_on(&mut self, relay: &[u8; 32], height: u64, here: u64) -> bool {
        let said = self.said.entry(*relay).or_default();
        let near = height.abs_diff(here) <= NEAR;
        said.2 += u32::from(near);
        near && said.2 <= ON
    }

    /// Forgets the words that name the payment `id` with coins it does not spend: they count for nothing.
    pub fn corrects(&mut self, (id, coins): &Payment) {
        self.held.retain(|(tx, named), _| tx != id || named == coins);
    }

    /// Takes a checked word on those of its payments `which` picks. Returns those it was new for and that were not
    /// locked before it, each with whether it is now.
    pub fn add(
        &mut self,
        word: &Arc<Lock>,
        bonded: &[([u8; 32], u64)],
        which: impl Fn(&Payment) -> bool,
    ) -> Vec<(Payment, bool)> {
        let mut new = vec![];
        let named: Vec<Payment> = word.payments.iter().filter(|payment| which(payment)).cloned().collect();
        for payment in self.takes(&word.relay, word.height, &named) {
            let by = self.held.entry(payment.clone()).or_default();
            let before = enough(by, bonded);
            by.retain(|held| held.relay != word.relay);
            by.push(Arc::clone(word));
            if !before {
                new.push((payment.clone(), enough(by, bonded)));
            }
        }
        // One mined before its words were enough is locked all the same: no relay that signed it signs a rival.
        for (payment, locked) in &new {
            if *locked && self.mined(&payment.0) {
                self.held.remove(payment);
                self.passed.push_back((payment.0, word.height));
            }
        }
        new
    }

    /// Whether the transaction `tx` is in one of the newest blocks [`Locks::ages`] was told of.
    #[must_use]
    pub fn mined(&self, tx: &Digest) -> bool {
        self.young.iter().any(|(_, txs)| txs.contains(tx))
    }

    /// Takes `last`, the IDs of the `DEEP - 1` newest blocks; `txs` gives a block's transactions.
    pub fn ages(&mut self, last: &[Digest], txs: impl Fn(&Digest) -> Vec<Digest>) {
        self.young.retain(|(id, _)| last.contains(id));
        for id in last {
            if self.young.iter().all(|(known, _)| known != id) {
                self.young.push((*id, txs(id)));
            }
        }
    }

    /// The locked payment that spends one of `coins`, if there is one.
    #[must_use]
    pub fn locked(&self, coins: &[Coin], bonded: &[([u8; 32], u64)]) -> Option<&Payment> {
        let spends = |held: &Payment| held.1.iter().any(|coin| coins.contains(coin));
        self.held.iter().find(|(held, by)| spends(held) && enough(by, bonded)).map(|(held, _)| held)
    }

    /// The words held on `payment`.
    #[must_use]
    pub fn of(&self, payment: &Payment) -> &[Arc<Lock>] {
        self.held.get(payment).map_or(&[], Vec::as_slice)
    }

    /// Every word held, the newest first, at most `MOST`.
    #[must_use]
    pub fn all(&self) -> Vec<Arc<Lock>> {
        let mut words: Vec<&Arc<Lock>> = self.held.values().flatten().collect();
        words.sort_by_key(|word| (std::cmp::Reverse(word.height), Arc::as_ptr(word)));
        words.dedup_by(|a, b| Arc::ptr_eq(a, b));
        words.into_iter().take(MOST).cloned().collect()
    }

    /// Forgets, at the new `height`, the payments of which a coin is no longer `unspent`, for one is mined, and the
    /// words that have ended. One mined before it was locked is kept while its block is among the newest, so words that
    /// come after it still may lock it ([`Locks::add`]). [`Locks::ages`] is told of the blocks first.
    pub fn settle(&mut self, height: u64, bonded: &[([u8; 32], u64)], unspent: impl Fn(&Coin) -> bool) {
        let (passed, young) = (&mut self.passed, &self.young);
        self.held.retain(|(tx, coins), by| {
            by.retain(|word| word.holds(height));
            let (waits, locked) = (coins.iter().all(&unspent), enough(by, bonded));
            if !waits && locked {
                passed.push_back((*tx, height));
            }
            let late = !waits && !locked && young.iter().any(|(_, txs)| txs.contains(tx));
            (waits || late) && !by.is_empty()
        });
        passed.retain(|(_, at)| at + DEEP > height);
    }

    /// Whether a relay may sign a payment of `coins` while the newest blocks are those [`Locks::ages`] was last told
    /// of: every coin is deeper than they are, or comes from a payment that was locked.
    #[must_use]
    pub fn deep(&self, coins: &[Coin]) -> bool {
        let passed = |tx: &Digest| self.passed.iter().any(|(locked, _)| locked == tx);
        coins.iter().all(|(tx, _)| !self.mined(tx) || passed(tx))
    }

    /// Whether this relay signed nothing in the last `APART`.
    #[must_use]
    pub fn rested(&self) -> bool {
        self.last.is_none_or(|last| last.elapsed() >= APART)
    }

    /// Whether this relay may sign for `payment` at `height`: no word of its own that still holds gives one of the
    /// coins to another payment, or gives them to this one and has half its time left. A word is over for others only
    /// `DEEP` blocks after it ends: a node a few blocks behind still counts it.
    #[must_use]
    pub fn free(&self, (tx, coins): &Payment, height: u64) -> bool {
        let bars = |(coin, of, at): &(Coin, Digest, u64)| {
            let lasts = if of == tx { ENDS / 2 } else { ENDS + DEEP };
            coins.contains(coin) && at + lasts > height
        };
        self.barred.is_some_and(|from| height >= from) && !self.mine.iter().any(bars)
    }

    /// Writes down that this relay signs for `payments` at `height`, before it does: a restart in between must not
    /// let it sign another payment of one of their coins.
    ///
    /// # Errors
    /// If the file cannot be written: the relay must not sign then.
    pub fn sign(&mut self, payments: &[Payment], height: u64) -> io::Result<()> {
        let mut mine: Vec<_> = self.mine.iter().filter(|(.., at)| at + ENDS + DEEP > height).copied().collect();
        for (tx, coins) in payments {
            mine.retain(|(coin, ..)| !coins.contains(coin));
            mine.extend(coins.iter().map(|coin| (*coin, *tx, height)));
        }
        let one = |((made, index), tx, at): &(Coin, Digest, u64)| {
            [&made[..], &index.to_le_bytes(), &tx[..], &at.to_le_bytes()].concat()
        };
        let new = self.file.with_extension("new");
        let mut file = File::create(&new)?;
        file.write_all(&mine.iter().flat_map(one).collect::<Vec<_>>())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(new, &self.file)?;
        // Here the new name is on the disk only once its folder is: a power cut could bring the old file back.
        #[cfg(unix)]
        if let Some(dir) = self.file.parent() {
            File::open(dir)?.sync_all()?;
        }
        (self.mine, self.last) = (mine, Some(Instant::now()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BONDED: [([u8; 32], u64); 4] = [([1; 32], 10), ([2; 32], 10), ([3; 32], 10), ([4; 32], 10)];

    fn payment(tx: u8, coins: &[u8]) -> Payment {
        ([tx; 64], coins.iter().map(|coin| ([*coin; 64], 0)).collect())
    }

    fn word(relay: u8, height: u64, payments: &[Payment]) -> Arc<Lock> {
        let signature = Box::new([0; keys::T_SIGNATURE]);
        Arc::new(Lock { relay: [relay; 32], height, payments: payments.to_vec(), signature })
    }

    fn locks(name: &str) -> (Locks, PathBuf) {
        let dir = std::env::temp_dir().join(format!("coin-locks-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        (Locks::open(&dir), dir)
    }

    #[test]
    fn no_relay_counts_twice_or_for_two_payments_of_a_coin() {
        let (mut locks, _) = locks("count");
        let (one, other) = (payment(1, &[7, 8]), payment(3, &[9]));
        for relay in 1..=3 {
            assert_eq!(locks.locked(&one.1[..1], &BONDED), None);
            assert_eq!(
                locks.add(&word(relay, 5, std::slice::from_ref(&one)), &BONDED, |_| true),
                [(one.clone(), relay == 3)]
            );
            let takes = |height, payment: Payment| !locks.takes(&[relay; 32], height, &[payment]).is_empty();
            assert!(!takes(5, one.clone()), "its word again");
            assert!(takes(6, one.clone()) && takes(5, other.clone()), "a later one, and one on another payment");
            assert!(!takes(6, payment(2, &[8])) && !takes(6, payment(2, &[8, 9])), "for another payment of a coin");
        }
        assert_eq!(locks.locked(&one.1[1..], &BONDED), Some(&one));
        assert!(locks.of(&payment(1, &[7])).is_empty(), "signed with other coins than it spends");
        let both = word(4, 5, &[one.clone(), other.clone()]);
        assert_eq!(locks.add(&both, &BONDED, |_| true), [(other.clone(), false)], "the first was locked already");
        assert_eq!(locks.of(&one).len(), 4, "and the word is held all the same");
        locks.add(&word(4, 6, std::slice::from_ref(&one)), &BONDED, |_| true);
        assert_eq!(locks.of(&one).len(), 4, "a later word takes the earlier one's place");
        assert_eq!(locks.add(&word(2, 5, &[other]), &BONDED, |_| false), Vec::new());
        assert_eq!(locks.all().iter().map(|word| word.height).collect::<Vec<_>>(), [6, 5, 5, 5, 5], "each once");
    }

    #[test]
    fn a_word_that_names_other_coins_than_the_payment_s_counts_for_nothing() {
        let (mut locks, _) = locks("wrong");
        let (right, wrong) = (payment(1, &[7]), payment(1, &[8]));
        locks.add(&word(1, 5, std::slice::from_ref(&wrong)), &BONDED, |_| true);
        locks.add(&word(2, 5, std::slice::from_ref(&right)), &BONDED, |_| true);
        locks.corrects(&right);
        assert!(locks.of(&wrong).is_empty() && locks.of(&right).len() == 1);
    }

    #[test]
    fn words_end_a_day_on_and_the_old_lock_with_them() {
        let (mut locks, _) = locks("ends");
        let (one, rival) = (payment(1, &[7]), payment(2, &[7]));
        for relay in 1..=3 {
            locks.add(&word(relay, 5, std::slice::from_ref(&one)), &BONDED, |_| true);
        }
        locks.settle(4 + ENDS, &BONDED, |_| true);
        assert!(locks.locked(&one.1, &BONDED).is_some());
        let rivals = [rival];
        assert_eq!(locks.takes(&[1; 32], 4 + ENDS, &rivals), Vec::<&Payment>::new());
        locks.settle(5 + ENDS, &BONDED, |_| true);
        assert!(locks.locked(&one.1, &BONDED).is_none() && locks.takes(&[1; 32], 5 + ENDS, &rivals).len() == 1);
        let holds = |height, now| word(1, height, &[payment(1, &[7])]).holds(now);
        assert!(holds(10, 4) && !holds(11, 4), "a word of a height far ahead");
        // The first height a relay may sign the rival at, read by a node three blocks behind.
        assert!(!holds(5, 5 + ENDS + DEEP - 3));
    }

    #[test]
    fn one_relay_s_words_are_taken_to_a_bound_each_minute() {
        let (mut locks, _) = locks("said");
        assert!((0..SAID).all(|_| locks.counts(&[1; 32], 100)) && !locks.counts(&[1; 32], 159));
        assert!(locks.counts(&[2; 32], 159) && locks.counts(&[1; 32], 160));
        assert!(!locks.goes_on(&[1; 32], 7, 10) && locks.goes_on(&[1; 32], 12, 10), "an old word goes no further");
        assert!((1..ON).all(|_| locks.goes_on(&[1; 32], 10, 10)) && !locks.goes_on(&[1; 32], 10, 10));
    }

    #[test]
    fn a_mined_payment_is_forgotten_and_what_it_made_may_be_signed_for_at_once() {
        let (mut locks, _) = locks("settle");
        for relay in 1..=3 {
            locks.add(&word(relay, 5, &[payment(1, &[7])]), &BONDED, |_| true);
        }
        locks.add(&word(1, 5, &[payment(2, &[8]), payment(3, &[9])]), &BONDED, |_| true);
        locks.ages(&[[50; 64]], |_| vec![[1; 64], [2; 64], [3; 64]]);
        assert!(!locks.deep(&[([1; 64], 0)]), "in the newest block, and not yet known to be locked");
        locks.settle(10, &BONDED, |_| false);
        assert!(locks.deep(&[([1; 64], 0), ([9; 64], 0)]));
        assert!(!locks.deep(&[([2; 64], 0)]), "one relay of four is no lock");
        assert_eq!(locks.held.len(), 2, "the locked one forgotten, the others kept while their block is new");
        // Two more relays' words on one come after its block: it is locked all the same, and held no longer.
        for relay in 2..=3 {
            locks.add(&word(relay, 10, &[payment(2, &[8])]), &BONDED, |_| true);
        }
        assert!(locks.deep(&[([2; 64], 0)]) && !locks.deep(&[([3; 64], 0)]) && locks.held.len() == 1);
        locks.ages(&[[51; 64]], |_| vec![]);
        locks.settle(11, &BONDED, |_| false);
        assert!(locks.deep(&[([3; 64], 0)]) && locks.held.is_empty(), "its block is deep now");
    }

    /// Red if the folder is not synced once the file has its name: one that may be written and not read cannot be.
    /// Root reads all, and is refused.
    #[cfg(unix)]
    #[test]
    fn a_relay_signs_only_once_the_folder_of_its_file_is_synced() {
        let mode = |dir: &Path, mode| {
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
        };
        let (mut locks, dir) = locks("synced");
        mode(&dir, 0o300);
        assert!(File::open(&dir).is_err(), "as root this shows nothing: run it as another user");
        assert!(locks.sign(&[payment(1, &[7])], 5).is_err());
        mode(&dir, 0o700);
        locks.sign(&[payment(1, &[7])], 5).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_relay_signs_no_second_payment_of_a_coin_until_its_word_ends_whatever_restarts() {
        let (mut locks, dir) = locks("mine");
        let (one, rival, other) = (payment(1, &[7, 8]), payment(2, &[8]), payment(3, &[9]));
        assert!(locks.free(&one, 5) && locks.rested());
        locks.sign(std::slice::from_ref(&one), 5).unwrap();
        assert!(!locks.rested());
        // Started again between the file and the signature, or after it.
        let mut locks = Locks::open(&dir);
        assert!(!locks.free(&one, 6) && !locks.free(&rival, 10 + ENDS) && locks.free(&other, 6));
        assert!(locks.free(&one, 5 + ENDS / 2) && locks.free(&rival, 11 + ENDS), "renewed early, given up late");
        locks.sign(&[one.clone(), other.clone()], 5 + ENDS / 2).unwrap();
        assert_eq!(locks.mine.len(), 3, "renewed in its place");
        assert!(!locks.free(&rival, 11 + ENDS));
        std::fs::create_dir(dir.join("locks.new")).unwrap();
        assert!(locks.sign(&[payment(4, &[10])], 300).is_err() && locks.free(&payment(4, &[10]), 300), "no file");
        std::fs::write(dir.join("locks"), [0; KEPT - 1]).unwrap();
        let mut locks = Locks::open(&dir);
        assert!(locks.unread() && !locks.free(&payment(9, &[90]), u64::MAX), "a file cut short: no height yet");
        assert_eq!((locks.bars(1_000), locks.unread()), (1_294, false));
        assert!(!locks.free(&payment(9, &[90]), 1_293) && locks.free(&payment(9, &[90]), 1_294));
        std::fs::remove_dir(dir.join("locks.new")).unwrap();
        locks.sign(&[payment(9, &[90])], 1_294).unwrap();
        assert!(!Locks::open(&dir).unread(), "and whole again");
    }
}
