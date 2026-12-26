//! Public payments on their way to the wallet (spec: "Network", relay locks): which relays signed each, counted here
//! against the relays the wallet read from the chain, so a node's word is not taken for it.
//!
//! The wallet asks its node for every payment the relays name and not for its own alone, so the node does not learn
//! which it waits for.

use hash::Digest;
use keys::{T_KEY, TAddr};
use peer::{Lock, Notice, Payment, enough};
use std::collections::HashMap;
use std::sync::Arc;
use tx::Tx;

/// A payment on its way: nothing here says it is final.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arriving {
    /// The transaction's ID.
    pub tx: Digest,
    /// What it pays the wallet, or what the wallet pays by it, in smallest units.
    pub amount: u64,
    /// Whether the wallet sent it.
    pub sent: bool,
    /// The relays that signed it, of those registered.
    pub signed: usize,
    /// The relays registered.
    pub relays: usize,
    /// Whether those that signed hold more than two thirds of the coins bonded.
    pub confirmed: bool,
}

/// The relays' words a wallet holds and the payments they name.
#[derive(Default)]
pub struct Words {
    keys: HashMap<[u8; 32], Box<[u8; T_KEY]>>,
    held: HashMap<Payment, Vec<Arc<Lock>>>,
    /// Whom each payment named pays in the open, and how much: `None` while the node is asked for it.
    pays: HashMap<Digest, Option<Vec<(TAddr, u64)>>>,
}

impl Words {
    /// Takes the lasting keys of the relays in `notices`: a word of one whose key is not here is passed over.
    pub fn knows(&mut self, notices: &[Notice]) {
        self.keys.extend(notices.iter().map(|notice| (keys::node_name(&notice.key), notice.key.clone())));
    }

    /// Takes `word` at the chain's `height`, if its relay is among those `bonded` and signed it, for each payment of
    /// no coin that relay gave to another. Returns the payments to ask the node for, every one not asked for yet.
    pub fn take(&mut self, word: Lock, height: u64, bonded: &[([u8; 32], u64)]) -> Vec<Digest> {
        let registered = bonded.iter().any(|(name, _)| *name == word.relay);
        let signed = |key: &[u8; T_KEY]| keys::lock_verify(key, &word.signed(), &word.signature);
        if !registered || !word.holds(height) || !self.keys.get(&word.relay).is_some_and(|key| signed(key)) {
            return vec![];
        }
        #[cfg(feature = "ask-times")]
        for (tx, _) in &word.payments {
            let [relay, tx] =
                [&word.relay[..], &tx[..]].map(|bytes| bytes.first_chunk().map_or(0, |b| u32::from_be_bytes(*b)));
            eprintln!("ASKTIMES word {:.3} {relay:08x} {} {tx:08x}", crate::unix(), word.height);
        }
        let word = Arc::new(word);
        let mut ask = vec![];
        for payment in &word.payments {
            let shares = |held: &Payment| held.1.iter().any(|coin| payment.1.contains(coin));
            let said = |by: &[Arc<Lock>]| by.iter().any(|held| held.relay == word.relay);
            if self.held.iter().any(|(held, by)| held != payment && shares(held) && said(by)) {
                continue;
            }
            let by = self.held.entry(payment.clone()).or_default();
            by.retain(|held| held.relay != word.relay);
            by.push(Arc::clone(&word));
            self.pays.entry(payment.0).or_insert_with(|| {
                ask.push(payment.0);
                None
            });
        }
        ask
    }

    /// Whether a payment the relays named is still to come: the node had it after their word, or lost it.
    #[must_use]
    pub fn lacks(&self, id: &Digest) -> bool {
        self.pays.get(id).is_some_and(Option::is_none)
    }

    /// Takes a payment the node was asked for. Its ID, which the relays signed, covers what it pays; words that name
    /// it with other coins than it spends count for nothing.
    pub fn came(&mut self, tx: &Tx) {
        let id = tx.id();
        let Some(pays) = self.pays.get_mut(&id) else { return };
        *pays = Some(tx.t_outputs.iter().map(|out| (out.t_addr, out.value)).collect());
        let coins: Vec<_> = tx.t_inputs.iter().map(|input| (input.tx, input.index)).collect();
        self.held.retain(|(named, with), _| *named != id || *with == coins);
    }

    /// Forgets, at the chain's `height`, the words that have ended and the payments of a coin `spent` says a block
    /// spent: by the payment itself, or by another, and then this one will not come.
    pub fn settle(&mut self, height: u64, spent: impl Fn(&(Digest, u32)) -> bool) {
        self.held.retain(|(_, coins), by| {
            by.retain(|word| word.holds(height));
            !by.is_empty() && !coins.iter().any(&spent)
        });
        let held = &self.held;
        self.pays.retain(|id, _| held.keys().any(|(named, _)| named == id));
    }

    /// The payments a relay signed that are on their way to one of `t_addrs`, or that the wallet `sent`, each its ID
    /// and amount, with the relays `bonded` now. One the wallet sent to itself is named once, as sent.
    #[must_use]
    pub fn to(&self, t_addrs: &[TAddr], sent: &[(Digest, u64)], bonded: &[([u8; 32], u64)]) -> Vec<Arriving> {
        let one = |((tx, _), by): (&Payment, &Vec<Arc<Lock>>)| {
            let sent = sent.iter().find(|(id, _)| id == tx).map(|(_, amount)| *amount);
            let pays = self.pays.get(tx)?.as_ref()?;
            let ours = pays.iter().filter(|(t_addr, _)| t_addrs.contains(t_addr)).map(|(_, value)| value);
            let (amount, sent) = (sent.unwrap_or_else(|| ours.sum()), sent.is_some());
            let signed = bonded.iter().filter(|(name, _)| by.iter().any(|word| word.relay == *name)).count();
            let of = (signed, bonded.len(), enough(by, bonded));
            (amount > 0).then_some(Arriving { tx: *tx, amount, sent, signed: of.0, relays: of.1, confirmed: of.2 })
        };
        let mut arriving: Vec<Arriving> = self.held.iter().filter_map(one).collect();
        arriving.sort_by_key(|arriving| arriving.tx);
        arriving
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tx::TOutput;

    const OURS: TAddr = [7; keys::T_ADDR];

    fn pays(to: TAddr, value: u64, coin: u8) -> Tx {
        let input = tx::TInput {
            tx: [coin; 64],
            index: 0,
            key: [0; T_KEY].into(),
            other: [0; keys::T_ADDR],
            signature: [0; keys::T_SIGNATURE].into(),
            locked: None,
            fallback: None,
            multi: None,
            unsigned: None,
        };
        Tx {
            version: tx::VERSION,
            anchor: [0; 64],
            not_before: 0,
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![],
            outputs: vec![],
            t_inputs: vec![input],
            t_outputs: vec![TOutput { value, t_addr: to }, TOutput { value: 5, t_addr: [8; keys::T_ADDR] }],
            fee: 0,
            proof: vec![],
            bond: None,
            carried: vec![],
            calls: vec![],
            full: None,
            seals: vec![],
        }
    }

    fn named(tx: &Tx) -> Payment {
        (tx.id(), tx.t_inputs.iter().map(|input| (input.tx, input.index)).collect())
    }

    fn word(by: &keys::Identity, height: u64, payments: Vec<Payment>) -> Lock {
        let signature = Box::new([0; keys::T_SIGNATURE]);
        let mut word = Lock { relay: keys::node_name(by.key()), height, payments, signature };
        word.signature = Box::new(by.lock(&word.signed(), [1; 32]));
        word
    }

    #[test]
    fn a_payment_to_the_wallet_is_confirmed_by_relays_with_more_than_two_thirds_of_the_coins() {
        let relays = [1, 2, 3, 4].map(|seed| keys::Identity::new([seed; 32]));
        let bonded = relays.each_ref().map(|relay| (keys::node_name(relay.key()), 10));
        let mut words = Words::default();
        let (ours, other, rival) = (pays(OURS, 100, 1), pays([9; keys::T_ADDR], 3, 2), pays(OURS, 100, 1));
        let rival = Tx { fee: 1, ..rival };
        let both = vec![named(&ours), named(&other)];
        assert!(words.take(word(&relays[0], 50, both.clone()), 50, &bonded).is_empty(), "its key is not known");
        words.keys.extend(relays.iter().map(|relay| (keys::node_name(relay.key()), Box::new(*relay.key()))));
        let mut asked = words.take(word(&relays[0], 50, both.clone()), 50, &bonded);
        asked.sort_unstable();
        let mut all = vec![ours.id(), other.id()];
        all.sort_unstable();
        assert_eq!(asked, all, "every payment named, not the wallet's alone");
        assert!(words.to(&[OURS], &[], &bonded).is_empty(), "what it pays is not known yet");
        assert!(words.lacks(&ours.id()) && !words.lacks(&rival.id()));
        words.came(&ours);
        assert!(!words.lacks(&ours.id()));
        words.came(&other);
        words.came(&rival);
        let shown = |words: &Words| {
            words
                .to(&[OURS], &[], &bonded)
                .iter()
                .map(|a| (a.amount, a.signed, a.relays, a.confirmed))
                .collect::<Vec<_>>()
        };
        assert_eq!(shown(&words), [(100, 1, 4, false)]);
        let mut forged = word(&relays[1], 50, both.clone());
        forged.height = 51;
        assert_eq!(words.take(forged, 50, &bonded), Vec::<Digest>::new());
        words.take(word(&relays[0], 50, vec![named(&rival)]), 50, &bonded);
        words.take(word(&relays[1], 50, vec![(ours.id(), vec![([6; 64], 0)])]), 50, &bonded);
        words.came(&ours);
        assert_eq!(shown(&words), [(100, 1, 4, false)], "one relay twice, and one that names other coins");
        for relay in &relays[1..3] {
            assert!(words.take(word(relay, 50, both.clone()), 50, &bonded).is_empty(), "asked for already");
        }
        assert_eq!(shown(&words), [(100, 3, 4, true)]);
        let sent = words.to(&[OURS], &[(ours.id(), 90)], &bonded);
        assert_eq!(sent.iter().map(|a| (a.amount, a.sent)).collect::<Vec<_>>(), [(90, true)], "once, as sent");
        words.settle(50 + peer::ENDS - 1, |coin| *coin == ([9; 64], 0));
        assert_eq!(shown(&words).len(), 1);
        let mut lost = Words { keys: words.keys.clone(), ..Words::default() };
        lost.take(word(&relays[0], 50, vec![named(&ours)]), 50, &bonded);
        lost.came(&ours);
        assert_eq!(shown(&lost).len(), 1);
        lost.settle(51, |coin| *coin == named(&ours).1[0]);
        assert!(shown(&lost).is_empty() && lost.pays.is_empty(), "its coin is spent, by whichever payment");
        words.settle(50 + peer::ENDS, |_| false);
        assert!(shown(&words).is_empty() && words.pays.is_empty(), "the words have ended");
    }
}
