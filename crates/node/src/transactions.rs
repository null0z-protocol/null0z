//! Transactions a node takes and passes on (spec: "Network"): the stem of Dandelion++ and its fluff, the mempool's
//! refusals, and the proofs checked aside from the chain's lock.

use crate::locks::{Coin, Payment};
use crate::{EMBARGO, FLUFF, KNOWN, Node, REFUSED, STEMMED, lock, now, random};
use forks::Forks;
use mempool::Refused::{Clash, Fee, Invalid, Stamp};
use peer::{Lock, Message};
use state::{Block, Reject};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::thread;
use std::time::Instant;
use tx::{Proved, Tx};

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// Takes a transaction stamped with `nonce` into the mempool and tells every peer it waits here.
    ///
    /// # Errors
    /// The relay rule it breaks.
    pub fn submit(&self, tx: Tx, nonce: u64) -> Result<(), mempool::Refused> {
        self.stemmed(Message::Stem(Box::new(tx), nonce), None, false)
    }

    /// Takes a transaction on its first leg (`Message::Stem`), from the peer at `from` or from this node's own
    /// wallet: into the mempool, then on to this epoch's one peer, or to all if this epoch it tells all, has no
    /// other node for a peer, or holds too many handed on already. `holds` says whether `from` has the
    /// transaction, as a peer that sent it has and one that handed on a packet has not: only a peer that holds
    /// it is left out. A payment in the open that came in a packet goes to all from here: the packet's path has
    /// hidden whose it is, and the relays sign it only once it is told.
    pub(crate) fn stemmed(
        &self,
        message: Message,
        from: Option<SocketAddr>,
        holds: bool,
    ) -> Result<(), mempool::Refused> {
        let bytes = message.encode();
        let Message::Stem(tx, nonce) = message else { return Ok(()) };
        let (id, ends) = (tx.id(), from.is_some() && !holds && tx.nullifiers.is_empty());
        if self.refuses(&[id, whole(&tx)]) || !self.budgeted(&id, from) {
            // Its sender tells all of it when it hears nothing, and it is asked for then.
            return Ok(());
        }
        self.admit(*tx, nonce, false).inspect_err(|refused| self.given_back(&id, from, refused))?;
        let from = from.filter(|_| holds);
        let book = lock(&self.book);
        let mut next: Vec<SocketAddr> = book.dialed.iter().filter(|at| Some(**at) != from).copied().collect();
        drop(book);
        if next.is_empty() {
            // Not a wallet that follows the chain: it would hand it on to no one.
            let nodes = lock(&self.nodes).clone();
            let peers = lock(&self.peers);
            next = peers.iter().map(|(at, ..)| *at).filter(|at| Some(*at) != from && nodes.contains(at)).collect();
        }
        next.sort_unstable();
        let (part, mut stem) = (self.part(), lock(&self.stem));
        let next = next.get(usize::try_from(part / FLUFF).unwrap_or(0) % next.len().max(1)).copied();
        if let Some(next) = next.filter(|_| !ends && part % FLUFF != 0 && stem.len() < STEMMED) {
            let wait = EMBARGO + random::<8>().map_or(0, |more| u64::from_le_bytes(*more) % (EMBARGO + 1));
            stem.push((id, now() + wait));
            drop(stem);
            self.send(|to| *to == next, &bytes);
        } else {
            drop(stem);
            self.tell(from, &Message::Have(id).encode());
            self.opens(&id);
        }
        Ok(())
    }

    /// Takes the transaction of `message` into the mempool and tells every peer but `from` that it waits here: its
    /// ID, not its bytes, which a proof makes megabytes and a peer may hold already.
    pub(crate) fn take(&self, message: Message, from: SocketAddr) -> Result<(), mempool::Refused> {
        let Message::Tx(tx, nonce) = message else { return Ok(()) };
        let id = tx.id();
        lock(&self.asked).retain(|(asked, ..)| *asked != id);
        if self.refuses(&[id, whole(&tx)]) {
            return Ok(());
        }
        if !self.budgeted(&id, Some(from)) {
            self.wait(id, from);
            return Ok(());
        }
        self.admit(*tx, nonce, true).inspect_err(|refused| self.given_back(&id, Some(from), refused))?;
        self.brought(from);
        self.tell(Some(from), &Message::Have(id).encode());
        if self.relay.is_some() {
            self.sign();
        }
        Ok(())
    }

    /// Takes a transaction into the mempool, and remembers one the chain, the fee floor or a waiting
    /// transaction refuses for `REFUSED` seconds: a peer that sends it again, or a third that sends it on,
    /// costs no second check. One refused for what the next block may change, a coin not yet mined here or a height
    /// not yet reached, is remembered until that block. `told` says a peer sent it as one every node may know of, which a
    /// relay may then sign. One held here on its first leg then ends it, once the copy that came has passed
    /// what it would at a node that does not hold it: by the time that takes, or by what becomes of a spoiled
    /// copy, no one tells the two apart.
    pub(crate) fn admit(&self, tx: Tx, nonce: u64, told: bool) -> Result<(), mempool::Refused> {
        let (id, light, whole) = (tx.id(), tx.proof_hash(), whole(&tx));
        let leg = told && self.stemming().contains(&id);
        // The proof is checked with the chain let go: a first pass takes every rule before it under the locks, and
        // notes the `t_in` it would be checked at. The pass that takes the payment in finds it checked, unless the
        // chain moved under it and changed what the proof is checked against.
        if tx.shielded()
            && let Some(copy) = Tx::decode(&tx.encode())
        {
            let asked = std::cell::Cell::new(None);
            let noted = |proved: Proved<'_>| {
                if let Proved::Tx(_, t_in) = proved {
                    asked.set(Some(t_in));
                }
                false
            };
            drop(self.offer(&self.chain(), copy, nonce, leg, noted));
            if let Some(t_in) = asked.get() {
                self.check_aside(&[(&tx, t_in)]);
            }
        }
        let forks = self.chain();
        let (added, locked) = self.offer(&forks, tx, nonce, leg, |asked| self.proof_of(asked));
        let mut pool = lock(&self.pool);
        let ends = leg && added.is_ok();
        if told && (ends || !leg) {
            pool.opens(&id, Instant::now());
        }
        if ends && locked.is_some() {
            pool.locks(&id);
        }
        drop(pool);
        if ends {
            lock(&self.stem).retain(|(stemmed, _)| *stemmed != id);
        }
        if let Err(Invalid(Reject::Proof)) = added {
            let mut known = lock(&self.false_proofs);
            if known.len() >= KNOWN {
                known.pop_front();
            }
            known.push_back((id, light));
        }
        let held = lock(&self.pool).held(&id).is_some();
        drop(forks);
        // One refused for its fee, or for spending what another waiting spends, is remembered too: sent again and
        // again it would be looked at, and hold a proof's place meanwhile, each time.
        if matches!(added, Err(Invalid(_) | Fee)) || matches!(added, Err(Clash)) && !held {
            let mut refused = lock(&self.refused);
            if refused.len() >= KNOWN {
                refused.pop_front();
            }
            // The chain may refuse what the ID leaves out, the proof or a signature: by its ID, a copy of a payment
            // with one of those spoiled would have the payment itself passed over.
            let (name, stands) = match added {
                Err(Invalid(ref reject)) => (whole, matches!(reject, Reject::Proof | Reject::Signature)),
                _ => (id, true),
            };
            refused.push_back((name, now(), stands));
        }
        added
    }

    /// Takes `tx` into the mempool, or for one on its first `leg` checks that it would be, under `forks`, with
    /// `proof_ok` for its proof. A payment of a coin that relays have locked for another is not taken, and the one
    /// they locked takes the place of what waits, once it has passed every rule itself. Returns what was done and
    /// whether the payment's coins are locked, and for it.
    fn offer(
        &self,
        forks: &Forks,
        tx: Tx,
        nonce: u64,
        leg: bool,
        proof_ok: impl Fn(Proved<'_>) -> bool,
    ) -> (Result<(), mempool::Refused>, Option<bool>) {
        let this: Payment = (tx.id(), tx.t_inputs.iter().map(|input| (input.tx, input.index)).collect());
        let mut locks = lock(&self.locks);
        locks.corrects(&this);
        let locked = locks.locked(&this.1, &forks.state().bonded()).map(|locked| *locked == this);
        drop(locks);
        let mut pool = lock(&self.pool);
        let added = match locked {
            Some(false) => Err(Clash),
            _ if leg => mempool::passes(&tx, nonce, forks.state(), &proof_ok),
            Some(true) => pool.replace(tx, nonce, forks.state(), &proof_ok),
            None => pool.add(tx, nonce, forks.state(), &proof_ok),
        };
        (added, locked)
    }

    /// Checks the proofs `asked`, each of a transaction and the `t_in` it is checked at, on every core and with no
    /// lock held but the list they go into, for [`Node::proof_of`] to answer from.
    pub(crate) fn check_aside(&self, asked: &[(&Tx, u64)]) {
        let (next, cores) = (AtomicUsize::new(0), thread::available_parallelism().map_or(1, usize::from));
        let check = || {
            while let Some(&(tx, t_in)) = asked.get(next.fetch_add(1, Relaxed)) {
                let held = (self.proof_ok)(Proved::Tx(tx, t_in));
                let mut checked = lock(&self.checked);
                if checked.len() >= KNOWN {
                    checked.pop_front();
                }
                checked.push_back(((tx.id(), tx.proof_hash(), t_in), held));
            }
        };
        thread::scope(|scope| {
            for _ in 1..cores.min(asked.len()) {
                scope.spawn(check);
            }
            check();
        });
    }

    /// Takes a transaction that came to its path's last relay, handed over by `at`, and tells every peer of it.
    pub(crate) fn told_all(&self, tx: Tx, nonce: u64, at: SocketAddr) -> Result<(), mempool::Refused> {
        let id = tx.id();
        if !self.refuses(&[id, whole(&tx)]) && self.budgeted(&id, Some(at)) {
            self.admit(tx, nonce, false).inspect_err(|refused| self.given_back(&id, Some(at), refused))?;
            self.tell(None, &Message::Have(id).encode());
        }
        Ok(())
    }

    /// The transactions this node holds on their first leg, not yet told to all: a block of its own with one in it
    /// would show that the node had it before the rest, which is to say where it came from. They are mined once
    /// told (Dandelion++'s embargo).
    pub(crate) fn stemming(&self) -> Vec<[u8; 64]> {
        lock(&self.stem).iter().map(|(id, _)| *id).collect()
    }

    /// The waiting transactions that a block of this node's own goes without: those on their first leg, and those it
    /// [`Node::failed_on`].
    pub(crate) fn withheld(&self) -> Vec<[u8; 64]> {
        let mut withheld = self.stemming();
        withheld.extend(lock(&self.faulty).iter());
        withheld
    }

    /// Has this node's next blocks go without the payments of `block`, one of its own that the program failed on, for
    /// it is not known which of them it was. They wait here all the same: another computer's program may not fail.
    pub(crate) fn failed_on(&self, block: &Block) {
        eprintln!("the program failed on a block of this node's: the next go without its {} payments", block.txs.len());
        let mut faulty = lock(&self.faulty);
        faulty.extend(block.txs.iter().map(Tx::id));
        let over = faulty.len().saturating_sub(state::HELD);
        faulty.drain(..over);
    }

    /// Whether the transaction that goes by one of `names`, its ID or its `whole`, was refused within `REFUSED`
    /// seconds.
    pub(crate) fn refuses(&self, names: &[[u8; 64]]) -> bool {
        let now = now();
        let mut refused = lock(&self.refused);
        refused.retain(|(_, when, _)| when + REFUSED > now);
        refused.iter().any(|(gone, ..)| names.contains(gone))
    }

    /// Tells the link at `at` that the transaction `id` it handed over was not taken, and why: a wallet sending its
    /// own payment learns so (the walk of 2026-12-14 lost one it was told was sent).
    pub(crate) fn refused(&self, at: SocketAddr, id: [u8; 64], refused: Option<&mempool::Refused>) {
        // Nothing for a clash: it would tell a peer what the pool holds, a spend of a chosen nullifier or a
        // transaction still on its first leg, before any proof is checked.
        let why = match refused {
            None | Some(Clash) => return,
            Some(Stamp) => "its stamp does not show the work".to_string(),
            Some(Fee) => "its fee is below the floor for its shape".to_string(),
            Some(Invalid(reject)) => format!("the next block would refuse it: {reject:?}"),
            Some(mempool::Refused::Window) => "more would leave the private coins than a day ever lets out".to_string(),
            Some(mempool::Refused::Full) => "the pool is full of payments that pay more for their size".to_string(),
        };
        self.send(|to| *to == at, &Message::Refused(id, why).encode());
    }

    /// Sends the peer at `at` the transaction `id` it asked for, if held and past its first leg: who answers for one
    /// still on it would show who handed it on.
    pub(crate) fn handed(&self, id: [u8; 64], at: SocketAddr) {
        let stemming = lock(&self.stem).iter().any(|(stemmed, _)| *stemmed == id);
        let held = lock(&self.pool).held(&id).filter(|_| !stemming);
        if let Some((tx, nonce)) = held {
            let coins: Vec<Coin> = tx.t_inputs.iter().map(|input| (input.tx, input.index)).collect();
            self.send(|to| *to == at, &Message::Tx(Box::new(tx), nonce).encode());
            // A node that has the payment only now did not hold the relays' words on it, or dropped them.
            let words = lock(&self.locks).of(&(id, coins)).to_vec();
            for word in words.into_iter().filter(|_| self.reads(&at)) {
                self.send(|to| *to == at, &Message::Lock(Box::new(Lock::clone(&word))).encode());
            }
        }
    }

    /// Whether a block's transaction has a proof that holds: one checked when the transaction was taken into the
    /// mempool is not checked again.
    pub(crate) fn proven(&self, asked: Proved<'_>) -> bool {
        if let Proved::Merge(paid, _) = asked {
            return self.agreed(paid, (self.proof_ok)(asked));
        }
        matches!(asked, Proved::Tx(tx, t_in) if lock(&self.pool).holds(tx, t_in)) || self.proof_of(asked)
    }

    /// The merge as an added check (spec: "Protection for holders"): a block's merge, which `merged` says holds or not, set
    /// against the payments' own proofs this node checked. A merge that passes a proof that failed here, or fails
    /// where every proof held here, is the alarm: one of the two checks is wrong, and the block is not followed.
    pub(crate) fn agreed(&self, paid: &[(&Tx, u64)], merged: bool) -> bool {
        let known = lock(&self.false_proofs);
        let failed =
            paid.iter().any(|(tx, _)| known.iter().any(|(id, light)| *id == tx.id() && light[..] == tx.proof[..]));
        drop(known);
        let held = !paid.is_empty() && paid.iter().all(|(tx, _)| lock(&self.pool).proves(tx));
        if merged && failed || !merged && held {
            eprintln!(
                "ALARM: a block's merge {} a payment whose own proof {} here; the block is not followed",
                if merged { "passes" } else { "fails" },
                if merged { "failed" } else { "held" }
            );
        }
        merged && !failed
    }
}

/// The hash of all of `tx`, its proof and signatures too, which its ID leaves out.
pub(crate) fn whole(tx: &Tx) -> [u8; 64] {
    hash::hash(hash::Tag::Stamp, &[&tx.encode()])
}
