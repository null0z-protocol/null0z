//! Mining rewards (spec: "Coinbase").
//!
//! A block's coinbase pays exactly the subsidy plus the block's fees, in at most 16 outputs. Each output publishes its
//! value and its `inner`, and its `rho` is fixed by the block height, so anyone can check the amount while the miner
//! stays hidden, and no miner can pick a `rho` that collides with someone else's note. Its commitment enters the tree
//! only `money::MATURITY` blocks later: the only way to enforce maturity when spends are private. A miner may take
//! its part in the open instead (protocol 15, the owner's decision 2026-12-13: private by default, not forced; pools
//! and exchanges need rewards they can show): a transparent coin, made by no transaction, that is spendable from
//! the same height a note of the block would be ([`public`]).
//!
//! For the first four years 6.9% of the subsidy is the treasury's (`money::treasury`; spec: "Governance and
//! funding"). It is not among the coinbase's outputs: every node makes it, a transparent coin at [`TREASURY`] that
//! no transaction made ([`treasury`]), and the coinbase pays the rest.
//!
//! Wire format, little-endian: height u64 | outputs u8 | (value u64 | inner 64 | inner2 64 | cm 64 | cm2 64 |
//! ML-KEM ciphertext 1,568 | sealed note 704) each | public outputs u8 | (value u64 | address 48) each.

use hash::{Digest, Tag, hash};
use keys::{Address, TAddr};
use note::Note;
use tx::TOutput;

pub mod checks;
pub mod wrong;
pub use checks::Checks;

/// The treasury's transparent address. PLACEHOLDER: this is address 0 of the wallet whose seed is 32 bytes of `0x69`,
/// which anyone can spend from. Before any network whose coins have value it is replaced by the treasury's real
/// address, in hex.
pub const TREASURY: keys::TAddr =
    unhex(b"091f6ba0770e5225ce5a3f76b1565fcf360523f0022c7023def55f441136a2890558a1855db4759544ea5be3f80fa2bf");

/// [`keys::T_ADDR`] bytes from twice as many hex characters.
const fn unhex(hex: &[u8; 2 * keys::T_ADDR]) -> keys::TAddr {
    let (mut bytes, mut i) = ([0; keys::T_ADDR], 0);
    while i < hex.len() {
        let digit = match hex[i] {
            b'0'..=b'9' => hex[i] - b'0',
            b'a'..=b'f' => hex[i] - b'a' + 10,
            _ => panic!("a hex digit"),
        };
        bytes[i / 2] = bytes[i / 2] << 4 | digit;
        i += 1;
    }
    bytes
}

/// Most outputs a coinbase may have, so a pool can pay several miners at once.
pub const OUTPUTS: usize = 16;

/// One reward output: a note like any other, with its value and `inner` made public.
pub use tx::Minted as Reward;

/// A block's coinbase.
pub struct Coinbase {
    /// The block it belongs to.
    pub height: u64,
    /// Its outputs, in order: output `i` has `rho(height, i)`.
    pub rewards: Vec<Reward>,
    /// Its outputs in the open, which become coins at maturity ([`public`]).
    pub public: Vec<TOutput>,
}

/// Where a miner takes its part: a note, the default, or a transparent coin.
#[derive(Clone)]
pub enum Miner {
    /// Sealed to a shielded address: no one sees whose it is.
    Shielded(Box<Address>),
    /// To a transparent address, in the open.
    Public(TAddr),
}

impl Coinbase {
    /// The wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.height.to_le_bytes().to_vec();
        b.push(u8::try_from(self.rewards.len()).unwrap_or(u8::MAX));
        self.rewards.iter().for_each(|reward| b.extend(reward.encode()));
        b.push(u8::try_from(self.public.len()).unwrap_or(u8::MAX));
        for out in &self.public {
            b.extend([&out.value.to_le_bytes()[..], &out.t_addr].concat());
        }
        b
    }

    /// A coinbase from wire bytes, or `None` unless every byte is used and there are at most `OUTPUTS` outputs of
    /// both kinds.
    /// Whether it pays the right amount is for [`valid`] to judge.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Coinbase> {
        let height = u64::from_le_bytes(*tx::take(&mut b)?);
        let count = tx::take::<1>(&mut b)?[0];
        let rewards: Vec<Reward> = (0..count).map(|_| Reward::decode(&mut b)).collect::<Option<_>>()?;
        let count = tx::take::<1>(&mut b)?[0];
        let out = |b: &mut &[u8]| Some(TOutput { value: u64::from_le_bytes(*tx::take(b)?), t_addr: *tx::take(b)? });
        let public: Vec<TOutput> = (0..count).map(|_| out(&mut b)).collect::<Option<_>>()?;
        (b.is_empty() && rewards.len() + public.len() <= OUTPUTS).then_some(Coinbase { height, rewards, public })
    }
}

/// The coinbase of block `height`, paying each `(address, value)` in `to`. `randomness` should be fresh; each
/// output's own `rho` keeps the encryption keys distinct even though it is shared.
#[must_use]
pub fn pay(height: u64, to: &[(Address, u64)], randomness: [u8; 32]) -> Coinbase {
    let rewards = to
        .iter()
        .zip(0u32..)
        .map(|((address, value), index)| {
            let note = Note { value: *value, rho: rho(height, index), memo: [0; note::MEMO], lock: None };
            let (output, inner, inner2) = note::seal(&note, address, randomness);
            Reward { value: *value, inner, inner2, output }
        })
        .collect();
    Coinbase { height, rewards, public: vec![] }
}

/// The coinbase of block `height` paying `value` to `miner`.
#[must_use]
pub fn mined(height: u64, miner: &Miner, value: u64, randomness: [u8; 32]) -> Coinbase {
    match miner {
        Miner::Shielded(address) => pay(height, &[((**address).clone(), value)], randomness),
        // Owed nothing, as at the first block, it gets no coin: one of value 0 is not `valid`.
        Miner::Public(t_addr) => {
            let public = (value > 0).then_some(TOutput { value, t_addr: *t_addr }).into_iter().collect();
            Coinbase { height, rewards: vec![], public }
        }
    }
}

/// The coins `coinbase`'s public outputs become, as inputs name them. Like the relays' pay, each id is a hash of the
/// height, the place, the value and the address, so it fixes the value on every chain that reaches the height.
#[must_use]
pub fn public(coinbase: &Coinbase) -> Vec<Made> {
    (0u32..)
        .zip(&coinbase.public)
        .map(|(index, out)| {
            let at = [&coinbase.height.to_le_bytes()[..], &index.to_le_bytes(), &out.value.to_le_bytes(), &out.t_addr];
            ((hash(Tag::Mined, &at), 0), TOutput { value: out.value, t_addr: out.t_addr })
        })
        .collect()
}

/// Whether `coinbase` is valid in a block whose transactions pay `fees`: its notes and its public outputs together
/// pay exactly the miner's part of the subsidy (`money::reward`) plus the fees, both commitments of every note open
/// to its public value and the height's `rho`, every sealed note has the standard size, every coin in the open holds
/// something (one of value 0 would sit in every node's unspent set for nothing, made free), and there are at most
/// `OUTPUTS` outputs of both kinds.
#[must_use]
pub fn valid(coinbase: &Coinbase, fees: u64) -> bool {
    let due = money::reward(coinbase.height).checked_add(fees);
    let values = coinbase.rewards.iter().map(|reward| reward.value).chain(coinbase.public.iter().map(|out| out.value));
    let paid = values.into_iter().try_fold(0u64, u64::checked_add);
    let opens = coinbase.rewards.iter().zip(0u32..).all(|(reward, index)| reward.opens(&rho(coinbase.height, index)));
    let held = coinbase.public.iter().all(|out| out.value > 0);
    coinbase.rewards.len() + coinbase.public.len() <= OUTPUTS && due.is_some() && paid == due && opens && held
}

/// An output registered for a relay, a bond or a channel its hub opened: where it is, the relay's name, the height
/// its term ends, the address it comes back to, the term chosen when its bond was posted, in blocks, and the bond
/// its registration had to post.
pub type Registration = ((Digest, u32), [u8; 32], u64, TAddr, u64, u64);

/// The relays registered at `height` among `outputs`, the registry's unspent outputs, each with its coins and
/// whether they are at its bond's own address ([`home`]) and not in a channel. A relay starts from a whole bond, the
/// period's bond in one output (`state`), and stays registered while what it counts is at least half of what its
/// registration had to post ([`kept`]). It counts every output the registry holds for its name: those at its bond's
/// address and the channels split off them, whole while they are open, for a bond is the relay's in its entirety
/// when its channels use it (the owner's decision, release 9). A channel a payer opened to the relay, a hold's locked
/// output and whatever a close pays elsewhere than the bond's address are no output of the registry, and a channel
/// stops counting at its close, though the relay may hold its receiver's key and close it when it likes (audits
/// #126, #149). Its pay and its count in the bond's controller follow the least it counted in the period
/// (`Checks::hold`, [`bonds`]).
/// Each relay is given once, in order of name, by the output at its bond's address whose term ends last (the first
/// by place of those), which its pay is reckoned from, with what it counts.
#[must_use]
pub fn registered(
    height: u64,
    outputs: impl IntoIterator<Item = (Registration, u64, bool)>,
) -> Vec<(Registration, u64)> {
    let mut names: std::collections::BTreeMap<[u8; 32], (u64, Registration, bool)> = std::collections::BTreeMap::new();
    for (output, value, bonded) in outputs.into_iter().filter(|((_, _, until, ..), ..)| *until > height) {
        let (counted, first, first_bonded) = names.entry(output.1).or_insert((0, output, bonded));
        *counted = counted.saturating_add(value);
        let later = (output.2, std::cmp::Reverse(output.0)) > (first.2, std::cmp::Reverse(first.0));
        if (bonded, later) > (*first_bonded, false) || bonded == *first_bonded && later {
            (*first, *first_bonded) = (output, bonded);
        }
    }
    names
        .into_values()
        .filter(|(counted, first, _)| *counted >= kept(first.5))
        .map(|(counted, first, _)| (first, counted))
        .collect()
}

/// The least a relay counts ([`registered`]) to stay registered, where its registration had to post `posted`: half
/// of it, so the bond is held for the term and not lent for a block (audit #149). Set when the relay registers and
/// when it renews, and moved by nothing else: a bond raised in place or a floor that rose keeps it.
#[must_use]
pub const fn kept(posted: u64) -> u64 {
    posted / 2
}

/// The address of the bond of the relay `name` under `owner` and the term ending at `until`, which the owner alone
/// opens, from the term's end, or before it to split a channel off, raise the bond or renew it (`state`). Coins
/// that come to it are the bond's: what the hub's channels bring back. A relay's pay is held at one of these too,
/// with `until` its release ([`pay_at`]).
#[must_use]
pub fn home(name: &[u8; 32], until: u64, owner: &TAddr) -> TAddr {
    keys::t_shared(owner, &keys::relay_receiver(name), until)
}

/// Whether `relay`, the registration of a transaction that spends the bond `from` (its name, term's end and owner)
/// before its term, carries that bond on: under the same owner, as a bond and not a channel, its term ending no
/// sooner (`state`). Under the same name it is a renewal. Under another it is a rekey (`docs/network.md`, section 19):
/// the old name is registered no longer from the next block, with its channels, and the new one keeps what the bond
/// had to post while its term starts again. The spend is the bond owner's alone, ML-DSA-87 and SLH-DSA both, and the
/// outpoint it spends cannot be spent again, so the relay's own key never suffices and no rekey is replayed. To
/// [`revoked`] it is a revocation. A relay's pay and tally go by name: what the old name earned in the period follows
/// the rules as they are, and the new name earns from its registration (provisional).
#[must_use]
pub fn carries((_, until, owner): ([u8; 32], u64, TAddr), relay: &tx::Relay) -> bool {
    relay.receiver.is_none() && relay.owner == owner && relay.until >= until
}

/// The name a revocation moves the bond at `outpoint` to (`docs/network.md`, section 19): no lasting key hashes to it
/// (`keys::node_name`), so no node signs a notice or a report for it, and its coins stay a bond at that name's
/// address ([`home`]) to the term's end. Its owner may move it again to a real name.
#[must_use]
pub fn revoked(outpoint: &(Digest, u32)) -> [u8; 32] {
    // The network's name too, so the name a revocation on one network gives is no name on another.
    let digest = hash(Tag::Revoked, &[tx::NETWORK, &outpoint.0, &outpoint.1.to_le_bytes()]);
    std::array::from_fn(|i| digest[i])
}

/// A transparent coin no transaction made, as an input names it and as it is.
pub type Made = ((Digest, u32), TOutput);

/// The relays' pay at block `height` out of `pool`, the coins set aside for them, with `bond` the bond of the period
/// (spec: "How a relay is paid"; protocol 15). At the end
/// of each period (`money::WEEK`) relay `j`, of weight `w` and bond `b`, is paid the larger of:
/// - approved, `Y w min(b, B) k`, `Y` the yield (`money::YIELD`) and `k` scaling the total down to the payout `ρ Q`
///   (`money::payout`) where it falls short;
/// - own, `min(ρ Q / max(n, T_n), Y w b)`, `T_n` the least relays (`money::relays_least`).
///
/// So the total is at most `2 ρ Q`, and pay per coin bonded at most `Y w`. The launch year's taper waits on its
/// review. Each relay
/// is paid what it earned ([`Checks::earned`]) of its pay, at the address `bonds` names for it ([`pay_at`]), never
/// more than the pool holds. Like the treasury's, each coin is made by no transaction: its id is a hash of the
/// height, the bond, the value and the address, so the id fixes the value even where a reorganization changes the
/// pay (protocol 13). What is not earned stays in the pool. Returns the coins, each with the name of the relay
/// paid, and what the pool keeps.
#[must_use]
pub fn relay_pay(
    height: u64,
    pool: u64,
    bond: u64,
    bonds: &[Bond],
    checks: &Checks,
) -> (Vec<(Made, checks::Name)>, u64) {
    if height == 0 || !height.is_multiple_of(money::WEEK) {
        return (vec![], pool);
    }
    let period = height / money::WEEK;
    let (payout, n) = (u128::from(money::payout(pool, height)), bonds.len() as u128);
    let yields = |w: u64, b: u64| u128::from(money::YIELD) * u128::from(w) * u128::from(b) / 1_000_000_000;
    let approved: u128 = bonds.iter().map(|relay| yields(relay.3, relay.4.min(bond))).sum();
    let share = payout / n.max(u128::from(money::relays_least(period)));
    let pay = |&(_, _, _, w, b): &Bond| {
        let approved = yields(w, b.min(bond)) * payout.min(approved) / approved.max(1);
        u64::try_from(approved.max(share.min(yields(w, b)))).unwrap_or(u64::MAX)
    };
    let mut left = pool;
    let mut coin = |relay @ ((tx, index), name, to, ..): &Bond| {
        let value = checks.earned(name, pay(relay)).min(left);
        left -= value;
        let at = [&height.to_le_bytes()[..], tx, &index.to_le_bytes(), &value.to_le_bytes(), &to[..]];
        (value > 0).then(|| (((hash(Tag::RelayPay, &at), 0), TOutput { value, t_addr: *to }), *name))
    };
    let made: Vec<_> = bonds.iter().filter_map(&mut coin).collect();
    (made, left)
}

/// The bond after block `height`, `bond` before it: at a period's end, paused at `money::bond_paused` through the
/// launch year, then stepped by the relays `bonds` registered, each counting what it holds over the bond, one at
/// most (`money::bond_step`; protocol 15).
#[must_use]
pub fn next_bond(height: u64, bond: u64, bonds: &[Bond]) -> u64 {
    if height == 0 || !height.is_multiple_of(money::WEEK) {
        return bond;
    }
    if height / money::WEEK < money::LAUNCH {
        return money::bond_paused(height);
    }
    let full = |b: u64| u64::try_from(u128::from(b) * 1_000 / u128::from(bond)).unwrap_or(u64::MAX).min(1_000);
    money::bond_step(height, bond, bonds.iter().map(|relay| full(relay.4)).sum())
}

/// A registered relay as its pay names it: its bond, its name, the address it is paid at, its weight in thousandths
/// ([`weight`]) and the least it counted in the period ([`bonds`]).
pub type Bond = ((Digest, u32), checks::Name, TAddr, u64, u64);

/// The relays `registered` as block `height` comes, as it pays them ([`relay_pay`]) and the bond's controller counts
/// them ([`next_bond`]): each with the least it counted as each block of the period came (`checks`, after
/// [`Checks::hold`] of the block), not what it counts at the end, so a period's pay is earned on coins held through
/// it.
#[must_use]
pub fn bonds(height: u64, registered: &[(Registration, u64)], checks: &Checks) -> Vec<Bond> {
    let bond = |(relay, _): &(Registration, u64)| {
        (relay.0, relay.1, pay_at(&relay.1, &relay.3, height), weight(relay.4), checks.least(&relay.1))
    };
    registered.iter().map(bond).collect()
}

/// Where block `height` pays the relay `name` whose bond comes back to `owner`: an address the owner alone opens
/// `money::HOLD` blocks on (the owner's decision, 2026-12-13, protocol 15). The pay leaves the pool when it is
/// earned and waits a quarter, whatever the bond's term, so a wrong proved within it takes the pay back.
#[must_use]
pub fn pay_at(name: &[u8; 32], owner: &TAddr, height: u64) -> TAddr {
    home(name, height.saturating_add(money::HOLD), owner)
}

/// A relay's term weight for a bond posted for `term` blocks, in thousandths: 1,000 at the least term
/// (`money::TERM`), 2,000 at twice it and longer, the term chosen and not its age, so a year's bond weighs 2 from its
/// first period.
#[must_use]
pub fn weight(term: u64) -> u64 {
    1_000 * term.clamp(money::TERM, 2 * money::TERM) / money::TERM
}

/// The treasury's coin of block `height`, if the block has one: the transaction id and index a transparent input
/// names it by, and the output. No transaction made it, so its id is a hash of the height under a tag of its own;
/// it is the same on every chain that reaches the height, so a reorganization cannot take it back.
#[must_use]
pub fn treasury(height: u64) -> Option<((Digest, u32), TOutput)> {
    let (id, value) = (hash(Tag::Treasury, &[&height.to_le_bytes()]), money::treasury(height));
    (value > 0).then_some(((id, 0), TOutput { value, t_addr: TREASURY }))
}

/// The treasury's coin that becomes its own at block `height`, if one does: that of block `h` at `vests(h)`, so
/// the whole treasury vests by year 8, as fast as it was paid (protocol 15; spec, decisions log 2026-12-13). The
/// coin keeps the id of the block that paid it.
#[must_use]
pub fn vested(height: u64) -> Option<((Digest, u32), TOutput)> {
    let paid = if height <= 2 * money::MATURITY {
        height.checked_sub(money::MATURITY).filter(|h| *h > 0)
    } else {
        height.is_multiple_of(2).then_some(height / 2)
    };
    treasury(paid?)
}

/// The height at which the treasury's coin of block `height` is its own: `money::MATURITY` blocks on, or twice its
/// height, whichever is later.
#[must_use]
pub fn vests(height: u64) -> u64 {
    height.saturating_add(money::MATURITY).max(height.saturating_mul(2))
}

/// The `rho` of coinbase output `index` at `height`. Its parts differ in number from a transaction output's
/// (`first nullifier, index`), so the two can never meet.
#[must_use]
pub fn rho(height: u64, index: u32) -> Digest {
    hash(Tag::Rho, &[b"coinbase", &height.to_le_bytes(), &index.to_le_bytes()])
}

/// The height at which the commitments of the coinbase of block `height` enter the tree.
#[must_use]
pub fn matures_at(height: u64) -> u64 {
    height.saturating_add(money::MATURITY)
}

#[cfg(test)]
mod tests {
    use super::*;
    use money::{reward as subsidy, treasury as share};

    const MINER: keys::Seed = [9; 32];
    const HEIGHT: u64 = 1_000;

    fn miner() -> Address {
        keys::address(&MINER, 0)
    }

    #[test]
    fn exact_pay_is_valid() {
        let fees = 3_000;
        assert!(valid(&pay(HEIGHT, &[(miner(), subsidy(HEIGHT) + fees)], [1; 32]), fees));
        let half = subsidy(HEIGHT) / 2;
        let split = [(miner(), half), (keys::address(&MINER, 1), subsidy(HEIGHT) - half + fees)];
        assert!(valid(&pay(HEIGHT, &split, [1; 32]), fees));
        // The relays' share is set aside whether or not a relay is registered (protocol 15).
        let all = money::subsidy(HEIGHT);
        assert_eq!(subsidy(HEIGHT), all - money::treasury(HEIGHT) - money::relay_share(HEIGHT));
        assert_eq!(money::relay_share(HEIGHT), all / 1_000 * 69, "6.9%");
    }

    #[test]
    fn over_or_under_pay_is_not() {
        assert!(!valid(&pay(HEIGHT, &[(miner(), subsidy(HEIGHT) + 1)], [1; 32]), 0));
        assert!(!valid(&pay(HEIGHT, &[(miner(), subsidy(HEIGHT) - 1)], [1; 32]), 0));
    }

    #[test]
    fn a_lie_about_the_value_is_caught() {
        let mut coinbase = pay(HEIGHT, &[(miner(), 1), (miner(), subsidy(HEIGHT) - 1)], [1; 32]);
        coinbase.rewards[0].value += 1;
        coinbase.rewards[1].value -= 1;
        assert!(!valid(&coinbase, 0), "the total still matches, but the commitments do not open");
        // A second commitment to another value than the first's: a coin of one worth under each hash.
        let mut coinbase = pay(HEIGHT, &[(miner(), subsidy(HEIGHT))], [1; 32]);
        let reward = &mut coinbase.rewards[0];
        reward.output.cm2 = note::commitment2(reward.value + 1, &rho(HEIGHT, 0), &reward.inner2);
        assert!(!valid(&coinbase, 0));
    }

    #[test]
    fn a_reward_from_another_height_is_caught() {
        let mut coinbase = pay(HEIGHT + 1, &[(miner(), subsidy(HEIGHT))], [1; 32]);
        coinbase.height = HEIGHT;
        assert!(!valid(&coinbase, 0), "rho is fixed by height");
    }

    #[test]
    fn genesis_pays_nothing() {
        assert!(valid(&pay(0, &[], [1; 32]), 0));
        assert!(!valid(&pay(0, &[(miner(), 1)], [1; 32]), 0));
    }

    #[test]
    fn limits() {
        let many: Vec<(Address, u64)> =
            (0..=OUTPUTS as u64).map(|i| (miner(), if i == 0 { subsidy(HEIGHT) } else { 0 })).collect();
        assert!(!valid(&pay(HEIGHT, &many, [1; 32]), 0), "17 outputs");
        assert!(!valid(&pay(HEIGHT, &[(miner(), 0)], [1; 32]), u64::MAX), "fees that overflow");
    }

    #[test]
    fn the_miner_can_open_and_spend_it() {
        let coinbase = pay(HEIGHT, &[(miner(), subsidy(HEIGHT))], [1; 32]);
        let (to, reward) = (miner(), &coinbase.rewards[0]);
        let (note, r) = note::receive(&reward.output, &keys::view(&MINER, 0), &to.owner, &to.owner2).unwrap();
        assert_eq!((note.value, note.rho), (subsidy(HEIGHT), rho(HEIGHT, 0)));
        assert_eq!(note::inner(&to.owner, &r, None), reward.inner);
        assert_eq!(note::inner2(&to.owner2, &r, None), reward.inner2);
    }

    #[test]
    fn bytes_round_trip() {
        let coinbase = pay(HEIGHT, &[(miner(), 1), (miner(), subsidy(HEIGHT) - 1)], [1; 32]);
        let back = Coinbase::decode(&coinbase.encode()).unwrap();
        assert_eq!(back.encode(), coinbase.encode());
        assert!(valid(&back, 0));
        assert!(Coinbase::decode(&coinbase.encode()[1..]).is_none());
        assert!(Coinbase::decode(&[&coinbase.encode()[..], &[0]].concat()).is_none());
    }

    #[test]
    fn the_treasury_has_its_share_and_the_miner_the_rest() {
        let ((id, index), coin) = treasury(HEIGHT).unwrap();
        assert_eq!((index, coin.value, coin.t_addr), (0, share(HEIGHT), TREASURY));
        assert_eq!(TREASURY, keys::t_address(&keys::transparent(&[0x69; 32], 0)), "the placeholder's wallet");
        assert_ne!(id, treasury(HEIGHT + 1).unwrap().0.0, "a coin of its own each block");
        assert!(!valid(&pay(HEIGHT, &[(miner(), money::subsidy(HEIGHT))], [1; 32]), 0), "the miner takes it all");
        assert!(treasury(0).is_none() && treasury(money::HALVING).is_none(), "nothing at genesis or after four years");
        let after = money::HALVING;
        assert!(
            valid(&pay(after, &[(miner(), money::subsidy(after) / 1_000 * 900)], [1; 32]), 0),
            "the relays' 10% after"
        );
    }

    #[test]
    fn coinbase_and_transaction_rho_never_meet() {
        assert_ne!(rho(HEIGHT, 0), note::rho(&[0; 64], 0));
        assert_ne!(rho(HEIGHT, 0), rho(HEIGHT, 1));
        assert_eq!(matures_at(HEIGHT), HEIGHT + money::MATURITY);
        // The treasury's coin of block h vests at the later of h + MATURITY and 2h, and each vests once.
        let m = money::MATURITY;
        assert_eq!((vests(1), vests(m), vests(m + 1), vests(419_999)), (1 + m, 2 * m, 2 * m + 2, 839_998));
        let paid: Vec<u64> = (0..4 * m + 10)
            .filter_map(vested)
            .map(|((id, _), _)| id)
            .map(|id| (1..4 * m).find(|h| treasury(*h).is_some_and(|((own, _), _)| own == id)).unwrap())
            .collect();
        assert_eq!(paid, (1..=2 * m + 4).collect::<Vec<_>>(), "every block's coin, in order, once");
        assert!((1..4 * m).all(|h| vested(vests(h)).map(|(at, _)| at) == treasury(h).map(|(at, _)| at)));
        assert_eq!(vested(839_998).map(|(_, coin)| coin.value), Some(money::treasury(419_999)));
        assert!(vested(840_000).is_none());
    }
}
