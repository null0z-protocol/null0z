//! Mining rewards (spec: "Coinbase").
//!
//! A block's coinbase pays exactly the subsidy plus the block's fees, in at most 16 outputs. Each output publishes its
//! value and its `inner`, and its `rho` is fixed by the block height, so anyone can check the amount while the miner
//! stays hidden, and no miner can pick a `rho` that collides with someone else's note. Its commitment enters the tree
//! only `money::MATURITY` blocks later: the only way to enforce maturity when spends are private. A miner may take
//! its part in the open instead (protocol 15: private by default, not forced; pools and exchanges need rewards they
//! can show): a transparent coin, made by no transaction, that is spendable from the same height a note of the block
//! would be ([`public`]).
//!
//! For the first four years 6.9% of the subsidy is the treasury's (`money::treasury`; spec: "Governance and
//! funding"). It is not among the coinbase's outputs: every node makes it, a transparent coin at [`TREASURY`] that
//! no transaction made ([`treasury`]), and the coinbase pays the rest.
//!
//! Wire format, little-endian: height u64 | outputs u8 | (value u64 | inner 64 | inner2 64 | cm 64 | cm2 64 |
//! ML-KEM ciphertext 1,568 | sealed note 776) each | public outputs u8 | (value u64 | address 48) each.

use hash::{Digest, Tag, hash};
use keys::{Address, TAddr};
use note::Note;
use tx::TOutput;

pub mod bonds;
pub mod checks;
pub mod registry;
pub mod wrong;
pub use bonds::Bonds;
pub use checks::Checks;
pub use registry::Registry;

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
            let note = Note {
                value: *value,
                thing: note::Thing::NONE,
                rho: rho(height, index),
                memo: [0; note::MEMO],
                lock: None,
            };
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

/// The coins `coinbase`'s public outputs become, as inputs name them. Each id is a hash of the height, the place, the
/// value and the address, so it fixes the value on every chain that reaches the height.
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
/// what an output of a transaction does at least ([`tx::LEAST`]), and there are at most `OUTPUTS` outputs of both
/// kinds.
#[must_use]
pub fn valid(coinbase: &Coinbase, fees: u64) -> bool {
    let due = money::reward(coinbase.height).checked_add(fees);
    let values = coinbase.rewards.iter().map(|reward| reward.value).chain(coinbase.public.iter().map(|out| out.value));
    let paid = values.into_iter().try_fold(0u64, u64::checked_add);
    let opens = coinbase.rewards.iter().zip(0u32..).all(|(reward, index)| reward.opens(&rho(coinbase.height, index)));
    let held = coinbase.public.iter().all(|out| out.value >= tx::LEAST);
    coinbase.rewards.len() + coinbase.public.len() <= OUTPUTS && due.is_some() && paid == due && opens && held
}

/// A transparent coin no transaction made, as an input names it and as it is.
pub type Made = ((Digest, u32), TOutput);

/// A registered relay as the period's pay and the bond's controller count it: its entry, its name and the least it
/// counted in the period ([`counted`]).
pub type Counted = (tx::Entry, checks::Name, u64);

/// The relays `bonds` registers as a block comes, each with the least it counted as each block of the period came
/// (`checks`, after [`Checks::hold`] of the block), not what it counts at the end, so a period's pay is earned on
/// coins held through it.
#[must_use]
pub fn counted(bonds: &Bonds, checks: &Checks) -> Vec<Counted> {
    bonds.registered().into_iter().map(|(at, held)| (at, held.name, checks.least(&held.name))).collect()
}

/// The relays' pay at block `height` out of `pool`, the coins set aside for them, with `bond` the bond of the period
/// (spec: "How a relay is paid"; protocol 15). At the end
/// of each period (`money::WEEK`) relay `j`, of bond `b`, is paid the larger of:
/// - approved, `Y min(b, B) k`, `Y` the yield (`money::YIELD`) and `k` scaling the total down to the payout `ρ Q`
///   (`money::payout`) where it falls short;
/// - own, `min(ρ Q / max(n, T_n), Y b)`, `T_n` the least relays (`money::relays_least`).
///
/// So the total is at most `2 ρ Q`, and pay per coin bonded at most `Y`. Each relay is paid what it earned
/// ([`Checks::earned`]) of its pay, into its entry ([`Bonds::settle`]), never more than the pool holds. What is not
/// earned stays in the pool. Returns each entry's pay with the name that earned it, and what the pool keeps.
#[must_use]
pub fn relay_pay(
    height: u64,
    pool: u64,
    bond: u64,
    relays: &[Counted],
    checks: &Checks,
) -> (Vec<(tx::Entry, checks::Name, u64)>, u64) {
    if height == 0 || !height.is_multiple_of(money::WEEK) {
        return (vec![], pool);
    }
    let period = height / money::WEEK;
    let (payout, n) = (u128::from(money::payout(pool, height)), relays.len() as u128);
    let yields = |b: u64| u128::from(money::YIELD) * u128::from(b) / 1_000_000;
    let approved: u128 = relays.iter().map(|relay| yields(relay.2.min(bond))).sum();
    let share = payout / n.max(u128::from(money::relays_least(period)));
    let pay = |b: u64| {
        let approved = yields(b.min(bond)) * payout.min(approved) / approved.max(1);
        u64::try_from(approved.max(share.min(yields(b)))).unwrap_or(u64::MAX)
    };
    let mut left = pool;
    let mut paid = |&(at, name, b): &Counted| {
        let value = checks.earned(&name, pay(b)).min(left);
        left -= value;
        (value > 0).then_some((at, name, value))
    };
    let made: Vec<_> = relays.iter().filter_map(&mut paid).collect();
    (made, left)
}

/// The bond after block `height`, `bond` before it: at a period's end, paused at `money::bond_paused` through the
/// launch year, then stepped by the registered `relays`, each counting what it holds over the bond, one at
/// most (`money::bond_step`; protocol 15).
#[must_use]
pub fn next_bond(height: u64, bond: u64, relays: &[Counted]) -> u64 {
    if height == 0 || !height.is_multiple_of(money::WEEK) {
        return bond;
    }
    if height / money::WEEK < money::LAUNCH {
        return money::bond_paused(height);
    }
    let full = |b: u64| u64::try_from(u128::from(b) * 1_000 / u128::from(bond)).unwrap_or(u64::MAX).min(1_000);
    money::bond_step(height, bond, relays.iter().map(|relay| full(relay.2)).sum())
}

/// Half `half` (0 or 1) of the treasury's share of block `height`, if the block has one: the transaction id and
/// index a transparent input names it by, and the output. The first half is the share rounded down, the second the
/// rest. No transaction made it, so its id is a hash of the height under a tag of its own; it is the same on every
/// chain that reaches the height, so a reorganization cannot take it back.
#[must_use]
pub fn treasury(height: u64, half: u32) -> Option<((Digest, u32), TOutput)> {
    let (id, share) = (hash(Tag::Treasury, &[&height.to_le_bytes()]), money::treasury(height));
    let value = if half == 0 { share / 2 } else { share - share / 2 };
    (value > 0 && half < 2).then_some(((id, half), TOutput { value, t_addr: TREASURY }))
}

/// The treasury's coins that become its own at block `height`: half of each block's share at `vests(h, 0)`, as a
/// reward matures, and the other half a year on, at `vests(h, 1)`, so the whole treasury is its own by year 5
/// (protocol 15; spec, decisions log 2026-12-18). Each keeps the id of the block that paid it.
#[must_use]
pub fn vested(height: u64) -> Vec<((Digest, u32), TOutput)> {
    let first = height.checked_sub(money::MATURITY).and_then(|h| treasury(h, 0));
    let second = height.checked_sub(money::YEAR).and_then(|h| treasury(h, 1));
    first.into_iter().chain(second).collect()
}

/// The height at which half `half` of the treasury's share of block `height` is its own: `money::MATURITY` blocks on
/// for the first, `money::YEAR` for the second.
#[must_use]
pub fn vests(height: u64, half: u32) -> u64 {
    height.saturating_add(if half == 0 { money::MATURITY } else { money::YEAR })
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
        reward.output.cm2 = note::commitment2(reward.value + 1, &note::Thing::NONE, &rho(HEIGHT, 0), &reward.inner2);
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
        let ((id, index), coin) = treasury(HEIGHT, 1).unwrap();
        assert_eq!((index, coin.value, coin.t_addr), (1, share(HEIGHT) - share(HEIGHT) / 2, TREASURY));
        assert_eq!(TREASURY, keys::t_address(&keys::transparent(&[0x69; 32], 0)), "the placeholder's wallet");
        assert_ne!(id, treasury(HEIGHT + 1, 1).unwrap().0.0, "coins of its own each block");
        assert!(!valid(&pay(HEIGHT, &[(miner(), money::subsidy(HEIGHT))], [1; 32]), 0), "the miner takes it all");
        let none = |height| (0..2).all(|half| treasury(height, half).is_none());
        assert!(none(0) && none(money::HALVING), "nothing at genesis or after four years");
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
        // Each block's share is two coins: half when a reward matures, the rest a year on; each vests once, and
        // the two make the share, an odd unit in the second.
        let (m, year) = (money::MATURITY, money::YEAR);
        assert_eq!((vests(1, 0), vests(1, 1), vests(419_999, 1)), (1 + m, 1 + year, 419_999 + year));
        for h in [1, 2, m, year - 1, year, 419_999] {
            let share = money::treasury(h);
            let halves: Vec<u64> = (0..2).filter_map(|half| treasury(h, half)).map(|(_, coin)| coin.value).collect();
            assert_eq!((halves.iter().sum::<u64>(), halves[1] - halves[0]), (share, share % 2));
            for half in 0..2 {
                let at = treasury(h, half).map(|(at, _)| at);
                assert!(vested(vests(h, half)).iter().any(|(own, _)| Some(*own) == at));
            }
        }
        assert!(treasury(0, 0).is_none() && treasury(1, 2).is_none(), "genesis pays nothing; two halves");
        let first: usize = (0..=m + 3).map(|h| vested(h).len()).sum();
        assert_eq!(first, 3, "the first halves of blocks 1 to 3, the second a year on");
        assert_eq!(vested(year).len(), 1, "block 0 paid nothing");
        assert_eq!(vested(year + 1).len(), 2);
        let (share, last) = (money::treasury(419_999), 419_999 + year);
        assert_eq!(vested(last).iter().map(|(_, coin)| coin.value).collect::<Vec<_>>(), [share - share / 2]);
        assert!(vested(last + 1).is_empty(), "all by year 5");
    }
}
