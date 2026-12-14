//! Mining rewards (spec: "Coinbase").
//!
//! A block's coinbase pays exactly the subsidy plus the block's fees, in at most 16 outputs. Each output publishes its
//! value and its `inner`, and its `rho` is fixed by the block height, so anyone can check the amount while the miner
//! stays hidden, and no miner can pick a `rho` that collides with someone else's note. Its commitment enters the tree
//! only `money::MATURITY` blocks later: the only way to enforce maturity when spends are private.
//!
//! For the first four years 6.9% of the subsidy is the treasury's (`money::treasury`; spec: "Governance and
//! funding"). It is not among the coinbase's outputs: every node makes it, a transparent coin at [`TREASURY`] that
//! no transaction made ([`treasury`]), and the coinbase pays the rest.
//!
//! Wire format, little-endian: height u64 | outputs u8 | (value u64 | inner 64 | inner2 64 | cm 64 | cm2 64 |
//! ML-KEM ciphertext 1,568 | sealed note 704) each.

use hash::{Digest, Tag, hash};
use keys::{Address, TAddr};
use note::{Note, Output};
use tx::TOutput;

pub mod checks;
pub use checks::Checks;

/// The treasury's transparent address. PLACEHOLDER: this is address 0 of the wallet whose seed is 32 bytes of `0x69`,
/// which anyone can spend from. Before any network whose coins have value it is replaced by the treasury's real
/// address, in hex.
pub const TREASURY: keys::TAddr =
    unhex(b"4b4e5236f821c0a23092328030738a6fb5c63b2b1b79121391d4bd09402c959601ada8aa136fd52149c2f9b0b62ca1ff");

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
pub struct Reward {
    /// Amount in smallest units.
    pub value: u64,
    /// `hash(inner, owner tag, r, lock)`: hides the owner, lets anyone recompute `cm`.
    pub inner: Digest,
    /// The same of the second commitment, so anyone can recompute `cm2` too.
    pub inner2: Digest,
    /// The note as it goes on chain, sealed to the miner.
    pub output: Output,
}

/// A block's coinbase.
pub struct Coinbase {
    /// The block it belongs to.
    pub height: u64,
    /// Its outputs, in order: output `i` has `rho(height, i)`.
    pub rewards: Vec<Reward>,
}

impl Coinbase {
    /// The wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.height.to_le_bytes().to_vec();
        b.push(u8::try_from(self.rewards.len()).unwrap_or(u8::MAX));
        for r in &self.rewards {
            b.extend([&r.value.to_le_bytes()[..], &r.inner, &r.inner2].concat());
            b.extend([&r.output.cm[..], &r.output.cm2, r.output.kem.as_slice(), &r.output.sealed].concat());
        }
        b
    }

    /// A coinbase from wire bytes, or `None` unless every byte is used and there are at most `OUTPUTS` outputs.
    /// Whether it pays the right amount is for [`valid`] to judge.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Coinbase> {
        let height = u64::from_le_bytes(*tx::take(&mut b)?);
        let count = tx::take::<1>(&mut b)?[0];
        let reward = |b: &mut &[u8]| {
            let value = u64::from_le_bytes(*tx::take(b)?);
            let (inner, inner2) = (*tx::take(b)?, *tx::take(b)?);
            Some(Reward { value, inner, inner2, output: tx::output(b)? })
        };
        let rewards: Vec<Reward> = (0..count).map(|_| reward(&mut b)).collect::<Option<_>>()?;
        (b.is_empty() && rewards.len() <= OUTPUTS).then_some(Coinbase { height, rewards })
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
    Coinbase { height, rewards }
}

/// Whether `coinbase` is valid in a block whose transactions pay `fees`, mined while `relays` relays are registered:
/// it pays exactly the miner's part of the subsidy (`money::reward`, less `money::relay_share`) plus the fees, both commitments of every output open to its public value and the height's
/// `rho`, every sealed note has the standard size, and there are at most `OUTPUTS` outputs.
#[must_use]
pub fn valid(coinbase: &Coinbase, fees: u64, relays: u64) -> bool {
    let due = mined(coinbase.height, relays).checked_add(fees);
    let paid = coinbase.rewards.iter().try_fold(0u64, |sum, reward| sum.checked_add(reward.value));
    let opens = coinbase.rewards.iter().zip(0u32..).all(|(reward, index)| {
        let rho = rho(coinbase.height, index);
        reward.output.cm == note::commitment(reward.value, &rho, &reward.inner)
            && reward.output.cm2 == note::commitment2(reward.value, &rho, &reward.inner2)
            && reward.output.sealed.len() == note::SEALED
    });
    coinbase.rewards.len() <= OUTPUTS && due.is_some() && paid == due && opens
}

/// An output registered for a relay, a bond or a channel its hub opened: where it is, the relay's name, the height
/// its term ends and the address it comes back to.
pub type Registration = ((Digest, u32), [u8; 32], u64, TAddr);

/// The relays registered at `height` among `outputs`, each registration with the coins it holds. A relay starts
/// from a whole bond, `money::BOND` in one output (`state`), and stays registered while its outputs whose terms
/// run, the bond and its hub's channels alike, hold at least half of it (`KEPT`): what a hub does takes some of
/// the bond out for a while, a split's fee, a channel's rest until the hub sweeps it home, a payment passed on
/// before the payer's comes back; a hub that paid half its bond away is a relay no longer. Each relay is given once, in order of
/// name, by the output whose term ends last (the first by place of those), which its pay is reckoned from.
#[must_use]
pub fn registered(height: u64, outputs: impl IntoIterator<Item = (Registration, u64)>) -> Vec<Registration> {
    let mut names: std::collections::BTreeMap<[u8; 32], (u64, Registration)> = std::collections::BTreeMap::new();
    for (output, value) in outputs.into_iter().filter(|((_, _, until, _), _)| *until > height) {
        let (total, first) = names.entry(output.1).or_insert((0, output));
        *total = total.saturating_add(value);
        if (output.2, std::cmp::Reverse(output.0)) > (first.2, std::cmp::Reverse(first.0)) {
            *first = output;
        }
    }
    names.into_values().filter(|(total, _)| *total >= KEPT).map(|(_, first)| first).collect()
}

/// The least a relay's outputs hold together for it to stay registered: half a bond (provisional, 2026-12-12).
pub const KEPT: u64 = money::BOND / 2;

/// Where a relay's pay is held ([`relay_to`]): its bond's address ([`home`]).
#[must_use]
pub fn held_at(relay: &Registration) -> TAddr {
    home(&relay.1, relay.2, &relay.3)
}

/// The address of the bond of the relay `name` under `owner` and the term ending at `until`, which the owner alone
/// opens, from the term's end, or before it to split a channel off (`state`). Coins that come to it are the
/// bond's: relay pay, and what the hub's channels bring back.
#[must_use]
pub fn home(name: &[u8; 32], until: u64, owner: &TAddr) -> TAddr {
    keys::t_shared(owner, &keys::relay_receiver(name), until)
}

/// A transparent coin no transaction made, as an input names it and as it is.
pub type Made = ((Digest, u32), TOutput);

/// What the miner of block `height` is paid of its subsidy while `relays` relays are registered: the reward less
/// what is set aside for the relays.
#[must_use]
pub fn mined(height: u64, relays: u64) -> u64 {
    money::reward(height) - money::relay_share(height, relays)
}

/// The relays' pay at block `height` out of `pool`, the coins set aside for them (spec: "How a relay is paid"): at
/// the end of each period (`money::WEEK`) each relay registered, by its bond, its name and the address `bonds`
/// names for it ([`relay_to`]), is paid what it earned ([`Checks::earned`]) of `money::RELAY_PAY`, or of an equal
/// part of the pool if it holds less. Like the treasury's, each coin is made by no transaction: its id is a hash of
/// the height, the bond, the value and the address, so the id fixes the value even where a reorganization changes
/// the pay (protocol 13; a proof checked against an input's value holds on every chain that has the input). What
/// is not earned stays in the pool. Returns the coins and what the pool keeps.
#[must_use]
pub fn relay_pay(height: u64, pool: u64, bonds: &[Bond], checks: &Checks) -> (Vec<Made>, u64) {
    let each = (pool / (bonds.len() as u64).max(1)).min(money::RELAY_PAY);
    if height == 0 || !height.is_multiple_of(money::WEEK) {
        return (vec![], pool);
    }
    let coin = |((tx, index), name, owner): &Bond| {
        let value = Some(checks.earned(name, each)).filter(|v| *v > 0)?;
        let at = [&height.to_le_bytes()[..], tx, &index.to_le_bytes(), &value.to_le_bytes(), &owner[..]];
        Some(((hash(Tag::RelayPay, &at), 0), TOutput { value, t_addr: *owner }))
    };
    let made: Vec<Made> = bonds.iter().filter_map(coin).collect();
    let paid: u64 = made.iter().map(|(_, out)| out.value).sum();
    (made, pool - paid)
}

/// A registered relay as its pay names it: its bond, its name, and the address it is paid at.
pub type Bond = ((Digest, u32), checks::Name, TAddr);

/// Where block `height` pays a relay whose bond is at `bond` and comes back to `owner`: the bond's own address from
/// `money::HELD_FROM`, so the pay is locked with the bond until its term ends, and the owner's before.
#[must_use]
pub fn relay_to(height: u64, owner: TAddr, bond: TAddr) -> TAddr {
    if (money::HELD_FROM..).contains(&height) { bond } else { owner }
}

/// The treasury's coin of block `height`, if the block has one: the transaction id and index a transparent input
/// names it by, and the output. No transaction made it, so its id is a hash of the height under a tag of its own;
/// it is the same on every chain that reaches the height, so a reorganization cannot take it back.
#[must_use]
pub fn treasury(height: u64) -> Option<((Digest, u32), TOutput)> {
    let (id, value) = (hash(Tag::Treasury, &[&height.to_le_bytes()]), money::treasury(height));
    (value > 0).then_some(((id, 0), TOutput { value, t_addr: TREASURY }))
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
        assert!(valid(
            &pay(HEIGHT, &[(miner(), subsidy(HEIGHT) - money::relay_share(HEIGHT, 0) + fees)], [1; 32]),
            fees,
            0
        ));
        let half = subsidy(HEIGHT) / 2;
        let rest = subsidy(HEIGHT) - money::relay_share(HEIGHT, 0) - half + fees;
        let split = [(miner(), half), (keys::address(&MINER, 1), rest)];
        assert!(valid(&pay(HEIGHT, &split, [1; 32]), fees, 0));
        let less = mined(HEIGHT, 10);
        assert!(less < subsidy(HEIGHT) && valid(&pay(HEIGHT, &[(miner(), less + fees)], [1; 32]), fees, 10), "relays");
    }

    #[test]
    fn over_or_under_pay_is_not() {
        assert!(!valid(&pay(HEIGHT, &[(miner(), subsidy(HEIGHT) + 1)], [1; 32]), 0, 0));
        assert!(!valid(&pay(HEIGHT, &[(miner(), subsidy(HEIGHT) - 1)], [1; 32]), 0, 0));
    }

    #[test]
    fn a_lie_about_the_value_is_caught() {
        let mut coinbase = pay(HEIGHT, &[(miner(), 1), (miner(), subsidy(HEIGHT) - 1)], [1; 32]);
        coinbase.rewards[0].value += 1;
        coinbase.rewards[1].value -= 1;
        assert!(!valid(&coinbase, 0, 0), "the total still matches, but the commitments do not open");
        // A second commitment to another value than the first's: a coin of one worth under each hash.
        let mut coinbase = pay(HEIGHT, &[(miner(), subsidy(HEIGHT))], [1; 32]);
        let reward = &mut coinbase.rewards[0];
        reward.output.cm2 = note::commitment2(reward.value + 1, &rho(HEIGHT, 0), &reward.inner2);
        assert!(!valid(&coinbase, 0, 0));
    }

    #[test]
    fn a_reward_from_another_height_is_caught() {
        let mut coinbase = pay(HEIGHT + 1, &[(miner(), subsidy(HEIGHT))], [1; 32]);
        coinbase.height = HEIGHT;
        assert!(!valid(&coinbase, 0, 0), "rho is fixed by height");
    }

    #[test]
    fn genesis_pays_nothing() {
        assert!(valid(&pay(0, &[], [1; 32]), 0, 0));
        assert!(!valid(&pay(0, &[(miner(), 1)], [1; 32]), 0, 0));
    }

    #[test]
    fn limits() {
        let many: Vec<(Address, u64)> =
            (0..=OUTPUTS as u64).map(|i| (miner(), if i == 0 { subsidy(HEIGHT) } else { 0 })).collect();
        assert!(!valid(&pay(HEIGHT, &many, [1; 32]), 0, 0), "17 outputs");
        assert!(!valid(&pay(HEIGHT, &[(miner(), 0)], [1; 32]), u64::MAX, 0), "fees that overflow");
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
        let coinbase =
            pay(HEIGHT, &[(miner(), 1), (miner(), subsidy(HEIGHT) - money::relay_share(HEIGHT, 0) - 1)], [1; 32]);
        let back = Coinbase::decode(&coinbase.encode()).unwrap();
        assert_eq!(back.encode(), coinbase.encode());
        assert!(valid(&back, 0, 0));
        assert!(Coinbase::decode(&coinbase.encode()[1..]).is_none());
        assert!(Coinbase::decode(&[&coinbase.encode()[..], &[0]].concat()).is_none());
    }

    #[test]
    fn the_treasury_has_its_share_and_the_miner_the_rest() {
        let ((id, index), coin) = treasury(HEIGHT).unwrap();
        assert_eq!((index, coin.value, coin.t_addr), (0, share(HEIGHT), TREASURY));
        assert_eq!(TREASURY, keys::t_address(&keys::transparent(&[0x69; 32], 0)), "the placeholder's wallet");
        assert_ne!(id, treasury(HEIGHT + 1).unwrap().0.0, "a coin of its own each block");
        assert!(!valid(&pay(HEIGHT, &[(miner(), money::subsidy(HEIGHT))], [1; 32]), 0, 0), "the miner takes it all");
        assert!(treasury(0).is_none() && treasury(money::HALVING).is_none(), "nothing at genesis or after four years");
        let after = money::subsidy(money::HALVING) - money::relay_share(money::HALVING, 0);
        assert!(valid(&pay(money::HALVING, &[(miner(), after)], [1; 32]), 0, 0));
    }

    #[test]
    fn coinbase_and_transaction_rho_never_meet() {
        assert_ne!(rho(HEIGHT, 0), note::rho(&[0; 64], 0));
        assert_ne!(rho(HEIGHT, 0), rho(HEIGHT, 1));
        assert_eq!(matures_at(HEIGHT), HEIGHT + money::MATURITY);
    }
}
