//! Mining rewards (spec: "Coinbase").
//!
//! A block's coinbase pays exactly the subsidy plus the block's fees, in at most 16 outputs. Each output publishes its
//! value and its `inner`, and its `rho` is fixed by the block height, so anyone can check the amount while the miner
//! stays hidden, and no miner can pick a `rho` that collides with someone else's note. Its commitment enters the tree
//! only `money::MATURITY` blocks later: the only way to enforce maturity when spends are private.

use hash::{Digest, Tag, hash};
use keys::Address;
use note::{Note, Output};

/// Most outputs a coinbase may have, so a pool can pay several miners at once.
pub const OUTPUTS: usize = 16;

/// One reward output: a note like any other, with its value and `inner` made public.
pub struct Reward {
    /// Amount in smallest units.
    pub value: u64,
    /// `hash(inner, owner tag, r, lock)`: hides the owner, lets anyone recompute `cm`.
    pub inner: Digest,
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

/// The coinbase of block `height`, paying each `(address, value)` in `to`. `randomness` should be fresh; each
/// output's own `rho` keeps the encryption keys distinct even though it is shared.
#[must_use]
pub fn pay(height: u64, to: &[(Address, u64)], randomness: [u8; 32]) -> Coinbase {
    let rewards = to
        .iter()
        .zip(0u32..)
        .map(|((address, value), index)| {
            let note = Note { value: *value, rho: rho(height, index), memo: [0; note::MEMO], lock: None };
            let (output, inner) = note::seal(&note, address, randomness);
            Reward { value: *value, inner, output }
        })
        .collect();
    Coinbase { height, rewards }
}

/// Whether `coinbase` is valid in a block whose transactions pay `fees`: it pays exactly the subsidy plus the fees,
/// every commitment opens to its public value and the height's `rho`, every sealed note has the standard size, and
/// there are at most `OUTPUTS` outputs.
#[must_use]
pub fn valid(coinbase: &Coinbase, fees: u64) -> bool {
    let due = money::subsidy(coinbase.height).checked_add(fees);
    let paid = coinbase.rewards.iter().try_fold(0u64, |sum, reward| sum.checked_add(reward.value));
    let opens = coinbase.rewards.iter().zip(0u32..).all(|(reward, index)| {
        reward.output.cm == note::commitment(reward.value, &rho(coinbase.height, index), &reward.inner)
            && reward.output.sealed.len() == note::SEALED
    });
    coinbase.rewards.len() <= OUTPUTS && due.is_some() && paid == due && opens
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
    use money::{COIN, subsidy};

    const MINER: keys::Seed = [9; 32];
    const HEIGHT: u64 = 1_000;

    fn miner() -> Address {
        keys::address(&MINER, 0)
    }

    #[test]
    fn exact_pay_is_valid() {
        let fees = 3_000;
        assert!(valid(&pay(HEIGHT, &[(miner(), subsidy(HEIGHT) + fees)], [1; 32]), fees));
        let split = [(miner(), 4 * COIN), (keys::address(&MINER, 1), 6 * COIN + fees)];
        assert!(valid(&pay(HEIGHT, &split, [1; 32]), fees));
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
        let (note, r) = note::receive(&coinbase.rewards[0].output, &keys::view(&MINER, 0), &miner().owner).unwrap();
        assert_eq!((note.value, note.rho), (subsidy(HEIGHT), rho(HEIGHT, 0)));
        assert_eq!(note::inner(&miner().owner, &r, None), coinbase.rewards[0].inner);
    }

    #[test]
    fn coinbase_and_transaction_rho_never_meet() {
        assert_ne!(rho(HEIGHT, 0), note::rho(&[0; 64], 0));
        assert_ne!(rho(HEIGHT, 0), rho(HEIGHT, 1));
        assert_eq!(matures_at(HEIGHT), HEIGHT + 500);
    }
}
