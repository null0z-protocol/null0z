//! The coin's supply: Bitcoin's curve at 300-second blocks, with a tail (spec: "Monetary policy").
//!
//! Every per-block number is Bitcoin's divided by two, so halvings, maturity and the total fall on Bitcoin's dates.

/// Smallest units in one coin.
pub const COIN: u64 = 100_000_000;
/// Blocks between halvings: about four years of 300-second blocks.
pub const HALVING: u64 = 420_000;
/// Blocks before a coinbase may be spent: about 16.7 hours. 2 on the test network, 20 on the public one.
pub const MATURITY: u64 = if cfg!(feature = "test-network") {
    2
} else if cfg!(feature = "public-test-network") {
    20
} else {
    200
};

/// The least bond that registers a relay: 1,000 coins, 200 on the public test network (the owner's number,
/// 2026-12-12), 1 on the test network. The hub's channels come out of it. Provisional.
pub const BOND: u64 = COIN
    * if cfg!(feature = "test-network") {
        1
    } else if cfg!(feature = "public-test-network") {
        200
    } else {
        1_000
    };
/// The fewest blocks a relay's bond stays locked from the block that registers it: about a month, 26 periods
/// on the public test network, about four hours, so a bond's whole life is seen in a day of testing (the owner,
/// 2026-12-13), 20 blocks on the test network. Provisional.
pub const TERM: u64 = if cfg!(feature = "test-network") {
    20
} else if cfg!(feature = "public-test-network") {
    26 * WEEK
} else {
    8_640
};

/// The most a registered relay is paid a pay period: 0.7 coins (spec: "How a relay is paid"; the owner's number,
/// provisional).
pub const RELAY_PAY: u64 = 7 * COIN / 10;
/// Blocks in a relay's pay period: a week, 2,016; nine minutes on the public test network, so its four-hour term
/// holds 26 as the main network's half year will; 20 blocks on the test network, so a payout is seen soon.
/// Provisional.
pub const WEEK: u64 = if cfg!(feature = "test-network") {
    20
} else if cfg!(feature = "public-test-network") {
    9
} else {
    2_016
};

/// Blocks in a stretch, in which each registered relay is checked once by another the lot draws (spec: "Who
/// judges a relay down"): 24 a period, seven hours; three blocks on the public test network, three a period, since
/// a check needs a block or more to be sent, answered and reported; four a period on the test network.
/// Provisional.
pub const STRETCH: u64 = if cfg!(feature = "test-network") {
    5
} else if cfg!(feature = "public-test-network") {
    3
} else {
    WEEK / 24
};

/// The first height whose relay pay is held at the relay's bond, its owner's only when the bond's term ends, so
/// that pay a relay earned is what it stands to lose (the owner's decision, 2026-12-12: bonds are not taken, the
/// pay earned is). From the start: the public test network's chain began again on 2026-12-13.
pub const HELD_FROM: u64 = 0;

/// What block `height` sets aside for the relays: 3.1% of the subsidy while the treasury takes its 6.9%, 5% after,
/// whether or not any relay is registered (the owner's rule, 2026-12-13, `design/relay-pool.md`: the pool fills for
/// the relays to come). Before `POOL_FROM`, a period's pay for each of the `relays` registered, spread over the
/// period, up to 0.5%. It comes out of the miner's reward.
#[must_use]
pub fn relay_share(height: u64, relays: u64) -> u64 {
    let most = subsidy(height) / 200;
    let set = subsidy(height) * if height < HALVING { 31 } else { 50 } / PER;
    // `checked_sub`, not a comparison: `POOL_FROM` is 0 on every network but one.
    height.checked_sub(POOL_FROM).map_or((relays.saturating_mul(RELAY_PAY) / WEEK).min(most), |_| set)
}

/// The first block whose relay share is paid whatever the relays: block 360 of the public test network, whose chain
/// ran by the earlier rule until then; from the first block elsewhere.
pub const POOL_FROM: u64 = if cfg!(feature = "public-test-network") { 360 } else { 0 };

/// The treasury's share of a subsidy, in parts of `PER`: 6.9%.
const SHARE: u64 = 69;
/// What `SHARE` is out of.
const PER: u64 = 1_000;

/// The first subsidy.
const START: u64 = 25 * COIN;
/// The subsidy never falls below this; it takes over at block 2,940,000.
const TAIL: u64 = 30 * COIN / 100;

/// The new coins in block `height`. Genesis pays nothing, so nobody starts with coins.
#[must_use]
pub fn subsidy(height: u64) -> u64 {
    if height == 0 {
        return 0;
    }
    let halved = u32::try_from(height / HALVING).ok().and_then(|n| START.checked_shr(n));
    halved.unwrap_or(0).max(TAIL)
}

/// The treasury's share of the new coins in block `height`: 6.9% for the first four years, nothing from the first
/// halving on (spec: "Governance and funding"). It is taken from the subsidy, not added to it: the supply is as before.
#[must_use]
pub fn treasury(height: u64) -> u64 {
    if height < HALVING { subsidy(height) / PER * SHARE } else { 0 }
}

/// The new coins in block `height` that are its miner's: the subsidy less the treasury's share.
#[must_use]
pub fn reward(height: u64) -> u64 {
    subsidy(height) - treasury(height)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All coins paid up to, not including, block `end`, a halving era at a time.
    fn supply(end: u64) -> u64 {
        (0..=end / HALVING)
            .map(|era| {
                let first = (era * HALVING).max(1);
                let last = ((era + 1) * HALVING).min(end);
                last.saturating_sub(first) * subsidy(first)
            })
            .sum()
    }

    #[test]
    fn the_relay_pool_fills_with_no_relay_registered() {
        assert_eq!(relay_share(POOL_FROM + 1, 0), subsidy(1) * 31 / 1_000, "3.1%");
        assert_eq!(relay_share(POOL_FROM + 1, 1_000), subsidy(1) * 31 / 1_000, "and no more with many");
        assert_eq!(relay_share(HALVING, 0), subsidy(HALVING) / 20, "5% once the treasury's share ends");
    }

    #[test]
    fn halvings() {
        assert_eq!(subsidy(0), 0);
        assert_eq!(subsidy(1), 25 * COIN);
        assert_eq!(subsidy(HALVING - 1), 25 * COIN);
        assert_eq!(subsidy(HALVING), 25 * COIN / 2);
        assert_eq!(subsidy(6 * HALVING), 39_062_500);
    }

    #[test]
    fn tail_takes_over_in_era_eight() {
        assert_eq!(subsidy(7 * HALVING - 1), 39_062_500);
        assert_eq!(subsidy(7 * HALVING), TAIL);
        assert_eq!(subsidy(u64::MAX), TAIL);
    }

    #[test]
    fn the_treasury_has_69_in_1000_for_four_years() {
        assert_eq!((treasury(0), reward(0)), (0, 0));
        assert_eq!(treasury(1), 1_725 * COIN / 1_000);
        assert_eq!(treasury(1) + reward(1), subsidy(1));
        assert_eq!(treasury(HALVING - 1), treasury(1));
        assert_eq!((treasury(HALVING), reward(HALVING)), (0, subsidy(HALVING)));
        // All of it: 724,498.275 coins, 3.45% of 21 million.
        assert_eq!((HALVING - 1) * treasury(1), 724_498 * COIN + 27_500_000);
    }

    /// 21,000,000 x (1 - 2^-7) less the 25 coins genesis does not pay; then 31,536 coins a year.
    #[test]
    fn totals() {
        assert_eq!(supply(7 * HALVING), 20_835_912 * COIN + COIN / 2);
        assert_eq!(supply(7 * HALVING + 105_120) - supply(7 * HALVING), 31_536 * COIN);
    }
}
