//! The coin's supply: Bitcoin's curve at 300-second blocks to year 28, then a tail of 0.3 a block for ever, half
//! of it the relays' (spec: "Monetary policy"; E18).
//!
//! Every per-block number is Bitcoin's divided by two, so halvings, maturity and the total fall on Bitcoin's dates.

/// Smallest units in one coin.
pub const COIN: u64 = 100_000_000;
/// Blocks between halvings: about four years of 300-second blocks.
pub const HALVING: u64 = 420_000;
/// A year of blocks, a quarter of the treasury's four: what the second half of a treasury coin waits.
pub const YEAR: u64 = HALVING / 4;
/// Blocks before a coinbase may be spent: about 16.7 hours. 2 on the test network, 20 on the public one.
pub const MATURITY: u64 = if cfg!(feature = "test-network") {
    2
} else if cfg!(feature = "public-test-network") {
    20
} else {
    200
};

/// The bond's floor: the least the controller ([`bond_step`]) sets, one coin (protocol 15; spec: "How a relay is
/// paid"). A backstop against steering the bond to nothing; it does not price an attack. Provisional.
pub const BOND: u64 = COIN;

/// The relays the bond's controller aims for, `T`: the per-/16 and family caps bind before the stake does.
/// Provisional.
pub const TARGET: u64 = 6_000;

/// The periods of the launch year, through which the bond is paused ([`bond_paused`]) (spec: "How a relay is paid",
/// "Decided: the launch year's pay").
pub const LAUNCH: u64 = 52;

/// What a relay is paid a period per coin of bond at most, in parts per million: 0.07%, 3.65% a year (spec: "How a
/// relay is paid").
pub const YIELD: u64 = 700;

/// The bond through the launch year: a fifth of the supply at `height` shared by `TARGET` relays, the floor at
/// least. It rises with the supply, so the controller starts from a bond the coin's age supports.
#[must_use]
pub fn bond_paused(height: u64) -> u64 {
    (supply(height) / 5 / TARGET).max(BOND)
}

/// The bond after a period, ending at block `height`, in which `relays` thousandths of a full relay were registered
/// (each counting its bond over the bond, at most one): up `1 + (r - T)/(8T)`, at most 9/8; down `1 - (T - r)/(8T)`
/// to `T/2`, then `15/16 - (T/2 - r)/(4T)`, at least 7/8 (a continuous form, spec:
/// "How a relay is paid"). Never below the floor ([`bond_floor`]).
#[must_use]
pub fn bond_step(height: u64, bond: u64, relays: u64) -> u64 {
    let t = u128::from(TARGET) * 1_000;
    let r = u128::from(relays);
    let num = if 2 * r >= t { 14 * t + 2 * r } else { 13 * t + 4 * r }.clamp(14 * t, 18 * t);
    u64::try_from(u128::from(bond) * num / (16 * t)).unwrap_or(u64::MAX).max(bond_floor(height))
}

/// The least bond at block `height`: a tenth of the launch year's, a fifth of the supply the schedule has issued
/// shared by `TARGET` relays, so that below the target, where the controller cuts the bond, the ends of a path
/// still cost what the coin's age supports (E17: 8.7 coins at a year, 35 at four; spec: "How a relay is paid"). A bond posted below a raised floor stays registered to its term (`coinbase::kept`).
#[must_use]
pub fn bond_floor(height: u64) -> u64 {
    (supply(height) / 5 / TARGET / 10).max(BOND)
}

/// The relays own's share of the pool is divided among, at least, in period `period`: 600 through the launch year,
/// then rising in a straight line to `TARGET` over six years, so a relay's share eases as the network is expected
/// to grow, at most about 3% a period (`T_n`, spec: "How a relay is paid").
#[must_use]
pub fn relays_least(period: u64) -> u64 {
    600 + (TARGET - 600) * period.saturating_sub(LAUNCH).min(312) / 312
}

/// The coins issued before block `end`: every block's subsidy from the first. With the tail the total passes what
/// 64 bits hold after about 5.8 million years; it saturates there.
#[must_use]
pub fn supply(end: u64) -> u64 {
    (0..=end / HALVING)
        .map(|era| {
            let first = (era * HALVING).max(1);
            let last = ((era + 1) * HALVING).min(end);
            last.saturating_sub(first).saturating_mul(subsidy(first))
        })
        .fold(0, u64::saturating_add)
}
/// The fewest blocks a relay's bond stays locked from the block that posts it: 26 periods, half a year (protocol 15;
/// spec: "How a relay is paid"). The test networks keep their short periods, so their terms are 26 of those.
pub const TERM: u64 = 26 * WEEK;

/// How long a relay's pay stays locked after the period's end that earns it: 13 periods, a quarter. It leaves the
/// pool when it is earned and waits at an address of the relay's, so a wrong proved within the quarter takes it
/// back; evidence of a wrong is admissible as long.
pub const HOLD: u64 = 13 * WEEK;

/// Whether final blocks are being tried: on the public test network alone, where each relay then votes only beside
/// those that a file of its own names, and `HELD` is longer than a bond is locked. It goes off only with a new protocol
/// number or a reset, never with a release alone: a wallet keeps the `HELD` it was built with, and must take no block
/// that way once any relay may vote.
pub const TRIAL: bool = cfg!(feature = "public-test-network");

/// Blocks after a final block for which its relays' word is taken, and as many targets: 12 periods. A wrong vote on
/// what comes after that block is punished for `HOLD`, and its proof needs time to reach a block, so this and that time
/// together stay under `HOLD`. After that a relay that left has nothing to lose by signing another chain. In the trial
/// 12 weeks, though a bond is locked for 3.5 days there.
pub const HELD: u64 = if TRIAL { 12 * 7 * 24 * 60 } else { HOLD - WEEK };
const _: () = assert!(TRIAL || HELD + WEEK <= HOLD, "a relay's word is good for no longer than its bond is locked");

/// The height from which the public test network locks a bond for `SHORT_TERM` and `SHORT_HOLD` in place of `TERM` and
/// `HOLD` (spec: "How a relay is paid"). No other network has one. Every block is judged by its own height, never by
/// that of a vote in it. The tests that need it have their own.
pub const SHORT_FROM: u64 = if cfg!(feature = "short-terms") {
    560
} else if cfg!(feature = "public-test-network") {
    5_388
} else {
    u64::MAX
};

/// A bond's term from `SHORT_FROM` on: one period.
pub const SHORT_TERM: u64 = WEEK;

/// How long a bond answers for a vote, and a relay's pay stays locked, from `SHORT_FROM` on: two periods. That is
/// shorter than a relay's word is good for (`HELD`), so it may stand only while final blocks are being tried and no
/// stranger's vote counts.
pub const SHORT_HOLD: u64 = 2 * WEEK;
const _: () = assert!(SHORT_HOLD >= BACK + WEEK, "a wrong vote can be shown after the list that has it is old");
const _: () = assert!(
    SHORT_FROM == u64::MAX || SHORT_FROM.saturating_sub(VOTES_FROM) >= WEEK,
    "relays vote for a period under the long terms first"
);
const _: () = assert!(SHORT_FROM == u64::MAX || TRIAL || cfg!(feature = "short-terms"), "in the trial alone");

/// Blocks after the mined one at `height` for which a wallet that ends there takes its relays' word in place of work:
/// a period less than the bond of one that left right after it stays locked, by the longer time or by the shorter once
/// that is in force. `HELD` wherever final blocks are not being tried.
#[must_use]
pub fn word(height: u64) -> u64 {
    HOLD.min(SHORT_FROM.saturating_sub(height).max(SHORT_HOLD)) - WEEK
}

/// How many blocks a relay's bond has stood when it first counts in a decision on a final block, and how far under
/// `VOTES_FROM` the block lies that names the first: as far as a node goes back by itself (`forks::DEEPEST`). So every
/// node has the same first decision, and who posts a bond on a chain made for one node has no vote there.
pub const BACK: u64 = if cfg!(feature = "test-network") { 10 } else { 288 };

/// The block from which relays vote on blocks: set on the two test networks, and not on the main one. A bond that ends
/// after the block that names the first decision is returned whole only `HOLD` blocks later, for a wrong vote of its
/// last days may be shown until then.
pub const VOTES_FROM: u64 = if cfg!(feature = "test-network") {
    60
} else if cfg!(feature = "public-test-network") {
    4_300
} else {
    u64::MAX
};

/// The height from which relays make the blocks: the one below it is the last mined block that carries payments as
/// those before it do. Set on the public test network, and not on the main one, so no block there is judged by those
/// rules. A release names one, once relays vote. The tests that need them to begin have their own.
pub const RELAYS_FROM: u64 = if cfg!(feature = "relay-blocks-late") {
    5_000
} else if cfg!(feature = "relay-blocks") {
    80
} else if cfg!(feature = "public-test-network") {
    8_100
} else {
    u64::MAX
};
const _: () =
    assert!(RELAYS_FROM == u64::MAX || RELAYS_FROM.saturating_sub(VOTES_FROM) > 0, "relays make blocks once they vote");

/// Whether relays make the blocks at `height`.
#[must_use]
pub fn relays_make(height: u64) -> bool {
    (RELAYS_FROM..).contains(&height)
}

/// The height from which a relay's word to hold a bond may carry the end of its chain of links for the draw: a period
/// before relays make the blocks, so that each has one by then, and known from the same release as that height is. A
/// node that does not know it takes no block with such a word, so by it every node has to be on that release.
pub const LINKS_FROM: u64 = if RELAYS_FROM == u64::MAX { u64::MAX } else { RELAYS_FROM - WEEK };
const _: () = assert!(
    RELAYS_FROM == u64::MAX || RELAYS_FROM.saturating_sub(VOTES_FROM) >= WEEK,
    "links are given once relays vote"
);

/// Blocks in a relay's pay period: a week, 2,016; 388 on the public test network, six and a half hours, so that a
/// term, 26 of them, is a week there; 20 blocks on the test network, so a payout is seen soon.
/// Provisional.
pub const WEEK: u64 = if cfg!(feature = "test-network") {
    20
} else if cfg!(feature = "public-test-network") {
    388
} else {
    2_016
};

/// The least span a wallet's moves out of an old pool are drawn over (spec: "The pool schedule"): a week, 2,016; two
/// hours on the public test network, 120; 20 on the test network.
pub const PERIOD: u64 = if cfg!(feature = "test-network") {
    20
} else if cfg!(feature = "public-test-network") {
    120
} else {
    2_016
};

/// The shielded pools after the first (spec: "One pool"): for each the height it opens at, from which new notes are made
/// in it, and the height the pool before it is sealed from, the same or later. One pool for each version of the proof:
/// only a release adds to the list, and it is empty on a chain whose proof has not changed. The test network has a
/// planned change and one made in an emergency, after a stop.
pub const OPENINGS: &[(u64, u64)] = if cfg!(feature = "test-network") { &[(300, 360), (520, 520)] } else { &[] };

/// The stops (spec: "One pool"), each from its first height to the one before its second: no transaction with a
/// shielded part is taken in them, so nothing a faulty proof lets through is. Only a release adds to the list.
pub const STOPS: &[(u64, u64)] = if cfg!(feature = "test-network") { &[(500, 520)] } else { &[] };

/// The pool block `height` makes new notes in, the newest: the first is 0.
#[must_use]
pub fn pool_at(height: u64) -> u32 {
    u32::try_from(OPENINGS.iter().filter(|(opens, _)| *opens <= height).count()).unwrap_or(u32::MAX)
}

/// Whether `pool` is sealed at block `height`: its notes may only move to the newest, and its tree grows no more.
#[must_use]
pub fn sealed(pool: u32, height: u64) -> bool {
    OPENINGS.get(pool as usize).is_some_and(|(_, sealed)| *sealed <= height)
}

/// Whether block `height` is in a stop.
#[must_use]
pub fn stopped(height: u64) -> bool {
    STOPS.iter().any(|(from, until)| (*from..*until).contains(&height))
}

/// How many blocks after a pool is sealed a part of each block is still kept for moves out of it: a year. Provisional,
/// and named with each opening.
const KEPT_ROOM: u64 = 105_120;

/// Whether block `height` keeps a part of itself for moves: from each opening until `KEPT_ROOM` blocks after the
/// sealing that goes with it. Payments have the whole block otherwise.
#[must_use]
pub fn keeps_room(height: u64) -> bool {
    OPENINGS.iter().any(|(opens, sealed)| (*opens..sealed.saturating_add(KEPT_ROOM)).contains(&height))
}

/// Blocks in a window of the limit on leaving the shielded pools, a day (spec: "The limit on leaving").
pub const WINDOW: u64 = 288;

/// The most that leaves the shielded pools in a window, in thousandths of what they hold as it begins, beside its new
/// coins: 2%. All of it on the test networks, so a test is not held up.
pub const LEAVES: u64 = if cfg!(any(feature = "test-network", feature = "public-test-network")) { 1_000 } else { 20 };

/// The most that has left the shielded pools by block `height`, in its window that began with `start` in them and has
/// paid `minted` new coins into them so far, that block's too: half of the window's share from its first block on,
/// the rest evenly, so no one takes a day's room in one block.
#[must_use]
pub fn room(height: u64, start: u64, minted: u64) -> u64 {
    let opened = u128::from(WINDOW + height % WINDOW + 1);
    let share = u128::from(start) * u128::from(LEAVES) * opened / (2_000 * u128::from(WINDOW));
    u64::try_from(share).unwrap_or(u64::MAX).saturating_add(minted) // at most `start` and `minted`
}

/// More than any window lets out of the shielded pools at block `height`: its share of all the coins there are, and a
/// whole window's subsidy.
#[must_use]
pub fn most_room(height: u64) -> u64 {
    let share = u64::try_from(u128::from(supply(height)) * u128::from(LEAVES) / 1_000).unwrap_or(u64::MAX);
    share.saturating_add(WINDOW * subsidy(height))
}

/// Blocks in a stretch, in which each registered relay is checked once by another the lot draws (spec: "Who
/// judges a relay down"): 24 a period, seven hours; 16 blocks on the public test network, 24 a period there too, and some of 25;
/// four a period on the test network.
/// Provisional.
pub const STRETCH: u64 = if cfg!(feature = "test-network") {
    5
} else if cfg!(feature = "public-test-network") {
    16
} else {
    WEEK / 24
};

/// What block `height` sets aside for the relays' pool, whether or not any relay is registered: 6.9% of its subsidy
/// while the treasury takes 6.9%, 10% from the first halving, when the treasury's share ends, and half the tail
/// from `TAILS` (E18: spec, decisions log 2026-12-14). Coins saved while relays are few pay them when they are
/// many. It comes out of the miner's reward.
#[must_use]
pub fn relay_share(height: u64) -> u64 {
    let share = if height < HALVING {
        RELAYS
    } else if height < TAILS {
        RELAYS_LATER
    } else {
        RELAYS_TAIL
    };
    subsidy(height) / PER * share
}

/// What the end of the period that block `height` closes pays out of the relays' `pool` at most: 0.5% of it in the
/// first period, easing in a straight line over each halving's 208 periods towards 0.1% plus half what it was above
/// that, and 0.1% from period 2,289 on, in parts per million `1,000 + (4,000 >> k) (416 - j) / 416` of period `w`,
/// `k = w / 208`, `j = w % 208` (protocol 15, with the cap: spec, "How a relay is paid"). Pay follows the pool's
/// inflow as it halves, so a relay registered late is paid at the same rate as one registered early.
#[must_use]
pub fn payout(pool: u64, height: u64) -> u64 {
    let period = height / WEEK;
    let (halvings, step) = (u32::try_from(period / 208).unwrap_or(u32::MAX), period % 208);
    let ppm = 1_000 + 4_000u64.checked_shr(halvings).unwrap_or(0) * (416 - step) / 416;
    u64::try_from(u128::from(pool) * u128::from(ppm) / 1_000_000).unwrap_or(0) // at most `pool`
}

/// The treasury's share of a subsidy, in parts of `PER`: 6.9%.
const SHARE: u64 = 69;
/// The relays' share, in parts of `PER`: 6.9% beside the treasury's (spec: "How a relay is paid"), 10% after it.
const RELAYS: u64 = 69;
const RELAYS_LATER: u64 = 100;
/// The relays' share of the tail: half, so a relay is paid from issuance for ever (E18).
const RELAYS_TAIL: u64 = 500;
/// What `SHARE` is out of.
const PER: u64 = 1_000;

/// The first subsidy.
const START: u64 = 25 * COIN;

/// The least subsidy, 0.3 coins a block for ever: what pays miners and relays when fees alone would not (E18,
/// in place of a cap on the supply).
pub const TAIL: u64 = 3 * COIN / 10;

/// The first block the tail pays: the halving's subsidy first falls below `TAIL` in era 7, year 28.
pub const TAILS: u64 = 7 * HALVING;

/// The new coins in block `height`: 25, halving every `HALVING` blocks until that falls below `TAIL`, then `TAIL`
/// for ever, so 20,835,912.5 coins before `TAILS` and 0.3 a block after, about 0.15% a year in year 28 and less
/// after (spec, decisions log 2026-12-14). Genesis pays nothing, so nobody starts with coins.
#[must_use]
pub fn subsidy(height: u64) -> u64 {
    if height == 0 {
        return 0;
    }
    u32::try_from(height / HALVING).ok().and_then(|n| START.checked_shr(n)).unwrap_or(0).max(TAIL)
}

/// The treasury's share of the new coins in block `height`: 6.9% for the first four years, nothing from the first
/// halving on (spec: "Governance and funding"). It is taken from the subsidy, not added to it: the supply is as before.
#[must_use]
pub fn treasury(height: u64) -> u64 {
    if height < HALVING { subsidy(height) / PER * SHARE } else { 0 }
}

/// The new coins in block `height` that are its miner's: the subsidy less the treasury's and the relays' shares.
#[must_use]
pub fn reward(height: u64) -> u64 {
    subsidy(height) - treasury(height) - relay_share(height)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All coins paid up to, not including, block `end`, a halving era at a time.

    #[test]
    fn pools_open_in_order_and_a_stop_ends_where_it_says() {
        assert!(OPENINGS.iter().all(|(opens, sealed)| opens <= sealed));
        assert!(
            OPENINGS.windows(2).all(|two| two[0].0 < two[1].0 && two[0].1 <= two[1].1),
            "one at a height, in order"
        );
        assert_eq!((pool_at(0), sealed(0, 0), stopped(0), keeps_room(0)), (0, false, false, false));
        for (pool, &(opens, seals)) in (0u32..).zip(OPENINGS) {
            assert_eq!((pool_at(opens - 1), pool_at(opens)), (pool, pool + 1));
            assert_eq!((sealed(pool, seals - 1), sealed(pool, seals)), (false, true));
            assert!(!sealed(pool + 1, seals) && keeps_room(opens) && keeps_room(seals));
        }
        for &(from, until) in STOPS {
            assert_eq!([from - 1, from, until - 1, until].map(stopped), [false, true, true, false]);
        }
        assert_eq!(pool_at(u64::MAX) as usize, OPENINGS.len());
    }

    #[test]
    fn half_of_a_windows_room_opens_at_once_and_the_rest_evenly() {
        let start = 1_000_000 * COIN;
        let whole = start / 1_000 * LEAVES;
        for window in [0, 7 * WINDOW] {
            assert_eq!(room(window, start, 0), whole / 576 * 289 + whole % 576 * 289 / 576);
            assert_eq!(
                room(window + WINDOW - 1, start, 5),
                whole + 5,
                "all of it in the last block, and what was mined"
            );
        }
        assert!((1..WINDOW).all(|k| room(k, start, 0) > room(k - 1, start, 0)));
        assert_eq!((room(0, 0, 9), room(1, u64::MAX, u64::MAX)), (9, u64::MAX), "no sum runs over");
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
    fn the_tail_takes_over_in_era_seven() {
        assert_eq!(subsidy(TAILS - 1), 39_062_500);
        assert_eq!((subsidy(TAILS), subsidy(32 * HALVING), subsidy(u64::MAX)), (TAIL, TAIL, TAIL), "0.3 for ever");
        assert_eq!(TAILS, 2_940_000);
        assert_eq!((relay_share(TAILS - 1), relay_share(TAILS)), (39_062_500 / 1_000 * 100, TAIL / 2));
    }

    #[test]
    fn the_treasury_has_69_in_1000_for_four_years() {
        assert_eq!((treasury(0), reward(0)), (0, 0));
        assert_eq!(treasury(1), 1_725 * COIN / 1_000);
        assert_eq!(treasury(1) + reward(1) + relay_share(1), subsidy(1), "the relays' pool takes its share too");
        assert_eq!(treasury(HALVING - 1), treasury(1));
        assert_eq!((treasury(HALVING), reward(HALVING) + relay_share(HALVING)), (0, subsidy(HALVING)));
        // All of it: 724,498.275 coins, 3.45% of 21 million.
        assert_eq!((HALVING - 1) * treasury(1), 724_498 * COIN + 27_500_000);
    }

    /// 21,000,000 x (1 - 2^-7) less the 25 coins genesis does not pay before the tail, then 0.3 a block.
    #[test]
    fn totals() {
        assert_eq!(supply(TAILS), 20_835_912 * COIN + COIN / 2);
        assert_eq!(supply(TAILS + 1_000), supply(TAILS) + 1_000 * TAIL);
        assert_eq!(supply(8 * HALVING), supply(TAILS) + HALVING * TAIL, "126,000 a halving's length");
        assert!(supply(3_486_958) < 21_000_000 * COIN && supply(3_486_959) > 21_000_000 * COIN, "21 million there");
        assert_eq!((relay_share(HALVING - 1), relay_share(HALVING)), (25 * COIN / 1_000 * 69, 25 * COIN / 2_000 * 100));
    }

    #[test]
    fn the_payout_eases_from_half_a_percent_to_a_tenth() {
        let ppm = |period: u64| payout(1_000_000_000_000, period * WEEK) / 1_000_000;
        assert_eq!((ppm(0), ppm(1), ppm(207)), (5_000, 4_990, 1_000 + 4_000 * 209 / 416));
        assert_eq!((ppm(208), ppm(416)), (3_000, 2_000), "half the excess at each halving's periods");
        assert!((1..3_000).all(|w| ppm(w) <= ppm(w - 1)), "never rising");
        assert_eq!((ppm(2_288), ppm(2_289), ppm(1 << 40)), (1_001, 1_000, 1_000), "flat from period 2,289");
        assert_eq!((payout(u64::MAX, 0), payout(0, 0), payout(199, 0)), (u64::MAX / 200, 0, 0));
    }

    #[test]
    fn the_bond_steps_by_the_relays_registered_and_keeps_its_floor() {
        let (b, t) = (8 * COIN, TARGET * 1_000);
        assert_eq!(bond_step(0, b, t), b, "steady at the target");
        assert_eq!(bond_step(0, b, 2 * t), b * 9 / 8, "up at most 9/8");
        assert_eq!(bond_step(0, b, 9 * t), b * 9 / 8);
        assert_eq!(bond_step(0, b, t / 2), b * 15 / 16, "15/16 at half");
        assert_eq!(bond_step(0, b, t / 4), b * 7 / 8, "7/8 at a quarter");
        assert_eq!(bond_step(0, b, 0), b * 7 / 8, "and no lower");
        assert_eq!(bond_step(0, BOND, 0), BOND, "never below the floor");
        let mut last = bond_step(0, b, 0);
        for r in (0..=2 * t).step_by(1_000) {
            let next = bond_step(0, b, r);
            assert!(next >= last && next - last <= b / 10_000, "one continuous curve: {r}");
            last = next;
        }
    }

    #[test]
    fn the_paused_bond_is_a_fifth_of_the_supply_over_the_target() {
        assert_eq!(bond_paused(1), BOND);
        let h = 2_000_000; // past the first halving, so the floor does not bind on any network
        assert_eq!(bond_paused(h), supply(h) / 5 / TARGET);
    }

    #[test]
    fn the_least_relays_ramp_from_600_to_the_target() {
        assert_eq!([relays_least(0), relays_least(LAUNCH), relays_least(LAUNCH + 1)], [600, 600, 617]);
        assert_eq!([relays_least(LAUNCH + 312), relays_least(10_000)], [TARGET, TARGET]);
        assert!((1..2_000).all(|w| relays_least(w) >= relays_least(w - 1)), "never falls");
    }

    /// The figures of the spec's "Monetary policy".
    #[test]
    fn the_relays_take_6_9_percent_in_era_1_and_10_after() {
        assert_eq!((relay_share(1), reward(1)), (1_725 * COIN / 1_000, 21_550 * COIN / 1_000));
        // The share is the same through an era, and genesis pays nothing.
        let era = |n: u64| relay_share(n * HALVING) * HALVING;
        let before: u64 = (1..7).map(era).sum::<u64>() + relay_share(1) * (HALVING - 1);
        assert_eq!(before, 1_758_091_815 * COIN / 1_000, "1,758,091.815 NLZ to the relays before the tail");
        assert_eq!(era(7), HALVING * TAIL / 2, "then 63,000 a halving's length, half the tail");
    }
}
