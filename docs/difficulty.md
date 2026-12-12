# Difficulty when a large miner comes and goes

Measured 2026-12-11, at the owner's request after a review recalled CoiledCoin II, a merge-mined chain stalled
when a large miner left it. Merge mining lets a miner many times this chain's own come and go at no cost: it
pushes the difficulty up, leaves, and those who stay face it. The rule chosen from these numbers is protocol 4
(spec, "Consensus"; `chain::difficulty`).

## The simulation

A chain at a steady 300-second pace (the rest's hash rate is one unit); a miner of 10, 100 or 1,000 units joins
for 3 or 24 hours and leaves; then three days. Blocks are found as a Poisson process at the hash rate of whoever
mines at the moment, its rate taken in 10-second steps against the difficulty the block needs at that moment (which
under a fall within a wait changes as the block is mined), and every block's time is the true time. "LWMA-1, N=60"
and "protocol 4" are the coin's own `chain::next_difficulty` and `chain::difficulty`, called by the simulation;
the others are the same rules in floating point for comparison: LWMA-1 with a shorter window, ASERT from an anchor
with half-lives of 1 and 2 hours, and each with the fall within a wait (difficulty halved for every hour past half
an hour since the parent). For each rule and case, 300 runs. Columns: the time after the large miner leaves until
the first block and until the tenth; "back to 300 s", the first block from which the next 20 average at most
375 s ("never": not within three days); the longest gap; the spread of 20-block average gaps on the third day,
when nothing is happening. Each cell is the median, and the 90th percentile in brackets.

A miner of 10x the rest for 3 h, then gone (300 runs each; times after it leaves).

```
                  first block    10 blocks  back to 300 s      longest gap  steady spread
LWMA-1, N=60     0.5 h (1.6 h) 4.8 h (6.8 h) 15.5 h (19.6 h)       1.5 h           57 s
LWMA N=30        0.6 h (1.8 h) 4.8 h (7.5 h)  9.5 h (12.6 h)       1.5 h           53 s
ASERT 1 h        0.6 h (1.9 h) 3.3 h (4.0 h)  3.9 h ( 5.0 h)       1.2 h           52 s
ASERT 2 h        0.5 h (1.6 h) 3.8 h (4.8 h)  7.2 h ( 9.1 h)       1.2 h           59 s
LWMA60+decay     0.5 h (1.3 h) 4.4 h (5.9 h) 14.6 h (17.9 h)       1.3 h           58 s
ASERT1h+decay    0.6 h (1.4 h) 3.2 h (3.8 h)  4.0 h ( 5.1 h)       1.1 h           52 s
ASERT2h+decay    0.5 h (1.3 h) 3.6 h (4.5 h)  7.4 h ( 9.3 h)       1.1 h           59 s
protocol 4       0.6 h (1.5 h) 3.2 h (3.8 h)  4.0 h ( 5.2 h)       1.1 h           50 s
```

A miner of 10x the rest for 24 h, then gone (300 runs each; times after it leaves).

```
                  first block    10 blocks  back to 300 s      longest gap  steady spread
LWMA-1, N=60     0.6 h (2.2 h) 6.2 h (9.4 h) 19.7 h (23.8 h)       1.9 h           58 s
LWMA N=30        0.6 h (2.1 h) 5.2 h (7.8 h) 10.2 h (13.5 h)       1.6 h           52 s
ASERT 1 h        0.6 h (2.3 h) 3.5 h (4.4 h)  4.2 h ( 5.3 h)       1.3 h           53 s
ASERT 2 h        0.7 h (2.2 h) 4.7 h (6.0 h)  8.5 h (10.2 h)       1.7 h           57 s
LWMA60+decay     0.6 h (1.6 h) 5.5 h (7.5 h) 18.0 h (20.7 h)       1.5 h           57 s
ASERT1h+decay    0.6 h (1.6 h) 3.3 h (4.0 h)  4.2 h ( 5.3 h)       1.2 h           53 s
ASERT2h+decay    0.6 h (1.5 h) 4.4 h (5.4 h)  8.6 h (10.5 h)       1.4 h           57 s
protocol 4       0.6 h (1.6 h) 3.3 h (4.0 h)  4.1 h ( 5.3 h)       1.1 h           52 s
```

A miner of 100x the rest for 3 h, then gone (300 runs each; times after it leaves).

```
                  first block    10 blocks  back to 300 s      longest gap  steady spread
LWMA-1, N=60     4.3 h (16.5 h) 37.8 h (58.4 h)  never ( never)      11.8 h            0 s
LWMA N=30        5.1 h (19.1 h) 36.6 h (60.7 h) 64.9 h ( never)      11.2 h          427 s
ASERT 1 h        4.7 h (16.3 h) 7.3 h (16.5 h)  7.6 h (16.5 h)       5.7 h           52 s
ASERT 2 h        3.7 h (13.4 h) 10.0 h (15.8 h) 13.7 h (16.6 h)       5.2 h           59 s
LWMA60+decay     2.3 h (4.1 h) 18.0 h (22.2 h) 60.5 h (69.0 h)       3.6 h          317 s
ASERT1h+decay    2.4 h (4.0 h) 6.3 h (6.9 h)  7.3 h ( 8.5 h)       2.8 h           52 s
ASERT2h+decay    2.2 h (3.8 h) 8.8 h (9.8 h) 14.1 h (16.1 h)       2.7 h           59 s
protocol 4       2.6 h (4.4 h) 6.3 h (6.9 h)  7.2 h ( 8.3 h)       3.0 h           51 s
```

A miner of 1000x the rest for 3 h, then gone (300 runs each; times after it leaves).

```
                  first block    10 blocks  back to 300 s      longest gap  steady spread
LWMA-1, N=60     52.6 h (176.9 h) never (never)  never ( never)      98.4 h            0 s
LWMA N=30        55.3 h (197.1 h) never (never)  never ( never)      94.1 h            0 s
ASERT 1 h        42.4 h (168.5 h) 47.6 h (never) 47.6 h ( never)      47.6 h           73 s
ASERT 2 h        35.3 h (116.4 h) 38.4 h (never) 38.4 h ( never)      38.5 h           70 s
LWMA60+decay     5.6 h (7.4 h) 45.3 h (51.4 h)  never ( never)       6.9 h            0 s
ASERT1h+decay    5.3 h (7.3 h) 9.5 h (10.2 h) 10.7 h (11.8 h)       5.6 h           52 s
ASERT2h+decay    5.2 h (6.8 h) 15.0 h (16.5 h) 20.9 h (22.8 h)       5.4 h           59 s
protocol 4       5.6 h (7.2 h) 9.6 h (10.2 h) 10.5 h (11.6 h)       5.7 h           52 s
```

A hopper of 10x / 100x mining only below the steady difficulty, leaving at 1.3x (10 days, 20 runs, mean).

```
                     mean gap hopper's share    gaps over 1 h     99th gap
LWMA-1 10x              304 s            15%              0.1       1594 s
protocol 4 10x          293 s            22%              0.1       1658 s
LWMA-1 100x             304 s            15%              0.1       1616 s
protocol 4 100x         293 s            22%              0.0       1663 s
```

## What it shows

- A per-block rule cannot help once the miner who left was far larger than the rest: the block being mined keeps
  the difficulty it was set at. After a miner 1,000 times the rest leaves, the first block takes 35 to 55 hours
  under every rule that is fixed when the block starts. Only a fall within the wait reaches it (about 5.5 hours).
- After that first block, LWMA-1 is slow to forget: its window still holds the large miner's blocks, and with
  N=60 it took 15.5 hours to come back from a miner ten times the rest, and did not come back within three days
  from one 100 or 1,000 times. ASERT with a one-hour half-life comes back in 4, 7 and 10.5 hours.
- The steady spread is no wider under ASERT at one hour (50 to 53 s against 57 s), so the faster rule costs
  nothing when the hash rate holds. A two-hour half-life comes back half as fast and is no steadier.
- A miner who mines only while the difficulty is low (joining below the steady difficulty, leaving at 1.3 times
  it) stalls neither rule. It takes 22% of blocks under protocol 4 against 15% under LWMA-1, and blocks average
  293 s against 304 s: a faster rule is followed more closely by those who chase it.

## On the 5-second test network

Run 2026-12-11 with the two builds side by side, each its own chain: a node mining on one thread (about 65 H/s)
until block 90, then a second node with ten threads (1,355 H/s, some 20 times the first) joined it for three
minutes and was stopped, and the first mined on alone for twenty. A minute there is an hour at 300 s.

```
                 blocks with   difficulty      after the large node left
                 both nodes    before, peak    first block   tenth    back to 5 s   longest gap
LWMA-1 (before)  65            296, 1,651      30 s          167 s    509 s         48 s
protocol 4       61            308, 1,698      50 s          182 s    202 s         50 s
```

Back to the target pace in 202 s against 509 s: 3.4 hours against 8.5 at 300 s, as the simulation has it for a
short visit (one run each, so the first block's time is chance).

## The timestamps

A block's own time now lowers what it needs after a wait of half an hour, so a miner gains by setting its time
ahead. The future limit was cut from `WINDOW * TARGET / 20` (900 s at 300 s) to two targets (600 s): the most a
block can gain so is 2^(-600/3600), a ninth of the difficulty, once, and only after a wait of half an hour. ASERT
relative to the parent undoes a time set wrong at the next block, whose gap is shorter by as much (tested in
`chain`).

## Baseline miners

No rule makes the first block after a 1,000-fold miner leaves come in minutes: some hash rate that does not leave
is what keeps the chain moving. At launch, a few steady miners (the project's own machines, those who run nodes,
and merge-mining through `P2Pool`, which brings Monero's small miners who mine all the time) keep the hash rate
from falling near zero. Exchanges and wallets are given confirmation counts that reflect the hash rate seen.
