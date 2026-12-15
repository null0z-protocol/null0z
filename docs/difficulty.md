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

## A private miner's block times (audit #148, 2026-12-14)

A chain cannot tell a private miner's blocks stamped one second apart from a real rise in hash rate. Its blocks
run behind the schedule, so each is 2^(1/36) harder than the last for as long as it likes: the same hashes on
average, bet on fewer and heavier blocks. The spread of its work tends to sqrt(ln 2 / (2 x 36)) = 0.098 of its
mean and does not shrink with time, where honest work's does. Neither the fall within a wait nor the future
limit is used: without the fall the figure is the same, and a floor of half the parent's difficulty changes
nothing (the timestamp simulations: continuous time, 20,000 to 40,000
runs).

| Attacker's share | Ahead after 24 h | 48 h | 96 h | 192 h |
|---|---|---|---|---|
| 0.35 or less | none seen | none seen | none seen | none seen |
| 0.40 | 0.2% | 0.05% | | none in 20,000 |
| 0.45 | 7.5% (1.5% stamping as it goes) | 5.0% (0.04%) | 3.3% | 2.7% |

Only a longer half-life narrows the spread, as its square root, at the cost of recovery (`half_life.py`, E17):

| Half-life | 0.45 ahead at 24 / 48 / 192 h | No wait helps above | Recovery after 10× / 100× / 1,000× leaves | A day's mean block time, 5-95% |
|---|---|---|---|---|
| 36 targets (3 h, kept) | 8.0 / 4.8 / 3.0% | about 0.43 | 10 / 20 / 30 h | 286-315 s |
| 72 targets (6 h) | 5.7 / 2.2 / 0.5% | about 0.45 | 20 / 40 / 60 h | 280-324 s |
| 144 targets (12 h) | 5.1 / 1.3 / 0.0% | about 0.47 | 40 / 80 / 120 h | 270-336 s |

Recovery is the half-life times log2(m + 1), set by the schedule term. Kept at 36 (provisional, the Planner on the
Economist's figures): 72 lifts the limit from 0.43 to 0.45 of the work and narrows the hopper's gain (7.3% against
9.5%, above), but doubles every recovery, and merge-mined work joins and leaves in large steps. The defence is the
receiver's: `docs/exchanges.md` counts confirmations against these figures.

## Baseline miners

No rule makes the first block after a 1,000-fold miner leaves come in minutes: some hash rate that does not leave
is what keeps the chain moving. At launch, a few steady miners (the project's own machines, those who run nodes,
and merge-mining through `P2Pool`, which brings Monero's small miners who mine all the time) keep the hash rate
from falling near zero. Exchanges and wallets are given confirmation counts that reflect the hash rate seen.

## Protocol 14: ASERT from the first block

Protocol 4's ASERT worked each step from the parent and truncated at each, so after a stall it stuck at 16 or
below while a thousand hashes a second made 200,000 blocks in nine hours (audit 2026-12-12, #61). Since protocol
14 the difficulty is a function of the first block's time, the height, the parent's time and the block's own
(`chain::difficulty`), worked from the first block each time; LWMA-1 and its window are gone, since a new chain
starts at difficulty 1 and comes to its miners' pace in a few half-lives (tested: a steady 1,000 hashes a second
holds within 2% of the target pace and 10% of the steady difficulty after 2,000 blocks).

Anchored at the first block for good, though, the chain had to run `HALF_LIFE * log2(hashes a target)` ahead of
its schedule to reach its miners, 18 half-lives at a thousand hashes a second and about 40 at Monero's rate, and
stayed there (audit 2026-12-12, #70). So it is anchored as Bitcoin Cash anchored at its fork: up to block 288
(`ANCHOR`) from the first block with a half-life of four targets (`RAMP`), after it from block 288's time and
difficulty with the three-hour half-life. Tested at a thousand and at five billion hashes a second: the anchor's
difficulty within 10% of the miners', the pace after it within 2% and the last block within a quarter of a
half-life of the anchor's schedule. With block times drawn at random (2,000 simulated starts) the anchor's
difficulty is 0.95 of the miners' at the median and 0.57 to 1.62 in 90% of starts, so the schedule moves by
`36 * log2` of that, at most about 25 blocks, once. Block 288 is reckoned from the median of the last eleven
times, not its parent's alone, so one time set ten minutes ahead does not anchor the chain 29% easier for good
(audit #77; tested). The ramp's lead is taken once by its first miners: about `4 * log2(hashes a target)` blocks
early, 73 at a thousand hashes a second, 160 at Monero's rate, bounded. Whether those blocks should pay less on
the main network is open.

The half-life, from `chain`'s test `a_miner_hopping_on_and_off_gains_little`: the steady miners always mine; a
hopper of 1 or 10 times their rate mines only from when the difficulty falls below `on` times the steady one until
it passes `off` times it; blocks are found after exponential draws of hashes; 128 runs of 20,000 blocks each. The
figure is the hopper's blocks a hash over the steady miners', less one.

```
half-life   1x (1.0,1.3)  1x (0.8,1.1)  10x (1.0,1.3)  10x (0.8,1.1)
1 h            +11.7%        +17.7%        +15.5%         +19.8%
2 h             +5.3%        +11.2%         +7.0%         +12.0%
3 h             +2.9%         +7.8%         +4.1%          +9.5%
4 h             +1.7%         +8.5%         +2.6%          +9.7%
6 h             -0.0%         +4.5%         +0.7%          +7.3%
```

No half-life up to six hours keeps the gain at 5% or under in every case. Three hours (36 targets) is chosen, provisionally (accepted 2026-12-13): past it the gain falls slowly, while recovery after a large
miner leaves grows with the half-life. After a day with no block the chain is back to within 10% of its steady
difficulty in the blocks the day lost and at most four half-lives' worth more (tested).

## The step test on the public test network: predictions

Fixed before the test (2026-12-13), to be compared with what it measures. The test: an hour at the baseline, three
hours with the hash rate stepped up, three hours back at the baseline. Baseline: the laptop's 6 fast threads at
2,460 H/s, the main PC's one fast thread at 588 and the Linux box's 4 threads. Up: the main PC at 16 threads (3,560)
and the Linux box at 14. On this network `TARGET` is 60 s, `HALF_LIFE` 36 targets (36 minutes) and `WAIT` 6 minutes.

The rule's mean pace has a closed form. Above the anchor a block's difficulty is the anchor's times
2^(behind / `HALF_LIFE`). With the hash rate stepped by a factor R, the difficulty over the new steady one, y, moves
as dy/dt = ln 2 (1 - y) / `HALF_LIFE`: the distance to the steady difficulty halves every half-life, with no
overshoot. The mean gap is 60 s times y. It is within 10% of 60 s after `HALF_LIFE * log2(10 (1 - 1/R))` going up
and `HALF_LIFE * log2(10 (R - 1))` coming down (less by the fall within a wait, which only shortens long gaps).

The simulation: `chain::difficulty` in floating point, blocks as a Poisson process against the difficulty a block
needs at each moment (falling past `WAIT`), eight hours on schedule before the step, 400 runs a row. "In band" is
the first block after the step from which the next 20 average 54 to 66 s. A 20-block mean has a spread of 13 s (60 s
over the square root of 20), so it enters the band by chance before the mean pace does. "Far side" is the 20-block
mean furthest past 60 s on the other side once in band: noise, not overshoot. Times are after each step; median,
then the 90th percentile in brackets.

Without the Linux box the step is 1.975 (3,048 to 6,020 H/s). The Linux box at 4 and 14 threads raises it: to 2.23 at
150 H/s a thread, 2.5 at 400 (a laptop thread's is 410) and 3.0 at 1,560. The rows bracket it:

```
step R   mean pace in 10%   in band          far side       longest gap           first block  blocks
         (closed form)      (20-block mean)  (20-blk mean)  (median, 90%, 99%)    after step   in 3 h
Up
1.975    83 min             31 min (55)      +20 s (+30)    5.1, 6.8, 8.8 min     20 s         216
2.06     85 min             33 min (58)      +19 s (+30)    5.1, 6.8, 8.9 min     19 s         218
2.5      93 min             41 min (65)      +18 s (+30)    5.1, 6.8, 9.0 min     16 s         228
3.0      99 min             46 min (68)      +19 s (+31)    5.1, 6.8, 8.3 min     14 s         237
Down
1.975    118 min            47 min (84)      -18 s (-27)    7.2, 10.0, 14.0 min   76 s         148
2.06     121 min            52 min (87)      -18 s (-27)    7.4, 10.3, 13.6 min   98 s         145
2.5      141 min            69 min (107)     -17 s (-25)    7.9, 11.4, 15.5 min   114 s        137
3.0      156 min            81 min (118)     -15 s (-23)    8.9, 12.8, 18.7 min   116 s        128
```

Measured before the test: the Linux box (a Ryzen 7 1700X, 16 MB of L3 in two halves, no huge pages) makes 1,769 H/s
on 4 fast threads, about 1,550 on 8 and 1,018 on 14: past 4 threads the RandomX scratchpads no longer fit its cache.
So the box and the laptop stay flat through the test (4 threads, 6 threads) and the main PC alone makes the step,
1 thread to 16 fast: 4,817 H/s (588 + 2,460 + 1,769) to 7,789 (3,560 + 2,460 + 1,769), a step of 1.617.

**The test's prediction is the 1.617 row** (400 runs):

```
step R   mean pace in 10%   in band          far side       longest gap           first block  blocks
         (closed form)      (20-block mean)  (20-blk mean)  (median, 90%, 99%)    after step   in 3 h
Up       70 min             19 min (42)      +21 s (+33)    5.1, 7.0, 8.7 min     25 s         206
Down     95 min             32 min (64)      -20 s (-28)    6.7, 8.9, 11.8 min    72 s         158
```

Mean gap by quarter hour, in seconds:

```
before:  60 61 61 61                                    (the last hour at the old rate)
up:      40 45 47 51 54 55 57 58 58 59 59 58            (0 to 3 h after the step up)
down:    88 85 80 71 71 67 65 64 63 62 63 62            (0 to 3 h after the step down)
```

At a step this small the 20-block mean starts within a few seconds of the band, so "in band" says little: the
quarter-hour curve and the longest gap are the figures to compare. A block every 60 s gives about 15 blocks a
quarter hour, so one quarter's mean is within about ±15 s of the curve in a single run; the curve is judged by its
shape over the hours. Steps of 1.461 and 1.665 (the box at 14 or 8 threads) were simulated too and are not run.

The mean gap by quarter hour after each step, at a step of 1.975 (400 runs; each figure is the mean gap of the
blocks found in that quarter hour):

```
up:    35 39 46 49 51 54 56 57 58 58 59 57   (0 to 3 h)
down:  106 99 88 80 76 73 69 67 64 65 64 61  (3 to 6 h)
```

So the test should show: blocks at about half a minute in the first quarter hour after the step up, rising to 57 to
59 s by the third hour; about 100 s in the first half hour after the step down, falling to 61 to 65 s by the third
hour; no gap past about 14 minutes (99%) after the drop; and no swing past 60 s larger than a 20-block mean's noise
(about 20 s). A curve that crosses 60 s and comes back,
by more than the noise, would be a fault of the rule or its code, not chance.

## The step test on the public test network: measured (2026-12-13)

Blocks 303 to 832, 09:00 to 18:00 UTC, 530 blocks, none merged. Up at 13:02:17 (the main PC to 16 fast threads),
down at 16:00:04 (back to one, on a new build). Left out of the up step: 13:02 to 13:06 (a test chain mined on the
same PC) and everything after 14:53:38 (a build, then the release's builds and restarts). The hash rate of a stretch
is its blocks' difficulty over their gaps; one hour's figure is good to about ±13%.

```
stretch          blocks   hash rate     mean gap
09:00-13:02      236      4,619 H/s     60.4 s
13:06-14:53      117      6,229         54.8      (13:06-14:00: 6,865; 14:00-14:53: 5,568)
15:31-16:00       38      7,283                   (16 threads on the new build, after the restarts)
16:00-18:00       98      4,153         72.5      (16:00-17:00: 4,581; 17:00-18:00: 3,734)
```

- **The up step was not the 1.617 planned.** Against the morning's 4,619 H/s it was about 1.35, and it sank in its
  second hour. The PC's 16 threads run below normal priority, and other work ran on it. At 15:31 to 16:00, with
  nothing else running, the same threads gave 7,283 H/s, a step of about 1.58. So the up step's figures can't be
  set against the 1.617 row. What can be compared is the difficulty against the rate actually mined.
- **The difficulty followed the rate as the closed form says.** Take the steady difficulty as the stretch's rate
  times 60 s, and close the distance to it by half every 36 minutes.
  - Up, from 13:02, at +30, +45, +90 and +111 minutes: within 3%.
  - +15 is 13% low, which is the test chain's minutes. +60 is 10% high, which is the rate's own swing.
  - Down, at +15 and +30 minutes: within 2.2%. At +45 and +60: 9 to 10% high. At +90 and +111: 6% low.
  - Those swings are about what an hour's rate is good to. No overshoot, and no swing that grew.
- **Gaps.** First block after the step: 165 s up (the test chain), 82 s down (72 predicted).
  - Longest gaps: 3.6 minutes up and 5.5 down, against predicted medians of 5.1 and 6.7 over three hours. These
    stretches were shorter and the up step smaller.
  - In band: 32 minutes from 13:02:17 and 28 from 13:06, and 24 minutes down, against 32 (64) predicted.
- **Mean gap by quarter hour (blocks in brackets):**

```
up:      78(12) 37(24) 51(18) 45(19) 69(13) 66(14) 55(15)       predicted 40 45 47 51 54 55 57 (at 1.617)
down:    94(9)  84(11) 54(17) 72(12) 80(11) 120(8) 60(14) 56(17) predicted 88 85 80 71 71 67 65 64
```

- **The down step's shape matches.** Slow at first (94, 84 s against 88, 85), back near 60 by the last half hour.
  - One quarter of 8 blocks at 120 s is within one run's noise: 15 blocks a quarter give ±15 s.
  - The difficulty kept falling to 18:00 because the rate did: 3,734 H/s in the last hour, below the morning's
    4,619. The PC's one thread and the laptop's six may have dipped; it is not explained.
- **What two hours can judge.** They show the rule's direction and pace: it moves the right way at about the
  closed form's half-life, with no overshoot, and the longest wait stayed under six minutes.
  - They cannot tell 95 minutes from, say, 80 or 110 for settling. A quarter's mean is ±15 s, and the step is
    ±28 s at its start.
  - The difficulty is the sharper measure. It sits within about 10% of the closed form at every point outside the
    known disturbances, and an hour's rate is good to 13%.
  - A sharper test needs either a larger step or steadier miners. A larger step would be the laptop's six threads
    off and on: about 2,460 H/s of 4,600, a step near 2.1, whose gaps move from 60 to about 120 s and back,
    well above the noise. Steadier miners means nothing else running on the stepping machine.
  - Proposed: one hour off and one hour back on, the laptop's threads alone, with the PC left at one thread and
    nothing else run.

## The laptop's hour off and back on: measured (2026-12-14)

The laptop's six threads, about 2,240 H/s or 30% of the network's work, were off from 07:31:15Z to 08:31:32Z.

| Period | Blocks | Mean gap | Longest gap | Difficulty |
|---|---|---|---|---|
| Hour before | 546-603 | 60.2 s | | about 230,000 |
| Laptop off | 604-647 (44) | 80.6 s (86 s over the first 16) | 331 s | 224,549 to 168,521 (-25%) |
| First hour back | 648-732 (85) | 41.8 s | 193 s | 169,281 to 277,743 (+64%) |
| Second hour back | 733-790 (58) | 61.6 s | 353 s | 269,657 to 261,720 (most 314,363 near 760) |

The rule did what its formula says, both ways. At a half-life of 36 targets (2,160 s), the hour off ran about 906 s
behind schedule: 2^(-906/2160) = 0.75, and 0.75 was measured. The first hour back ran about 1,547 s ahead:
2^(1547/2160) = 1.64, and 1.64 was measured. In the second hour back the difficulty settled about 15% above where it
stood before, with blocks at 61.6 s: the network's work was that much higher after the step, which is no overshoot.
The longest gap in the three hours was 353 s; nothing stalled.
