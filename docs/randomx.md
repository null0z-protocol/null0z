# RandomX with settings of its own

The proof of work is RandomX 2.0.1 (its version 2) with settings no other chain uses. RandomX's guide for other
chains (`doc/configuration.md` in its source) asks each to choose its own, so that miners set up for one chain
cannot be turned on another. This page gives the settings, what each does, and what was measured.

## The settings

Everything not in this table is as RandomX 2.0.1 was released.

| Setting | As released | Here | What it does |
|---|---|---|---|
| `RANDOMX_ARGON_SALT` | `RandomX\x03` | `Null0zRandomX\x02` | Makes every table, and so every hash, another chain's no longer |
| `RANDOMX_DATASET_EXTRA_SIZE` | 33,554,368 | 31,457,216 | Shifts where each program reads the 2 GB table. Common miners have this number built in, not in their list of coins |
| `RANDOMX_FREQ_IROR_R`, `IROL_R` | 8, 2 | 4, 6 | Other programs of the same cost |
| `RANDOMX_FREQ_FADD_R`, `FSUB_R` | 16, 16 | 15, 17 | The same |
| `RANDOMX_FREQ_FADD_M`, `FSUB_M` | 5, 5 | 6, 4 | The same |

## Why these and not others

- **Only paired frequencies change.** The guide advises against any other: the instructions of a pair do the same
  work on a processor, so the balance RandomX was tuned for stays.
- **The 2 GB of the table stay.** Its size must be a power of two. Four would need twice the light mode's memory or
  time, and one would make a special machine cheaper. Only the part beyond 2 GB may be any size, and only smaller:
  at a larger one, mining without the table would begin to pay.
- **Light mode keeps its 256 MB.** A node and a wallet check work with it, a wallet on a phone too.
- **The scratchpad keeps its 2 MB and a hash its 2,048 iterations.** Half of both would check a header in about half
  the time. It would also halve the fast memory that a special machine has to hold for each hash, and that memory is
  what makes such a machine dear.
- **A program keeps its 384 instructions**, which version 2 was tuned to on the processors of 2026.

The guide's five conditions hold: 2,097,216 bytes to spare against mining without the table; 2,490,368 bytes written
to a scratchpad of 2,097,152; 8 programs a hash (at least 2); 384 instructions (at least 64); 2,048 iterations (at
least 400). The library refuses to build when one does not.

## What this does and does not keep out

It keeps out hash rate that is sold or switched by the name of an algorithm: pools of other RandomX chains, and
markets for it. It does not keep out ordinary processors rented by the hour, whose owner can run this program, or
anyone who writes these settings into a miner. No setting can. Two cases of that:

- **Stolen processors.** Those who mine on other people's computers mine RandomX, and can write these settings in as
  easily as anyone. For a young chain they are the likeliest large share.
- **A public miner that carries the settings,** which the chain's own miners will want. From then on hash rate can be
  pointed here by name. What stays out is hash rate that comes without anyone choosing this chain.

A miner for another RandomX chain does not mine here without that change, and hash rate here is this chain's alone.

## How it is tested

- The library with the settings as released passes its own tests, both versions, and its benchmark's known results.
- With the settings here, the same hashes come from compiled programs and from interpreted ones, with the
  processor's AES and without, and from fast mode.
- The vectors in `crates/randomx` come from the interpreter. The compiled code must give them on x86-64 and on ARM64,
  there also with the flag phones ask for, which never leaves memory both writable and executable.
- Microsoft's assembler reads a copy of the settings, `src/asm/configuration.asm`. A test fails when the two differ.

## Measured

The library's own benchmark on a desktop processor of 8 cores and 16 threads with 16 MB of shared cache: each figure is
the middle one of three runs, with 8 to 14% other load.

| Settings | Light mode, a hash | Fast mode, hashes a second: 1 thread | 8 threads | 16 threads |
|---|---|---|---|---|
| Version 1, as released | 15.1 ms | 546 | 3,203 | 3,725 |
| Version 2, as released | 15.2 ms | 632 | 3,371 | 3,531 |
| **Version 2, the settings here** | 15.4 ms | 629 | 3,443 | 3,568 |
| The same, scratchpad and iterations halved | 7.6 ms | 1,426 | 9,758 | 13,210 |

- **The settings here cost nothing that shows.** Beside version 2 as released every figure is within 3%, less than
  the runs of one setting differ by.
- **Version 2 checks a header as fast as version 1.** In fast mode it is some 15% faster on one thread, 5 to 8% on
  eight and 4 to 5% slower on sixteen.
- **Half a scratchpad and half the iterations** check in half the time, as expected. On sixteen threads they mine
  3.7 times as fast, more than the halved work explains. The likely rest: sixteen scratchpads of 1 MB fit into the
  shared cache, sixteen of 2 MB do not.
