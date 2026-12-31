# Full contracts

A full contract is a program that somebody puts on the chain. It keeps a store of its own, holds coins, tokens and objects,
issues tokens and objects under its own address, and calls other contracts. A contract of `docs/contracts.md` says yes or no
to one transaction and keeps nothing; a full contract is told what it is given and says what becomes of it. Both work on
public coins only.

The machine that runs programs is the crate `machine`, what a call does the crate `calls`, a call's bytes `tx::Full`, and the
chain's part `state`. They are called and put on the chain from the block `tx::FULL_FROM` on.

## A contract

- **Its program** is a WebAssembly module of at most 131,072 bytes. The chain keeps each program once, by its hash, however
  many contracts have it.
- **Its address** is 48 bytes, half under each hash, of the program's hash and the first coin spent by the transaction that
  puts it on the chain (`keys::t_full`). Nobody can choose one, and no two are alike. No signature spends for it.
- **Its store** holds values of at most 1,024 bytes under keys of at most 128. How much it has of a token or an object lies
  there too, under a key that begins with 0 (`calls::thing`), which the chain writes and the program cannot.
- **Its coins** are a number, and no outputs. An output to a contract's address is refused: coins get there with a call.
- **Its size**, the bytes of its program and its store, lies on a deposit of 10,000 units for each 256 bytes or part of them.
  When the store gets smaller, what the deposit no longer needs is added to the contract's coins.

## A call

A transaction with public coins calls one contract, or puts one on the chain with its first call. It spends no note, posts
no bond and calls no contract of the other kind. All of the call is in the transaction's ID, so the signatures cover it.

| Field | |
|---|---|
| The contract | its address, or a new one's program |
| The words | at most 8,192 bytes, which the program reads a meaning into |
| Coins, tokens, objects | what it is given: at most 4 tokens or objects, each on its deposit |
| The lay | coins for the deposit of what grows; the program is not told of them, and what is not needed comes back |
| The place | the address for what comes back |
| The least | the coins, and at most 4 tokens or objects, that a yes pays to the place; with less the call is a no |
| The last block | after it the transaction is not valid |
| The most steps | 100,000,000 at most |
| The names | every key the call reads or writes, 64 at most, of the stores of at most 8 contracts |

What it is given is what the transaction's inputs hold and its outputs and fee do not, so a call cannot give by mistake: the
sums have to agree. A token marked Freezable is not given to a contract.

**The least** is the chain's to check, not the contract's, so whoever signs a call knows what they may lose by it whatever
the program does: what the call gives and lays, against no less than this. Coins that lie on what comes back count in it,
and what is left of the lay does not. A wallet tries the call first and asks for a hundredth less than came of it, as others'
calls may be done before; an object the contract already had it names as it is, and one the call makes it does not name.
What a contract already holds for the caller is not in the least: a call can move it, to the caller or to another, as the
program says. The wallet shows what the contracts paid to other addresses when it tried the call.

**The names** let a node take what a block's calls need out of its store at once and do them with the chain let go. A program
that reads or writes a key the call did not name ends there, and so does a call to a contract not named. Whoever makes a call
tries it first and names what it asks for (`calls::tried`).

## What a program is told, and what it answers

Before the call's words a program is told its own address; who calls, which is the address of the first coin the transaction
spends or the contract that asked for the call; the block's height; the time, in seconds since the start of 1970; the coins it
had before; the coins it is given, with those under what it is given; and the tokens and objects it is given.

**A height is a step of time,** 300 seconds on the main network and 60 on the test network, and no block's number. Today each
has one block. Several blocks may come to share a height, and a height may have no block of its own; every wait and date
written as a height keeps its meaning.

**Time.** It is the median of the times in the last eleven blocks' headers, the same for every node. It never goes back, since
every block has to be later than it. It runs a little behind the clock: today by five or six blocks, about half an hour on the
main network and some five minutes on the test network. No program should count on how far. What is due at a time comes due that
much later, and two calls of one block, or of blocks that follow each other, may be told the same time. It serves a date or a
wait of hours, and none of minutes. What has to be exact is counted in heights. Once relays make the blocks the time told is the
later of that median and the time told before, so it never goes back then either.

**Chance.** Under the key of a 0 and a height, 8 bytes with the lowest first, a program finds the chance of that height, 64
bytes to draw from, if it lies at least 6 under the call's own: today of the block there (`contract::chance`). It is one for
all blocks of a height, and a height with no block has one too. The call names the key like any other. A contract's first call
finds none, and a program that finds none says no: the same call finds it later. Once relays make the blocks the chance is drawn
from what they show each minute, and is there half an hour after its height began: later by a minute for each of theirs that is
missing just then, and not while no relay is there.

It answers no, or yes with what it keeps from now on and at most 16 requests, which the chain does in order:

| Request | The chain does it if |
|---|---|
| Pay coins, and at most one token or object on them, to an address or to the call's place | the contract has them; at least 1,000 units, and the deposit of what they carry |
| Make an amount of a token, or an object | the contract is its issuer, and it has no mark to be frozen |
| Make it and pay it in one: the contract never has it, and the call does not name it | the same, and the coins as above |
| Destroy the same | the contract is its issuer and has it |
| Call a contract with coins, tokens, objects and words | the contract has them, the coins are no less than the deposits of what is given, and the call names the other |

The coins under a token or an object stay with it until it moves on, and no wallet pays with them. A contract that pays
more than the deposit pays the rest in a request of its own, as the pool does.

A called contract does all it asks for before the next request of the one that called it. A transaction comes to at most 8
calls. The caller has ended by then and is told nothing back.

**All of it or nothing.** If any program says no, ends early, takes more steps than are left, or asks for what cannot be
done, or if less comes to the place than the call's least, every store and sum is as it was before the transaction, and
what was given comes back to the place. The fee is paid.

What is paid out stands on the chain as outputs of the transaction, numbered after its own, and is spent like any other
from the next block on.

## Steps

A block's calls take at most 1,000,000,000 steps together, counted before any is done: the most steps of each call.
Those of a block that a relay makes take 100,000,000 at most (spec, "Relays make the blocks"). A call that asks for more
steps than it needs takes room from others. One whose most does not cover the keys and programs it names is in no block.

| | Steps |
|---|---|
| Each instruction of a program | 1 or more, by its kind |
| Each key a call names | 20,000 |
| Each byte of a program put on the chain, and of each different program of the contracts the call names | 48 |
| Starting a program | 10,000, 6,000 for each 64 kB of its memory and 1 for each byte of it |
| Each request | 20,000, and 100 for each byte; the bytes of what is made and paid in one count twice |
| Each byte of a key written, of what lay under it and of what lies there now | 1,000 |

**The fee** is at least 1,000 units for each 400,000 steps a call may take, or what its bytes cost, whichever is more.

Another may pay it. Whose coin comes first makes the call; a coin of someone else's can stand last in the same transaction
and pay the fee, and what is left of it goes back to its own address. Each signs the whole transaction. A site's coin can
stand first too, so that the site calls its contract on what an account gives, and what comes back is the account's. A
contract may keep things for its caller, so a wallet makes no such call unless all it gives comes back in it: the coins,
and each thing as it was, but for what of its own the thing's contract destroyed. For an object that has to be another of
that contract, and a token may be used up. An `nlz:call` link is how a site asks for either ([running.md](running.md)). A wallet that answers one names the tokens it
gives first and the objects after them, each in the link's order, and that is the order a program is told them in.

## The block

A block says what its calls came to (`Block::results`): of each call yes or no, the steps it took, what was paid out and
what was made and destroyed; and then a hash of everything the named contracts have afterwards. A node does the calls itself
and refuses a block that says anything else. A wallet reads there what a call came to and runs no program.

## The machine

A program is read instruction by instruction and never made into machine code. It has no numbers with a point, no clock and
no memory that grows, and it draws only from the chance of a block, so every computer comes to the same end after the same
steps.

It imports at most four functions from `chain` (`get`, `set`, `ask`, `hash`) and exports three things: `memory`, of 64 pages at
most and as large from the start as it may be; `place`, which is told how long the words are and says where to put them;
and `run`, which is told the same and gives 1 for yes.

A node runs programs in a process of its own (`node machine`), with no key, file or link in it, and speaks to it over its
standard input and output. The node starts it itself, or with `--machine` speaks to one that the system starts under a user
of its own (`running.md`, "A node on a Linux server"). The process says what each program answered. The node does everything
else over again on its own numbers and goes on only if both come to the same.

A computer that lacks the memory for a call has no answer to it. A node then stops at that block rather than guess.

## Writing one

`kit/` holds what a contract is written with in Rust, the crate `chain`, and four contracts:

| Contract | What it does |
|---|---|
| `token` | issues a token of which there is never more than was said at first |
| `pool` | has coins and a token and gives the one for the other, at a price that follows what it has |
| `market` | holds tokens and objects for sale until their price is paid or their seller takes them back |
| `draw` | makes objects that are drawn by chance, from a block nobody knew |

A contract is a function from a call to `Some(())` for yes or `None` for no; a panic is a no:

```rust
//! A contract that counts its calls.

#![no_std]

use chain::{Call, get, set};

chain::program!(counter);

fn counter(call: &Call) -> Option<()> {
    let count = get(b"count").map_or(0, |kept| kept[0]);
    set(b"count", &[count.checked_add(1)?]);
    (call.coins == 0 && call.gives.is_empty()).then_some(())
}
```

In `kit/`, where `rustup` takes the version of Rust the source names:

```
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
cargo test -p tests
```

The second builds the four programs, the third runs them on the chain's own machine. A contract of your own is tried there once
its name stands in the list `PROGRAMS` in `kit/tests/src/lib.rs`.

A wallet puts it on the chain and calls it (`docs/running.md`):

```
wallet contract-put <store> <node> <program file> <coins> <words in hex, or ->
wallet contract-call <store> <node> <contract's address> <coins> <words in hex, or ->
wallet contract-show <node> <contract's address> <key in hex>
```

It asks its node for what the call comes to (`GetContract`, `GetProgram`), does the call on the person's own computer, and
prints what comes back, and the least it will ask for, before anything is sent. A call that ends in a no there is not sent.

Points to hold to:

- **Say no to what you did not ask for.** Coins, tokens and objects given beside those a call needs are the contract's from
  then on, unless it refuses the call.
- **What is in an object may not depend on the block** where the contract itself has it, since the call names it before it is
  signed. Made and paid in one (`issue`) it may: a running number, the height, the time.
- **Number what may not be there twice.** The chain compares no object with those there are. Two made with the same words are
  two of one thing, each on a coin of its own. A running number in the words keeps every one apart, as `draw` does.
- **Do not count blocks by heights.** Two calls at one height may be in two blocks, and between two heights there may be one
  block, many or none. What is allowed so many times is counted a height, whatever the block, and what has to wait for its
  turn is given time to spare. A height names nothing: a running number does.
- **The first call sets up.** It is one transaction with the program, so nobody comes between.
- **Nobody can change a program.** A contract whose rules may change keeps them in its store and says who may write them.
- **A key of your own does not begin with 0.** One that is a hash needs a byte before it.
- **Give another contract coins with `call`,** never with `pay`. The chain refuses an output of a transaction to a contract's
  address, but not what a program pays there: that lies there for good, since no signature spends it. A caller may be a contract too.
  A program cannot tell whose an address is, so it has to be told, as the `market` asks whoever sells,
  and a thing never waits on one such word alone: whoever sold by the wrong one still takes it back.
- **Count what you have.** A program is told its coins; tokens and objects it counts in its store as they come and go.
