# Exchange integration

How an exchange takes deposits of NLZ and pays withdrawals, through the transparent pool and the calls a Bitcoin
node and wallet answer. Deposits and withdrawals are in the open, as on Zcash's transparent pool; holders shield
their coins after withdrawing if they wish. Provisional: names and numbers may change before the main network.

## Running it

Two programs, on one machine:

```
node <chain folder> 0.0.0.0:18444 --unlisted --rpc 127.0.0.1:8332 <peer>...
wallet rpc <store> 127.0.0.1:18444 127.0.0.1:8331
```

The node checks every block and transaction and serves the chain's calls. The wallet follows that node, holds the
keys and serves the wallet's calls. Both answer on this machine only, with Bitcoin Core's cookie: each writes
`__cookie__:` and 32 random bytes in hex to a fresh file at each start, the node to `.cookie` in its folder and the
wallet to its store's name with `.cookie` after it, and takes it as HTTP Basic authentication. Calls are JSON-RPC
over HTTP, parameters in a list, amounts in NLZ with eight decimal places.

The wallet's cookie spends. On Unix the file is its owner's alone. On Windows it takes its folder's permissions, so
the wallet answers only for a store in a folder under the user's own (`C:\Users\<you>`), which other accounts cannot
read.

The wallet reads its 24 words, or a passphrase and the words sealed under it (`wallet lock`), on standard input,
once at start. Keep with the store the two files the wallet writes beside it: `.issued`, the count of addresses
given out, and `.withdrawals`, the payments it made, sealed under the words. With the words alone a new store finds
every coin again; the count tells it which addresses to watch. If one of the two is there and does not read, the
wallet does not start, and says what to do. When a test network's chain is started again from nothing, move the
`withdrawals` file away before the wallet's first start on the new chain: it belongs to the old one.

## Calls

The node (`--rpc`): `getblockcount`, `getbestblockhash`, `getblockhash`, `getblock` (verbosity 0, 1 or 2),
`getblockchaininfo`, `gettxout`, `sendrawtransaction`, `validateaddress`, `estimatesmartfee`, `getmempoolinfo`,
`getconnectioncount`, `getnetworkinfo`, `getmininginfo`, `getnetworkhashps`.

The wallet (`wallet rpc`):

| Call | Parameters | Result |
|---|---|---|
| `getnewaddress` | none | a new transparent address, watched from then on |
| `getreceivedbyaddress` | address, minconf (1) | all ever received at the address, at least minconf deep |
| `getbalance` | `"*"`, minconf (0) | the transparent coins at least minconf deep that no waiting payment spends |
| `sendtoaddress` | address, amount | the transaction's ID |
| `gettransaction` | ID | amount, fee, confirmations, blockheight, details |
| `listtransactions` | `"*"`, count (10), skip (0) | receipts and payments, oldest first, the newest `count` after `skip` |

IDs are 64 bytes, 128 hex digits. A block's hash is the node's `getblockhash` of an entry's `blockheight`, which counts
blocks, as `confirmations` does with 1 for the last, also where relays make several blocks in one step of time. Errors
carry Bitcoin's codes: -3 an amount, -5 an address or transaction, -6 too little, -4 the wallet's own failure,
-32601 a call it does not know.

## Deposits

Give each customer an address from `getnewaddress`. Addresses are Bech32m: `nlz1` on the main network, `tnlz1` on
the public test network. Credit a deposit when `listtransactions` lists it as `receive` at the depth the next
section sets, or poll `getreceivedbyaddress` with that depth as minconf. A payment's change is not listed as a
receipt.

Customers send from a transparent address, or from a shielded balance with `wallet unshield`, which pays in the
open. A shielded payment to an exchange is not seen by these calls.

## Confirmations

NLZ is mined with RandomX under settings of its own (`docs/randomx.md`), 300 seconds a block, so no other chain's
miners work on it as they are. A deposit is as safe as the work an attacker cannot match. The work that counts against
an exchange is what could be turned on NLZ without being there already: processors rented by the hour, running this
chain's program.

1. NLZ's rate: the node's `getnetworkhashps`.
2. The attacker's rate: what one rented processor makes (`docs/randomx.md`, "Measured") times how many could be had at
   once.

Depth for the attacker's rate as a share of NLZ's, with a block every five minutes:

| Attacker's rate over NLZ's | Chance under 0.1% | Chance under 0.01% |
|---|---|---|
| 0.10 | 6 blocks, 30 min | 8 blocks, 40 min |
| 0.25 | 14 blocks, 70 min | 22 blocks, 1.8 h |
| 0.50 | 72 blocks, 6 h | 120 blocks, 10 h |
| 0.75 | none within eight days | none within eight days |
| 1 or more | no depth is safe | no depth is safe |

Each depth holds for the calculation in Bitcoin's paper (section 11) and for three ways an attacker mining in private
can stamp its blocks, each simulated 625,000 times or more. The worst of them stamps each block one second after the
median of the last eleven: its difficulty rises and its work is carried by fewer, heavier blocks, the same on average
and spread more widely. That spread does not shrink with time (`docs/difficulty.md`). The chance of being ahead after a
longer wait, with each block stamped one second after its parent, measured over 20,000 to 40,000 runs:

| Attacker's share of all the work | After 24 h | 48 h | 96 h | 192 h |
|---|---|---|---|---|
| 0.35 or less | none seen | none seen | none seen | none seen |
| 0.40 | 0.2% | 0.05% | | none in 20,000 |
| 0.45 | 7.5% | 5.0% | 3.3% | 2.7% |

Confirmations protect against an attacker with less than 0.40 of the work, where a day's wait (288 blocks) covers it.
Above about 0.43 of the work no number of confirmations brings the chance under 0.1%: no depth protects, and deposits
stop.

When the ratio reaches 1, stop crediting deposits. The rates change as pools join or leave: measure them before
every change to the depth, and at least daily.

## Withdrawals

`sendtoaddress` pays from the wallet's transparent coins at least one block deep and not spent by a payment still
waiting. It spends every coin of an address together, less those worth less than their fee, from the address that pays
with the fewest coins, or from several if none holds enough, and sends the change to an address never used. It takes a
transparent address or a unified one, which it pays at its transparent receiver; a shielded address it refuses (-5).
The fee is 0.00001 NLZ for each 8,000 bytes begun, one coin being 7,336 bytes, and up to 16 times that as blocks fill.
Each paying address signs under ML-DSA-87. A withdrawal takes 128 coins at most: an amount that needs more is refused
(-4) with the most one can send, and goes in two. One of less than 0.00001 NLZ is refused too (-4), and a change
smaller than that is paid as fee.

Coins a waiting payment spends, its change among them, leave `getbalance` until it is mined. To pay many at once,
keep the hot wallet's balance at several addresses, or wait a block between payments.

## Audits

The transparent pool is public: every deposit address, receipt and withdrawal is on the chain, and anyone with the
list of an exchange's addresses can add up what it holds. A shielded note the exchange holds is opened to an
auditor one at a time with `wallet disclose`, or a period's with `wallet report`; `wallet check` verifies them
against the chain with no words.

## Test network

The public test network runs these calls today: build with `--features public-test-network` (running.md), join
its nodes, and mine or ask for coins to try deposits and withdrawals. Its chain may be started again when the
protocol changes.
