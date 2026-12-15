# Payment channels: instant payments above the chain

Status: a design proposed on 2026-12-07 at the owner's request. Nothing here is decided, built or reviewed. It
answers the open question in `spec.md` (decisions log, 2026-12-07): channels can live in the shielded pool, with one
small change to the owner tag. The chain's rules for security (256 proven bits, no elliptic curves, every proof
verified by every node) are not touched.

## Three speeds

| Payment | Time to accept | What the receiver trusts |
|---|---|---|
| Confirmed on chain | 300 s a block, 10 blocks for large sums | Proof of work |
| Unconfirmed on chain | Proving time (12 to 19 s measured, more with zero knowledge) plus seconds to relay | That no miner swaps it for a double spend: small sums only |
| In a channel | One signature and one message: under a second | Nothing new: the receiver holds a transaction it can put on chain alone |

## What a channel needs that the chain lacks

A channel is a note that neither party can spend alone until a height, after which the payer gets it back. The
swap lock (`spec.md`, "Swaps") gives the height and the refund. It does not give "neither alone": a hash lock's
secret is not tied to a transaction, so whoever learns it can spend to anyone, and the claim publishes it in the
mempool before the block is mined.

Spending already takes two things: a signature by the spend key, and `nk`. They were split so the spend key can sit
on a hardware wallet. Given to two people, they are a 2-of-2: the payer holds the spend key, the receiver holds
`nk`, and neither can spend. One thing is missing. The owner tag hashes `nk` itself, so the payer cannot check that
a tag the receiver built holds the payer's key, and a receiver could hand over a tag that is all their own.

The change (a consensus rule; taken provisionally on 2026-12-08, the owner can undo it): the owner tag takes a
commitment to `nk` in its place. It is in `keys::owner_tag` and in the circuit.

    nk_cm     = hash(nk_cm, nk)
    owner tag = hash(owner, ML-DSA public key, SLH-DSA public key, nk_cm, address index, enroll_cm)

The circuit shows it knows the `nk` under `nk_cm`: one more hash in the part every input shares (21 permutations
where there are 20). Ordinary wallets see no difference. Now anyone given the two public keys, `nk_cm` and the index
can check a tag without being able to spend from it.

Not used: a second signature in the circuit (about 315 more permutations in every proof, to keep channels hidden),
threshold ML-DSA (unreviewed, see `review.md`), and a new kind of transparent output (public amounts).

## One channel: Alice pays Bob, many times

Alice is the payer. Bob is the receiver and is online (a shop, an exchange, a relay).

Opening, one transaction on chain:

1. Alice makes a spend key pair for this channel only. Bob makes an `nk` for this channel only and sends `nk_cm`.
2. Alice pays a locked note of the channel's size to the tag made from her channel keys and Bob's `nk_cm`. Its
   lock: a hash whose secret both know (the lock needs one; it guards nothing), a height `T`, and Alice's own tag
   as the refund owner. She gives Bob the note's opening.
3. Bob checks the tag, the lock, the value and that the commitment is in the tree, and waits 10 blocks.

Paying, nothing on chain:

1. Alice builds the transaction that closes the channel at the new split: the channel note in, a note to Bob for
   everything paid so far, a note to herself for the rest, the standard fee. She signs its ID and sends Bob the
   transaction's fields, the openings of both outputs and the signature: about 10 KB.
2. Bob checks the signature and that his output pays him the new total. The payment is final for him: he has all
   that a proof of this transaction needs and Alice cannot spend the note before `T`.

Bob keeps only the newest signature. Older ones pay him less, so there is nothing to revoke and nothing for Alice
to watch for.

Closing, one transaction on chain: Bob proves the newest transaction (the proof takes Alice's signature and his
`nk` as private inputs) and broadcasts it. If Bob disappears, Alice refunds the whole note after `T`. On chain the
opening, the closing and the refund look like any other payment; the amounts and the parties stay hidden.

Alice's change note is paid to an address of hers made for the channel, because Bob sees its opening.

## The anchor window sets how long a signature lasts

A transaction's ID covers its anchor, and an anchor must be one of the last 200 block roots (16.7 hours). So a
signature Bob holds can be used for 200 blocks at most. While both are online Alice's wallet signs the same split
again at a new anchor every 50 blocks, without asking. If she has not for 100 blocks, Bob closes. A signature Bob
lets run out is worth nothing, and at `T` Alice would get everything back: Bob's wallet must not sleep through it.

What this means: a channel lives as long as the payer's wallet comes online at least every 8 hours or so. That
suits a shop's till with a regular customer's wallet running, two exchanges, a relay. It does not suit a phone
that is off for a day: its channel is closed by then, at the cost of one transaction, with no coins lost.

Open decision for the owner: a longer window for anchors (say 2,016 blocks, a week, which nodes already keep
headers for) would let a channel outlive a payer who is away for days. The cost: a close with an old anchor stands
out as a likely channel close and shows roughly when the last payment was. Ordinary payments would not change,
since wallets still pick the newest anchor.

## In the transparent pool (built 2026-12-08, the one to use first)

The owner's direction: instant payments in the transparent pool, where opening and closing need no proof.

- A shared address: `t_addr = hash(t_shared, payer's address, receiver's address, height)`. An input spends an
  output there with both signatures, or with the payer's alone in a transaction whose `not_before` is at least
  `height`. This is a consensus rule (`tx::Shared`, checked in `TInput::authorized`).
- Opening: an ordinary transparent payment to the shared address, about 7.5 KB. The receiver checks the output is
  there with the agreed value and waits 10 blocks.
- Paying: the payer signs the close that gives the receiver the new total and the payer the rest. The message is
  the total and the signature, 4,635 bytes. It names no anchor, so it never runs out: no refreshing, and the payer
  need not come online again.
- Closing: the receiver adds its signature and broadcasts, about 15 KB. It must do so before `height`.
- Refund: the payer alone, from `height` on.

Against the shielded channel: it is safe today (nodes check both signatures themselves), about 130 closes fit a
block's transparent tenth where about 10 shielded transactions fit a block, and a payer can be offline for the
channel's whole life. The cost is privacy: the channel's size, when it opened and closed and the final split are
public, and the two addresses are tied together. The payments inside it are seen by nobody else. Coins paid out
are shielded afterwards like any transparent coins.

Code: `crates/channel/src/public.rs` (`pay`, `paid`, `closed`, `refund`) and the wallet's `channel-open`,
`channel-pay`, `channel-check`, `channel-close` and `channel-refund` (`running.md`). The wallet opens a channel
from its notes, as `unshield` pays, so opening takes one proof and does not show where the coins came from. The
two wallets pass the channel and each payment as files. `channel-check` reads the whole chain each time.

Not built: passing those files over the link, the wallet keeping its channels and totals itself.

Through a relay, built 2026-12-10 (`channel::public`: `Held`, `pay` and `paid` with coins held, `closed`,
`claim`, `back`; the chain's rule is `tx::Locked` and `keys::t_locked`). A split may hold coins as a second
output at a locked address: the receiver's with the secret, the payer's again from the lock's height. Carol
makes a secret and gives Alice its SHA-256. Alice signs a split that holds the amount and the relay's fee for
the relay under it; the relay signs one that holds the amount for Carol, with a height some blocks sooner. Carol
shows the relay the secret and the relay signs her the plain total; the relay shows Alice and she does the same.
Refused, Carol closes with the held split and takes the coins on the chain, where the secret is then for the
relay to read and use against Alice's split. With no secret each payer has its coins back at its lock's
height. Tested for both ways and for what must fail: another secret, the payer claiming, the receiver
refunding, a refund a block early, an amount that could not pay its own fee. A held amount must be more than
the fee of taking it (1,000 units now), so the smallest payments cannot go this way safely.

The wallet's commands for it (2026-12-11; `running.md`): `channel-secret`, `channel-hold`, `channel-claim`,
`channel-shown` and `channel-back`, and `channel-check` and `channel-close` take a payment with coins held.
Run on the test network with three wallets and one mining node: two channels of 5 coins, 1.01 held for the
relay to block 400 and 1 for the receiver to block 380. The receiver closed and claimed; two blocks later the
relay's `channel-shown` had the secret from the chain, and the relay closed and claimed. The receiver ended with
0.9999 and the relay 0.0099 ahead, each less the 0.0001 fee of its claim.

A receiver asks its relay for a channel (protocol 8, 2026-12-12: `hub::Message::Want`, `wallet relay-want`): the
relay pays it from its own public coins and registers it with its bond, so the coins it locks count with the
relay's bond. One to each address, provisional.

Passing payments as a program (2026-12-11; `channel::hub` the messages and rules; `wallet relay-serve`, which a
relay's node runs since release 9, and `relay-open`, `relay-receive`, `relay-pay`). Over the encrypted link, to the
relay's own place, whose node passes a link that opens with `peer::PAY` to that wallet: the one to be paid waits at the relay and writes an invoice
(the lock, its channel from the relay, the amount); the payer asks the relay's fee and sends a hold of the amount
and the fee, `HOLD` (144) blocks long; the relay checks it against the total the channel stands at and sends
its own hold, `MARGIN` (48) blocks shorter, refusing one that leaves the one paid fewer than `LEAST` (24)
blocks; the secret comes back and each payer signs the plain total. Each end writes what it would need on
the chain before it sends what helps the other: the hold before the secret, the secret before the plain
payment; the files are the ones `channel-close` and `channel-claim` read. Run on the test network with a
fee of 0.01: a payment of 1 took 4 s, nearly all of it the three ends each reading the chain from its first
block; a second of 0.5 stood on the first's totals; one with nobody waiting was refused; then both channels
closed on the chain, the receiver with 1.5, the relay with 1.52 and its 3.4999 back.

What it does not do:
- A channel carries eight holds at a time (`public::MOST`; see "Several holds in a channel" below), so a
  hold whose secret never comes takes one place of eight, and the coins it holds, until it runs out: up to
  144 blocks, 12 hours. One who asks for eight payments and answers none still stops a channel for that
  long at no cost; a relay that asked a deposit of those it listens for would end that, and none does.
- A relay does not notice a channel it pays in being closed with no hold in it, and would go on signing
  payments in it that are worth nothing to the one paid, who is the one that closed it.
- If the relay does not pay after the secret, `relay-receive` closes the channel with the hold and claims the
  held coins by itself, staying until the claim is in a block (since 2026-12-11; it takes the wallet's
  words for that). A program that is stopped in between leaves the hold and the secret in files beside the
  payment, for `channel-close` and `channel-claim`.
- The ends of the link to a relay show who they are since 2026-12-11 (`hub::Proof`): the link has a name, the
  hash of what opened it, and an end signs it with the keys of its address in the channel, under a context
  no transaction is signed in. The one paid shows it holds the address its channel pays before the relay
  sends it a hold; the relay shows the payer and the one paid that it holds its address in their channels
  before either sends it anything. One in the middle has another name on each side and can pass no proof
  on. Links between nodes are not named so yet.
- The numbers (144, 48, 24 blocks) are provisional. The payer and the one paid follow the chain from
  their wallet's store. The relay keeps its view of the chain in the file `chain` of its directory, sealed
  under its wallet's key and 20 to 40 blocks behind what it has followed, and reads on from it when it
  starts (2026-12-11); it still reads the whole chain once for each channel a payer opens with it.

The relay closes and claims by itself (2026-12-11; `Hub::due`, and `look` in the program, every ten
seconds). It sends the chain a close with the hold, and then the claim, `GRACE` (6) blocks after it learned
a hold's secret if the payer has not paid it by then, or `LEAST` (24) blocks before the hold ends, whichever
comes first; the same at once when the chain showed the secret,
which means the one paid closed and claimed there; and it takes its own hold back when that was put on the
chain and not claimed by its height. Run on the test network: the payer failed after the secret, the relay
was stopped and started again (it reads its holds and secrets from its directory), and at block 161 of a
hold ending at 185 it sent the close, two looks later the claim, and had its 0.51 in the open. The other
two cases are tested as rules, not run live. With the relay reading the height from the chain it follows, a
payment takes 2.6 s.

A channel that paid the relay is closed before its height (2026-12-11). From that height the payer alone can
spend the channel's coins, the relay's part with them, and until this day nothing made the relay close in
time: a relay that had passed payments on for the whole life of a channel would have lost all it was paid
in it. Now `Hub::due` asks for the close `LEAST` (24) blocks before the channel's height if anything was
paid in it, and again every `GRACE` blocks until that height, since a close with no hold in it does not
show among the addresses the relay watches. At the height the channel is over for the relay, whoever closed
it. The one a relay pays is in the same place towards the relay and must close its own channel before that
channel's height: `relay-receive` does not do this, so it is the person's to do with `channel-close`.
Run on the test network: a channel of 200 blocks ending at 346 paid the relay 1.01; at block 324 the relay
sent the close, had its 1.01 in the open by 330, and forgot the channel at 346.

## Both ways, and through a relay

- Both ways: two channels, one in each direction. When one runs dry it is closed and opened again. A channel that
  moves coins back and forth in one note needs old states revoked and a party watching the chain; left out.
- Through a relay: Alice has a channel to a relay and the relay has one to Carol. Carol picks a secret and gives Alice
  its hash. Alice's next split adds a third output: a note locked to that hash, owned by the relay, refundable to
  her at a height. The relay does the same to Carol with a nearer height. Carol shows the relay the secret to be paid;
  the relay shows Alice. Whoever is refused closes their channel and claims the locked note on chain. This is the
  swap lock as it stands, used as the output of a close (the 4-in, 4-out shape).
- The relay cannot take the coins. It does see who pays whom and how much, and it must lock its own coins in the
  channel to each receiver. A wallet that wants a relay to learn less uses a direct payment.

## Limits to state wherever channels are offered

- The receiver must be online: to take a payment, and to close in time.
- Coins in a channel are locked until it closes or `T` passes (provisional: `T` is 2,016 blocks after opening).
- Opening and closing are each a full transaction with its proof. A channel is worth it from the third payment.
  At about 10 transactions a block the chain can open or close about 1,400 channels a day, so relays carry the load.
- Balances inside a channel are known to its two parties, and routed payments to the relay.
- A relay is a business holding other people's routes, not their coins. Whether running one is regulated is not
  a question this design answers.

## To do before building

1. Done, provisionally: the `nk_cm` change is in; the anchor window stays 200 blocks.
2. Done: the statement in `spend::holds` and the circuit (one hash).
3. Partly done: `crates/channel` has the channel's lock and tag, the payment message (9,429 bytes, parsed as
   untrusted input), the payer's `pay`, the receiver's `opened` and `paid` (which gives the close and its witness),
   tested against `spend::holds` with the refund. Not done: sending them over the encrypted link (`link`), the
   wallet commands, the refresh timer, routing through a relay.

   What it settled: a close has the shape of any payment, so it spends a second note of no value, whose nullifier
   comes from the receiver's `nk`. The receiver gives the payer that nullifier at opening. The opening note is
   sealed to the receiver's view key under the channel's tag, so the receiver reads it from the chain and no
   opening message carries secrets.

   The proof checks the payer's ML-DSA-87 signature over the transaction's id (built 2026-12-09, `proof`), so a
   close needs both the payer's signature and the receiver's `nk`: neither side alone takes the channel.
4. Wallet rules: when to refresh, when to close, fees for a close when fee steps change, backups of channel state.
5. Review by the external cryptographers with the rest of the circuit: the 2-of-2 rests on `nk` staying with the
   receiver and on the hash that hides it.

## A hold ends at its height (2026-12-11)

A payer's signature on a hold stays good while the channel is open: the one paid can close with it at any
time. As the chain's rule first stood, held coins were the owner's with the secret at any height and the
payer's too from the lock's height, so a secret that came late could still take a hold that both ends had
long given up, and a relay could never safely forget one.

The rule is now: held coins are the owner's with the secret only in a block below the lock's height, and
the payer's from that height on. At no height can both spend them. A close with a hold that ran out puts
the coins where only the payer can take them, so such a hold is worth nothing to the one it was for. The
relay therefore forgets a hold at its height (`Hub::expire`) and the channel passes payments again; it keeps
its own as stale and takes the coins back if a close ever puts one on the chain. It takes no secret over
the link once its own hold has run out, closes only while the claim can still be in a block below the
height, and so needs the close and the claim mined within the last `LEAST` blocks.

What this costs: a claim must be mined below the height, so one who can keep it out of the blocks until
then, or a reorganization that moves it past the height, gives the coins back to the payer after the secret
is public. Three things stand against that (2026-12-11, numbers provisional):

- Time. The one paid claims at once and by itself when the relay does not pay. The relay gives a payer shown
  the secret `GRACE` (6) blocks to pay and then closes, with the rest of the hold to claim in, where it
  first waited for the last `LEAST` (24) blocks. Its own hold ends `MARGIN` (48) blocks before the payer's,
  so a secret shown at the last moment still leaves it 48 blocks.
- Fee. A close that carries a hold, and the claim, each pay the floor and an 80th of what is held
  (`public::DEAR`; a 128th before protocol 14, whose claims carry the SLH-DSA signature and are five times
  larger). A block has 4 MB for transparent data and takes the best paying first; filling that
  room with transactions that pay more for their size costs more than the hold for each block (tested), so
  delaying a claim by 48 blocks costs 48 times what it could win. The fee is paid only when a hold goes to
  the chain: a payment that goes as it should pays nothing more.
- Depth. A reorganization deeper than the blocks left gives the payer the coins. That is the risk any hash
  lock with a refund height carries; the margins above are what is left against it.

One who mines most blocks can still leave a claim out at no cost but the fee forgone. Nothing in a channel
answers that; it is the same majority that could reverse any payment.

## Several holds in a channel (2026-12-11)

A payer's word in a channel is the total paid and the list of holds on their way, signed: the close it
makes pays the receiver the total, puts each hold in an output of its own under its own lock and height,
and gives the payer the rest. A word with one hold more is a payment begun; a word that leaves a hold out
and adds its amount to the total is a payment finished. The receiver takes a new word in place of its last
only if it loses nothing by it (`hub::Side::step`): every hold left out has either run out, or its secret
was shown and its amount is in the total. So older words never need revoking, as before: the receiver is
the only one who can close, and each word it took is worth at least the one before.

A close with holds costs the floor and an 80th of all it holds. The floor comes from the payer's rest; each
hold's 80th comes from that hold's own output (`Held::put`), so whoever takes the hold, by claim or back, pays
it: paid from the rest, it let a receiver that mines close with holds and keep a part of them from the payer
(audit 2026-12-12, #12). Each hold is claimed or taken back by the
output the close gave it, which the claimer reads from the chain, so nobody has to remember which word a
close was made from. The relay keeps, for each channel it pays in, the holds of its earlier words that ran
out, and takes one back if a close ever puts it on the chain.

Run on the test network: a payment the one paid never answered, a second through the same two channels at
once beside it, and a third where the relay took the secret and failed. The one paid closed with both holds
and claimed its own at block 64; the relay closed its payer's channel at 64, claimed at 65, and took the
unanswered hold back at block 145, its height.
