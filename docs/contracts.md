# Contracts

A contract is a short program that says whether a transaction may be as it is. It reads the one transaction it is
called in and answers yes or no. It writes nothing: what a contract keeps, it keeps in coins, tokens and objects
that lie at its address. Contracts work on public coins only. The code machine is the crate `contract`; the
contracts ready to use are its module `kit`.

## What a contract is

- **Its code** is a string of at most 16,384 bytes whose first byte is the kind, 0.
- **Its address** is the hash of its code (`keys::t_contract`), a public address like any other. Code that differs
  by one byte is another contract at another address. Nothing registers a contract: it exists as soon as
  something is sent to its address.
- **A coin at its address** is spent by no signature. A transaction spends it with an input that shows no key and
  no signature, brings the code, and is valid only where the code says yes.
- **Its tokens and objects**, the ones whose issuer is its address, are made, changed and destroyed only in a
  transaction that calls it.

A transaction calls up to 4 contracts. A call is the code and up to 16 arguments of at most 8,192 bytes each.
Like a signature, a call is no part of the transaction's ID. A transaction calls a contract only where it spends
a coin at its address or makes, changes or destroys something of its issue; where it calls several, each must
say yes.

## What code reads

| It reads | With |
|---|---|
| The call's arguments | `ARG`, `ARGS` |
| Its own address | `CONTRACT` |
| The transaction's ID and the height it is valid from | `TX`, `FIRST` |
| The height of the transaction's block | `HEIGHT` |
| Every public coin spent and every public coin made: its address, amount and what it carries | `COUNT`, `ADDRESS`, `COINS`, `CARRIES` |
| Which earlier transaction made a coin it spends | `FROM` |
| Counts and sums over all the coins spent or made | `HELD`, `OURS`, `OF`, `TOTAL` |
| The chance of an earlier block | `BLOCK` |

It reads nothing else: no other transaction, no balance of an address, no clock, nothing shielded.

## Limits

| Limit | Value |
|---|---|
| Code | 16,384 bytes |
| Calls in a transaction | 4 |
| Arguments of a call | 16, each at most 8,192 bytes |
| Values on the stack | 64 |
| Bytes the stack holds, a number as 8 | 65,536 |
| Work of a call | 262,144 bytes moved |
| Signatures a call checks | 4 |
| Depth of a block whose ID code reads | 6 under the transaction's own |

Code moves forward only. It has no loop, so it ends after at most as many steps as it is long. Every value put
on the stack or taken off counts its size and 1 against the work, and an instruction that looks at every coin
counts 4 a coin. Both bounds are known before the code runs, so a call needs no fee for gas.

**What a call weighs.** In a block's room for public bytes, in the fee floor and in a node's waiting room a call
counts as its code, its arguments and 8,192 bytes more (`tx::CALLED`). The fee floor is one step of 0.00001 coin
for each 8,000 public bytes begun, the call's weight among them.

**What a coin holds.** Every output in the open holds 1,000 units at least, 0.00001 coin. A price below that is paid
with a coin of that much, which the kit's contracts take. An output that carries a token holds at least 0.0001 coin.
One that carries an object holds that for each 256 bytes begun of the object's data, which is at most 1,024 bytes. A
transaction with less on an output is not a transaction: no node reads it. So a count, a receipt, a pass and a draw each
lie on a coin of that much at least, which whoever spends the coin has again.

## The instructions

A value is a whole number of 64 bits or a byte string. A truth is the number 0 or 1. Anything the table does not
allow refuses the call: a value of the wrong kind, a stack too deep or too shallow, an overflow, a skip past the
end. The call is a yes where the code runs to its end and no `MUST` refused.

| Byte | Name | What it does |
|---|---|---|
| 0 | `NUMBER` | Puts the number in the 8 bytes that follow, least byte first. |
| 1 | `BYTES` | Puts the bytes that follow a length of 2 bytes. |
| 2 | `COPY` | Puts again the value as deep as the byte that follows says; 0 is the top. |
| 3 | `DROP` | Takes the top away. |
| 4 | `SWAP` | Changes the places of the top two. |
| 5 | `ADD` | The sum of two numbers; refuses on overflow. |
| 6 | `SUB` | The second less the top; refuses below 0. |
| 7 | `MUL` | The product; refuses on overflow. |
| 8 | `DIV` | The second divided by the top; refuses a divisor of 0. |
| 9 | `REM` | What that division leaves. |
| 10 | `LESS` | Whether the second number is less than the top. |
| 11 | `SAME` | Whether two values of one kind are the same. |
| 12 | `NOT` | The other truth. |
| 13 | `BOTH` | Whether two truths both hold. |
| 14 | `EITHER` | Whether one of two truths holds. |
| 15 | `MUST` | Refuses the call unless the top is true. |
| 16 | `JOIN` | The second byte string with the top after it. |
| 17 | `PART` | Of the byte string third from the top, the part that begins at the second and is as long as the top. |
| 18 | `LENGTH` | The length of a byte string. |
| 19 | `AS_NUMBER` | The number 8 bytes are. |
| 20 | `AS_BYTES` | A number as 8 bytes. |
| 21 | `HASH` | The 64-byte hash of a byte string, under the contracts' tag. |
| 22 | `SIGNED` | Whether the top is the signature of the key third from the top over the 64 bytes second from it. |
| 23 | `ARG` | The call's argument whose place is the top. |
| 24 | `ARGS` | How many arguments the call has. |
| 25 | `CONTRACT` | This contract's address, 48 bytes. |
| 26 | `TX` | The transaction's ID, 64 bytes. |
| 27 | `FIRST` | The height the transaction is valid from. |
| 28 | `BLOCK` | The chance of the block at the height on top, 64 bytes; refuses a block less than 6 under the transaction's own. |
| 29 | `COUNT` | How many coins the transaction spends (the byte that follows is 0) or makes (1). |
| 30 | `ADDRESS` | The address of the coin spent or made whose place is the top. |
| 31 | `COINS` | Its amount, in smallest units. |
| 32 | `CARRIES` | What it carries, as the wire has it; no bytes if nothing. |
| 33 | `SKIP` | Passes over as many bytes of code as the 2 bytes that follow say. |
| 34 | `SKIP_IF` | Passes over them if the top is true. |
| 35 | `FROM` | Of the coin spent whose place is the top: the ID of the transaction that made it, then its place there as 4 bytes. |
| 36 | `HELD` | How many of the coins spent (0) or made (1) lie at this contract's address. |
| 37 | `OURS` | How many of them carry a token or an object of this contract's. |
| 38 | `OF` | How many of them carry this contract's token whose name, marks and places, 18 bytes, are the top. |
| 39 | `TOTAL` | The sum of that token over them; refuses on overflow. |
| 40 | `HEIGHT` | The height of the block the transaction is in; of the next block, for one that waits. Relays confirm no transaction whose code read this or a `BLOCK`: a block does. |

`COUNT`, `ADDRESS`, `COINS`, `CARRIES` and `HELD` to `TOTAL` take the byte that follows as the list: 0 for the
coins spent, 1 for the coins made.

**What `CARRIES` gives.** A token: the byte 0, the issuer's 48 bytes, the name's 16, one byte of marks, one byte of
places, the amount as 8 bytes. The places, 0 to 18, are how many decimal places a wallet shows the amount with: 2 shows
1,050 as 10.50. The chain counts whole units; a token with other places is another token. An object: the byte 1, the
issuer's 48 bytes, one byte of marks, the data's length as 2 bytes, the data. An object's data so begins at byte 52.

**A signature** is ML-DSA-87 under the context `null0z-contract` (`keys::contract_sign`): a key of 2,592 bytes and
a signature of 4,627. A key is too long to write into code many times, so code holds a key's hash and the caller
brings the key as an argument.

**A block's chance** is the hash of its ID under a tag of its own (`contract::chance`), never the ID itself: a number to
draw from and nothing else. It is read once the block lies 6 under the transaction's own, and from then on for good. Code
that names a height not yet mined when a thing is made is answered later by a block nobody chose: that is a contract's
source of chance. A waiting transaction's code is run again at each new block.

**Time** is a height, and a height is a step of time: 300 seconds on the main network, 60 on the test network. Today each has
one block. Several blocks may come to share a height, and a height may have no block of its own, so code counts no blocks by
it. Code that needs a transaction to come no earlier than a height asks that `FIRST` is at least that height: no block below
`FIRST` takes the transaction.

## Rules every contract keeps

1. **One coin made answers one contract.** Two coins of a contract's, spent together, must not both be satisfied
   by one payment. The caller names the place of the contract's coin among those spent, the code reads what it
   is owed at the same place among those made, and the code allows one coin of its own a transaction (`HELD`),
   or checks each one it allows. Code owed two coins for one it spends says what is spent at the second place
   too, or that nothing is, or is owed the second at its own address, as an auction's standing bid is.
2. **Know a thing by what it carries, never by where it lies.** Anyone can send anything to a contract's address.
   A coin there proves nothing until the code has checked the object or token on it is of its own issue.
3. **Code that makes something accounts for everything made.** It counts what the transaction makes of its issue
   (`OURS`, `OF`, `TOTAL`), so nothing more rides along.
4. **Code that issues nothing says so.** A call is also the issuer's leave: code that says yes and never looks
   at what is made of its issue lets its caller make tokens and objects under its address.
5. **A thing left out of the outputs is destroyed.** Code that must keep a thing checks it is made again.
6. **A secret shown in a transaction is public before it is mined.** No contract rests on a secret alone.
7. **A signed word names the contract and the transaction.** What a person signs for a contract is the hash of
   the contract's address and the transaction's ID (`kit::word`), so a word is good for one contract and once. The ID
   covers the transaction's inputs and outputs, so the word is signed last, once they are as they will be mined.
8. **No fee and no least amount a coin must hold is written into code.** Whoever calls adds a coin of their own for the
   fee.
9. **Nothing anyone may call for a reward,** unless being raced for it does no harm.
10. **The height and a block's chance are read last.** A no from code that has read either blames nobody, since another
    block may make it a yes. Every check that needs neither comes first, so a call wrong in itself is refused as its
    sender's.
11. **Whoever is paid is paid a bare coin.** Code that has a stranger's transaction pay somebody checks that the coin
    carries nothing (`CARRIES`), or only what is due. Only its issuer can take a thing off a coin, and a token its issuer
    can freeze puts the whole coin in that issuer's hands.

## Contracts ready to use

Each is a function of `contract::kit` that takes the settings and gives the code. A party is named by an address
and by `kit::key`, the hash of its key. In every call the first argument is the place of the contract's coin, as
8 bytes; a signed call adds the signature and then the key.

### An offer

`kit::offer(seller, price)`. The seller sends a coin to the contract's address, with the token or object for sale
on it if there is one. Whoever makes a coin of `price` at least for the seller, at the place of the offer's coin,
takes that coin wherever they like, with the place alone. The seller's word takes the offer back, to any address:
to a trade's lock (`keys::t_locked`) for a sale against a private payment. One payment buys one offer.

`kit::offer_in_parts(seller, price, least)` sells a token by the unit the chain counts, `price` for each. A buyer takes
`least` or more, or all that is left: the coin made at the place pays for what is bought, and the coin made after it, at
the contract's address, carries what is left and holds the coins the offer held. With nothing made at that address, all
of it is bought. Each purchase makes the offer's coin again, so two buyers of one coin come one after the other, and a
buyer of single units could keep the others and the seller waiting block after block: a hundredth of the offer is a good
least amount. A purchase that leaves a part makes 16 coins at most, so the transaction the offer's coin comes from stays
small enough to be shown.

`kit::offer_to(seller, buyer, price)` is an offer to one buyer. Anyone may pay, and what the coin carries goes whole to
`buyer`, in the coin made after the price.

A purchase that is owed two coins, the price and the one after it, spends the offer's coin last.

### An escrow with an arbiter

`kit::escrow(buyer, seller, arbiter, height)`. The buyer pays the contract's address. The coin goes whole, with
the token or object it carries if it carries one, to the place the caller named:

| Who calls | With | The coin goes to |
|---|---|---|
| Anyone | the buyer's word | the seller |
| Anyone | the seller's word | the buyer |
| Anyone | the arbiter's word | the buyer or the seller, as the transaction has it |
| Anyone, from `height` on | the place alone | the buyer |

The arbiter chooses between the two and can pay nobody else. With no word from anyone the coin returns to the
buyer at the height.

### A payment held until a height

`kit::held(to, payer, height)`. From `height` on, anyone hands the coin to `to`, whole and with what it carries,
with the place alone. Until it is handed over, the payer's word takes it back.

### A payment that recurs

`kit::recurring(payer, receiver, amount, period)`. The payer sets coins aside in one coin at the contract's
address. It carries an object of the contract's whose 8 bytes of data are the height the next payment is due
from. From that height, the receiver's word takes `amount` out of it, and the rest is made again at the
contract's address with the height one period on. The payer's word does anything with the coin: opens it, adds
to it, ends it. A payment not taken in its period is not lost: the next is due one period after the last one
due, not after the last one taken. The coin carries an object, so it always holds an object's least amount: the
receiver takes down to that, and what is left is the payer's to take with their word.

### A signed payout with a cap

`kit::payout(payer, name, (marks, places), most)`. The payer's word issues the contract's token of that name to as many
coins as the transaction makes, `most` at most in one transaction, and nothing else of the contract's with it. One word
so pays one receiver or many. The cap is a transaction's, not a total.

### A token with a most

`kit::token(issuer, name, (marks, places), most, born_of)`. The issuer's word issues the contract's token, never more
than `most` in all. What was issued is counted in an object at the contract's address. The count is made once, at 0, by
the transaction that spends the one coin `born_of` names, so there is one count and no second. Every issue spends the
count and makes it again at its place, higher by all the issue made, in one coin or in many.

### A receipt

`kit::receipt(seller)`. Whoever pays into the contract takes, in the same transaction, an object of the
contract's whose 8 bytes are the amount paid: proof of the payment that anyone can check on the chain. The call
names the place of the payment, a bare coin made at the contract's address; the coin made after it carries the
receipt. One payment gives one receipt. The seller's word takes the payments out.

### A pass good until a height

`kit::pass(seller, price, term)`. Whoever pays `price` into the contract takes an object whose 8 bytes are the
height it is good until: `term` blocks after the height the transaction is valid from. A transaction is mined at
that height or later, so no pass is good for longer than its term. The call is a receipt's. Whoever holds the
pass shows it by signing in with the address it lies at.

Both are paid at the contract's own address and not the seller's, so a coin that pays for one of them pays for
nothing else in the transaction.

### A draw by a block not yet mined

`kit::draw(maker, choices, wait)`. One of `choices` numbers is drawn for a holder by the chance of a block that
nobody knew when the draw was made. A draw is an object of the contract's at the contract's address: the height
it names, its holder's address, then the numbers, 8 bytes each. The maker's word makes one, naming no height
below its block's. Once the block `wait` above the named height lies 6 deep, anyone settles the draw with the
place alone: the coin goes whole to the holder, carrying an object whose 8 bytes are the number drawn. The number
is the one at the place the hash of that block's chance and the draw gives, counted round the numbers.
A draw holds 1 to 121 numbers, as many as an object's 1,024 bytes hold.

Its holder cannot leave a draw they do not like unsettled, since anyone settles it, and it never runs out. Two
draws alike in every byte, settled by one block, draw the same number: a maker who wants them apart makes them
differ. The miner who finds that block may throw it away when the draw is worth more to it than the block's
reward.

### A recipe

`kit::recipe(maker, used, made, cost, gain)`. Whoever holds the contract's token `used` turns it into its token
`made`: `cost` of the one for `gain` of the other, once or many times over in one transaction, with change in
either. Nothing else of the contract's is made with it. The maker's word issues either token, so what there is
to use up comes from the maker. A token is named by its 16 bytes, its byte of marks and its byte of places.

### A thing lent

`kit::lent(owner, borrower, until)`. A coin, with the token or object it carries, lies at the contract's address
until the height, and from then on anyone hands it back to the owner, whole. Nothing moves it before. The code
names the borrower and does nothing with the name: the address is of this owner, this borrower and this height
and no other, so whoever is told the three finds the thing there and knows for whom it is held.

### An auction

`kit::auction(seller, item, born_of, end, step)`. A token or an object goes to whoever bids most for it in a block below
the height `end`, the bid goes to the seller, and each bidder outbid has their coins again in the transaction that
outbids them. The standing bid is a coin at the contract's address carrying an object of the contract's, whose 48 bytes
are its bidder's address. Which call it is follows from how many coins of the contract's the transaction spends.

- **None: it opens,** once, in the transaction that spends the coin `born_of` at the place. The first standing bid is
  made at the place and the coin that carries the thing after it, both at the contract's address. The first bid is the
  opener's own: it is the least the thing goes for, and it names who has the thing again if nobody bids.
- **One: a bid.** The standing bid is spent at the place. The coin made at the place pays its bidder all of it back, and
  the new standing bid, made after it, holds `step` more at least.
- **Two: the end,** by anyone, in a transaction valid from `end` on. The thing, at the place, goes whole to the last
  bidder, and the standing bid, after it, goes to the seller.

Nothing else moves the thing or the bid. Of two bids on one standing bid the first mined stands, and the other's bidder
bids again. A bid in the last block below `end` is not answered. A coin sent to the contract's address that is neither
the thing nor a bid stays there: no call spends it.

### An auction by sealed bids

`kit::sealed(seller, item, born_of, Sealed { close, reveal, settle, deposit, tick, kept })`. A token or an object goes
to whoever bid most, and no bid's amount is seen before `close`. Each bid is a coin at the contract's address holding
`deposit` exactly, the most any bid can be. The contract's objects are of three kinds, told apart by their length:

| Object | Bytes | Data |
|---|---|---|
| A sealed bid | 112 | `HASH(contract ‖ amount ‖ secret ‖ bidder)`, the amount as 8 bytes, then the bidder's address |
| An opened bid | 56 | The amount, then the bidder's address |
| The standing bid | 57 | The same, and a last byte nothing reads |

| From | Until | What is done |
|---|---|---|
| | `close` | The start, then bids |
| `close` + 6 | `reveal` blocks later | Bids are opened; the best opened is put up |
| there | `settle` blocks later | The best opened is put up; what was never opened goes back, less `kept` |
| there, the end | | The thing and every opened bid's coins are handed over |

Which call it is follows from the coins of the contract's the transaction spends.

- **None, a standing bid made at the place, below `close`: the start,** once, since it spends `born_of` at the place.
  Its bidder is the seller, its amount is held in that coin, and the coin that carries the thing is made after it. The
  thing goes only for more than that amount. A bid is made only once the start is mined.
- **None, a sealed bid made at the place, below `close`: a bid.** Its coin holds the deposit.
- **One, a sealed bid, with the amount and the secret: an opening,** by anyone who knows them. The hash holds, the
  amount is a multiple of `tick` and within the deposit, and the opened bid is made at the place with the same coins.
- **One, a sealed bid, with the place alone: never opened,** by anyone, once the openings have ended. Its bidder has the
  deposit again but `kept`, which goes to the seller after it. The bid is the last coin the transaction spends, so no
  other contract's coin answers for the seller's.
- **Two, an opened bid and the standing bid after it: a better bid put up,** by anyone. The opened one is more; it
  becomes the standing bid, and the one it beats has its coins again. Of two bids of one amount the first put up stands.
- **One, an opened bid: its coins again,** whole, to its bidder, by anyone, from the end.
- **Two, the standing bid and the thing after it: the end,** by anyone. The thing goes to the bidder with all the two
  coins held but the amount, which goes to the seller. With no better bid put up the seller has the thing again.

An opening spends its own bid and nothing any other call needs, so a block takes as many as its public room holds, and
no bidder's deposit waits on another bidder. The standing bid is one coin, spent at most once a block, and only the best
bid has to reach it: its bidder or the seller puts it up. A lower bid may be put up first, at a block's cost to the
best. Each one put up is a `tick` more than the last at least, so there are at most `deposit` / `tick` of them, however
many bids one bidder made.

`kit::sealed` makes no contract of terms that are a trap (`Sealed::heights` says which are good, for a bidder too).
`kept` is from 1 to the deposit, `tick` is no more than the deposit, `reveal` is 100 blocks at least, and `settle` is 20
at least more than `deposit` / `tick`; a `tick` is a hundredth of the deposit where nothing speaks for another.
`reveal` and `settle` together are 8,640 blocks at most, since an opened bid that never stood has its coins again only
at the end. The terms do not say how far off `close` is, so a bidder compares the end, the last of the three heights
`Sealed::heights` gives, with the chain's before bidding. Bids are opened from 6 blocks after the close, when the last
blocks that took bids are too deep to be mined again by who has seen an amount.

The amounts are hidden until they are opened, not the bids: who bids is seen when the bid is made, from the coins it is
paid with. A bidder who wants that hidden too pays from a fresh address funded by unshielding. Every opened amount is
public from then on. The secret is 32 random bytes, new for each bid: a short one is found by trying every amount. The
seller may bid too, and what an unopened bid of the seller's loses goes to the seller: a seller can keep the thing after
seeing the amounts, and every other bidder has their coins again.

### How one is written

The held payment, in the instructions' names, shows the form of the others. `place` is `NUMBER 0, ARG,
AS_NUMBER`.

```
0                                         the kind
ARGS, NUMBER 1, SAME, NOT, SKIP_IF ..     the place alone: the hand-over that follows; else passed over
  HELD 0, NUMBER 1, SAME, MUST            one coin of the contract's is spent
  place, ADDRESS 0, CONTRACT, SAME, MUST  and it is the one at the place
  OURS 1, NUMBER 0, SAME, MUST            nothing of the contract's own issue is made
  place, COINS 1, place, COINS 0, LESS, NOT, MUST       all of it is in the coin made there
  place, CARRIES 1, place, CARRIES 0, SAME, MUST        with what it carried
  FIRST, NUMBER height, LESS, NOT, MUST   no block below the height takes it
  place, ADDRESS 1, BYTES to, SAME, MUST  and it is made for whom it is held
ARGS, NUMBER 1, SAME, SKIP_IF ..          a signed call: the payer's word; else passed over
  NUMBER 2, ARG, HASH, BYTES payer, SAME, MUST          the key brought is the payer's
  NUMBER 2, ARG, CONTRACT, TX, JOIN, HASH, NUMBER 1, ARG, SIGNED, MUST    and it signed this call
```

## What needs no contract

- **A credential that cannot be passed on.** An issuer makes an object that names its holder's address in its
  data and keeps it at the issuer's own address. Nobody but the issuer moves it; whoever signs in with the named
  address holds it.
- **A vote.** An issuer gives each member one of a token, by `kit::token` where the number of members is fixed.
  A member votes by sending it to the address of a choice, and the tally is what lies at each address at the
  closing height. A choice's address is one nothing leaves before that height: an address held by a key could
  move its votes to another choice. A `kit::lent` to the issuer until after the closing height is such an
  address, one for each choice, its borrower's bytes naming the choice.
- **A ticket.** A `kit::pass` whose term ends after the event.
