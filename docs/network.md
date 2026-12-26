# The Null0z network: relays and packets

The Null0z network carries payments and wallets' questions about the chain as packets wrapped for three relays,
every hop keyed with ML-KEM-1024 (`crates/route`), with the coin's chain as its directory, its randomness and its
relays' pay. Relays are registered by bond with their notices and check each other (spec, "Network").

| Part | State |
|---|---|
| Packets wrapped for three relays, and their answers (`crates/route`) | Built |
| Daily onion keys; a private payment's waits, and cover from relays and wallets (section 4) | Built |
| A wallet's kept first relays (section 4) | Built |
| Relay checks by what wallets send, counted by the chain for pay (section 3) | Built |
| Declared families | Designed |

## 1. What the network is for, and what it does not hide

The network carries payments, wallets' questions about the chain, and packets that hold nothing, all in packets of
one size, so a watcher of a link cannot tell them apart. Each kind hides better the more traffic of every kind it
carries.

What no key fixes:

- **Timing at both ends.** A watcher of both ends of a path can match a packet by when it moves. A private payment
  therefore waits at each relay (section 4); a question and a payment in the open do not.
- **Who holds both ends.** A party holding a share `f` of the relays, drawn evenly, holds the first and last hop of
  a path about `f²` of the time. Bonds make relays cost money; they do not stop a party that pays for many. The
  relay checks (section 3) make idle relays earn nothing.
- **A new network hides little until many use it.** An anonymity set is the people using the network at the same
  time, not the number of relays.
- **Paid relays draw operators who come for the pay.** No authority removes relays. In its place are the bond's
  cost, the checks, and the rule that what a relay is paid does not grow with how many relays one party runs (spec,
  "Terms").

## 2. The directory is the chain

There is no directory authority. What a client needs to build a path comes from the chain it already checks by
proof of work, and from notices signed by keys the chain names.

- **Relays.** A relay is a registration in the chain's state: a bond, the relay's lasting key (ML-DSA-87) and its
  term.
- **Onion keys.** A relay's onion key (ML-KEM-1024) is in its notice, signed by its lasting key; `crates/route` opens
  packets under it. A relay makes a new onion key every 24 hours and at each start, signs a notice for it, and opens
  packets under the old one for two hours more, for senders that read an older notice. A client takes an onion key only from a notice
  whose name the chain registered, never on a peer's word, and passes over a relay whose key is no ML-KEM-1024 key.
- **Settled registrations.** A notice counts only for a bond 12 blocks deep, so the registry a path is drawn from
  survives a short reorganization. The chain's consensus is part of the anonymity system.
- **Randomness.** Each checker draws whom it checks from a secret step of its own, hashed with the stretch's first
  block's ID, and opens the step in its report a stretch later (section 3). No one else knows the pair until then, and
  no miner can grind a lot from a secret it does not know.

### Choosing a path

1. Three relays, drawn from those registered whose notices are current.
2. No relay twice on one path.
3. No two relays on a path from one /16 (IPv4) or /32 (IPv6).
4. **Families.** No two relays of one family on a path.
   - *Declared.* A relay's notice may carry a signature by a family key; relays whose notices are signed by one
     family key are one family (as Tor's Happy Families). One key covers any number of relays.
   - *Seen on the chain.* Nothing: a bond is posted out of the shielded pool, each with an owner's address of its own, so the
     chain does not show which bonds are one operator's.
   - *The limit.* An operator who declares nothing cannot be named as a family; the
     /16 rule, the weight caps and the cost of its bonds bound it. Grouping relays by behaviour (failing together,
     the same hours up) is a hint a client may use, never a chain rule: it can be faked both ways.
5. **First relays.** A wallet keeps three first relays for 60 days, and a relay's checker three guards, the same way
   (sections 3 and 4): a first relay drawn anew for every packet would sooner or later be the attacker's; kept, the
   wallet is exposed for the whole period or not at all.
6. **Weight.** A relay's weight is the throughput its probes measured (section 3), as recorded on the chain beside
   its checks, never a figure the relay states. No relay weighs more than 4 times the median relay, and no /16 more
   than 5% of all. Where no measured weights are on the chain, paths are drawn evenly from relays with a current
   notice.

## 3. Checking a relay

A relay is paid for passing traffic on. A period is `money::WEEK` (2,016 blocks); a stretch is `money::STRETCH` (84
blocks, 24 a period).

**What the chain counts** (`coinbase::checks`).

- Each relay's word to hold its bond carries the top of a chain of 65,536 steps, `c_(j+1) = TupleHash256("check_step";
  name, c_j)` from a seed of its lasting key and the word's time (`keys::Identity::step`). In each stretch from the
  one the chain first sees the word at, the relay takes the next step down. The relays registered at the stretch's
  first block, in order of name, are the field: with two or more, each draws the
  `TupleHash256("lot"; step, block ID)` mod (field − 1)-th of the others to check. No one else knows whom it drew
  until its report opens the step.
- The checker tries three kinds of what wallets send, since a relay can tell them apart and could drop one. Each is sent
  over a client's link by one of the checker's three guards, so no relay it passes learns that a checker sent it. A
  guard is kept 60 days, in the file `guards` of the node's directory, and dropped sooner only when its relay is no
  longer registered.
  - **A question** about the chain, by the guard, the relay checked and one more, the last two in either order: all
    that a wallet asks which reads the chain on, by the wallet's own reader, with the time a wallet takes over the
    blocks it has, on one thread or on more, up to four, by lot. It begins where a wallet's view ends that was up to date some blocks ago, few often and many
    seldom, or at the block a wallet saved its view at then, and in one of two as before a payment. One question
    in eight reads on from a saved view anywhere in the blocks every relay keeps, as a wallet long away does. The headers are held
    against the checker's own chain, but for its last 10 blocks, and each block against its header. A wrong answer fails
    the relay checked only where it was the path's last. A reading takes at most half the time there is until the check
    is judged, less the waits before the tries. An answer of which nothing comes for 3 seconds fails it, since a wallet
    then goes another way, and so do answers to several questions that come at less than 31 kB a second, padding
    not counted, while they are waited for. So does an answer cut short of a block that had room in it. At the end
    of its time it is judged by the blocks it read, one at least.
  - **A private payment's packet**, in its size and with its waits (section 4): the guard, the relay checked, one more, and home to
    the checker. The cover a relay sends goes the same way.
  - **A public payment's packet**, with no waits: 64 KiB, or 1 MiB in one check of five.
- The first try of a question and of a public packet starts at a block of the stretch drawn evenly and up to an eighth of a
  stretch after it. Private packets are sent twice from the start, since their waits leave no time for a second once the
  first is lost. A packet passes if it is home by its waits and 60 seconds more.
- A try that failed is made once more, by another guard and another last relay where there are others, so one relay that
  only helps cannot fail the one checked. A kind that failed twice fails the relay; all three passed pass it; anything
  else leaves it out of the report, which counts as a report not made for the checker and does not judge the relay. A
  try that ended before the relay checked was asked, or by a fault of the last relay's, was not run and is drawn again.
  Where there are too few relays for a way home, the question alone is judged by.
- A relay the checker holds no notice of, as of one switched off, is looked for where wallets look: the checker asks a
  guard for its relays, and a second time another. One that neither lists fails; one that is listed was not tried.
- The checks of a stretch are judged five eighths into the next, when the last private packet is home.
- What these checks leave open: a checker can report a pass it never tried for the relay its lot drew; a
  relay that passes packets on late, each within the time allowed, passes; and the first place on a path is not
  checked: a relay that refuses clients there drives them off.
- In the next stretch it puts in a block a report: key 2,592 | stretch u64 | step 32 | name 32 | passed u8 |
  signature 4,627. The report is signed under ML-DSA-87 with the checker's lasting key, context `null0z-report`. A
  block takes it if the step is the checker's for that stretch, hashes up to the last step of its chain the chain has
  seen in 1 to 48 steps (`SKIPS`), and its lot draws the relay named; the step then becomes the last. A relay silent
  longer takes a new word, whose time seeds a new chain.
- When the reports' stretch closes, each counts:
  - for the relay checked, a pass only if its checker reported one;
  - for the checker, the report it owed: one for each stretch it was in a field of two or more.
- A relay's pay of a period is its full pay times three shares, each whole at 90% or more:
  - the checks of it reported that it passed;
  - the reports it owed that it made;
  - the stretches it was in such a field out of a whole period's (`STRETCHES`).

  A relay no check of which was reported earns nothing. With every checker reporting, a relay is drawn by none in a
  stretch about once in e, and by none in a whole period of 24 less than once in 10^10 at any field from 3 to 12.

## 4. Packets

`crates/route`'s packets carry one ML-KEM-1024 ciphertext for each hop, as every post-quantum successor of Sphinx
does (KEM Sphinx, Outfox, the proposals for Lightning): a KEM ciphertext cannot be re-randomized the way Sphinx's one
group element is. At ML-KEM-1024 a three-layer Outfox header is 6,592 bytes, with a decapsulation at every hop: the
right cost for a payment, sent once and able to wait. Each hop's secret binds the relay's name, hashed with its onion
key. A packet's rules:

- **One length at every hop.** A layer's head holds the next relay's name, the wait and the seal of the body, and
  no length: every body is the packet less one layer. A relay fills what it hands on with bytes drawn from its
  layer's secret, which the sender computed beforehand and sealed the layers inside around, as Sphinx does, and the
  innermost layer's spare room is random too. So no relay reads how many hops lie before or after it: the third of a
  check's four, which hands on to the checker, is to itself the second of a payment's three.
- **Kind and size bound.** Each layer's head is sealed with the packet's kind (one-way or asking for an answer) and
  its size as associated data. Every hop pads to the size the sender chose, so a packet padded, trimmed or passed on
  as the other kind fails at the next head and is dropped.
- **Answers once, in order.** A way back passes chunk `n` only if it is the next it expects, and is dropped after
  `CHUNKS` chunks or at `BACK` (120 s). Only the sender opens the first chunk, which gives the length; a chunk past it,
  or a number twice, makes the wallet drop the path.
- **Replays.** A node remembers each packet a key opened, by the first 32 bytes of its layer's sealed secret, for as long
  as it holds that key, so none is opened twice. A key that has opened 65,536 opens no more and is turned at once, the
  node signing a new notice: forgetting the oldest would let a recorded packet open again once a flood pushed it out.
  A flood of about 550 packets a second turns a node's key each two minutes: it costs the flooder that traffic and
  the node its keys' turns, and opens nothing twice.
- **Not closed:** a last node and an entry working together can signal by the number and timing of chunks, as in
  Tor.

### A private payment waits at each relay

The sender draws a wait for each of the path's three relays and writes it in that relay's layer: exponential with a mean of 20
seconds, all three drawn again while one is over 120 seconds or they come to more than 300. A relay drops a packet that asks for
more than 120. It reads its own wait alone and holds the packet that long among the others it holds, so a watcher of its links
cannot tell which packet that came is the one that leaves. The last relay then tells every peer of the payment at once: the waits
have done what a slow first leg is for. A question, and a payment in the open, has no wait.

A relay holds at most 512 packets: 128 from all clients together, of those 8 from one address and 16 from one part of
the network (section 2), and 128 from one relay. Past a bound a new packet is refused, and a client is told so; none
held is let go early to make room, or whoever fills a relay could push a payment out alone. A wallet keeps three first
relays, as a Tor client keeps its guards: drawn by age and group, apart from each other, each kept 60 days from when it
was drawn (moved back by up to six days), and dropped sooner only once the chain no longer registers it, never for being
down. It sends everything by the first of them, a payment, a question and a packet that holds nothing alike, and the
other two are drawn for each packet. Kept, a hostile relay is first for few wallets; drawn for each packet, sooner or
later it is first for every wallet. The three are sealed beside the wallet's store under its key; a wallet read back
from its words draws new ones. A wallet whose first relay refuses a payment, or cannot be reached, offers it to the next
it keeps, three in all, and never to a fourth: whoever can cut its line to them would otherwise make it draw until it
drew theirs. A reading of the chain that none of the three answers goes by another relay, drawn as they were and apart
from them, two such at most and the same two for as long as the wallet keeps the same three, and only then by the node
itself; the three stay as they are. Its packets that hold nothing go as its payments do, so the reserve in use sees
cover as the first did. A payment not mined goes again by the first it keeps, and from its second sending again by the
reserve, since the first may be what drops it. It is the same transaction, taken by the chain once. A first relay
reached tells it is full only after the packet has come, so one that says so and keeps it sends it on beside the second;
it had the sender's address and the payment already. A packet whose next relay has no link is tried for 120 seconds
more. What a relay holds is in memory: one that stops loses it, and the wallet sends the same payment again by other
relays, but not before the 300 seconds the first three may hold it have passed, so no second first relay sees it while
the first copy may still be on its way.

Measured on a private test chain of four relays on one machine: a private payment mined 7 minutes 25 seconds after it was sent, an
unshielding 3 minutes 8 seconds after; a payment in the open 1 to 41 seconds after.

### Cover

Packets that hold no payment travel among those that do, in a private payment's size and with its waits, so that a packet's coming
says little.

- **From relays:** one a minute on average from each, at random times, by one of its guards, two relays drawn as a wallet
  draws them, and home. A check's private packet (section 3) is one more of the same form. None is sent while too few relays
  are up for the way home.
- **From wallets:** one each 10 minutes on average while the app runs, locked or not, three relays deep. The last finds nothing
  it can read and drops it. A payment goes at once, beside them.

## 5. What the coin does for the network, and the network for the coin

**The chain gives the network:**

- the registry and onion keys, with no authority;
- daily randomness;
- a bond for every relay, so a thousand relays cost a thousand bonds;
- pay by the period that does not move with traffic, so no payment sits beside a packet to name its sender.

**The network gives the coin:**

- traffic for payments to hide in;
- a use for the coin: running a relay is paid work.

**Using the network costs a user no coins** (spec, "How a relay is paid"). Stamps of work, not fees, bound what one
user asks of it.

## 6. What differs from paid privacy networks

Pay is for checks a relay cannot tell from what wallets send, scored by secret checkers, with no central monitor
(section 3). Each relay has a bond on the chain behind it, and pay follows the coins bonded, not the relays run. Users pay
nothing; relays are paid by the period from the block reward. The first traffic is the coin's own, and the network
rides on the coin's chain.

## 7. Defences

### Against a quantum attacker

Nothing rests on an elliptic curve or RSA: links and each hop of a packet are keyed with ML-KEM-1024 (`crates/link`,
`crates/route`), and a relay's lasting key is ML-DSA-87 on the chain beside a bond spent only under ML-DSA-87 and
SLH-DSA. ML-KEM is the one single point.

### Against a classical attacker

**The directory.** No authority exists to seize or flood. Each block header commits to the Merkle root of the
registered relays (name, bond, term, height registered); a client checks the headers' work and takes each relay with
its path from any node. A phone checks headers from a checkpoint in its release and a sample after it. Limit: a
party with most of the work can lie about the registry.

**Sybil relays.** One bond a relay; families are declared (section 2); no /16 holds over 5% of
the weight. Weight comes from probes, at most 4 times the median (section 3) and a fixed multiple of the bond, so
share of paths is bounded by share of coins bonded; new relays ramp in (below). Limit: a party that bonds and waits
loses only the use of its coins.

**First relays.** A wallet draws its first relays evenly among aged relays whose bond has been held two whole periods
and whose term runs 60 days past the draw, keeps them 60 days, and never replaces one for being down; below 50 aged
relays they are drawn evenly among relays whose bond has been held two whole periods, one operator and one /16
counting once.

**Tagging and stolen keys.** A packet padded, trimmed or changed opens to nothing at the next hop (section 4). Onion
keys last a day (section 2).

**Correlation.** Packets are one size on every link, and a private payment waits at each relay among the others it
holds (section 4). Limit: a party seeing both ends of a path matches a packet that does not wait, a question or a
payment in the open, by timing.

**Denial of service.** A relay holds a bounded number of packets from each client, address and part of the network
(section 4); nodes limit each address. Limit: a flood from many addresses meets only the relay's capacity.

**Hijacked hosts.** Nothing on a relay's host controls what it carries:

- A rekey (`wallet relay-rekey`), signed by the bond's owner, gives the bond to a new name, its term unchanged; from that
  block the old name is out of the registry, and the new one starts at age 0. A revocation (`relay-revoke`) ends the
  registration at once and leaves the bond to come back at its term's end; a rekey after it registers a rebuilt host.
- Limit: whoever holds a host reads and drops what that relay handles, as a hostile relay does.

### Removing bad relays

No one holds a key to remove a relay.

- **Age and ramp.** A week adds to age when the relay was judged in 8 of its 24 stretches and passed half; one
  judged less neither adds nor breaks. Age survives renewal and restarts when the name lapses, changes owner or is
  deregistered. Path weight is `min(1, (age + 1) / 8) × w`; from 50 aged relays, ramping ones together hold at most a
  tenth of the aged weight, scaled alike. Checkers are drawn by ramp; probes ignore it.
- **Surge bond.** The `j`-th new registration in the last 2,016 blocks posts at least `B · 2^(j/J)` (`chain::pow2`),
  `J = max(50, R/10)`, `R` the controller's live relay count. A relay stays registered to its term's end, and on
  while its bond then holds the least bond.

### Pay

The bond `B` moves each period toward a target number of relays, reading no price. A period pays a relay at most 0.07%
of its bond, by the checks it passed, out of the part of the relays' pool that is paid that period (`docs/spec.md`, "How
a relay is paid"). Neither a longer term nor a relay's place on paths pays more.

## Sources

- Tor specifications, spec.torproject.org: path-spec, guard-spec.
- Dingledine, Mathewson and Syverson, "Tor: the second-generation onion router", USENIX Security 2004.
- Danezis and Goldberg, "Sphinx: a compact and provably secure mix format", IEEE S&P 2009.
- Schwabe, Stebila and Wiggers, "Post-quantum TLS without handshake signatures", CCS 2020.
- Borisov, Danezis, Mittal and Tabriz, "Denial of service or denial of security?", CCS 2007.
- Traudt, Jansen and Johnson, "FlashFlow", arXiv 2004.09583, 2020.
- Rial, Piotrowska and Halpin, "Outfox", arXiv 2412.19937, 2025.
- Stainton, "Post Quantum Sphinx", IACR ePrint 2023/1960.
