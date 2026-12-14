# The Null0z network: circuits, streams and services (design, 2026-12-12)

The design of the Null0z network, a general routing network. It covers two-way circuits through three relays, every hop keyed
with ML-KEM-1024; streams over those circuits; services at addresses that are keys; and how the coin's chain gives
the network its directory, its randomness and its relays' pay. It builds on what runs today:

- `crates/route`: one-way and asking packets wrapped for three relays.
- The relays registered by bond, with their notices.
- The checks of protocol 13.

It follows the spec's direction ("Network", "A general post-quantum network").

Status of each part, as of this document's date:

| Part | State |
|---|---|
| Hop handshake, cell layer, cells, relay messages (`crates/circuit`) | Built on the branch `network`, tested, measured |
| A relay's circuit table: Create, Extend, forwarding, Destroy (`crates/circuit`, `relay.rs`) | Built on the branch, tested in memory |
| Circuits over links in the node: cells between nodes, Create, Extend, Destroy | Built on the branch behind the feature `circuits`, tested and measured between three nodes in one process |
| Streams, flow control, exits to listed places (`circuit::client`, `flow.rs`; the node's `circuits.rs`) | Built on the branch behind the feature `circuits`, tested between three nodes in one process |
| The client program, NLZ Router (`nlz-router`): SOCKS5 and HTTP `CONNECT` over one circuit, a settings file under Tor's option names (`crates/router`, sections 18 and 19) | Built on the branch |
| Services at key addresses, introduction, rendezvous | Designed here; not built |
| Directory ring, sealed and open descriptors; names on the chain | Designed here (section 9); names are a proposal, a consensus change; not built |
| Relay checks as probe circuits (protocol 15's measurement side) | Designed here; not built |
| Steady-rate links | Designed here; not built |
| Exits to the open web: a port policy (Tor's reduced one less clear-text logins and the ports abuse comes by), private ranges and the relay's own address refused, a notice page on port 80 | Built on the branch (section 8); server 3 the one exit (the owner, 2026-12-13) |
| `.nlz` names | Refused by NLZ Router and by exits until names are built; then, until registration opens, the project's own alone resolves (section 9) |
| Relays with no address of their own, reached through a via relay that forwards their links | A proposal (section 2), a protocol change; not built |
| Circuit padding: the opening on every circuit (machine 1), a relay's budget | Built on the branch (section 21, P5); FRONT (machine 2) not built |
| Head-of-line stalls on today's TCP links under 1% and 3% loss, several circuits a link; a QUIC transport carrying the same handshake and cells only if they matter (a new dependency, the owner's word) | To measure; not built |
| Hole punching between home nodes' peer links: direct, then through a server, then a relay (not for relays, which use a via relay) | After the stalls are measured; not built |
| Static sites kept by relays: a name on the chain naming a root hash, encrypted self-checking chunks on the directory ring, storage checks binding a fresh nonce, a chosen chunk and the holder's name, fetches over 2 or 3 circuits at once | A proposal, after services and names; not built |

Everything marked provisional is a number or a choice that can change without changing the design.

## 1. What the network is for, and what it does not hide

The network carries three kinds of traffic in cells of one size, so a watcher of a link cannot tell them apart:

- payments;
- wallets' reads of the chain;
- any stream a program opens.

The more traffic of every kind it carries, the better each kind hides.

What no key fixes, stated so it is not found later:

- **Timing at both ends.** A watcher of both ends of a fast circuit can match them by when cells move, as with Tor
  (the 2024 deanonymization of an onion service by guard discovery and netflow timing, and the correlation attacks
  of NDSS 2024 and of 2025). Payments therefore keep their slow first leg (Dandelion++) and are not sent as a fast
  stream.
- **Who holds both ends.** A party holding a share `f` of the relays, drawn evenly, holds the first and last hop of
  a path about `f²` of the time. Bonds make relays cost money. They do not stop a party that pays for many. The
  relay checks (section 11) make idle relays earn nothing.
- **A new network hides little until many use it.** An anonymity set is the people using the network at the same
  time, not the number of relays.
- **Building shows in the counts of cells.** A middle relay sees four cells go out and two come back when a
  circuit is extended through it. So it knows it is not the last hop, and when the circuit grew. Tor shows the
  same. Padding every Extend and Extended to one count at every hop would hide the counts, not the moment. It is
  not done (review finding O7).
- **Paid relays draw operators who come for the pay.** In 2023 Tor's directory authorities removed nearly 1,000
  relays tied to a token scheme. Null0z has no authority to remove relays. In its place are the bond's cost, the
  checks, and the rule that what a relay is paid does not grow with how many relays one party runs (spec, "Terms").
  Whether that is enough is open.

## 2. The directory is the chain

Tor depends on nine directory authorities. One of them, bastet, had its keys removed in November 2026 after a
possible compromise. Null0z has no authority. What a client needs to build a path comes from the chain it already
checks by proof of work, and from notices signed by keys the chain names.

- **Relays.** A relay is a registration in the chain's state: a bond, the relay's lasting key (ML-DSA-87), and
  its term (built, protocol 11 and later).
- **Onion keys.** A relay's onion key (ML-KEM-1024) is in its notice, signed by its lasting key. The notice
  already carries a key for `crates/route`. The circuits use the same key, so a relay has one onion key.

  A relay makes a new onion key every 24 hours (provisional) and signs a notice for it. It keeps the old key open
  for one more day for circuits built from older notices, then wipes it. **Not built yet:** today the key changes
  only when the relay restarts, so how long a key lasts, and how far back a stolen key reaches, depends on how often
  the node restarts. The daily key comes with the node's circuits (section 14, step 2).

  A notice binds the onion key to the lasting key's name. A client takes an onion key only from a notice whose
  name the chain registered. This is audit finding #9: a key taken from a peer's word is not taken.
- **Settled registrations.** A notice counts only for a bond 12 blocks deep (provisional), so the registry a path
  is drawn from survives a short reorganization. Oxen's consensus flaws reach Session's routing (Yu and Haines,
  ePrint 2026/773): the chain is part of the anonymity system.
- **Randomness.** Block IDs seed the service directory ring and the checkers' draw. The ring's seed is the ID of
  the block 12 before each period (a day of blocks, provisional), and a relay is placed on it only after holding
  its bond for two whole periods (section 9). Each stretch's draw is seeded by the block 10 before it, hashed with
  the checkers' reveals (section 11). So the seed is not known when a relay chooses to register, and no relay can
  be placed next to a service in advance. A miner can grind block IDs to bias them, but
  each try costs the work of a block it throws away. Tor's shared random value needs a protocol among its
  authorities. This needs none.

### Choosing a path

1. Three relays, drawn evenly from those registered and whose notices are current.
2. No relay twice on one path.
3. No two relays on a path from one /16 (IPv4) or /32 (IPv6), Tor's rule.
4. **Families.** No two relays of one family on a path.
   - **Declared** (Tor's Happy Families, proposal 321). A relay's notice may carry a signature by a family key;
     relays whose notices are signed by one family key are one family. An honest operator declares one key for any
     number of relays, with no lists to keep in step. Not built; the notice gains the field with protocol 15.
   - **Seen on the chain.** Relays bonded from one owner's address, or whose bonds were paid from the same
     transparent coins, are one family whether declared or not.
   - **The limit.** An operator who means to sit at both ends of a path declares nothing and pays its bonds from
     shielded coins: no registry that no one curates can name it. What bounds it then is the /16 rule, the caps on
     weight, and what its bonds cost. Grouping relays by how they behave (failing together, the same hours up) is a
     hint a client may use, never a rule of the chain: it can be faked both ways.
5. **Guards.** A client keeps its first hop (a guard) for 60 days (provisional), as Tor does.
   - A first hop drawn anew for every circuit would sooner or later be one the attacker holds. With a guard, the
     client is either exposed for the whole period or not at all.
   - It lists three guards and uses the first that is up, as Tor's guard specification does. The other two are
     there for when the first is down.
   - The rules for replacing a guard early are in section 15.
6. **By throughput the probes measure, capped (from protocol 15); evenly until then.**
   - A weight a relay states about itself is one it would inflate. Tor's history has relays that lied about their
     bandwidth to draw circuits.
   - From protocol 15, a relay's weight is the throughput its probes measured (section 11), as recorded on the
     chain beside its checks:
     - no relay weighs more than 4 times the median relay;
     - no /16 group weighs more than 5% of all.
   - Until then, paths are drawn evenly from relays with a current notice. A client drops a relay its own
     circuits keep failing through (Tor's path-bias check).
   - Section 15 gives what this costs in privacy.

### Relays with no address of their own (proposal, not built)

A relay at home publishes its home's address: every client that picks it, every relay it links to and every place
it opens a stream to learns it, and its notice, passed from node to node, tells every node that asks. An unlisted relay is one whose
notice carries no address of its own. It runs middle and exit circuits, and is bonded, checked and paid like any
relay.

**What the notice carries.** In place of the relay's place, one to three **via** entries. Each entry names a
listed relay `V`, a port on `V`'s address, and `V`'s signature over `("via", network, name_U, port, the exit
places U may open, last height)`. A via entry counts only while `V`'s own registration is current and the height
has not passed: a via relay withdraws by not signing again. The last height is at most a day of blocks ahead, so a
withdrawn via lapses within a day. The co-signature is consent, since a via relay
carries the unlisted relay's traffic under its own address. Without it, anyone could name any relay as its front.

**Two ways to reach it.**

| | A: extended through a via relay | B: its links forwarded by a via relay (recommended) |
|---|---|---|
| How a circuit reaches U | The hop before U must be one of `V`: a client draws it from U's via list, since only `V` holds a link to U | Any relay dials `V:port`; `V` passes the bytes to a link U holds open to it, without reading them. The link's encryption runs from the dialler to U |
| How U reaches the next hop, and an exit's places | U dials them, and each learns U's address | U dials them through `V`, as `node --tor` does through a proxy. Each sees `V`'s address |
| Who learns U's address | Its via relays, every relay it extends to, every place it opens a stream to | Its via relays alone |
| Path rules | Changed: the hop before U is fixed by U's operator | Unchanged: U is a relay at `V`'s address |
| Cost | None at `V` beyond its own relaying | `V` carries U's traffic twice, in and out; each cell through U crosses the U to `V` path twice |

**Why A is weaker.** U's operator names its own via relays. As an exit with A, every circuit's middle is one
of U's via relays, so one party holds the middle and the exit of every circuit that leaves by U, and only the
guard stands between it and the client. That is a two-hop circuit, not a three-hop one. As a middle with A, U can
be used only by clients whose guard is one of its via relays, which splits clients into small sets an observer
can tell apart. B has neither fault: the path is drawn as for any relay, and `V` with U counts as one relay.

**What a via relay learns** (B). U's address, when it is up, and the timing and size of every one of U's links,
but nothing inside them. By timing alone it can match U's circuits in and out, so it is as good as an observer at
U's line. So a via relay is inside U's trust: U's operator chooses it, and the network treats the two as one:

- **One family.** A via entry is a declared family (section 2): U and each `V` it names are one family, and
  unlisted relays that name one via relay are one family with it and with each other. So no path holds two of
  them.
- **One /16.** Relays and places see U at `V`'s address, so the /16 rule and the 5% cap on a /16's weight take
  U as in `V`'s /16, in each of them if it names several. Many unlisted relays behind one via relay are one
  group: hiding the address does not escape the /16 rule.

**Who is who on the link** (review of 2026-12-13):

- **U1.** A dialler pins `name_U` on every link it makes to `V:port`, by U's `Am`, a signature over the link's
  own name, as a pinned peer is today. U pins each next hop's name on the links it makes out through `V`.
  Without both, `V` could answer as U, or as U's next hop, and see inside the circuits.
- **U2.** `V` takes a held connection, and a request on its proxy, only after U's `Am` on it. Its proxy opens only
  the places of listed relays and the exit places it signed, so it is no open proxy.
- **U3.** One held connection carries one dialler's link. If connections are ever shared, each dialler's link runs
  inside as a link of its own, with its own handshake and its own `Am`.
- **U4.** Two unlisted relays at homes behind one provider can sit on one path, and nothing can tell: the /16 rule
  sees only their via relays' addresses. Bonds and families bound it; nothing detects it.

**What else is seen.** `V` sees U's exit streams as they leave, in the clear where the stream is, as an exit's
provider does. The tie between U and `V` is public on the chain: it shows which operators work together, not where
U is. U's own client draws its guard outside `V`'s family, since `V` sees all of U's traffic.

**An exit.** U's streams leave from `V`'s address, so complaints about an exit's traffic reach `V`'s operator.
The exit places are in what `V` signs: `V` agrees to carry exactly what U may open.

**Probes and pay** (section 11). A checker reaches U as any relay does, through `V`, so U's score includes the
forwarding it chose. The pair rule cannot separate U from its via relays, since they are always on the path
together, and it need not: U's pay is for the service of U with its via relays. U's own checks and its client
circuits also go out through `V`. Forwarding is not paid by the chain: it is an arrangement between two
operators, usually one operator's own servers. Forwarding's load on `V` lowers `V`'s own probed throughput if it
has too little to spare; that is `V`'s choice.

**A via relay going down.** U's links through it end, and so do their circuits. Diallers try U's next via entry.
With one via entry U is down whenever `V` is, and fails its probes, so a relay that wants its pay names two via
relays in different /16s. U notices a lost link at once and opens it again through another `V`.

**Positions.** Middle and exit. A guard needs to be up for months, which a home line seldom is. The forwarding
itself would allow it, and a via relay would then see each client's address. That waits for a stability
measure.

**What the node needs** (B):

- a via relay's `--forward <port>`: it accepts links on the port and joins each one to an idle connection the
  unlisted relay holds open to it;
- the unlisted relay's `--via <V's place>=<V's name>,...`: it listens on nothing public, keeps a few connections
  open to each via relay's port, and makes every outbound link and stream through the via relay's proxy;
- the notice's via entries, with `V`'s signature, in place of the relay's place: a protocol change, 15 or later.

Today's `--unlisted` (protocol 14) is the peer side of the same aim: the node sends no `At`, so no peer passes its
place on. It still listens on the internet, and a peer it dials still learns its address (audit 2026-12-12, #71,
open). A relay that uses `--via` listens on nothing public, which closes that for relays.

**Against Tor and I2P.**

- **Tor's bridges** are unlisted first hops. Their addresses are given out a few at a time, so that a censor
  cannot block them all. They hide where a client enters, from the censor, not where the operator lives. Every
  client that uses a bridge learns its address, and bridges carry no one else's middle or exit traffic. Tor's
  listed relays must take connections at their published address, which each tests from outside before it
  publishes.
- **I2P's firewalled routers** list introducers in their router information. A peer asks an introducer, which
  arranges a hole punch, after which the peer talks to the router at its own address. That is form A's exposure:
  the introducer only starts the contact. I2P's hidden mode publishes nothing, and such a router takes no part in
  others' tunnels.
- Form B is closer to a relay behind a reverse proxy that the relay's operator also runs. Neither network has this
  as a kind of relay, because each wants every relay's address checked from outside. Here, reachability is checked
  by the probes through `V`, and the address that matters for path rules is `V`'s.

## 3. Cells and links

A cell is 1,014 bytes on a link:

| Field | Bytes |
|---|---|
| Circuit number on this link | 4 |
| Suite | 1 |
| Command | 1 |
| Body | 1,008 |

The link (`crates/link`, ML-KEM-1024 and AES-256-GCM) carries a cell as one peer message: the kind byte, then the
cell's 1,014 bytes. Its padding puts the length in front and rounds the message up to 1,024 bytes. On the wire, a
cell is a 4-byte length, then 1,040 sealed bytes (1,024 and the 16-byte tag). Every cell is the same size on every
link.

| | Tor | Null0z |
|---|---|---|
| Cell on the link | 514 bytes | 1,014 bytes |
| Body | 509 bytes | 1,008 bytes |
| Client's half of a handshake | 2,452 to 3,360 bytes for its post-quantum options, at category 3 | 3,136 bytes at category 5 |

The larger cell carries a post-quantum handshake in four cells instead of seven. Tor has kept 509 bytes, and its
proposal 340 splits messages across cells for this reason. Null0z splits too, but over fewer cells.

**Suite.** The suite byte says which primitives a cell and a handshake are under.

- 1 is ML-KEM-1024, TupleHash256 and AES-256.
- A node drops a cell of a suite it does not run.
- A second suite, a hybrid of ML-KEM with a KEM of another family (HQC is the candidate in spec item 11) or a faster
  cell cipher, can run beside the first and replace it, as protocol 14 does for keys and proofs.

**Commands.**

| Command | What it carries |
|---|---|
| Create | A part of a client's half of a handshake |
| Created | A part of the relay's half |
| Relay | A body under the circuit's layers |
| Destroy | The circuit is over |
| Pad | Nothing; it keeps the link's rate |

Create and Created carry the halves in order, in as many cells as the suite's sizes need:

- 4 cells for the client's half (3,136 bytes);
- 2 cells for the relay's half (1,600 bytes).

**Steady rate (provisional; not built).** Each link between relays sends cells at a steady rate, with Pad cells
when there is nothing to send, so a watcher of a link learns its rate, not its use.

- **The rate.** It is chosen per link from steps of four times each: 16, 64, 256, 1,024, 4,096, 16,384 and
  65,536 cells a second, about 16 kB/s to 66 MB/s each way. The top step is what one link was measured to carry
  (section 15).
  - It moves up a step as soon as the queue has held more than a tenth of a second's worth at the current step for
    one second.
  - It moves down a step only when the link has run below a quarter of the rate for ten minutes.
  - The Pad cells that fill the rate follow the step. A step shows no more than the step itself.
- **What the steps show.** They show load, coarsely. A step up shows, within about a second, that the link's load
  passed a step. It does not show which circuit, or how much past the step. The slow step down keeps a burst's end
  from showing.
- **The cost.** It is bounded. A relay with 50 links at the lowest step sends about 0.8 MB/s of Pad cells,
  which is the price of not showing which links are idle.
- **Client links.** Clients send at the lowest step only while a circuit is open, as Tor's link padding does
  (Tor pads after 1.5 to 9.5 s idle).
- **What the link does now.** Today's random empty message, one second in ten (protocol 3), stays until this
  rate is built.

**Padding a circuit** (not built). The steady rate hides a link's use from a watcher of that link. It does not
hide a circuit's shape from the guard, which sees each of the client's cells, or from a watcher at the client:
how many cells go each way and when is what website fingerprinting reads. The design takes a position:

- The padding cell is `Drop`, sealed for one hop, which drops it: to every relay before it, it is a cell like any
  other.
- What to send and when is a padding machine agreed for the circuit, as in Tor's circuit padding framework and
  Maybenot (Pulls and Witwer), the framework Arti uses. A machine for building circuits comes first: every build
  and first stream looks alike in counts and timing, which also covers what a middle relay sees of an `Extend`
  (section 1).
- Machines against website fingerprinting cost 30% to 100% more traffic and none is known to stop the best
  classifiers. They are offered, not forced, and the coin's own traffic (payments, reads of the chain) is padded to
  fixed shapes, which costs little since its messages are small.
- Maybenot as a dependency (a Rust crate) is a decision for when padding is built; until then a guard can see a
  circuit's shape. Tor's guards still can for most circuits: since 0.4.1 Tor pads only the setup of onion-service
  circuits.

## 4. The handshake

The handshake gives each hop a pair of keys known only to the client and that relay. It is authenticated by the
relay's onion key and forward-secret. It uses two ML-KEM-1024 encapsulations and no signature
(`crates/circuit/src/handshake.rs`):

```
client:  (c1, s1) = Encaps(pk_relay)                 pk_relay: the onion key in the relay's notice
         (ek, dk) = KeyGen(fresh)                    a key for this hop alone
         sends    c1 || ek                           3,136 bytes
relay:   s1       = Decaps(sk_relay, c1)
         (c2, s2) = Encaps(ek)
         S        = TupleHash256("circuit"; suite, name, pk_relay, c1 || ek, c2, s1, s2)
         sends    c2 || TupleHash256("circuit"; S, "confirm")[0..32]      1,600 bytes
client:  s2       = Decaps(dk, c2); S as above, with the name it chose; checks the confirmation; drops dk, s1, s2
both:    K        = TupleHash256("circuit"; S, "layers")    K[0..32] away from the client, K[32..64] back
```

`name` is the relay's name: the first half of the hash of its lasting key, as the chain registered it and as it
shows itself on a link. The client hashes the name it chose, and the relay hashes its own.

**Authentication.**

- Only the holder of `sk_relay` gets `s1`, and the confirmation shows the client the relay has it.
- The relay's name is in `S`, as ntor binds the relay's identity. Suppose a relay names another relay's onion key
  in its notice and passes the handshakes on to it. The confirmation then comes under the other relay's name, and
  the client refuses it. So the client's rules for a path (no two relays of one /16, owner or family) hold for
  the relays it actually reaches (review finding O1; tested).
- `pk_relay` is in a notice signed by a key the chain registered with a bond. So a client that completes a
  handshake is talking to that relay, or to whoever holds its onion key.
- The client is not authenticated, as in Tor.

**Forward secrecy.**

- `s2` comes from a key that lives only for the handshake. Once it is wiped, a recording of the handshake together
  with the relay's `sk_relay`, stolen later, does not give `S`.
- `sk_relay` is replaced every day (section 2).
- Where both ends wipe: `dk` lives in ML-KEM's own key type, which the library does not wipe. The secrets and the
  hop's keys are wiped (`Zeroizing`).

**Security as a construction.**

- It is a KEM-only authenticated key exchange in the form of KEMTLS (Schwabe, Stebila and Wiggers, CCS 2020).
- It has the shape of "PQ-KEM-2" in Tor's proposal 355 (2025), which found that form "best, if we can afford it".
  Tor's options are hybrids with X25519 at ML-KEM-768. This one is ML-KEM-1024 alone: category 5, no elliptic
  curve.
- Everything either side sent is in `S`, so a byte changed on the way gives the client a confirmation it refuses.
- **No silent fallback** (review finding O5).
  - A relay's notice lists the suites it runs.
  - The client picks the suite from the signed notice and hashes the notice's list into `S`.
  - It refuses a reply under any other suite.
  - A relay or a watcher on the path cannot move a circuit to an older suite. With one suite today, the list
    is 1.

**Measured** (one core of a desktop processor, `target-cpu=x86-64-v3`, 200 handshakes):

| Step | Time |
|---|---|
| Client's half | 27 µs |
| Relay's half | 68 µs |
| Client's finish | 53 µs |

A relay doing nothing but handshakes answers about 14,000 a second on one core. For comparison, Tor's
proposal 355 gives 137 µs for ntor v3 and 223 µs for PQ-KEM-2 at category 3.

**Extending.**

- The client makes the first hop with Create and Created cells over its link to the guard.
- It makes each later hop by an Extend message to the last hop so far: the next relay's 32-byte name and the
  client's half, 3,168 bytes in 4 relay cells.
- That hop links to the named relay (or uses its link), sends Create cells with a new circuit number on that link,
  and returns the relay's half as an Extended message.
- A relay learns only the relays before and after it.

**Bounds** (review findings O2 and O6; tested):

- A relay holds at most 8,192 circuits, those whose handshake is under way included.
- One link may have at most 4 handshakes begun and not finished, and each must come whole within 30 s. A flood
  of first parts holds 4 places for 30 s, and the rest are ended at once. A link that goes frees its places.
- One link may have at most 1,024 circuits through a relay (provisional), so one link cannot take every place.
- A relay that has passed back an Extended refuses a second Created on that circuit and ends the circuit. A client
  refuses an Extended it did not ask for.

## 5. The layer

Each hop has two layers, one in each direction (`crates/circuit/src/layer.rs`). A layer is a wide-block cipher on
the cell's 1,008-byte body, with a key that moves on after every cell.

**The cipher.** It is LIONESS (Anderson and Biham, 1996), the body cipher of Sphinx. The body is split into a
left part `L` of 32 bytes and the rest `R`:

```
R ^= AES-256-CTR( TupleHash256("cell"; k, 1, L)[0..32] )
L ^= TupleHash256("cell"; k, 2, R)[0..32]
R ^= AES-256-CTR( TupleHash256("cell"; k, 3, L)[0..32] )
L ^= TupleHash256("cell"; k, 4, R)[0..32]
k  = TupleHash256("cell"; k, "next")[0..32]        then the old k is wiped
```

Opening runs the rounds backwards.

**Recognition.**

- A sender puts 32 zero bytes at the start of every body (encode, then encipher).
- Under a wide-block cipher, any change to the body gives a random one, so a body opens with 32 zero bytes only if
  it is the one sent, except once in 2^256.
- So the zeros are both the "recognized" field and the authentication, with no digest field.
  - Tor's first relay cipher has a 4-byte SHA-1 digest. A forged cell passes it once in 4 billion.
  - CGO, Tor's replacement, has a 16-byte tag.

**What this gives.**

- **No tagging.** A relay that changes a byte of a cell turns the whole body to noise for every hop after it. The
  last relay on the circuit, or the client coming back, finds no zeros and ends the circuit. A mark one relay puts
  on a cell for another to read becomes an ended circuit, which a relay can cause anyway by dropping cells.

  Tor's first relay cipher (AES-CTR and a running digest) let one relay mark cells for another to read. Tor
  replaced it with CGO: C tor 0.4.9.5 (2026-02) and Arti 2.6.0, required of relays since 0.4.9.15 (2026-10).
- **Order.** A layer opens each cell once, in order. A cell dropped, repeated, moved or turned back the other way
  opens to noise.
- **Forward secrecy within a circuit.** A key read from a relay's memory opens only cells to come, never ones
  that passed. This is CGO's per-cell key update, here by hashing the key.

**Measured.** About 8 µs a cell for each hop, one core: 123 MB/s of bodies, about 1 Gbit/s. A three-hop circuit
costs each relay one layer a cell in each direction. TupleHash over the 976-byte right part takes most of the time.

That is enough for a relay on a gigabit line using a core or two. It is slower than CGO, whose rounds are AES and
POLYVAL (UIV+, from the rugged PRP of Degabriele and Karadžić, CRYPTO 2022). CGO has a security proof for exactly
this use, and its author intends AES-256 for it. The second suite for the layer is CGO under AES-256, with its keys
from TupleHash256, once its paper (ePrint 2025/583) has been read in full and its vectors are in hand. The first
suite keeps to LIONESS, a cipher with a proof of its own, the coin's hash and AES-256.

**Difference from CGO.** CGO also chains each cell's tag into the next cell's key, so one changed cell spoils every
later cell at every hop. Here the key moves on with every cell whatever it held. A changed cell is noise to every
later hop, and the circuit ends at its far end. Whether chaining is worth a hash of the whole body per cell is
open.

## 6. Messages

A body a hop recognizes holds:

| Field | Bytes |
|---|---|
| Zeros | 32 |
| Kind (top bit: the message goes on in the next body) | 1 |
| Stream (0 for the circuit itself) | 4 |
| Length of this part | 2 |
| Part, then zeros | up to 969 |

A message longer than a body goes in bodies one after another, with no other message between them (`message.rs`).
The longest is sixteen bodies, 15,504 bytes. A body that is not the next part of the message being gathered ends
the circuit.

**Kinds.**

| Kind | Bodies | What it does |
|---|---|---|
| Extend | 4 | Extends the circuit |
| Extended | 2 | The relay's half back |
| Begin | | Opens a stream to what the data names: a service's address and port, or, at an exit, a host and port |
| Connected | | The stream is open |
| Data | | A stream's bytes, at most one body each, so streams interleave |
| End | | The stream is over |
| Sendme | | The window for more |
| Drop | | Nothing: dropped by the hop it is for. Used to cover traffic and in checks |

**Built and tested (`crates/circuit`, `message.rs`).** A three-hop circuit is built through the handshakes, and a body
reaches each hop it is sealed for and comes back from it.

- A byte changed at the first hop leaves the last with noise.
- A replayed cell and a cell turned back open to nothing.
- Messages over several bodies are gathered.
- A body out of order, too long, or of an unknown kind is refused.

## 7. Circuits in the node

**Who runs a circuit's end.**

- **Relays.** A relay's node runs relay circuits: links, circuit numbers on each, a hop per circuit, cells passed
  on.
- **Clients.** A wallet, or a local proxy that offers SOCKS5 to other programs, runs the client end. The proxy is
  `nlz-router`, a program of its own beside `node` and `wallet`.

**Circuit numbers.** They are chosen by the side that makes the circuit on that link. A relay whose name is the
lesser of the link's two sets the top bit, the other leaves it clear, so the two never pick the same. A relay starts
from a random number and takes the first one free, so a number does not count the circuits a link has carried.

**Built (feature `circuits` of `node` and `peer`).**

- A cell is a peer message of its own (kind 29), padded by the link to 1,024 bytes as every message is.
- `circuit::relay::Relay` is the table: cells in, cells out, and nothing else, so it is tested without a network.
  The node holds one behind a lock of its own.
- A relay extends a circuit only to a node it is linked to whose name a current notice of the chain carries. It
  does not dial out for an Extend; that comes with the node's choice of peers.
- The relay's onion key is the one its packets use (`route`).
- A circuit passes at most eight relays (`relay::LONGEST`, audit #122), as Tor allows eight `RELAY_EARLY` cells.
  Otherwise one client's cell could be carried round the same relays again and again, each pass a circuit with its
  own share of the queue. A relay that extends writes how many relays come before the next one into the last byte
  of the handshake's last part, which the handshake does not fill. The eighth relay refuses to extend.
  - The client's first relay reads 0, and a client that writes more only shortens its own circuit.
  - A relay of an older version reads the byte as padding and sends 0 on, so no protocol change is needed. The
    count then holds from the last relay that keeps it.
- An exit refuses a stream that turns out to reach its own machine at any of its addresses, not only the one
  registered (audit #132): a link from a machine to itself has one address at both ends. A place the exit lists
  may be on its own machine.
- A link that goes ends every circuit with an end on it, and the other end is told.
- Each link has a queue of cells (16,384, about 16 MB) and a thread that writes them. Cells go into the queues
  under the table's lock, in the order their layers were put on, since a hop's keys move on with each cell.
  Within a link's queue each circuit has a line of its own, and the writer takes one cell from each in turn (Tor's
  circuit scheduler, round robin; Tor weighs quiet circuits ahead with EWMA, a refinement for later). A circuit
  that ignores the congestion window waits behind its own cells, not ahead of others' (review finding N12). A slow
  peer holds up no other link (review finding N3):
  - a circuit has a share of a link's queue, its window and 64 cells more, which an honest one never fills. One
    that fills it is closed, not the link: closing a link for one circuit would let anyone cut a client off;
  - a queue that is full, or all queues past 262,144 cells (about 256 MB), close the circuit whose oldest queued
    cell has waited longest, as Tor's out-of-memory handler does (N9). Closing the one with the most would let an
    attacker choose the victim: its own circuits stay small and an honest bulk transfer is the largest. The cells
    are kept in an ordered ledger (`circuit::ages`), so the oldest is found without a scan;
  - a link whose peer takes no bytes for 30 s fails its write and ends;
  - reading is never held back for a slow link (N8): a link that waited for the queues it feeds would let one slow
    peer stall every link that carries a cell for it. The windows and the shares bound what is held.
  The node's own messages (blocks, transactions, notices) are still written beside the queue, under the link's
  lock, not through it: **left**, a change to the node's whole send path.
- `circuit::client::Client` is the client's end, built the same way: it builds a circuit hop by hop and opens
  streams, and refuses an `Extended` it did not ask for (review finding O6).
- Tests build a circuit through three nodes and check that each passes on what it cannot read, and carry 1 MB each
  way on a stream through them to a listed place, within the windows.

**Destroy.**

- A Destroy is passed on both ways.
- A relay ends a circuit when it receives a body it cannot recognize and has no hop after it, a message that is
  broken, or a handshake that fails.

**Limits.** A relay holds at most 8,192 circuits (provisional), handshakes under way included. A circuit lasts at
most 10 minutes for new streams, as Tor's do, and is closed when idle for an hour.

**Flow control** (built, `flow.rs`). A congestion window for each circuit, at most 1,000 `Data` bodies, and Tor's
fixed window of 500 for each stream.

- **Congestion control** (Tor's proposal 324, Vegas; review finding N11). The window starts at 64 bodies and
  doubles each round trip until the round trips show a queue on the path (slow start). Then, once a window:
  - the window over the least round trip, against the smoothed one, is what the path carries; the rest waits in
    queues;
  - under 96 waiting it grows by 16, past 128 it shrinks by 16, past 160 it falls at once to what the path carries
    and 144;
  - it never falls under 64 or passes 1,000, which the far end holds the sender to.
  Tor's exit values (124 to start, an increment of 31, 186, 248 and 310) at half, for cells twice the size
  (provisional). In a simulated path that carries a body each 0.1 ms with 10 ms back, the window settled at 218 and
  the slow link's queue never passed 253, while the path stayed busy 99.9% of the time; a fixed window would keep
  nearly 1,000 waiting there.
- The end that takes a circuit's bodies sends a Sendme for every 16 it has handed on. It carries the layer's
  digest at the sixteenth taken (`Layer::digest`): a hash of a running hash of every body the layer carried and of
  its key. Both ends hold it and no one else, and the far end can make it only by taking the bodies: with the key
  alone it could answer for bodies still on the way and let the sender past its window (review finding N1). One
  with another digest ends the circuit: Tor's authenticated SENDME (proposal 289), which binds the same way.
- One who knows the bytes a stream carries, a file it asked for, could still work the bodies and so the digest out
  ahead: Tor's sniper attack. So each body whose digest is kept, every sixteenth, ends in 16 random bytes in place
  of data (`message::NONCE`; N7).
- A relay says in its log how many circuits it closed for room. Honest circuits closed so mean the windows let too
  much on the way.
- Answering only for bodies handed on keeps what an end holds within the circuit's window, and a sender past it
  ends the circuit (N2). Bodies of a stream that ends are dropped and count as handed on.
- A stream's Sendme comes every 50 bodies handed on to what the stream reaches, so a slow reader there slows the
  sender. A sender past a stream's window ends the circuit.
- A relay holds at most 65,536 bodies (about 64 MB) for all its circuits; past that it closes the circuit whose
  oldest held body has waited longest (N2, N9; provisional).
- At most 256 streams a circuit (provisional).

The minimum round trip is kept for the circuit's life; Tor takes it again now and then, which matters once paths
change under long circuits.

## 8. Streams and what they reach

**Services inside the network** (section 9) are what the network is for: a program offers a port at a key
address, and clients reach it with six hops between them, neither knowing where the other is.

**Exits to the ordinary internet are each operator's choice, off by default**, as in Tor since 0.3.5 and in Nym
and Lokinet. The exit's address is the one blamed for what leaves it, and its operator carries the legal and
provider's risk. A relay that is paid would be paid to draw that.

- An exit opens streams to the open web on the ports its policy accepts (below), and to places its operator lists by
  address and port (`node --exits`, built; provisional). A listed place may be on the machine itself or a private
  network, a service of the operator's own: it is open to every client of the network, and the node says so beside
  it when it starts.
- A place not accepted is refused under the table's lock, before any thread or connection. An exit opens at most
  1,024 streams at once, and 32 on one circuit (review finding N4; provisional): each takes two threads. A stream
  whose name is being looked up or whose place is being connected to counts with the open ones (audit #81): a
  lookup has no time limit of its own, so names under a name server that never answers would otherwise take a
  thread each.
- **Left** (N4): the policy in the relay's signed notice. A client then picks an exit whose policy takes its place
  (today NLZ Router is given its exit by name), and a refusal says nothing a client could not read in the notice;
  today a refusal comes sooner than a failed connection, which tells a client which places are accepted. The
  notice's form is the protocol's, so this waits for a protocol number.
- An exit is never the coin's default.
- Whether exits are paid more is the owner's decision, and open.

**Exits to the open web (the owner's direction, 2026-12-13; built the same day).** An exit "is supposed to allow
you to visit any site on the open web", as Tor's exits do. The limit belongs on names (section 9), not on exits.

- *Where.* Only on rented servers whose host's terms allow an exit, never on the owner's own machines (the Linux
  relay, the PCs): the address of an exit is the one abuse reports go to. The owner's decision (2026-12-13): server
  3 is the one open exit; its host allows "any lawful purpose", privacy tools named, and may end a server on a
  blocklist report, a risk the owner took. Servers 1 and 2 stay relays.
- *What the exit says of itself.* As a Tor exit does on its directory port (`DirPortFrontPage`), an exit answers
  any request at `node --notice <place>`, port 80 of its address, with one plain page: that the address is an exit
  of the Null0z network, a relay for others' traffic, and that its operator cannot see or identify who sent it. It
  names no person; an abuse contact is added once the owner gives one. A program not run as root takes port 80 on
  Linux by the capability its service is given (`AmbientCapabilities=CAP_NET_BIND_SERVICE`).
- *What.* An exit opens a stream to any address and port its policy accepts. A `Begin` names an address or a name,
  and a port. The exit looks a name up itself and tries only a public address it gives, so a name cannot lead it
  into a private range. A `.nlz` name is never looked up on the open web: the exit refuses it, and so does NLZ
  Router before any circuit.
- *Refused always,* as Tor's `ExitPolicyRejectPrivate`: Tor's private ranges (`policies.c`, `private_nets`:
  0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, `::/8`, `fc00::/7`, `fe80::/10`,
  `fec0::/10`, `ff00::/8`; `::/8` holds the IPv4-mapped and NAT64 ranges), with 100.64.0.0/10, multicast and
  broadcast beside them, 192.0.0.0/24 (protocol assignments, a cloud's metadata service among them), 198.18.0.0/15
  (test networks) and 240.0.0.0/4 (reserved) too (audit #82), a 6to4 address judged by the IPv4 one inside it, and the relay's own address, the one
  `--relay` names. Each address a name gives is judged, and the connection goes to the address judged; an address
  written in a form the strict parser refuses (`0x7f.1`, `2130706433`) is taken as a name and judged as it resolves.
  This holds for ports only: an address the operator lists is its own choice. Left: the machine's other interfaces'
  addresses (Tor's `ExitPolicyRejectLocalInterfaces`).
- *The default policy* (provisional): `--exits reduced`, Tor's `ReducedExitPolicy` as Tor 0.4.9.18's source writes it
  (`policies.c`), less two kinds of port. Logins in clear text, which an exit taken over would read: Telnet 23 and
  plain POP3 and IMAP, 110 and 143 (their encrypted forms, 995 and 993, stay). Abuse that brings complaints to the
  host: SSH 22 and RDP 3389, where it is the guessing of servers' passwords, and IRC 6660 to 6669, where it is the
  control of botnets. The owner may ask for any of them back. Port 80 is accepted; NLZ Router's
  `WarnPlaintextPorts` and `RejectPlaintextPorts` are there for a user who wants them. Port 25 is in neither list:
  mail from exits is spam's way out. An operator may list other ports and ranges instead (`--exits 80,443,8000-8100`).
- *Set on the chain.* With protocol 15 the policy is in the bond's entry, signed by the bond's owner (H1), and a
  wider policy waits a day (H2). Until then it is the node's setting.
- *The TLS name gate is gone.* On the open web, a hello naming another site reaches nothing an exit would not carry
  anyway, and the gate cost the open web two things it should keep: TLS 1.2, which it had to refuse (audit #80),
  and real ECH, whose plain name is the CDN's. So places by name, the gate and NLZ Router's list of places were
  deleted with it, and the port policy is the exit's whole rule.
- *Before it: exits by name* (2026-12-13, the narrow start; its code is in the history). An exit listed
  `null0z.org:443` and passed a stream only if every TLS hello on it named that server. Measured then: Chrome and
  Edge 159 through a SOCKS proxy put the site's name plainly with a random ECH extension, secure DNS set or not;
  curl sends no ECH; Cloudflare refused real ECH under the plain name `null0z.org`, with a fatal
  `handshake_failure` (audit #79); and a second hello after a `HelloRetryRequest` had to be read as the first was
  (audit #80).

**Payments do not go as a stream.**

- A wallet sends a payment by a circuit to its third relay, as a stream to that relay's node.
- That relay waits a random 0 to 30 s and puts the payment on its Dandelion++ stem, as `route`'s packets do today.
- The slow first leg is kept. A payment is never matched to its sender by the timing of one fast stream.
- Wallets' reads of the chain go by circuits as streams to a relay's node.
- *Kept apart by kind* (a proposal, the whitepaper's 2.13): a wallet gives each kind of its traffic its own SOCKS
  login, payments, chain reads and payment requests, so NLZ Router's `IsolateSOCKSAuth` (built) never puts two kinds,
  nor a kind and a visit, on one circuit. No new code in the router.

## 9. Services at key addresses

A service is a program reachable inside the network at an address that is a key, as Tor's onion services are.
Neither the client nor the service learns where the other is.

**The address.**

- A service holds an ML-DSA-87 identity key, made from a seed of its own. The coin's node identity
  (`keys::Identity`) is used the same way.
- Its name is the first 32 bytes of `TupleHash256("name"; key)`.
- Its address is `base32(name || checksum || version) + ".nlz"`:
  - the checksum is 2 bytes of `TupleHash256("check"; "service", name, version)`;
  - the version is 1;
  - the result is 56 characters, as Tor v3's.
- The suffix `.nlz` is provisional and the planner's to name.
- What an address commits to is a hash of the key. The key itself, 2,592 bytes, comes in the descriptor.

**The descriptor.** Every period (a day of blocks), the service publishes a descriptor:

- its introduction points (three relays, by name);
- for each, an onion key of the service's own for that point;
- its identity key;
- optionally a `pay` entry: the port at which it answers payment requests (below); a service without one takes none;
- a signature by that key.

All of this is sealed under AES-256-GCM-SIV (RFC 8452) with a key from `TupleHash256(name, period, revision)`. The
revision is carried in the open beside the index, and both are the associated data (review finding R12), so a directory
cannot pass a blob off under another revision. GCM-SIV keeps a repeated nonce from giving the key stream away (review
finding R3), and the revision gives each upload a key of its own. So a directory relay that does not know the address
learns nothing from it, and cannot tie one period's descriptor to the next.

*Restricted discovery* (Tor's client authorization): a service may give its clients a secret that goes into both
the index and the key. A directory, or anyone who knows the address but not the secret, then cannot find the
descriptor or contest its slots.

**Where descriptors go: the directory ring** (Tor's hidden-service directories, rend-spec-v3).

- A directory is a bonded relay that has held its bond for two whole periods and passed the checks of the last
  stretch (section 11). Tor asks 96 hours of uptime and the Stable and Fast flags for its HSDir flag. In 2013 the
  flag needed 25 hours, and six relays whose keys were ground in minutes to land beside a service took every one
  of its directories (Biryukov, Pustogarov and Weinmann). Here the age is the chain's, and a relay cannot join a
  ring it was not bonded before.
- Each period the directories are placed on a ring at `TupleHash256("ring"; relay name, seed)`. The seed is the ID
  of the block 12 blocks before the period begins.
  - Tor takes a shared random value from its nine authorities' commit and reveal (proposal 250), known about 12
    hours ahead; here the chain is the shared randomness, known an hour ahead.
  - A miner biases it only by throwing away blocks it found, a block's reward for each try, and only among relays
    bonded before. Relays' own reveals, as in Tor's commit and reveal, would add a round of messages and a party
    who withholds last; the block ID is kept (review finding R5).
  - The seed is final only as deep as the chain: a reorganization deeper than 12 blocks across a period's start
    changes the ring, and services upload again to the new one.
  - Autonomi places a node at the hash of its key: it cannot choose its place, but it can make keys for nothing
    until one lands where it wants, as the six relays of 2013 did. Here the place hashes a seed fixed after every
    relay in the ring was bonded, so a new key is a new bond and comes too late for that period's ring.
- A descriptor goes to the 4 directories after each of 2 points `TupleHash256("index"; address name, period,
  replica)`: 8 in all. These are Tor's `hsdir_n_replicas` (2) and `hsdir_spread_store` (4).
- Timing follows Tor's: a service uploads when it starts, then at a random time every 60 to 120 minutes, and for
  the next period before it begins. A directory keeps a descriptor for 3 hours after its last upload.
- Clients fetch and services upload over circuits of their own that end at the directory, so the directory sees a
  circuit, not who asks.
- A descriptor is at most 16 kB (Tor's 50 kB). A full one is about 12 kB:
  - the identity key (2,592 bytes) and its signature (4,627);
  - three introduction points with an ML-KEM-1024 key each (1,568).

**What a directory sees, and why it is no list of services.**

- A directory holds pairs: an index and a sealed blob.
  - The index hashes the address name, the period and the replica.
  - The blob is sealed under a key from the address name and the period.
  - Neither reveals the address to one without it, and the next period's index and key bear no relation to this
    one's.
- Tor v3 got this property from blinded keys, against the trawling of 2013 and the snooping directories of 2016:
  - in 2013, shadow relays harvested 39,824 v2 addresses in about two days, for under 100 dollars;
  - in 2016, 1,500 unpublished addresses drew visits from at least 110 directories that read what they held
    (Sanatinia and Noubir, "HOnions").
- **Against enumeration, sealing is as strong as blinding.** In Tor v3 anyone with the address derives the blinded
  key and finds the descriptor; here anyone with the address derives the index and finds it. Without the address,
  neither can be listed or tied to a service or to its other periods. In both, a directory still sees each fetch
  of an index it holds; private information retrieval would hide that (PIROS, ACNS 2022), in neither yet.
- **Where blinding is stronger: checking an upload.** Tor's directory verifies a descriptor under the blinded key
  without learning the address. Here it cannot, so anyone who knows the address of an unnamed service, and not a
  restricted-discovery secret, can contest its slots by work. Against that:
  - a directory keeps at most 4 blobs at an index, each with a stamp of work, and when a fifth comes it drops the
    one with the smallest stamp;
  - a service whose clients find false blobs raises its stamp;
  - the client opens and checks each blob it is given and uses the newest that holds.
- **Open descriptors for named services.** A service found by name (below) is listed by choice. It may publish in
  the open:
  - its outer layer carries the identity key and signature;
  - the directory hashes the key to the address name, remakes the index from it, checks the signature, and keeps
    only what holds.
  Its index cannot be filled. A service with no name stays sealed.
- **Blinding later.** No standard post-quantum key blinding exists:
  - the IRTF draft on signature key blinding (draft 11, 2026-08-23) covers Ed25519, Ed448 and ECDSA alone;
  - research schemes exist for Dilithium (Eaton, Stebila and Stracovsky 2021) and with a quantum random-oracle
    proof (blHelium, ePrint 2024/945).
  The descriptor carries a key type, as the GNU Name System's records do, so one can take this place later.

**How a client checks a descriptor without trusting a directory.**

- The address is the hash of the identity key. A descriptor counts only if its key hashes to the address and its
  signature over the whole holds, so no directory can forge one. A directory can only withhold one or hand over an
  old one.
- Each descriptor carries the period and a revision number that only rises. The client asks the directories of
  both replicas until one holds, and takes the highest revision. A descriptor from another period fails, because
  its key and index belong to that period.
- To withhold a descriptor, an attacker must hold all 8 of its directories, which are placed by a seed no one
  chose before bonding. With a share `s` of the directories, that chance is about `s^8` a period. Holding one of
  the 8 is about `8s`.

**Names on the chain** (a proposal: a consensus change, not built).

An address is 56 characters, and a name is what a person types. Names are optional: a service is reachable by its
address without one, and no address is ever written to the chain.

Until registration opens (the owner, 2026-12-13), one `.nlz` name resolves: the project's own. No other may be
registered, and NLZ Router and the nodes refuse any other `.nlz` name. Exits are not limited by this: they reach the
open web (section 8).

- *Reserved names* (decided 2026-12-14 by the third rule below, provisional; `design/names.md`).
  - *Letters.* A name is `a-z`, `0-9` and `-`, lower case, with no hyphen first or last, and no punycode. A client
    computes no index for anything else, so a name in another script is one no client finds, as a wrong length is.
  - *Labels.* The list draws on the second-level labels of the registrable domains of one dated Tranco list
    (`google.com` and `google.co.uk` both give `google`):
    - the top 1,000 labels are reserved whole, words included (`apple`, `amazon`, `target`);
    - labels ranked 1,001 to 20,000 are reserved unless they are core English words: the 10,902 lower-case words of
      SCOWL's sizes 10 and 20 (release 2020.12.07, English and American lists), pinned by hash as the Tranco file is;
    - nothing below rank 20,000.
  - *A hand list* of the protocol's and special names: `null0z`, `nlz`, `tor`, `onion`, `i2p`, `localhost`, `local`,
    `test`, `example`, `invalid`, `internal`, `home`, `lan`, `corp`, `mail`, `www`, `wpad`, `admin`, `root`,
    `login`, `app`. The hand list wins over the word exemption.
  - *Near misses.* A name one edit from any of the top 1,000 labels of 5 or more letters is reserved too: one
    character added, dropped, changed, or two next to each other swapped. One edit of a 3- or 4-letter label catches
    mostly unrelated short names, and short names already cost 16 to 64 times the base.
  - *How the chain checks it.* The chain sees `w`, never the name, so a near miss cannot be computed at the reveal.
    Every reserved name, near misses included, is listed ahead of time. The protocol's constants hold the SHA-256 of
    each one's `w`, sorted, under the list's date and the SHA-256 of the list it came from. A reveal whose `w` is
    listed is refused. The list is never fetched while running, and only a release changes it.
  - *Not for sale.* A reserved name is not for sale at any price.
  - *Claims.* No one claims a reserved name through DNSSEC: that would put RSA and ECDSA verifiers and a pinned DNS
    root into every node. A grant, if any, is a release-signed list under ML-DSA-87 and SLH-DSA that closes at a
    height.
  - *What it does not stop:* an unlisted brand, a longer look-alike (`google-login`, `mygoogle`), or a name that
    means something in one country only. A `.nlz` name is the same trust as a bookmark.
  - *Measured (2026-12-14).* The data is Tranco list `8PNXV` of 2026-12-13 (30 days from 2026-11-14; CrUX,
    Farsight, Majestic, Radar and Umbrella; registrable domains). The file is 1,000,000 lines, SHA-256
    `df87f69bbdf9de219fce116524326f63cd47c1ed5fca94f278006dd151170480`. Its top 100,000 give 87,745 distinct
    labels of 3 or more characters. The samples stand in for names people want:
    - the 2,048 BIP39 English words (3 or more letters);
    - every three- and four-letter name;
    - the 86,900 real site names ranked 100,001 to 200,000 that the top 100,000 do not already hold.

    | Sample | Exact top 100,000 | And one edit of top 1,000 | And one edit of top 10,000 |
    |---|---|---|---|
    | Common English words, 2,048 | 729 (35.6%) | 804 (39.3%) | 1,083 (52.9%) |
    | Three letters, 17,576 | 3,350 (19.1%) | 5,751 (32.7%) | 14,380 (81.8%) |
    | Four letters, 456,976 | 5,111 (1.1%) | 17,495 (3.8%) | 97,610 (21.4%) |
    | Real site names ranked 100,001 to 200,000, 86,900 | 0 | 1,373 (1.6%) | 6,029 (6.9%) |

    | List | Names | Hashes a node holds | Argon2 to make it, once, at 0.5 s a name |
    |---|---|---|---|
    | Exact top 100,000 | 87,745 | 2.8 MB | 12 core-hours |
    | And one edit of top 1,000 | 636,039 | 20 MB | 88 core-hours |
    | And one edit of top 10,000 | 5,533,818 | 177 MB | 769 core-hours |

    - *The exact list alone reserves a third of common English words:* `bank`, `shop`, `mail`, `news`, `chat`,
      `love`, `home`, `game`, `music` and `photo` are all domains' labels in the top 100,000, while `coffee` and
      `pizza` are free. That works against the registry's purpose: the names people would most want are taken
      from the start.
    - *One edit of the top 1,000 adds little for words* (3.7 points) and costs a node 17 MB more.
    - *One edit of the top 10,000 blocks four in five three-letter names* and needs 177 MB in every node.

    That first rule, the exact top 100,000, is replaced by the one above: the aim is brands, not words. Measured the
    same way, with the words from SCOWL (US spelling, no variants, lower case only; ESDB revision 92f7c7b).
    - Size 35: 38,659 words, SHA-256 `8e60b7dd17984288ffb77d126737aca40754b9557a8ed16a53fefd3115b25c0f`.
    - Size 50: 61,701 words, SHA-256 `35804b81b34e27b2a62a0e8fe71d4e6827f780fc405b123349904742931eca43`.

    Of the 16,696 labels ranked 1,001 to 20,000, size 35 exempts 876 as words and size 50 exempts 1,050.

    | Sample | Size 35, exact | Size 35, and near misses | Size 50, exact | Size 50, and near misses |
    |---|---|---|---|---|
    | Common English words, 2,048 | 37 (1.8%) | 177 (8.6%) | 36 (1.8%) | 176 (8.6%) |
    | Three letters, 17,576 | 933 (5.3%) | 4,035 (23.0%) | 910 (5.2%) | 4,025 (22.9%) |
    | Four letters, 456,976 | 1,058 (0.2%) | 13,879 (3.0%) | 1,036 (0.2%) | 13,861 (3.0%) |
    | Real site names ranked 100,001 to 200,000, 86,900 | 0 | 1,373 (1.6%) | 0 | 1,373 (1.6%) |

    - *A node holds 566,608 names* (size 35) or 566,454 (size 50): 18.1 MB of hashes, made once in 79 core-hours.
    - *Most of what is left blocked of the words comes from near misses* of short top-1,000 labels, not from the
      exact list.
    - *Brands pass as words.* The first labels exempted, by rank, under size 35: `safety` (1,001), `translate`,
      `consultant`, `core`, `wise`, `snowflake`, `fortune`, `battle`, `kernel`, `blackberry`, `one`, `site`,
      `prom`, `rambler`, `notion`, `singular`, `calculator`, `index`, `economist`, `action`, `clerk`, `cam`,
      `typing`, `rat`, `investing`, `ladies`, `elastic`, `escort`, `education`, `winner`, `pusher`, `dynamics`,
      `split`, `sec`, `fox`, `blog`, `excite`, `sun`, `afraid`, `railway`, `home`, `hover`, `sky`, `vice`, `segment`,
      `bookmark`, `football`, `acrobat`, `trip`, `medal` (2,022).
    - Among them are companies' names: Snowflake, BlackBerry, Rambler, Notion, The Economist, Elastic, Fox, Excite,
      Sky, Vice and Acrobat. Size 50 also exempts `admin`, `login` and `app`, which the hand list therefore holds.

    *The third rule, decided:* only core words are exempted, and near misses come from labels of 5 or more letters.
    - *The word list:* SCOWL 2020.12.07, files `english-words` and `american-words` at sizes 10 and 20. The release
      tarball's SHA-256 is `5587667caa20c4891390c2d42dbb4d5c4c3f41bee77af1457ece3ba23fb859cc`, and the joined list's
      is `7aa41508df71131910e42d7a0afa53cf7be7ac213d76ca3754c5293bc307e5dc`. Its generator at aspell.net no longer
      gives size 20.
    - It exempts 518 of the 16,696 labels ranked 1,001 to 20,000.

    | Sample | Exact | And near misses |
    |---|---|---|
    | Common English words, 2,048 | 76 (3.7%) | 121 (5.9%) |
    | Three letters, 17,576 | 950 (5.4%) | 950 (5.4%) |
    | Four letters, 456,976 | 1,105 (0.2%) | 1,539 (0.3%) |
    | Real site names ranked 100,001 to 200,000, 86,900 | 0 | 399 (0.5%) |

    - *A node holds 526,933 names:* 16.9 MB of hashes, made once in 73 core-hours of Argon2.
    - *Reserved again:* Snowflake, BlackBerry, Rambler, Elastic, The Economist and Acrobat. `fox` is reserved too, a
      brand outside the core words.
    - *Free as words:* `notion`, `excite`, `fortune`, `kernel`, `vice`, `sky` and `one`; `home` is a core word but
      stays reserved by the hand list. The first exempted by rank are `safety`, `translate`, `consultant`, `core`,
      `wise`, `fortune`, `battle`, `kernel`, `one`, `site`, `notion`, `singular`, `calculator`, `index`, `action`,
      `cam`, `typing`, `rat`, `ladies`, `education`, `winner`, `dynamics`, `split`, `excite`, `sun`, `afraid`,
      `railway`, `home`, `sky`, `vice`, `segment`, `football`, `trip`, `variety`, `island`, `justice`, `house`,
      `science`, `unity`, `about`, `business`, `script`, `found`, `signal`, `nest`, `umbrella`, `mirror`, `energy`,
      `register` and `customer`.

  - *index:* `TupleHash256("name-index"; w, length)`, with `w = Argon2id(name, a fixed salt, 64 MiB)`, about half
    a second to compute (review finding R4). The chain checks only the hash of `w`, never Argon2;
  - *expiry:* the expiry height;
  - *revision:* the chain's count of changes to this registration, in the open;
  - *sealed part:* under AES-256-GCM-SIV with a key from `TupleHash256("name-key"; name, revision)`, the index and
    the revision as associated data (review finding R12), holding the address name;
  - *controller:* the hash of a one-time signature key (WOTS+, RFC 8391, `n` = 32, `w` = 16) together with its
    public seed and its RFC 8391 address (review finding R11). The owner's wallet makes the key from its seed, the
    name, the *term* (the commit that opened this registration) and the count of changes (review finding R9).

  The length is in the index because the price depends on it. A registrant who claims a wrong length makes an
  index no client computes.

  A record is about 140 bytes; a change adds a 2,144-byte signature. It sits in a shielded transaction, not in the
  4 MB of transparent room (106 one-input transparent payments a block): a transaction that carries a record may have no
  transparent inputs. That is a chain rule, so an owner cannot tie a name to a public address by mistake. Its
  proof sits in the proofs' room like any payment's, and the record adds about 3% to the rest of the transaction.
- *Finding a name.*
  1. The client computes `w` and the index, asks for the record, and opens the sealed part with the name's key.
  2. It fetches the address's descriptor.
  3. The open descriptor of a named service lists its names. A name counts only if the service claims it back, so
     a record pointing at a service that never chose it shows as unclaimed.

  A client asks a relay for the record over a circuit that ends at that relay, which keeps the chain; the relay
  sees an index, not who asks. A wallet that keeps the chain looks it up itself.
- *Enumeration.* The chain holds no names. A name is found only by guessing it, so a name that can be guessed is not
  hidden. Argon2 makes each guess cost half a second and 64 MiB: a billion guesses cost about 16 core-years, once,
  against all names (review finding R13). The GNU Name System (RFC 9498) hides its records the same way. ENS publishes
  names, and 133,000 of them were tied to their owners (Decrypt, 2020).
- *Registering, against front-running.* Two steps, as in Namecoin (12 blocks) and ENS (60 seconds to 24 hours):
  1. *commit:* `TupleHash256("name-commit"; w, controller, salt)`, 32 bytes, in a shielded transaction that pays
     no one else;
  2. *reveal,* 6 to 36 blocks after its commit: `w`, the length, the salt, the record, and which commit it opens.

  The chain checks the commit and the index (review finding R2). A registration stays pending until 36 blocks
  after its commit; until then a reveal whose commit is older replaces it, and at 36 it is final. One who sees a
  reveal in the mempool can only commit later, so loses, and an owner whose reveal is held back has until its
  commit's window ends.
- *Changing and passing on.* One step: a WOTS+ signature under the controller's key over the change (the new sealed part
  and the next controller), about 2.1 kB (review finding R1). What is signed is `TupleHash256("name-change"; network,
  index, term, count, change)` under the key's public seed (review finding R11), so a signature counts for one network,
  one registration and one place in its line of changes. A commit and reveal here would put the secret in the mempool,
  where anyone could take the name once the owner's commit lapsed unmined; a signature shows nothing that makes a second
  one.
  - The signature is over the change, not the transaction: a key of WOTS+ must sign once, and a change resent
    with a higher fee carries the same signature. A change lifted into someone else's transaction does only what
    the owner signed.
  - Each controller signs once and names the next.
  - A one-time key that signs two changes gives away enough to forge a third (review finding R9). The term in the
    key's making keeps a lapsed name registered again from reusing an old key. Beyond that the wallet:
    - reads the controller on the chain and in the mempool, and signs only if no change by it is out;
    - keeps the signed change in its sealed store before it sends it, so a resend with a higher fee carries the
      same signature;
    - and two devices must not change one name at once: each would sign under the same key.
  - Changes carry no expiry; renewal alone moves it, so a stranger's renewal cannot void a change the owner
    signed (review finding R11).
  - The mempool keeps record carriers by the controller they spend, as it keeps payments by nullifier: a carrier
    of the same change with a higher fee per byte replaces the one held, so no one can pin a change behind a
    carrier too cheap to be mined (review finding R10). The new carrier must pay at least 1.25 times the held one's
    fee per byte, so strangers cannot churn the mempool a unit at a time (review finding R14). A block takes one
    change per controller.
  - A wallet restored from its words finds its names and terms again: it keeps their list, sealed, in a note of
    value 0 to itself, as the savings pointer does, and makes a new one at each registration (review finding R15).
  - The circuit is not changed for this (an ML-DSA signature and key would be 7.2 kB).
- *Renewing.* One step, a year at a time, and anyone may pay it, since renewing someone's name harms no one.
- *Price and expiry.* A record lasts a year of blocks (105,120).
  - The price is paid on top of the fee into the relays' pool (the owner's decision, 2026-12-13) and paid out from
    it evenly over the year the name covers, one share each period, so no miner registers for nothing by paying
    itself and no relay operator takes its own share back at once (review finding R8). Namecoin and Handshake burn
    it; burning would shrink a fixed supply.
  - The payout is kept as a running rate: a registration or renewal adds its share a period to the rate from its
    first period and takes it off after its last, two entries a name however long it covers. In a reorganization
    the state's undo reverses both. Nothing is refunded when a name lapses or changes.
  - By length: 3 characters cost 64 times the base, 4 characters 16, 5 characters 4, and 6 or more 1. Names of 1
    or 2 characters are not taken. ENS charges 640, 160 and 5 dollars a year.
  - After expiry, 90 days follow in which only the controller may renew. Then a premium falls from 100 times the
    price to nothing over 21 days, so no one wins an expired name by being first in a block. These are ENS's
    numbers.
  - The base price is the owner's to set: a placeholder until the registry is scheduled.
  - Namecoin's fee was 0.01 coin, and of about 120,000 names, 28 led to real content (Kalodner et al., WEIS
    2015). A price that is not small is the defence against squatting.
- *The owner stays unknown* (review finding R6).
  - The record is paid from shielded notes, and the wallet sends every record's transaction over a circuit,
    so no node sees where it came from.
  - A commit goes in a transaction that pays no one else, so no payment is tied to it.
  - The notes that fund it are old ones, and not the outputs of a shielding the same wallet made, whose public
    side would point back.
  - The controller comes from the wallet's seed by the name and is tied to no address, so coins and controllers
    are never shared across names, which Namecoin's anonymity plan (34C3, 2017) asks for.
  - The host is never on the chain.
  - Registrations and renewals are spread in time: the wallet renews at a random height in the last tenth of the
    year, and commits at a random delay.

  What stays linkable:
  - that some record was made, renewed or changed, and when;
  - its name's length, from the price;
  - one name's records to each other, by the index;
  - and one owner's names to each other, if they are changed or renewed together. The Zcash
  naming service proposed in 2026 publishes the map from names to addresses and carries the sender in a memo;
  here neither is public.
- *The chain's load.* A record is about 140 bytes of state while it lives, so a million names are 140 MB. They
  are dropped when they lapse. A block's records are bounded by its shielded transactions.

**Attacks, and what answers each.**

| Attack | Answer |
|---|---|
| Harvesting addresses from directories (trawling, 2013; HOnions, 2016) | Index and blob are hashes and seals of the address; no address is on the chain |
| Placing directories beside a service | The ring's seed is a block ID; a directory is bonded two periods first; a bond costs `money::BOND` |
| Withholding a descriptor | 8 directories in 2 replicas; the client asks them all; relays are checked each stretch (section 11) |
| Filling a sealed index with false blobs | 4 kept, the smallest stamp dropped; a named service publishes in the open, which the directory checks |
| Flooding a directory with uploads or fetches | A stamp on each upload; each circuit's fetches limited; the relay's queues and `HOLD` (section 7) |
| Flooding a service's introduction points (Tor's network, June 2022 to May 2023) | Stamps of work the client chooses, the largest answered first (Tor's proposal 327; below) |
| Locating a service through its guard | Vanguards (below) |
| Squatting names | A yearly price by length; expiry; the price goes to the relays' pool over the year, not the miner |
| Guessing names from the chain | Argon2id, half a second and 64 MiB a guess |
| Front-running a registration | Commit, then reveal 6 to 36 blocks later; an older commit's reveal wins until 36 |
| Taking a name from a change seen in the mempool | A one-time signature over the change; nothing shown makes a second |
| Forging from a key that signed twice | The key from seed, name, term and count; the wallet signs once, keeps what it signed, and checks the chain and mempool first |
| Pinning a change behind a cheap carrier | The mempool keeps carriers by controller; 1.25 times the fee per byte replaces; one change per controller a block |
| Sniping an expired name | 90 days for the controller, then a premium that falls over 21 days |
| Listing all names | The chain holds indexes and sealed parts; only guessed names can be confirmed |
| Tying an owner to a payment | Shielded payment, no transparent inputs, a controller from the seed tied to no address |
| A miner refusing registrations | Any miner may include the reveal within its 36 blocks |
| Replaying an introduction | Each introduction key keeps the introductions it saw for as long as it lives |
| Growing the chain's state | Records lapse; about 140 bytes each |

**Introduction and rendezvous.**

1. The client builds a circuit to a rendezvous relay R and gives it a 32-byte cookie.
2. It builds a circuit to one of the service's introduction points and sends it: R's name, the cookie, and the
   client's half of a handshake with the service's onion key for that point.
3. The introduction point passes this to the service over the circuit the service keeps to it. The service keeps
   every introduction it took under that key for as long as the key lives and drops one it saw (review finding
   R7), as Tor's replay cache does.
4. The service builds a circuit to R and sends the cookie and its half of the handshake.
5. R joins the two circuits.
6. The client and the service now share a hop of their own, end to end: 6 relays between them.

This is Tor's rend-spec, with this document's handshake in place of hs-ntor.

**Against floods.**

- The client's introduction carries a stamp of work whose size the client chooses.
- The service answers the largest first, as Tor's proposal 327 does (on since tor 0.4.8, Equi-X).
- The descriptor suggests the size.
- The coin's stamp is SHAKE256 and not memory-hard: a GPU computes it far faster than a phone. A memory-hard puzzle
  would be better.
- Tor's own scheme can be inflated for all clients at about two dollars an hour ("Onions Got Puzzled", USENIX
  Security 2025). A service's effort must fall back quickly once an attack ends. As in Tor:
  - the defence sleeps until load comes;
  - the suggested effort is set again every 300 s, and cut to two thirds when the queue is short;
  - a full queue drops its lower half;
  - each stamp is bound to a seed that changes every two hours and to the service, and nonces seen are
    remembered.
- Tickets instead of work, anonymous and rate-limited, would be better for phones. None is post-quantum and
  practical: the IETF's rate-limited token (ARC) was set aside in July 2026 for want of post-quantum
  unlinkability, and lattice tokens are 4 to 175 kB.

**Vanguards.** A service keeps four second-hop relays for a week (Tor's vanguards-lite, proposal 333), so that
guard discovery, which located an onion service in 2024, takes weeks and not hours.

**Paying a service** (a proposal, the whitepaper's 2.12; not built). A link `nlz:name.nlz?amount=&memo=` is opened by
NLZ Router and handed to the wallet. The wallet asks the service, over a circuit and at the port its descriptor's
`pay` entry names, for a payment request: a fresh address from a batch made beforehand, the amount, the memo and an
expiry, signed by the identity key the service's address hashes. The service's server holds view keys alone, never
a spend key. A service with no `pay` entry takes no requests.

**Stored sites** (a proposal, the whitepaper's 2.11, the Autonomi items A4 to A6; not built). A site with no
server of its own is stored by relays:

- Chunks of at most 1 MiB, each sealed under AES-256-GCM-SIV with a key from `TupleHash256("chunk-key"; name,
  revision, i)`; a chunk's place is the hash of its sealed bytes. A manifest's root is named by the name's record
  alone, since descriptors lapse. A restricted site seals its chunks with its clients' secret too.
- Each chunk is held by the 4 relays nearest `TupleHash256("store"; chunk, term)` on a ring seeded each 30-day term
  among relays bonded before it. Withholding a chunk takes all 4 of its holders, about `s^4` a term for a share `s`.
- *The check.* A checker asks a holder for a range of the chunk chosen by a nonce, and it must answer within a
  deadline shorter than a fetch from another holder over a circuit, judged as probes are (section 11). This makes
  passing without holding cost a fetch per check, which the pay can outweigh. It is not a proof of storage: a holder
  that fetches fast enough from another passes.
- Fetches go over 2 or 3 circuits at once. The publisher pays, 10 MB a name-year at the name's price, into the
  relays' pool: 100,000 names are about 0.67 GB a relay at 6,000 relays and 4 copies.

## 10. The website as a service

The site is the first service. Its static files are served by `nlz-router` on the public test network, and its address
is put on the clear site beside the explorer's figures.

The explorer adds what the chain already shows:

- relays registered;
- notices current;
- the share of checks passed each period, only from protocol 15, when checks measure relaying (audit #64 and #65;
  `design/positioning.md`);
- once circuits run, circuits and cells a relay reports of itself, labelled as reported.

The site's wording follows `design/positioning.md`: nothing is called running until it runs on the public test
network.

## 11. Checking a relay

Protocol 13's checks have weaknesses (audit #64):

- each check is a direct request the relay answers itself, from a checker it can name, at a time it can expect;
- so a relay can pass every check and drop all other traffic.

**Goal.** A relay is to be paid for passing cells on. A check must be a circuit the relay cannot tell from a
client's. The relay must pass the check's cells on, not answer them. The check must give a receipt the checker can
verify and a report can cite. This section is the measurement side; its last paragraph lists what protocol 15
puts in consensus.

**The secret draw** (review finding O4: a fixed number of checkers, not an average).

- Each relay commits, in its first report of a period, to the end `h_n` of a hash chain
  `h_{i-1} = TupleHash256("lot"; h_i)` over its own secret seed.
- For stretch `s` of the period, it uses `h_{n-s}`.
- The stretch's seed is `TupleHash256("lot"; the ID of the block 10 before the stretch, every checker reveal in
  reports at least 10 blocks deep at that block)` (review finding S8). The reports are settled before the stretch,
  so the set cannot change with it. A miner working with checkers could otherwise grind the lots by throwing blocks
  away. If a last-moving miner can still steer `b` bits of the seed, by withholding its block or its own reveal,
  the chance of capture is at most `2^b` times the figures in "The bound". No delay function is used.
- Checker C's lot for relay R in stretch `s` is `v = TupleHash256("lot"; h_{n-s}, the stretch's seed, name_R)`.
  C probes R when `v < T`. `T` is set so each relay is drawn by 12 checkers a stretch on average (provisional).
- No one, R included, knows C's draws before C reveals `h_{n-s}` in its report of the stretch. Anyone can then
  check the reveal against the commitment and the draw against the block. C cannot choose whom it checks, and R
  cannot know who checks it.
- **k = 5.** Of the checkers drawn for R, the five with the lowest `v` are the ones counted (provisional). They are
  five different relays, so the draw is without replacement.
  - With 12 drawn on average, fewer than 5 are drawn in 0.76% of stretches. Then the stretch counts neither for
    nor against R.
- **Withholding** (review finding S5).
  - A report that leaves out any relay its revealed seed draws is invalid, and each relay left out is a failed duty
    of the checker's.
  - A slot withheld stays one of the five: the sixth lot does not come in. It is filled with the stretch's median of
    all relays' scores, so withholding can only pull R toward the middle, never toward a chosen end.
  - A later reveal fixes every earlier draw of the period, so a report held back is found out. Sending no report at
    all costs at least what a failed duty costs.

**Which positions are probed** (review finding O3). A relay could pass probes in one position and drop traffic in
another. So every position that is paid is probed in a way the relay cannot tell from real use, and a position that
cannot be probed that way is not paid for.

| Position | Probe | Paid |
|---|---|---|
| Middle | C's relay, then R, then X (below) | Yes |
| Rendezvous | C's client end reaches a real service of C's through the normal introduction, with R as the rendezvous (below) | Yes |
| Last hop to a relay's node (payments, chain reads) | Not yet: R holds the chain itself, so the answer would not prove R passed anything on | No, until a probe that R cannot answer alone is designed |
| First (guard) | None: R sees the probe come from a relay's address, which the chain lists | No |
| Introduction point, descriptor directory | Not yet | No |
| Exit | None: the destination would have to be one the checker controls | No |

- A relay that drops clients in the first position and passes relays' circuits keeps its pay. Its clients find it
  out by their own count of failed circuits (path bias) and leave it. That gap is stated, not closed.
- **Open: a probe of the first position.** The gap is to be closed, not only stated: a relay is not to gain by
  refusing clients. No probe is built until this is designed and reviewed. The idea to weigh is checkers that are
  also ordinary clients: a checker keeps R as its guard for real circuits of its own, from an address the chain
  does not list, and its receipts come from its own far end, as in a middle probe. Whether R can notice them:
  - **The address.** It must not be the checker's relay's, nor near it. An address from the same /64 or /24, or
    the same provider, ties it to a listed relay. Across checkers the addresses must also vary in provider and
    kind (homes, phones, other hosts), or a guard learns the few providers checkers use. Each checker then needs a
    second address of another kind, which costs it.
  - **What it does.** The whole of the checker-client's use, not only its probes, must be shaped as a real
    client's: when it is on, how many circuits it builds, what its streams carry.
  - **How long it stays.** A real client keeps its guard for 60 days; a checker drawn for one stretch and gone the
    next is a pattern a guard can keep count of. So a checker would draw its guard as any client does and keep it
    as long, and its probes would be a part of its circuits through R that the secret draw picks. A relay would
    then be checked in the first position only by checkers who drew it as their guard, few at a time.
  - **How many.** A guard that drops clients must drop most of them to gain. If checker-clients are a fair share
    of its new clients, it cannot drop new clients and spare the checkers. On a small network they would not be.
  - **What a checker's report could show.** Only its own circuits; with one guard, it is one witness. Scores would
    need many such witnesses over a period, not five a stretch.

  - **The main harm is not pay.** A guard that drops clients selectively, sparing circuits that go to relays of
    its own owner, pushes clients to build again until they use a path it watches end to end: denial of service
    used for denial of security (Borisov, Danezis, Mittal and Tabriz, CCS 2007). Today's defence is the client's
    path-bias count. It is what bounds the harm: a client leaves a guard whose circuits fail more than others'.

  Until it is designed, pay depends on the middle and rendezvous positions alone. Refusing clients then gains a
  relay only the load it does not carry, and costs it the clients its path-bias count drives off.

**The middle probe.** Probes test one relay at a time and never blame a whole path: Nym's first network monitor did,
and a few cheap relays inside its trusted set could push honest ones out (Cao and Green, PoPETs 2026).

- C builds a circuit whose first hop is its own relay, then R, then a third relay X drawn evenly, as a client draws
  one. C's client end runs inside its relay, so no hop but its own sees the checker's address.
- R sees a circuit from a relay to a relay, as it sees any client's middle hop. Nothing marks C as R's checker,
  since the draw is secret.
- Over the circuit, C's client end sends bodies sealed for X: a request of 1 to 4 bodies and, at a client's pace,
  20 to 400 more (provisional), as a stream would be.
- One probe in four is a transfer (review finding S4). It starts as any stream does, with a request of 1 to 4
  bodies, then sends as fast as the window lets it a number of bodies drawn log-uniform from 100 to 10,000. The
  time from the first body to the last Sendme is its throughput.
- Every other probe gives a latency: the time from its first body to its first Sendme. A relay that served bulk
  circuits ahead of interactive ones would lose on this what it gained on throughput.
- Each probe starts at a time drawn evenly over the whole stretch, from C's seed.

**The rendezvous probe** (review finding S3). Joining two circuits of its own at once would give C away: a real
service's circuit comes to the rendezvous after the introduction's round trip. So C runs a real service of its own,
with its own descriptor, and its client end reaches it as any client does:

- its client end picks R as the rendezvous and goes through one of the service's introduction points;
- the service's circuit to R is built after the introduction comes, as any service's is;
- path lengths and the choice of hops are those of section 9, and C's own relay is never next to R;
- traffic goes both ways, shaped as streams are: requests, answers, pauses.

Bodies sent on one circuit come out of the other under a hop only C's two ends hold. R joins and passes them as it
does any pair, and it cannot make them up.

**The receipt.** Two things come back that only the far end can make, and both pass R twice:

- in a middle probe, X's half of the Extend handshake, whose confirmation is a hash of secrets only X and C hold;
- X's Sendmes, or in a rendezvous probe C's own end-to-end Sendmes. Each carries the digest of the acknowledged
  body: a hash of the running hash of every body the hop opened up to it and of the layer's next key
  (`Layer::digest`), which only a hop that received each of those bodies can make.

So a passed probe proves to C that R passed every body on and every answer back, without R or X doing anything they
do not do for every circuit. A probe passes when the confirmation and every Sendme due come back within 30 s.

**Blame by pair.**

- A failed middle probe may be X's fault and not R's.
- C's report lists each probe with its X (the relay's place in the registry, 2 bytes) and whether it passed.
- After the stretch, every X's rate as a far end is known from all reports. A probe through R to an X whose rate is
  below the median of all far ends is left out of R's count. Failures that follow X are X's; failures that follow
  R across many X are R's.
- X cannot pick out R's probes from R's other circuits, but it sees that a circuit came from R. An X that drops only
  what comes from R keeps its own far-end rate near the median, so the pair rule does not leave it out (review
  finding S1). That is bounded below, by the band and by X's own score.
- **X's score** (review finding S7). A relay's score is `m × e^FAR`: `m` is the median of its five checkers' shares
  of middle probes passed, and `e` is its pass rate as a far end over all reports of the stretch. Far-end probes
  come from every other relay's checkers, not from its five, so the median-of-five rule does not cover them and they
  enter by this product. `FAR` is one named constant, 1 to start (provisional): if the cost below proves too small
  to deter, it is raised.
- So dropping as a far end costs X something, though little at `FAR` = 1: about one part in as many relays as
  there are, for each relay it drops behind. The same rule prices an X that drops everything to push its rate under
  the median and take its partners' failed probes out of the count.
- **The reverse route** (S7). A party's relays as middles can drop circuits extended to a chosen X and lower X's
  far-end rate by about `f`. So the pair rule runs both ways: a far-end failure behind a middle whose own middle
  rate is below the median is left out of X's count. What is left is bounded as the far-end route is below.

**The report.**

- C's report of the stretch names, for each R it was drawn for, its probes with their X, which passed, and the
  transfers' throughput.
- After the reveal, anyone can recompute which probes were due and when. Only C saw what came back. So a report is
  C's word, signed.
- R's score for the stretch is the median of its five counted checkers' shares of probes passed, its probes as a
  far end included. Pay compares it with the median of all relays' scores in the stretch, not with 100%:
  - at 90% of the median or more, full pay;
  - below, pay falls linearly with the score, to nothing at a score of nothing.
  - So a relay may drop up to about a tenth of what it carries and lose no pay. The band is what keeps one bad far
    end, or a few, from costing an honest relay anything.
  - No power of a score: Nym picks relays by their performance to the 20th power, which turns a small gap into
    exclusion.
- R's weight for paths (section 2) is the median of the five checkers' throughputs, lowered by its latency against
  the median relay's, capped at 4 times the median relay's, and the weights of one /16 group capped at 5% of all.
  Throughput is measured by probes R cannot tell from clients' circuits, so R cannot raise it for probes alone.

**The bound.** Moving a median of five needs three of the five. If a party holds a share `f` of the checkers, the
chance that it holds three of R's five in a stretch is:

| f | 5% | 10% | 20% | 30% |
|---|---|---|---|---|
| Three or more of five | 0.12% | 0.86% | 5.8% | 16% |
| Pay a chosen relay at the median keeps in every stretch, framed by far ends | 100% | 100% | 89% | 78% |

- **By checkers.** A party with `f` of the relays can frame a chosen relay in the share of stretches of the second
  row, and cost it that share of its pay. It cannot choose which stretches.
- **By far ends** (review finding S1). The party's relays are about `f` of every relay's far ends, drawn evenly. If
  they drop only what comes from R, R's share of probes passed falls by about `f` in every stretch, and its pay is
  `(1 - f) / 0.9` of full when that is below 1: the last row, for a relay whose score is otherwise at the median.
  Below 10% the band takes all of it. It costs the party only traffic it is not paid for and a small part of its
  own score. The same bound holds for X framed by middles (the reverse route).
- **The band.** It must take in honest relays' natural spread of scores and `f` together, so 90% is a placeholder.
  It is set from the spread measured on the test network once probes run (section 15).
- A relay that buys checkers to pass it needs the same majority, and the same share.
- Above 30%, a party controls this as it would control paths.

This follows the "secret shopper" design of Diaz, Halpin and Kiayias (arXiv 2406.06760, 2026), with a hash chain
committed on the chain in place of a VRF. The hash chain needs no assumption beyond the hash, and none from
elliptic curves.

**What this does not check.**

- **Content.** A probe's bodies are padding to X. A relay that could read them would see that. None on the path
  can: only X opens them, and X sees R before it, as for any client.
- **Two relays of one owner.** If C's first relay and R share an owner, they can see the probe's circuit come from
  a relay and go to one, and only probes and other relays' circuits do that. The draw of C as a checker is what
  makes this rare: `f` of the time for a party with `f` of the relays.
- **One machine under many names.** No key binds a machine: many names' keys may sit on one box, reached through
  forwarders at many addresses, and their checks pass, because the box does pass the cells. It gains no pay for
  each coin bonded, and each name costs a bond, but it weakens the 5% for each /16, which counts the forwarders'
  addresses and not the box's. P3's weight by bond, families and that 5% are what bound it today.

**Where a relay is, by the time to it (proposed, provisional; the Cryptographer's check of 2026-12-13).**

- In a middle probe C's relay is the hop just before R. It times its `Create` to R and R's `Created` back: one
  round trip on that link and R's decapsulation, about 0.1 ms. The report carries the least such time of the
  stretch as data. Nothing is paid on it.
- **One place.** Each name has a profile: its least times from the same checkers, at least 5 of them in different
  /16s over a period. Two names are one place when their profiles agree, each time within 1 ms of the other's from
  the same checker. One time alone says only that two relays are as far from one checker, which many relays far
  apart are. Light in fibre goes about 100 km and back in 1 ms, so one place is a city's data centres, not one box.
- **What follows from it (provisional).** A path builder never puts two names of one place in one path, which also
  keeps a watcher of one city's networks from seeing two hops of one circuit. One place together takes at most 20% of
  the weight, a looser cap than the 5% of a /16 or a family. Relays gather in a few cities, as Tor's do, and 5% a
  city would cut most of the network's room.
- **What it does not catch.** A box behind forwarders far apart: each name's time carries its forwarder's trip to
  the box and back, so the names spread apart. The detour shows as time, though. Every path through such a name
  is slower by at least the trip, and the weights' latency cap (protocol 15's weights) weighs it down. It bounds
  how far the box is, not whether it is shared.
- A checker may report a false time. The median of a name's checkers in different /16s is taken, as for its
  score, and the times change no pay. A relay that holds back its `Created` to seem elsewhere pays for it in its
  own latency weight.

**Consensus side (protocol 15, Coin's).**

- The commitment to `h_n` in a relay's first report of the period, and the reveal in each stretch's report.
- The stretch's seed: the block 10 before it, hashed with the reveals in reports at least 10 blocks deep there.
- The count of the five lowest lots; a withheld slot filled with the median; a report that leaves out a drawn relay
  invalid, and each omission a failed duty.
- The pair rule both ways, and a relay's score `m × e^FAR` with `FAR` one constant.
- The median against the median, with full pay from a band set from measurement (90% until then).
- The weights, with throughput, latency and their caps, on the chain.
- Route layers bound to the relay's name (audit #78): a `route` layer's secret hashes the relay's name with its
  onion key, as a circuit hop's does (`circuit::handshake::joined`). A relay finds the next hop by the name its link
  proved, as circuits do. Until then a bonded relay could pass its checks on another relay's answers without
  running. The stopgap, Coin's: a node refuses a notice whose route key another relay's notice holds.

Until protocol 15, paths are drawn evenly and the share of checks passed is not shown as a measure of relaying.

## 12. Packets and circuits, side by side

`crates/route`'s packets carry one ML-KEM-1024 ciphertext for each hop, as every post-quantum successor of Sphinx
does: KEM Sphinx (Katzenpost), Outfox (Nym, 2024) and the proposals for Lightning. A KEM ciphertext cannot be
re-randomized the way Sphinx's one group element is.

| | Header | Cost |
|---|---|---|
| Outfox, three layers, at ML-KEM-1024 | 6,592 bytes (computed from its formula) | One decapsulation a hop; 244 µs a hop at ML-KEM-768, measured by its authors |
| A Lightning onion, at ML-KEM-1024 | About 1.7 kB a hop | |

That is the right cost for a payment, which is sent once and may wait. A stream cannot pay a header of kilobytes
and a decapsulation for each relay on every packet. It needs a circuit: one handshake a hop, then cells under
symmetric keys alone (HORNET, Tor).

Both use the one onion key a relay has: packets for a payment's slow first leg, circuits for streams and services.
From protocol 15 both bind the relay's name into each hop's secret (section 11, audit #78; circuits already do).
The packets keep the audit's fixes (#45 to #47), done by Coin, and a replay cache keyed on the hash of the KEM
ciphertext, as KEM Sphinx's is.

## 13. What the coin does for the network, and the network for the coin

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

## 14. Order of building

1. `crates/circuit`: **built** on the branch `network`.
2. Circuits in the node, behind the feature `circuits`: **built** on the branch. Cells between nodes, Create,
   Extend, Destroy, forwarding and the limits, tested and measured with three nodes in one process. Left: the daily
   onion key, a relay dialling the next hop it is not linked to, and a live test of three nodes on separate ports.
3. Streams and flow control: **built** on the branch, with exits to listed places. The program `nlz-router` with
   SOCKS5: **built** (section 18). Left: payments by circuit to the stem.
4. Services: addresses, descriptors on the ring, introduction, rendezvous; the site as the first service.
5. Probe checks: Coin's protocol 15 builds the draw and reports on them.
6. Steady-rate links, then congestion control.
7. Exits, opt-in.

Audit findings #45, #46 and #47 on `route` are the live packets'. The cells do not repeat them:

- one size;
- the kind is inside the authenticated body;
- a replay opens to noise;
- no length shows a relay its place.

#45 is fixed on `route` for protocol 15 (2026-12-14), as the cells do it:
- *Kind and size bound.* Each layer's head is sealed under the packet's kind (one-way or asking for an answer)
  and its size as associated data. The sender picks the size before wrapping, and every hop re-pads to it. A relay
  that pads a packet to the next size, trims it, or hands it on as the other kind makes the next head fail to open,
  so the packet is dropped. That leaves no mark for the last node to know it by, and dropping it was always in a
  relay's power.
- *Answers' chunks once, in order.* A way back passes chunk `n` only if it is the next it expects. So a relay's
  cover never covers two chunks under one number, which would show their difference, and the key's stream, to
  whoever saw both. A way is dropped after `CHUNKS` chunks or at `BACK` (120 s). A relay cannot see where an answer
  ends: only the sender opens its first chunk.
- *The sender checks.* A chunk past the length the first chunk gives, or one number twice, is the path's fault, and
  the wallet drops the path rather than wait.
- *Replays.* A node remembers each packet that opened, by the first 32 bytes of its layer's sealed secret, for at
  least `BACK`, up to 65,536 (2 MB). When all are younger, a new packet is dropped rather than one pushed out, so
  none can be sent again while its answer may come. Filling the list takes about 550 packets a second that open.
- *Not closed, as in Tor:* a last node and an entry working together can still signal by the number and timing of
  chunks: correlation, not a mark on the bytes.

## 15. Speed

**Measured** (release build, one desktop processor; three nodes and one client in one process, linked over
loopback by the coin's encrypted link; `circuits_measured` in `crates/node`):

| What | Measured |
|---|---|
| Building a three-hop circuit (three handshakes, Create and two Extends) | 2.3 to 2.7 ms, median of 50, three runs |
| A cell's round trip through all three | 0.27 to 0.31 ms, median of 50 |
| One client's circuit, cells a second through three nodes | 21,600 to 22,900 cells/s, 22 to 23 MB/s of bodies |
| One link, cells a second | 69,400 to 72,800 cells/s |
| 100 circuits held, cells sent round all of them | 23,800 to 24,600 cells/s; built at 2.3 to 2.5 ms each |
| 1,000 circuits held (one link's most), the same | 23,600 to 25,000 cells/s; built at 2.3 to 2.4 ms each |
| The layer, one hop, one core (section 5) | about 120,000 cells/s, 123 MB/s |

Over the internet a build costs three round trips to the guard, two of them longer by one hop and then two, as in
Tor. The computing in it is about 0.15 ms a hop (section 4). A cell's round trip is the path's latency.

**Four limits, and what is done about each.**

1. **The link's ceiling.** The steps of section 3 stopped at 1,024 cells a second, about 1 MB/s a link, well below
   what a link carries. They now go up to 65,536 cells a second, just under the measured ceiling of one link, and
   move up within about a second of a queue forming and down only after ten minutes. A link pads to the step it is
   on, so after a burst it sends the fast step's Pad cells for ten minutes before it steps down. That is the price
   of not showing when a burst ended.
2. **Paths drawn evenly.** A slow relay drawn as often as a fast one slows every circuit through it. From protocol
   15 paths are weighted by the throughput the probes measured, capped at 4 times the median relay and at 5% for a
   /16 group (sections 2 and 11).
   - The cost in privacy: a relay with a larger weight is on more circuits, as in Tor. The caps bound that.
   - Weights from what a relay says of itself are not used.
3. **Guards that stay slow.** A client keeps its guard for 60 days. It does not replace a guard because circuits
   through it feel slow to the client.
   - Why: a party that can slow a guard, or the client's link to it, could then make the client draw again, and
     again, until it draws a guard of the party's (Borisov, Danezis, Mittal and Tabriz, CCS 2007). Each draw is a
     fresh chance for the attacker.
   - A guard is replaced early when the chain says so: its measured weight falls below a quarter of the median for
     two periods running, or its notice lapses, or its bond is gone. Those are the same for every client, so no one
     can steer one client's guard.
   - It is also replaced when it is down, or fails the client's path-bias count, but no more than once a week for
     those reasons together. A third failure in that week leaves the client with no circuits rather than a fourth
     guard, and the client says so.
   - *Launch guards* (built 2026-12-14, `peer::launch`). Until 2027-12-14 00:00 UTC a client's guards, and the
     wallet's first relay, come from a list compiled into the signed release, so its ML-DSA-87 and SLH-DSA signatures
     stand behind it.
     - A guard is drawn from the list by operator, evenly, and then one of that operator's relays, so one operator
       with many relays does not hold most clients' first hops.
     - A kept guard not on the list is dropped.
     - If none on the list counts, is apart from the exit and answers, the client stops: it fails closed rather than
       draw another relay. The wallet then sends nothing through relays.
     - `EntryNodes` still names guards by hand, with its warning.
     - The public test network's list is the project's four relays: servers 1 to 3 and node 5. With server 3 the
       exit, a client keeps three guards apart from it, and its first hop is the project's own.
     - One operator's relays are kin (`peer::launch::kin`) and never two hops of one path; `peer::apart` adds that to
       one relay, one bond and one /16, for the router and the wallet alike, and every hop is drawn apart from those
       before it (audit #105). So that a path can be made of the project's relays, the test network lists each as an
       operator of its own. That label is for the draw alone: all four are the project's, nothing counts them as
       independent operators toward a share cap or a claim of so many operators, and the test network's claim stays
       that the first hop is the project's own.
     - The wallet's circuit draws its first relay by the same rule (#106), and the wallet reads the rule's end by the
       chain's time, `chain::End::earliest`, not the machine's clock, which can be set ahead (#107). The router has no
       chain and keeps the clock.
     - Other builds have an empty list and no launch rule.
     - The guard's position weight of 1.5 in relays' pay never enters this draw.
4. **The cell's size and the handshake's weight.**
   - Cells stay 1,014 bytes in a 1,024-byte link message: twice Tor's, since an ML-KEM-1024 handshake would take
     seven of Tor's cells. A web page costs fewer cells, and a short message wastes at most one cell.
   - The handshake is ML-KEM-1024's own size, 3,136 bytes out and 1,600 back, 4 cells and 2 a hop. The extra cells
     cost transmission time only, a few microseconds a hop at the link's measured rate.
   - The build is off the user's path. A client keeps a built circuit ready, as Tor keeps spare ones, so a new
     stream waits for a Begin and not for three handshakes.
   - Sending the whole path's handshakes at once, as one packet with a layer for each relay, would save two round
     trips. It would give every relay a ciphertext for each later hop to carry, as `route`'s packets do. Not done
     while a ready circuit takes the build off the user's path.

How many circuits a relay holds does not slow it: 1,000 at once carry cells as fast as one (three runs each,
`many_circuits_measured`). Those circuits come from one client over one link.

**To measure once probes run.** The spread of honest relays' scores on the test network, stretch by stretch: the
band of section 11 (full pay from 90% of the median, a placeholder) is set from it.

**Measured live, three nodes on one machine** (2026-12-13; the test network's build, three separate `node`
processes on loopback ports, the relays registered by bonds on their own chain, the exit listing one local web
server, the `nlz-router` program as the client, `curl` through its SOCKS5):

| What | Measured |
|---|---|
| Building the circuit (the client program's own count, two runs) | 3.5 and 5.3 ms |
| A 10 MB file through three relays, six runs over two builds | 0.47 to 0.72 s: 14.5 to 22.4 MB/s, the bytes the same |
| Four 10 MB files at once on one circuit | 1.73 to 1.87 s each, about 21 MB/s together: the circuit's window is shared |
| Two clients, a circuit each, a 10 MB file each at once | 0.60 s each, about 33 MB/s together |
| A small page, request to first byte, warm | 4.9 to 6.4 ms (27 ms once, 108 ms on the server's first answer) |
| A place the exit does not list | refused, the SOCKS5 answer 5 |

The relays' bonds went to the chain as the wallet's transactions by the relays' own packets (`route`). Nothing
broke; the one failure was the test's own, a second client given the web server's port.

**Again with congestion control** (the same machine and chain, 2026-12-13; the window from 64 bodies with a
Sendme each 16, a link's queue in lines served in turn, the client asking four nodes, a fourth plain node added):

| What | Measured |
|---|---|
| Building the circuit, two clients | 4.1 ms each |
| A 10 MB file through three relays, three runs | 0.59 to 0.68 s: 15.4 to 17.9 MB/s, the bytes the same |
| Four 10 MB files at once on one circuit | 2.42 s, 16.5 MB/s together |
| Eight at once on one circuit | 4.76 s, 16.8 MB/s together |
| Two clients, two files each at once, two circuits | 1.51 s, 26.4 MB/s together |
| A small page, request to first byte, warm | 5.0 to 5.8 ms (109 ms on the first) |
| Circuits closed for room (each relay's log) | none |

Within the earlier range for one file. On loopback the round trip is a fraction of a millisecond, so the window
does not bind; what it changes shows only on a slow path, which loopback does not have. The run found one fault:
a relay that dialled its own address, which a node does once it learns that address from a peer, forgot its own
notice when it dropped that link, so other nodes stopped listing it. Fixed in `node` (a test,
`a_relay_that_dials_itself_keeps_its_own_notice`). Asking several nodes is what showed it.

**Over the internet** (2026-12-13; the same build on its own chain and ports, apart from the public test network:
four relays, three rented servers in three networks and one computer on a home line, each registered by a bond;
the exit listing a web server on its own machine; clients on a desktop computer and on one of the servers). Round
trips: client to guard 59 to 122 ms, between the servers 25 to 107 ms. A plain copy of the same 10 MB file from
the exit's server to the desktop took 4.3 s (2.4 MB/s).

| What | Measured |
|---|---|
| Building the circuit, eleven circuits | 0.72 to 1.80 s (most 1.1 to 1.6 s) |
| A small page, request to first byte | 1.1 to 2.0 s; 0.61 s with the guard on the client's own network |
| A 10 MB file, one stream | 21 to 28 s (0.37 to 0.50 MB/s) with the guard 122 ms away; 10.3 s (1.0 MB/s) with the middle 25 ms from the exit; 12 to 16 s (0.66 to 0.85 MB/s) from the server; 3.9 s (2.7 MB/s) with the guard on the client's own network |
| Several streams on one circuit | 4: 0.62 MB/s together, 8: 0.78 MB/s (the far guard); 4: 1.17 MB/s; 6: 0.96 and 1.26 MB/s |
| Six circuits at once from two machines, two 10 MB files each | 120 MB, every file the same: 2.10 MB/s together at one machine, 3.08 MB/s at the other |
| Circuits closed for room (each relay's log) | none |
| A relay's memory with `--lean` | about 270 MB at start, 100 to 485 MB through the run |
| A relay's processor time | 21 to 51 s each over five and a half minutes in which about 200 MB went through the exit; load under 1 |

A stream's window, 500 bodies (about 485 kB), lets at most about 1.2 MB/s through a circuit whose round trip is
0.4 s, and a circuit's at most 1,000 bodies, about 2.4 MB/s: one circuit across three distant relays is bound by
its round trip, as Tor's is, and several circuits add up. With a near guard one circuit matched the plain copy.

The run found three faults, each fixed:

- The client made a stream's Sendme or End under its lock but sent it after letting go, so another thread's
  cells could leave first. Each hop's layer changes with every cell, so the exit could not read the body that
  came early and ended the circuit ("a cell changed on the way"). On loopback it never showed; from a client a
  fast machine away, two streams ended the circuit within seconds. The client now sends every cell under the
  lock it was made in (`layered`), and says whether a relay ended a circuit or it did. Found with a relay build
  that logged the source line of each close.
- A node built the payment mergers as it started: about 2 GB held from the first minute, too much beside a
  miner or on a small server. A node now builds them as it starts only with `--merge`; others build them when the
  first merged block comes (the run used a flag, `--lean`, for this before the main branch made it the rule).
- A guard took at most four links that came from one part of the network (`GROUP`): a fifth client at the
  address of a relay already linked was refused, and a guard held about 24 clients in all, since a client's link
  took one of the node's places for peers (`PEERS` less the `WANT` it keeps for its own). Since then a client says
  `Message::Client` first and a relay keeps it apart: at most `CLIENTS` (1,024, `--clients`) such links, not
  counted by part of the network, told nothing of the chain, and dropped for anything but asking for the relays,
  cells and keepalives. A link that comes when the places for peers are full has its handshake only while there
  is room for a client, and goes at once if its first word is not `Client`.

**Not measured yet.** Where the time of one circuit goes (the link's AES-GCM, the layer, the lock, the threads),
and many clients on many links over hours.

## 16. What Tor shows about connections and bandwidth

Figures from Tor's specifications, its consensus of 2026-12-13 and Tor Metrics (OnionPerf, 2026-11-01 to
2026-12-10), as cited in the sources.

**What Tor carries today.**

| What | Tor |
|---|---|
| Relays; bandwidth offered and used | 9,945 relays; 1,322 Gbit/s offered, 502 Gbit/s used (38%) |
| A relay's least bandwidth | 10 Mbit/s each way; 16 Mbit/s recommended; 100 GB a month at least |
| One relay process, one core, with AES-NI | About 400 to 450 Mbit/s each way; operators report far less under load |
| Links a fast relay holds | 3,000 to 4,000 relays at once; the guide asks for 7,000 connections, 100,000 at an exit |
| A circuit's throughput, median | 10.4 Mbit/s (Netherlands), 8.2 (United States), 5.4 (Hong Kong); 3 to 5 at onion services |
| 1 MiB; 5 MiB, median | 1.6 s; 4.7 s (Netherlands) |
| Request to first answer, median | 150 to 540 ms; 300 to 680 ms at onion services |
| Building a three-hop circuit, median | 200 ms |

These are what a user of a network like this one accepts today, and the bar it is held to.

**How Tor carries many circuits on one link, and what is taken from it.**

- **Many circuits on one link.** One link between two relays, circuit numbers split by the top bit, no fixed limit
  of circuits on a link. Here the same, with a cap of 1,024 a link (section 4).
- **A queue per circuit, capped.** Tor caps a circuit's queue at 1,500 to 1,750 cells. Here a circuit's share of a
  link's queue is its window and 64 cells; one past it is closed, never the link (section 7).
- **Which circuit goes first.** Tor sends first the circuits that sent least lately (EWMA, half-life 30 s), so a
  page loads ahead of a bulk transfer: a small download's median fell by a third. And it writes to a socket only
  what the kernel can send now (KIST), which cut the worst wait in its queues from 2 s to under 0.4 s. Here a link's
  writer sends in order of arrival. **To build:** the EWMA order across a link's circuits and KIST's writing, both
  in the link's writer thread.
- **Flow control.** Tor's fixed windows (1,000 and 500, a Sendme each 100 and 50) capped a stream near 500 KB/s,
  and Tor now uses them only on one-hop directory circuits. Its congestion control (Vegas, proposal 324) starts at
  124 cells and sends a Sendme each 31. **Built** here at half for cells twice the size: 64 to start, a Sendme each
  16, the digest bound to the bodies (section 7). The cost: one Sendme cell back for each 16 forward, 6.25% of a
  download's volume upstream, against Tor's 1 in 31 (3.2%). It answers review finding N11: with the fixed
  windows, about 15 honest bulk circuits through one slow link filled its 16,384-cell queue, and from then on the
  circuits that waited longest were closed rather than slowed. The stream windows stay Tor's fixed ones; Tor
  replaced them with on and off messages (XON and XOFF), which come with the scheduler.
- **Two paths at once.** Conflux (proposal 329, in tor since 0.4.8) splits a stream over two circuits that end at
  the same relay: the client sends on the leg with the shorter round trip, and the far end uses both. It raised the
  median from 4.6 to 7.4 Mbit/s in Hong Kong. It answers the limits of section 15 directly: a slow relay on one
  leg no longer sets the stream's ceiling. **Taken, after congestion control**, which it needs to choose a leg: two
  legs to one last hop, each with its own guard. A second guard doubles a client's exposure to a guard that is the
  attacker's: the price of the speed, and the reason it is a setting a client may turn off. A reorder queue is
  capped at 256 bodies a stream, past which the circuit ends (Tor's proposal warns the queue is a memory attack).
  Not for services at first, as in Tor: a service's two legs would meet at the rendezvous, and that is to be
  designed.
- **Weights.** Tor multiplies what a relay says of its own bandwidth by a measured ratio and caps each relay at 5%.
  A relay could inflate its weight 89 to 177 times. FlashFlow, which measures by flooding a relay for 30 s, is still
  a draft. Here no figure a relay states counts: weights are what secret probes measured (section 11).
- **Limits by address.** Tor limits each client address in connections and in new circuits a second (its denial
  of service specification). **To build:** the same here, at the guard, for links that are not from registered
  relays, with numbers set once internet runs show what an honest client uses.
  The node already takes at most four links that came from one part of the network (`GROUP`); the internet run
  met it, when a fifth client at one address was refused.
- **Cores.** Tor's relay is one thread, so operators run up to 8 processes on an address. Here each link has its own
  threads, but the circuit table is behind one lock, so a relay's cells use about one core. **To build:** the table
  split by link, so a relay uses its cores.

**Targets** (provisional): a circuit's median at least 10 Mbit/s and 5 MiB in 5 s; request to first answer at
most 300 ms within a continent; a three-hop build at most 250 ms; a relay at least 10 Mbit/s each way and 4,000
links. Measured on one machine: a circuit carries 15 to 23 MB/s and builds in 2.3 to 5.3 ms. Over the internet
(section 15): 0.37 to 2.7 MB/s (3 to 22 Mbit/s) a circuit and 0.72 to 1.80 s to build, against Tor's 200 ms. Left
to measure: the scheduler, and many clients over hours.

**Why a circuit takes a second to build.** A circuit is built hop by hop, as Tor's is: the client hears from
each hop before it asks for the next. With round trips `r1` (client to guard), `r2` (guard to middle) and `r3`
(middle to exit), the build cannot take less than `3·r1 + 2·r2 + r3`. A Tor build is that and nothing more, since
its handshake fits one cell each way. This handshake does not:

| Message | Bytes | Cells |
|---|---|---|
| Create, the client's half (ML-KEM-1024 ciphertext and key) | 3,136 | 4 |
| Created, the relay's half and confirmation | 1,600 | 2 |
| Extend, the next hop's name and the client's half, as relay bodies | 3,168 | 4 |
| Extended, the next relay's half, as relay bodies | 1,600 | 2 |

A node writes each cell as one write on a link with Nagle's algorithm on: only the client sets `TCP_NODELAY`. So
on each link that a message of several cells crosses, the first cell leaves and the rest wait for its
acknowledgement, one round trip of that link more. The third hop's messages cross five node links on their way
out and back (guard to middle, middle to exit and back, middle to guard, guard to client), the second hop's three,
the first's one: `3·r1 + 4·r2 + 2·r3` more, `6·r1 + 6·r2 + 3·r3` in all. That gives the builds measured:

| Path | Round trips | `3·r1 + 2·r2 + r3` | With the waits | Measured |
|---|---|---|---|---|
| Client at a server, guard 89 ms, middle 89 ms, exit 107 ms | 89, 89, 107 | 552 ms | 1,389 ms | 1,121 to 1,586 ms |
| Client at home, guard 122 ms, middle 89 ms, exit 25 ms | 122, 89, 25 | 569 ms | 1,341 ms | 1,371 ms |

Most of each build is the wait for acknowledgements, not the handshake's size or its arithmetic (the relay's
ML-KEM and layer take under a millisecond, as the loopback builds show).

**How to shorten it, with the same handshake:**

1. **`TCP_NODELAY` on every node link.** Each cell is a full 1,024-byte message, so turning Nagle off costs almost
   no extra packets, and builds fall to `3·r1 + 2·r2 + r3`: about 0.55 s on these paths. **Built** on the branch
   (the node's links, where the link is set up); it speeds the node's own blocks and replies of several messages
   too. **Measured** (2026-12-13, the same four relays, chain and paths, one build of the node without it and one
   with it, five circuits a path):

   | Path | Build, without | Build, with | First byte, without | First byte, with |
   |---|---|---|---|---|
   | Client at home, guard 122 ms, middle 89 ms, exit 25 ms (floor 569 ms) | 1,406 to 1,517 ms | 610 to 871 ms (four of five 610 to 616) | 1.18 to 1.45 s | 0.51 to 0.63 s |
   | Client at a server, guard 89 ms, middle 89 ms, exit 107 ms (floor 552 ms) | 1,351 to 1,503 ms | 588 to 703 ms | 1.49 to 1.68 s | 0.61 to 0.67 s |
   | Client at home, guard on its own network, middle 63 ms, exit 25 ms | 523 to 607 ms | 178 to 240 ms | 0.58 to 1.02 s | 0.19 to 0.43 s |

   Builds now sit at the floor. Bulk throughput moved both ways, within what separates two runs of the same build:
   one 10 MB stream 0.50 to 0.54 MB/s without and 0.33 to 0.61 with on the first path, 0.84 to 0.91 and 0.77 to
   1.13 on the second, 1.7 to 2.3 and 3.2 on the third; four streams at once 0.76 and 1.32 MB/s together on the
   first, 1.83 and 1.35 on the second, 3.6 and 3.0 on the third. Every file came through whole, no circuit was
   closed for room, and each relay held 100 to 132 MB.
2. **Circuits built ahead.** The client builds its next circuit before a stream needs it, as Tor does, so a stream
   waits for no build at all. The cost is a circuit's state at three relays while it waits, closed after an idle
   time (Tor's is an hour).
3. **One pass (a proposal only).** It waits until the first two are measured: if the floor with circuits built
   ahead is good enough, it is not needed. The client sends all three halves at once, each hop's half sealed for that hop under a key from
   its KEM ciphertext alone. The circuit's keys still come from the full exchange with each hop's answer, so
   recorded traffic stays safe if an onion key is later stolen. The build is then `r1 + r2 + r3`, about 0.24 s on
   these paths. What it costs:
   - the next hops' names travel under keys that hold only until the onion key is wiped (two days);
   - a relay must refuse a ciphertext it has seen under the same onion key, as a mix refuses a replayed packet;
   - a hop that fails is found only by the circuit failing as a whole.
   This is a change to the handshake's protocol and wants its own review. One-pass builds have been studied with
   pairings (Kate, Zaverucha and Goldberg, PETS 2007), not with a post-quantum KEM.

The suite stays: shortening the handshake by a weaker KEM is not among these. Tor's own post-quantum work meets
the same size: its handshakes past one cell need a create of several cells (proposal 249).

## 17. Why paid privacy networks have failed, and what is different here

Networks that paid their relays in a token of their own have mostly fallen short (sources below; prices from
CoinGecko, December 2026):

| Network | What happened |
|---|---|
| Nym (mixnet) | Users in the low thousands by its own account in March 2026; its reward pool "does not match network usage". Its central monitor let a few cheap nodes frame honest ones and take the active set for about 1% of the stake that would otherwise be needed (Cao and Green, PoPETs 2026); gateways need about $4 of stake. Token 99.7% below its peak |
| Oxen, Lokinet, Session | Its own proof-of-stake chain ended in 2025 for a token on another chain; consensus flaws that allow takeover (ePrint 2026/773); the foundation laid off its staff in April 2026 for want of funds, with 1.7 million monthly users |
| HOPR | About 500 nodes; turned to a VPN with a grant of $4.8 million. Token 99.2% below its peak |
| Orchid, Sentinel, Mysterium | VPN markets paid per use; little use shown; exit operators sued for what left their nodes. Tokens 96% to 99.9% below their peaks |
| Paid relays on Tor (2023) | Tor removed relays run for a token scheme: a threat to the network, a draw for bad operators, less spread |
| I2P (no token) | Tens of thousands of botnet routers joined in February 2026 and halved its capacity |

**The failures they share, and what this design does about each.**

1. **Pay for nothing measured.** Rewards went to nodes whether they carried traffic or not. *Here:* pay is for
   probes passed that a relay cannot tell from real circuits, scored by secret checkers (section 11). *Still
   true here:* the pay comes from the block reward, issued whether or not anyone uses the network, as Nym's pool
   was. What keeps it from being only that is the next point, and the size of the share is the coin's decision.
2. **No users.** Their networks had to find users for a product of their own. *Here:* the network's first user is
   the coin. A payment's first leg goes by relays' packets (`route`, built), and by design every wallet's reads of
   the chain go by circuits (section 8). It has the coin's traffic to carry whether or not anyone else comes.
3. **Payment beside the traffic.** Paying per packet or per session ties a payment to traffic, and paying at all is
   friction. *Here:* using the network costs a user nothing, and relays are paid by the period.
4. **Measurement that can be gamed.** A central monitor was framed by the nodes it measured. *Here:* no central
   monitor; secret draws, the median of five, blame by pair both ways, and a band (section 11). *Open:* the first
   position, and the band's width until measured.
5. **Cheap identities.** $4 a gateway; a botnet flooding a network with no cost to join. *Here:* a relay is chosen
   only if a bond on the chain stands behind it, one bond a relay, and no /16 holds more than 5% of the weight.
   *Open:* the bond's size, the coin's decision, sets what a thousand relays cost.
6. **Something central to fail.** A monitor, a registry, a foundation's servers. *Here:* the chain is the
   directory and the randomness, and no one runs a monitor. *Still true today:* the test network's servers, its
   site and its explorer are run by one operator.
7. **A chain kept up only for the network.** Oxen ran a chain for its nodes and gave it up. *Here:* the chain exists
   for the coin, mined with proof of work and merge-mined with Monero; the network rides on it and adds no chain of
   its own. This is the sense in which the network is independent of most of those failures: it needs no market of
   its own to exist.
8. **Exit liability.** Operators were sued for what left their nodes. *Here:* exits are off by default and open
   only to the places an operator lists (section 8); the network is for services and the coin's own traffic.
9. **Regulation.** Exchanges delisted Monero and Zcash (2024), the EU bars regulated providers from privacy coins
   from 2027-07-10, and the builders of two mixers were convicted in the United States (2025). *Here:* the network
   changes none of this. It is a risk to the coin's liquidity that the design does not remove; the coin's
   disclosure and transparent pool (spec, "Disclosure") are what it offers.
10. **Volunteers crowded out.** Pay draws operators who come for the pay. *Here:* this network is its own and pays
    no Tor relay; the probes and the band are what decide whether a paid operator passes cells.

## 18. The client program

`nlz-router [-f <settings>] [<listen>] <exit name> <place>=<name> <place>=<name> <place>=<name> <place>=<name>...
[middle name]` is a SOCKS5 proxy on the user's machine
(RFC 1928 and 1929, `CONNECT` only, to an IPv4 or IPv6 address or a name), and an HTTP `CONNECT` proxy if the
settings ask for one. The settings file is Tor's form, one `Option value` a line, under Tor's names (section 19);
an option it does not take stops the program with the line and the reason, never passed over.

- It asks each node named for the relays' notices, over an encrypted link on which the node signs the link's name
  (one that is not the node named is refused, as `node` refuses a pinned peer), and checks each notice's
  signature. At least four nodes must answer; one that does not is logged and passed over. A relay counts if more than half of them know it, by the latest of their notices of
  it (review finding N13: when every node had to agree, any one could leave honest relays out and keep its own).
  A node that leaves out more than a quarter of the relays most of the others list is named and not counted, and
  the client builds only if three are left, so one not counted is no stop. That a bond is on the chain is the
  nodes' word: the program follows no chain (provisional; a wallet's chain view gives it this later).
- The middle is drawn from those relays, none twice, no two in one /16 (but on loopback addresses), and none whose
  bond was paid in the same transaction as the guard's or the exit's. Two bonds paid together are one owner's; it
  is the only family a client sees without the chain, and an owner avoids it by paying each bond apart. A family
  declared by key (section 2) comes with the notice's field.
  The exit is named, since its list of places is not in its notice yet (section 8).
- The guard is drawn, not named (`crates/router/src/guards.rs`). The client keeps three guards in the file
  `state` of its data directory (`DataDirectory`; else `%LOCALAPPDATA%\nlz-router` on Windows,
  `~/.nlz-router` elsewhere, made readable by its owner alone on Unix), drawn evenly from the relays that count,
  each apart from the others, as `Guard <name> added=<time> listed=<time>` lines written whole or not at all. The
  time a guard was drawn is kept moved back by up to six days, so the file does not say when the client first
  ran. A guard is kept 60 days; it is dropped sooner only when its relay has not been among those that count for
  20 days (Tor's `REMOVE_UNLISTED_GUARDS_AFTER`) or `ExcludeNodes` names it, and a new one is drawn in its place.
  At each start the client links to the first guard that counts, is apart from the exit and answers; a guard that
  does not answer is passed over and kept, so cutting a client's link to its guard never makes it draw again
  (section 15). Run on the loopback test network: the first start drew three guards, the next kept them and used
  the first, and with the first's node stopped the client passed it over, skipped the second (it was the exit)
  and linked to the third, keeping all three in the file.
- It builds circuits ahead of need, all over the one link to the guard and all to the named exit, the middle
  drawn afresh for each (`crates/router/src/circuits.rs`). A stream goes on a circuit of its isolation group
  that is not yet dirty, else on a clean one, which is then replaced at once, else on one built for it. A
  circuit takes new streams for `MaxCircuitDirtiness` (10 minutes) after its first and is closed when its last
  stream ends. One clean circuit is kept ready while a stream came within `CircuitsAvailableTimeout` (30 minutes);
  after `DormantClientTimeout` (24 hours) without one the client keeps none until a stream comes. A stream whose
  exit has not answered in `CircuitStreamTimeout` (10 s) tries another circuit, twice at most, and that circuit
  takes no new streams. A circuit that ends takes its own streams with it; the program ends only when the link to the guard
  does (provisional: moving its circuits to the next guard while it runs comes next).
- Streams that differ in any of their port's isolation flags never share a circuit: the local address and the
  SOCKS login by default, as in Tor. The keys are held in memory, never logged, and at most 64 groups have
  circuits at once; a stream of one more is refused. While the exit is named on the command line, isolation keeps
  groups apart at the middle and at the places reached, not at the exit: every group's streams leave by that one
  relay, which can link them by their timing. Tor draws the exit for each circuit; here that comes with exits
  drawn by the places in their notices (section 20, step 3).
- Each stream is a thread that reads the local connection and sends as the windows let it, and one that writes
  what comes back and says so, so a slow local reader slows the far end. A local program has `SocksTimeout` in
  all to make its request, not for each read.
- The link says `Quiet` every 5 minutes (`KeepalivePeriod`, under the guard's 20) so the guard does not drop it.

**What it trusts.** A majority of the nodes asked says which relays there are: if most of them are one party's,
that party chooses the middle. The program says how many agreed when it starts, and is for testing, not for
privacy one depends on. What is left, in order: a family declared by key; then following the chain's headers and
checking each bond, which needs no node's word.

Built here for the coin's test networks; the program is to be the wallet's way to the chain and to services too.

## 19. Tor's settings, one by one

Someone who runs Tor should find here every setting they rely on, or a stated reason it is not here. Taken from
Tor's manual (tor 0.4.9.18, December 2026), section by section. Verdicts:

- **Built**: there, under the name given.
- **Build**: local to the machine. It changes neither which relays a client picks nor what the client reveals, so
  it is built without further review: ports, limits, timeouts, logs, rates.
- **Review first**: it changes path selection, or it makes the users who set it stand out. It goes to a
  cryptographic review before it is built. Tor ships several of these with warnings in its own manual. Each has
  been reviewed: the rows say "Allowed", with the rules, or "Refused".
- **Not applicable**: what it configures does not exist here. The row says what takes its place.
- **Refused**: it weakens anonymity for everyone, or it needs code this project does not allow (`unsafe`).

The client takes a settings file in Tor's form (`nlz-router -f <file>`, section 18), one `Option value` a line, so a
torrc's lines for the options built carry over unchanged. A line with an option refused, or not built yet, stops
the client with its line number and the reason; nothing in the file is passed over in silence.

Each "Review first" option was reviewed (2026-12-13). Where the review allows it, the row gives the rules it is
built under. Two rules hold for all of them: every path setting is off by default, and one that is set is named
with a warning when the client starts and in each line it logs of its state, and answers a status request.

**Client: ports and SOCKS**

| Tor | Here | Verdict |
|---|---|---|
| `SocksPort` | SOCKS5, `CONNECT` only; the argument before the guard, else the file, else 127.0.0.1:9055, so Tor's 9050 stays free and a browser set for one is not quietly using the other (provisional). A port another program holds is named in the error. SOCKS4 gets SOCKS4's refusal and an HTTP request a page saying the port is SOCKS5, each with a warning in the log | Built |
| `SocksPolicy` | `accept` or `reject` an address, a network with `/bits`, or `*`; the first that matches decides, and with none a connection is let in, as in Tor. A proxy listening on an address other machines reach needs a policy, or the client does not start (Tor only warns) | Built |
| `SocksTimeout` | A local connection has this long (120 s) to ask, and then its stream to open (SOCKS code 6, or HTTP 504) | Built |
| `SafeSocks`, `TestSocks`, `WarnUnsafeSocks` | Tor's three, with Tor's defaults (0, 0, 1). A stream asked by address alone means the program looked the name up itself, outside the network: warned of at most once every five minutes, refused under `SafeSocks` (SOCKS code 2), and each request logged as safe or unsafe under `TestSocks`. A name is always resolved by the exit | Built |
| `HTTPTunnelPort` | HTTP `CONNECT` only; any other method is answered 405 | Built |
| `TransPort`, `NATDPort`, `TransProxyType` | None | Build later, for Linux and the BSDs |
| `DNSPort`, `AutomapHostsOnResolve`, `VirtualAddrNetwork*`, `MapAddress` | None: exits open listed places, and a name is resolved by the exit | Not applicable until exits to the internet at large (section 8) |
| `WarnPlaintextPorts`, `RejectPlaintextPorts` | Tor's defaults (warn on 23, 109, 110, 143); a refused port gets SOCKS code 2, or HTTP 403 | Built |
| `ClientRejectInternalAddresses`, `ClientDNSRejectInternalAddresses` | An exit opens only places it lists | Built, at the exit |
| Isolation flags (`IsolateClientAddr`, `IsolateSOCKSAuth`, `IsolateDestAddr`, `IsolateDestPort`, `SessionGroup`, each written after its port as in Tor) | Built: the first two on by default; a group's key in memory only; at most 64 groups with circuits | Built. `IsolateClientProtocol` is not needed: each port is its own session group unless `SessionGroup` joins them |
| `ExtendedErrors`, `PreferSOCKSNoAuth` | None | Build, with services |

**Client: circuits and timeouts**

| Tor | Here | Verdict |
|---|---|---|
| `CircuitBuildTimeout`, `LearnCircuitBuildTimeout` | A fixed timeout, 60 s; a relay drops a handshake after 30 s (`HALF`) | `CircuitBuildTimeout` built; a learned one when there is enough data |
| `NewCircuitPeriod`, `MaxCircuitDirtiness`, `CircuitsAvailableTimeout`, `MaxClientCircuitsPending` | Tor's defaults: 30 s, 10 minutes, 30 minutes, 32 | Built |
| `CircuitStreamTimeout` | 10 s, Tor's choice when it is 0; the stream then tries another circuit, twice at most, within its `SocksTimeout` | Built |
| `LongLivedPorts` | None: no notice says how long its relay stays up, so there is no stable relay to prefer | Not applicable until notices carry it |
| `TrackHostExits`, `TrackHostExitsExpire` | None | Refused: it ties a client's visits together |
| `KeepalivePeriod` | `Quiet` every 5 minutes by default; a value of 20 minutes or more is refused, since the guard drops a link silent that long | Built |
| Dormant mode (`DormantClientTimeout`, others `Dormant*`) | `DormantClientTimeout`, 24 hours, at least 10 minutes; an open stream keeps the client awake | `DormantClientTimeout` built; the others later |
| `PathBias*` | Designed (section 2), not built | Build, with guards kept on disk |
| Conflux (`ConfluxEnabled`, `ConfluxClientUX`) | Designed (section 16) | Build after congestion control has run on the internet |
| Congestion control | Built (section 7); Tor has no setting for it either | Built |

**Client: path and guards**

| Tor | Here | Verdict |
|---|---|---|
| `EntryNodes` | Relays' names, commas between, `$` before each or not: tried in order in place of the guards kept, and nothing is written to `state`. A warning at every start. One not among the relays that count, or not apart from the exit, is passed over with a word | Built. Off by default |
| `ExitNodes`, `ExcludeExitNodes` | The exit is named, since its places are not in its notice yet | Allowed, built with exits drawn (section 8): a draw weighted as the unrestricted one, within the list. `ExcludeExitNodes` warns when fewer than three exits are left. Neither touches the guard or the middle |
| `MiddleNodes` | An optional last argument | Built, for testing; refused as a setting on public networks |
| `ExcludeNodes`, `StrictNodes` | `ExcludeNodes`: relays left out of the relays that count, so of every position; a guard kept that it names is dropped and replaced, logged; a warning at every start. `StrictNodes` refused: there is no looser reading of `ExcludeNodes` here to make strict | `ExcludeNodes` built |
| `NodeFamily`, `MyFamily`, `FamilyId` | Bonds paid together are one family; families by key are designed for protocol 15 (section 2) | Built in part; the key comes with protocol 15 |
| `EnforceDistinctSubnets` | The /16 rule, always on | Built; refused as a setting for public networks (the test networks may lift it) |
| Country codes (`{CC}` in node lists, `GeoIPFile`, `GeoIPExcludeUnknown`) | None: no address database is shipped | Refused: choosing by country is a strong fingerprint, and Tor warns against it |
| `UseEntryGuards`, `NumEntryGuards`, `NumPrimaryGuards`, `GuardLifetime`, `UseGuardFraction` | Designed: three listed, the first used, kept 60 days (section 2) | Build the design. As settings: refused on public networks, where every client keeps the same guard design; a test network may set them |
| `VanguardsLiteEnabled`, `HSLayer2Nodes`, `HSLayer3Nodes` | None | Build, with services |
| `PathsNeededToBuildCircuits` | A relay counts if most of four nodes list it, and three must agree (section 18) | Built, in this form |
| `UseMicrodescriptors`, `FetchDirInfo*`, `ClientBootstrap*`, `FetchServerDescriptors` | Notices from the nodes asked | Not applicable: there are no directory documents |

**Client: reaching the network**

| Tor | Here | Verdict |
|---|---|---|
| `UseBridges`, `Bridge`, `ClientTransportPlugin`, `UpdateBridgesFromAuthority` | None. Relays at a via relay's address are the relay side (section 2) | Refused for now: a bridge and its transport are what a censor looks for, and need a design of their own, on top of relays at a via relay's address |
| `Socks5Proxy` (with `Socks5ProxyUsername`, `Socks5ProxyPassword`), `HTTPSProxy` (with `HTTPSProxyAuthenticator`), `Socks4Proxy`, `TCPProxy` | Every link the client makes, to the guard and to the nodes it asks, goes through the proxy; the guard sees the proxy's address. One proxy only. `HTTPSProxyAuthenticator` goes to the proxy as HTTP Basic authentication, readable on the way to it, as in Tor | `Socks5Proxy` and `HTTPSProxy` built; `Socks4Proxy` not (SOCKS4 has no IPv6 and no names); `TCPProxy` with transports |
| `ReachableAddresses`, `ReachableORAddresses`, `FascistFirewall` | None | Allowed, built with guards kept on disk: it filters the guard's draw only. A warning when fewer than three guards are left, a refusal when none is; a guard kept is not drawn again when the filter changes |
| `ClientUseIPv4`, `ClientUseIPv6`, `ClientPreferIPv6ORPort` | Relays publish one place | Not applicable until notices carry two |
| `OutboundBindAddress*` | None | Build |
| `DisableNetwork` | None | Build |

**Padding**

| Tor | Here | Verdict |
|---|---|---|
| `ConnectionPadding` | Each link message is padded to a size class (protocol 3); steady-rate links are designed | Built in part; the rest is designed |
| `ReducedConnectionPadding`, `ReducedCircuitPadding` | None | Refused: whoever reduces padding is told apart by it |
| `CircuitPadding` | None | Build, as designed |

**Control and logs**

| Tor | Here | Verdict |
|---|---|---|
| `ControlPort`, `CookieAuthentication`, `CookieAuthFile`, `HashedControlPassword` | `ControlPort <port or place>`, refused unless on a loopback address and refused with flags; `CookieAuthentication 1` only; the cookie in `CookieAuthFile`, or `control_auth_cookie` in the data directory, as Tor's. `HashedControlPassword` refused. The cookie is 32 bytes from the operating system, new each start, written to a new file (mode 0600 on Unix; on Windows the folder's permissions, so a settings file kept in a folder other users of the machine can read, outside the user's own profile, lets them read the cookie too, and with it see the client's state and ask for `NEWNYM`, nothing more) and renamed into place, compared in constant time, wiped when the program ends. Before the cookie: `PROTOCOLINFO` once (`METHODS=COOKIE`, its file, `VERSION Tor="0.4.8.0 (nlz-router-0.1.0)"`, the Tor release whose control protocol these commands follow), `AUTHENTICATE` with the cookie in hex, and `QUIT`; lines of 512 bytes at most and 30 s to give the cookie; a first line that is none of these, an HTTP request among them, closes the connection without an answer. A wrong cookie is answered after 1 s on its own connection, which then closes; no other connection waits on it, since guessing 256 bits gains nothing from speed and a pause for every connection would let any program on the machine keep the owner's controller out. 16 control connections at once: a program on this machine can hold all 16, each for 30 s at a time. Programs on this machine are inside the trust boundary; the limits are there so a web page's requests cost little. After the cookie: `GETINFO` of `version`, `status/bootstrap-phase`, `status/circuit-established`, `network-liveness`, `dormant`, `net/listeners/socks`, `net/listeners/httptunnel`, `net/listeners/control`, and this client's `nlz/state` (circuits, clean ones, streams, isolation groups) `nlz/pinned` (the hops named by hand), `nlz/relays` (how many relays the client knows) and `nlz/exit` (the exit's name, which its user chose; the guard and the middle are never named); `SIGNAL NEWNYM`; `SETEVENTS` with no events; `QUIT`. `circuit-status`, `stream-status`, events, `SETCONF` and other signals are refused. `NEWNYM` stops every circuit built so far from taking new streams, lets their streams go on, keeps the guard and builds a clean circuit; one asked within 10 s of the last runs when the 10 s are out, and more asked meanwhile are that one | Built. `SAFECOOKIE` (`AUTHCHALLENGE`, HMAC-SHA256) is not offered: it keeps a controller from handing its cookie to a program posing as the control port before the client starts, and a cookie taken that way opens nothing, since the client writes a new one when it starts and holds the port from then on. `ControlSocket` and `ControlPortWriteToFile` later |
| `Log`, `LogTimeGranularity`, `TruncateLogFile`, `SyslogIdentityTag`, `LogMessageDomains` | `Log <severity> stderr`, `stdout` or `file <path>` (appended), at Tor's five severities from `debug` to `err`; the default is `notice` to standard error | `Log` built, one line of it; the rest build later |
| `SafeLogging` | The client logs no place a stream asks for | Built, always on |
| `DataDirectory`, `CacheDirectory`, `PidFile`, `RunAsDaemon` | `DataDirectory`: where `state` (the guards) and `control_auth_cookie` go; `%LOCALAPPDATA%
lz-router` on Windows and `~/.nlz-router` elsewhere if not given, so the cookie is in the user's own folder by default | `DataDirectory` built; the others later |
| `MetricsPort`, `MetricsPortPolicy` | None | Build later, for relays |
| `User`, `Sandbox`, `DisableAllSwap`, `DisableDebuggerAttachment` | None | Refused in these crates: each needs `unsafe` system calls. An operating system's own tools do the same (a service user, seccomp profiles). `Sandbox` in a file says so and stops the client |
| `HardwareAccel`, `AccelName`, `AccelDir` | AES and SHA-3 pick the processor's instructions themselves | Not applicable |
| `ConnLimit`, `ConstrainedSockets` | None | Build, for relays |

**Onion services** (section 9, designed, not built)

| Tor | Here | Verdict |
|---|---|---|
| `HiddenServiceDir`, `HiddenServicePort`, `HiddenServiceVersion` | A service at a key address (section 9) | Build, with services, under the same names |
| `HiddenServiceNumIntroductionPoints`, `HiddenServiceMaxStreams`, `HiddenServiceMaxStreamsCloseCircuit`, `HiddenServiceAllowUnknownPorts` | Designed | Build, with services |
| `HiddenServiceEnableIntroDoS*`, `HiddenServicePoWDefensesEnabled`, `HiddenServicePoWQueue*` | Designed: rate limits at the introduction point; proof of work by the client | Build, with services |
| `ClientOnionAuthDir`, authorized clients | Restricted discovery: sealed descriptors (section 9) | Build, with services |
| `HiddenServiceSingleHopMode`, `HiddenServiceNonAnonymousMode` | None | Allowed, built with services: both together or neither, never by default, and a program running such a service refuses to be anyone's client |
| `HiddenServiceOnionBalanceInstance`, `HiddenServiceExportCircuitID` | None | Build later |

**Relays**

| Tor | Here | Verdict |
|---|---|---|
| `ORPort`, `Address` | `node <address to listen on> --relay <place>` | Built |
| `Nickname`, `ContactInfo` | A relay is named by its key; no contact field | Build `ContactInfo` into the notice, optional, with protocol 15 |
| `ExitRelay`, `ExitPolicy`, `ReducedExitPolicy`, `ExitPolicyRejectPrivate` | `--exits`: places, ports, ranges of ports and `reduced`; private ranges always refused for ports (section 8) | Built; the policy in the notice waits for a protocol number (N4) |
| `IPv6Exit` | None | Not applicable until notices carry IPv6 |
| `MyFamily`, `FamilyId`, `--keygen-family` | Designed for protocol 15 (section 2) | Build, with protocol 15 |
| `RelayBandwidthRate`, `RelayBandwidthBurst` | `--bandwidth <rate>[,<burst>]`, amounts as Tor writes them (`512KB`, `2MB`): the cells a relay sends for circuits, each byte due `1 / rate` seconds after the one before, a burst's worth ahead allowed (the burst is the rate unless given, never below it). Chain traffic is not counted | Built 2026-12-13; measured on one machine: 10 MB through an exit at `1MB` took 10.2 to 11.1 s, against 0.8 s unlimited. A relay that limits itself is measured as slower by the probes and weighted so |
| `BandwidthRate`, `BandwidthBurst`, `PerConnBWRate`, `PerConnBWBurst` | `--bandwidth` limits what is relayed, which is nearly all a relay sends | Not built: no second limit for the chain's small traffic, and no limit a link, which would let one slow peer hold back others' circuits (N8) |
| `AccountingMax`, `AccountingStart`, `AccountingRule` | `--accounting <amount>`: the bytes a relay sends for circuits in a calendar month (UTC), counted in the file `accounting` of its directory (written every 64 MB and as the amount is passed). Past it a new circuit's `Create` is answered at once with `Destroy`; circuits already made go on, so the amount is passed by at most the ten minutes a client keeps a circuit | Built 2026-12-13; on one machine, with `1MB`: a 10 MB download on a circuit made before went whole, and each new circuit was refused at once. Left: a relay past its amount says so in its notice (protocol 15), so clients do not pick it, as Tor's hibernating relays do; the month is fixed, with no `AccountingStart` |
| `MaxAdvertisedBandwidth` | No relay states its own bandwidth (section 11) | Not applicable |
| `MaxMemInQueues` | `--queues <amount>`: the cells all links' queues hold before the circuit waiting longest is closed; 262,144 cells (about 256 MB, `QUEUED`) unless given | Built 2026-12-13 |
| `NumCPUs` | One lock for the circuit table | Not applicable until the table is split |
| `Schedulers`, `KIST*`, `CircuitPriorityHalflife` | Round robin over circuits (section 7) | Build, with EWMA and KIST |
| `DoSCircuitCreation*`, `DoSConnection*`, `DoSStreamCreation*` | At most four links from one part of the network (`GROUP`), a cap of circuits a link | Build, with numbers set from what honest clients use |
| `HeartbeatPeriod`, `MainloopStats` | The node logs its state every minute; the client every `HeartbeatPeriod` (6 hours; 0 for never, else 30 minutes or more): circuits, clean ones, streams, isolation groups | Built |
| `ShutdownWaitLength` | None | Not built: catching the operating system's stop signal needs `unsafe` code or a new dependency; a stopped relay's circuits end and clients build new ones |
| `OfflineMasterKey`, `SigningKeyLifetime`, `KeyDirectory` | The relay's key is the node's identity file; a daily onion key is designed (section 2) | Build, with the daily key |
| `BridgeRelay`, `BridgeDistribution`, `ServerTransportPlugin` | Relays at a via relay's address are designed (section 2) | Refused for now, as bridges are |
| `PublishServerDescriptor` | A relay sends its notice once its bond is on the chain; `--unlisted` sends a node's place to no one | Built |
| Statistics (`CellStatistics`, `EntryStatistics`, `ExitPortStatistics`, and the rest) | None published | Refused: published usage statistics tell more than the probes need |
| `DirPort`, `DirCache`, `DirPolicy` | Every node serves notices on its one port | Not applicable |
| `DirPortFrontPage` | `--notice <place>`, the exit's page | Built |

**Not applicable as a whole.** Directory authorities and their options (`DirAuthority`, `AlternateDirAuthority`,
`FallbackDir`, every `AuthDir*` and `V3Auth*`): the chain and the nodes asked take their place (section 2).
`TestingTorNetwork` and the `Testing*` options: the build features `test-network` and `public-test-network`.

## 20. NLZ Router: the client people download (plan)

Most people who use an anonymity network run no relay. Tor Metrics counts about 3.3 million clients a day against
9,945 relays (2026-12-10), about 320 users for each relay, and a Tor client relays nothing unless it is set to.
Nym and Session let only bonded or staked nodes relay; their apps are clients. I2P makes every user a router,
which gives cover traffic, but it then needs a hidden mode for users in countries where running a router is a
risk. Here relaying is `node --relay` with a bond on the chain, and NLZ Router (`nlz-router`, `crates/router`) is
the client: it carries no one else's traffic, ever. This section is the plan for making it a program people
download, from the command-line program of section 18.

### What it must do that it does not do yet

| Needed | Today | Plan |
|---|---|---|
| Find the network with nothing typed | Four nodes or more are named on the command line | Seed nodes built into each release (below) |
| Keep its guard | Built: three drawn and kept in `state`, the first that answers used | Moving to the next guard while running, when the link to the first ends |
| Draw the exit | Named, since a notice does not list its places; isolation then hides groups from the middle and the places reached, not from the exit | Exits drawn for each circuit from those whose notice lists the place asked for (section 8, protocol 15), so isolated groups leave by different exits |
| Know bonds without a node's word | The nodes asked vouch for bonds (review finding N10) | Follow the chain's headers and check each bond, as the wallet does (`Ledger`) |
| A small directory | Each of four nodes sends every notice in full | A compact list and full notices only for relays used (below) |
| Keep going when the guard's link ends | The program ends | Link to the next guard on the list, with section 15's rules |
| Stay current | None | Signed updates over the network itself (below) |

### Finding the network

- **Seed nodes.** Each release carries a list of nodes as `place=name`, pinned as `node` pins a peer: at least 8,
  run by different operators in different /16s, signed with the release (section "Updates"). They play the part
  of Tor's nine directory authorities, with less power: a seed answers which relays there are, and the client
  still takes a relay only if most of the nodes it asks list it (section 18).
- **Fallbacks.** Beside the seeds, a list drawn at random at each release from relays bonded for 90 days or more,
  as Tor draws 200 fallback directories from relays up 90 days. The release check fails if the list is empty or
  fewer than half of it answer: Tor shipped a release with its fallback list emptied by a build error on
  2026-05-07, and every new client then went to its nine authorities.
- **Bootstrap in named steps**, each printed with its share of the whole as Tor does: linking to a seed, the
  relays' list, the guard, the first circuit. A failure says which step and why.

### A directory a phone can carry

A relay's notice is 8,883 bytes on the wire (measured: `Message::Relays` with one notice). Most of it is the
ML-DSA-87 key (2,592 bytes) and signature (4,627) and the ML-KEM-1024 onion key (1,568). Relays sign a new notice
every 10 minutes. The client today asks four nodes for every notice in full: at 1,000 relays that is 8.9 MB a
node, 35.5 MB to start. Tor's client needed 2.35 MB for 6,500 relays (its measurement of 2019) and about 1.25 MB
a day after, because of its microdescriptors and their diffs.

- **The compact list.** A node serves, for each relay that counts, a line of what the draw needs: its name, place,
  bond outpoint and amount, family, weight, and a hash of its onion key. About 150 bytes, about 150 kB for 1,000
  relays from each node asked. The client takes a line if most nodes asked send the same one (section 18's rule).
- **Full notices only for relays used.** For its guard, and for each middle and exit it draws, the client fetches
  the full notice once and checks its signature and that its onion key matches the line's hash. A notice is kept
  until its onion key changes (daily), so a circuit's hops cost 27 kB at most and usually nothing.
- **Changes only.** A line changes when the relay's place, bond or onion key does, not with each 10-minute notice;
  a client that has the list asks for the lines changed since the list it holds.
- Memory: Apple's packet-tunnel extensions are held to about 50 MB on iOS, so the list and the client's state
  stay well under it.

### What it remembers

A state file in the client's own directory, as Tor's `state` file: the guards sampled and the ones in use, with
their dates moved back by a random amount so the file does not tell when the client first ran; the compact list
and the chain checkpoint the bonds were checked at. Nothing about which relays failed to answer, which Tor does
not keep either. Losing the file only costs new guards.

### How programs use it

- The SOCKS5 and HTTP `CONNECT` ports of sections 18 and 19, with Tor's settings file.
- A library for programs built with it: the wallet's link to its node, and later services, call
  `router` to open a stream, with isolation by program as the default. Arti offers the same (`arti-client`), and
  its developers noted that an embedded client serves only its own program, so the ports stay.
- No choice of exit country in the first versions: Tor took its country picker out of Tor VPN after it confused
  users in censored countries, who needed bridges instead.
- What it will not claim: an ordinary browser pointed at it leaks through DNS, WebRTC and its fingerprint, which
  is why Tor Browser exists. A browser of its own is not planned.
- *Chrome and Edge, measured (2026-12-14).* Each was run headless with a fresh profile and Chromium's net log, and
  pointed at a SOCKS5 server that records what it is asked. The page used a new random name for each way a browser
  looks a name up: DNS prefetch, preconnect, a link, an image, `fetch`, and WebRTC's STUN servers (a random name and
  `stun.l.google.com`).
  - *With `--proxy-server="socks5://127.0.0.1:9055"` alone:*
    - Every page request went to the proxy by name.
    - DNS prefetch made no request.
    - The browser's own lookups of page names ran against its cache and hosts file only (Chromium's tasks 4 and 9).
    - WebRTC leaked in both browsers. The STUN servers' names went to the system's DNS server on port 53, and STUN
      packets went straight to 74.125.250.129:19302, so a page learns the real address and the resolver.
  - *Adding `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` alone (not the policy's switch; see below):*
    - Chrome sent no STUN packets in 3 runs of 3.
    - Edge sent them in 1 of 2.
    - The STUN names were still looked up through the system's DNS in 3 of 5.
  - *Adding that and `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`:* no DNS query and no STUN packet
    in 6 runs of 6 (3 Chrome, 3 Edge), with page names still going to the proxy. The rule must keep its spaces:
    written without them, it did nothing.
  - *So the line for either browser is the proxy, both flags and a profile of its own (`--user-data-dir`).* A
    browser already running with the same profile ignores new flags, which is Chromium's behaviour (not measured
    here).
  - *A STUN server named by address undid that (2026-12-14, privacy test 1 in `design/privacy-tests.md`).* Website's
    page https://null0z.org/check offers STUN at Cloudflare's addresses, so no name is looked up and the rule above
    does not apply. With `--force-webrtc-ip-handling-policy`, Chrome and Edge both sent STUN packets straight to
    those addresses, around the proxy, and Edge showed the page the home's public IPv4 and IPv6 addresses. Chromium's
    switch for the policy is `--webrtc-ip-handling-policy`. With it, or with the policy in the profile's
    `Preferences` (`webrtc.ip_handling_policy`), neither browser sent a STUN packet: 2 runs of 2 each for the
    switch, 1 each for the preferences. The router now passes that switch and writes the policy into a new
    profile's `Preferences`, so either alone holds.
  - Firefox and Brave are not measured.
- *One click* (2026-12-14, `nlz-router --browser`; `router::browser`, which the desktop app calls too). Most people
  cannot set a SOCKS5 proxy, so once connected the router opens their own browser, set up for it:
  - It opens on https://null0z.org/check, which shows the address a site sees and whether it is a Null0z exit, so
    the first page proves the browser goes by the network. The exits are listed in the site's Worker: a new or moved
    exit is added there.
  - Chrome if there is one, else Edge, else Firefox, found where each installs itself. Firefox comes last until it
    is measured, so the one-click path uses only measured settings.
  - It prints `browser: chrome` (or `edge`, `firefox`) when one opens, and `no-browser:` and the reason when none
    is found, each the first word of its line, so a program running it can tell which. The router keeps running
    either way; its proxy is still there for other programs.
  - The window shows only what a newcomer needs: the proxy's address and the setting for name lookups are printed
    only when no browser opened; the browser's own output goes to `browser.log` in the data directory; and routine
    guard notes (a guard drawn, a guard passed over for being too near the exit) are logged at `info`, shown with
    `Log info`.
  - A profile of its own under the data directory (`browser-firefox`, `browser-chrome`, `browser-edge`), so the
    person's usual profile, history and settings are untouched and nothing set here reaches them.
  - *Chrome and Edge:* the proxy and the two flags above, each passed as one word, as the measured runs passed them.
  - *Firefox:* a `user.js` in its profile, provisional until Firefox is measured:
    - the SOCKS5 proxy with names sent through it (`network.proxy.socks_remote_dns` and `socks5_remote_dns`);
    - no exceptions and no falling back to a direct connection (`no_proxies_on` empty, `failover_direct` off);
    - its own resolver over HTTPS off (`network.trr.mode` 5);
    - WebRTC off (`media.peerconnection.enabled`);
    - lookups and connections made ahead of a click off (DNS prefetch, link prefetch, the predictor, speculative
      connections);
    - the captive-portal and connectivity checks off.
  - It opens on null0z.org. The manual proxy steps stay for other programs.

### One app (target shape)

- One desktop program holding the router, the wallet, mining and a switch to run a relay, grown from `start`,
  which already runs a node and the wallet behind one click. Autonomi's node program has this shape: a wallet
  screen, a button that adds nodes, earnings paid to the wallet.
- With the switch off it is a client and carries no one else's traffic, as this section requires.
- Mining is `start`'s: light mode, one thread, below normal priority, paid to the program's wallet.
- The relay switch waits for form B (section 2: a relay with no address of its own, its links forwarded by a via
  relay). Before that, a relay at home would publish its home address in its notice, so the switch is not shown.
- With the switch on, the bond is posted from the program's wallet and comes back to it at the term's end, and the
  relay's pay goes to the same wallet.

### Updates and releases

- The client is released with the coin's own release signatures: ML-DSA-87 and SLH-DSA, both required
  (`wallet release-sign`, `release-check`).
- Reproducible builds: a release is published only when a second, independent build produces the same bytes, as
  Tor Browser requires.
- Updates come over the network, from the network's own service, signed, each naming the version it replaces;
  an older version is refused.
- Platforms in order: Windows, Linux and macOS as one program each; then Android (a `VpnService` app, per-app);
  then iOS (a packet-tunnel extension, within its memory limit).

### Its own repository

NLZ Router gets a repository of its own, `nlz-router` (planned; not created during the review phase). It holds
the installers, the signed seed and fallback lists, the reproducible-build scripts and the users' documents. The
code stays in this workspace, because `crates/router` uses `circuit`, `link`, `peer`, `keys` and `tx` and a
change to the protocol must land in all of them at once; the repository builds from a tag here.

### Order

1. Guards on disk and drawn paths; the compact list and full notices on demand (the client and `node`).
2. Seed and fallback lists in the release; bootstrap steps; the state file.
3. Bonds checked from the chain's headers; exits drawn by the places in their notices (protocol 15).
4. The library, with the wallet as its first user.
5. Reproducible signed releases, updates over the network; then the repository.
6. The one app, Windows first; its relay switch after form B.
7. Android, then iOS.

Bridges and pluggable transports for users in censored countries come after relays at a via relay's address
(section 2) and a design of their own, as the review set out (section 19).

## 21. Against Tor, attack by attack: what is better, what is not yet, and what the chain can still do

The aim is a network that resists both classical and quantum attackers better than Tor does, using the chain
wherever it gives something a set of authorities cannot. This section checks that aim one attack at a time
against Tor as it runs in December 2026 (C tor 0.4.9.17, Arti 2.6; sources at the end). "Better" means better here
than in Tor; "built" and "designed" say whether it runs yet; P1 to P6 and H1 to H5 are new in this section.

### Against a quantum attacker

| What a quantum attacker would do | Tor today | Here |
|---|---|---|
| Record circuits now, open them once it has a quantum computer ("harvest now, decrypt later") | ntor v3 with X25519 at every hop. No post-quantum circuit handshake is deployed; proposal 355 (2025) compares options and is informational | Every hop's handshake is ML-KEM-1024, category 5, with no elliptic curve (section 4). **Better, built** |
| Record the links between relays and between client and guard | Hybrid X25519 with ML-KEM-768 in the relays' TLS where both ends use OpenSSL 3.5 or later: 32% of relays in February 2026, 35% in June; not in Arti | The coin's link: an ML-KEM-1024 handshake and AES-256-GCM (`crates/link`). **Better, built** |
| Forge a relay's identity, or the directory's word on which relays exist | Relay identities RSA-1024 and Ed25519; authorities' keys and consensus signatures RSA. Post-quantum identities are outside proposal 355. All fall to Shor's algorithm | A relay's lasting key is ML-DSA-87, registered on the chain with a bond whose spends need ML-DSA-87 and SLH-DSA both; the directory is the chain itself. **Better, built** |
| Search the keys of the cells' cipher (Grover's search halves the bits) | AES-128, in CGO as in the cipher before it: about 64 bits left against Grover | AES-256 inside LIONESS, keys from TupleHash256 (section 5): about 128 bits left against Grover. **Better, built** |
| Take an onion service's place, knowing its address | A v3 address is an Ed25519 public key: Shor's algorithm gives its private key, and with it the service's descriptors and introductions | An address names an ML-DSA-87 key (section 9). **Better, designed** |
| Find an onion service's address from what directories hold | Ed25519 key blinding; no post-quantum blinding is adopted | Descriptors sealed under a key from the address and published at an index from it (section 9); no post-quantum key blinding exists, so a directory cannot check an upload as Tor's can. **As strong against enumeration; weaker at checking uploads, stated in section 9** |
| Break the one post-quantum KEM everything rests on | Where the relays' TLS is hybrid, a break of ML-KEM alone opens nothing there, and X25519 falls only to a quantum computer; its circuits use no ML-KEM at all | ML-KEM-1024 alone, by the coin's rule of no elliptic curves. A classical break of ML-KEM, which no one has found, would open every circuit recorded. **Weaker in this one respect; proposal P6 below** |

### Against a classical attacker

| Attack | Tor today | Here |
|---|---|---|
| Seize, compromise or flood the directory | Nine authorities, RSA-signed. Flooding a majority for 5 minutes stops the consensus, for about $53 a month (a 2025 study, reported to Tor in December 2024); bastet's keys removed in 0.4.9.17 (2026-11-13) for a possible compromise | No authority: the registry is the chain, checked by proof of work. **Better, built.** But today's client takes the word of the nodes it asks for which relays are bonded (review finding N10); the client following the chain itself is P1 |
| Many relays of one party (Sybil), to hold both ends of circuits | Anyone may run relays; the bad-relays team recommends and a majority of authorities removes, after the fact: an exit group at 23% of exit capacity (2020), KAX17's 900 relays (2021). No cap on one operator's share is in force | One bond a relay, so a thousand relays cost a thousand bonds; families seen on the chain from how bonds were paid (section 2); no /16 above 5% of the weight. **Better, built in part.** A party with money still buys share; P2 and P3 tie share to money and time |
| Relays that claim more bandwidth to draw more circuits | Bandwidth authorities measure (sbws); self-reported bandwidth was gamed in the past | Weight from probes only, capped at 4 times the median (section 11, protocol 15). **Designed** |
| Become a client's guard | A relay earns the Guard flag after days of uptime measured by authorities | Guards drawn evenly from relays that count (built 2026-12-13), kept 60 days, never replaced for being down. **Equal.** P2 makes being a guard cost locked coins for months, visible on the chain |
| Tag cells at one relay and read the tag at another | CGO since C tor 0.4.9.5 (2026-02-12) and Arti 2.5.0, always on in Arti 2.6.0; a 16-byte tag | LIONESS with 32 zero bytes as recognition: a changed cell is noise to every later hop, forged once in 2^256 (section 5). **Better margin, built** |
| Place a relay next to an onion service on the directory ring | The ring is seeded by a shared random value the authorities make among themselves | The ring is seeded by the ID of a block 12 before each period, and a relay is placed only after holding its bond two whole periods (section 2). **Better, designed** |
| Find an onion service's guard (guard discovery) | Vanguards-lite by default since 0.4.7; full vanguards an add-on in C tor, a setting in Arti | Vanguards-lite (section 9). **Equal, designed** |
| Match the two ends of a circuit by timing | Circuit padding only for onion-service circuit setup in C tor; Maybenot padding experimental in Arti since 1.6.0; the case disclosed in 2024 (a Ricochet user, 2019 to 2021, without vanguards) worked by guard discovery and timing | Fixed-size cells, links padded to rate steps (section 15); payments keep their slow first leg. Every circuit opens with the same padded shape, built 2026-12-13 (P5); no padding against website fingerprinting yet. **Equal at setup; weaker until FRONT is built (P5)** |
| Flood onion services or relays | Proof of work for onion services, opt-in (proposal 327); the DoS subsystem at relays; client circuit floods from June 2026 and again in November (0.4.9.17) | Stamps of work for uploads and introductions (section 9); the node's per-address limits. **Equal, built in part** |
| Steal a relay's onion key to open recorded circuits | Onion keys rotate every 28 days by default (`onion-key-rotation-days`) | A new onion key every 24 hours, the old one wiped a day later (section 2). **Better, designed; today the key changes only when the node restarts** |
| Take over the hosts of honest relays | October 2026: 377 exits of 59 operators, 7.5% of exit capacity, drew SSH, Telnet and plaintext mail for up to five days: a reused password and a backdoored `sshd` let the attacker rewrite each relay's exit policy, and the authorities voted them out | A bond does not stop a host taken over. Exits open only the places their operators list (section 8); a probe of an exit that checks what comes back could notice a redirection. **Equal today; H1 to H5 below take away the lever the attack used** |
| Pay relays to draw operators who come for the pay | Tor removed about 1,000 relays tied to a token scheme in 2023 | Pay for probes passed, secret checkers, pay that does not grow with the number of relays (sections 11 and 17). **Different; whether it holds is open** |

### What the chain can still do: proposals

Each is something no set of authorities can give a client, because each rests on facts every client can check
alike: coins locked, for how long, since when, and work done.

- **P1. The client checks the registry itself (protocol 15 or later; consensus).** Each block header commits to the
  root of a Merkle tree of the registered relays: name, bond, term, height registered. A client keeps the headers,
  checks their work, and takes each relay with a path to the root from any node. A node that lies about a relay is
  caught at once; no node's word is needed (closes N10). Cost: a header field, a tree the node keeps beside its
  state, and RandomX checks of headers, which a phone cannot afford (256 MB, light mode): a phone checks a header
  chain from a checkpoint in its release, and a sample of headers, and asks more nodes. Tor's clients must trust the
  authorities' signatures; here the trust is in the work behind the chain.
- **P2. Guards only from relays with time and coins at stake (a client rule).** A relay may be drawn as a guard
  only if its bond has been held for at least two periods and its term runs at least 60 days past the draw, so a
  guard's operator has coins locked for as long as clients keep it. Building guard share for an attack then takes
  coins locked for months, registered in plain sight, where Tor's Guard flag takes days of uptime. Needs the bond's
  height and term at the client: from P1, or from the notice (a peer change). One rule for every client, not a
  setting, and it governs the draw only: a guard drawn while eligible stays until its own term ends, or every guard
  would be dropped 60 days early. A rekey (H3) starts the two periods again, so an old bond on a new host is not at
  once a guard (the Cryptographer, 2026-12-13).
- **P3. Weight capped by bond (consensus, protocol 15).** A relay's weight is the smaller of its measured
  throughput and a multiple of its bond. A party's share of path selection is then at most its share of the coins
  bonded, times that multiple's slack: share is bought with locked money, not with servers, which are cheap. The
  multiple is the coin's decision.
- **P4. Admission rate (a client rule on chain facts).** Relays registered within the last period may hold at most
  a fixed share of the weight (provisional: 10%), so a sudden flood of new relays, as KAX17 grew and as I2P's
  February 2026 botnet joined, takes many periods to reach a large share, in plain view on the chain. Every client
  computes the same limit from the same blocks.
- **P5. Circuit padding.** Padding machines in the manner of Maybenot (Arti's padding framework) for circuit
  setup and for services, at least what Tor pads. Not a chain use; it is where this design is behind Tor today.
  The design is `design/padding.md` (the Cryptographer, 2026-12-13). Built 2026-12-13, its first step
  (`crates/circuit/src/pad.rs`): the message `Machine` (kind 9, one byte); machine 1, the opening, on every
  circuit of three hops, the client sending at least 8 cells and the middle relay 24 within 2 s after the last
  `Extended`, real cells standing in for padding, `Drop` cells sealed for the middle; a relay's padding in a minute
  at most a quarter of what it relayed the minute before plus 1,440 cells (sixty openings), one opening a circuit,
  what an opening stopped or ended did not send given back, and a machine past that or unknown answered 0, after
  which the client uses the circuit as it is and does not build again through another middle (the Cryptographer's
  review: one circuit asking again and again spent an idle relay's minute, and a client that went elsewhere on a 0
  could be steered to the middles of whoever spends the honest ones' budgets);
  NLZ Router sending its padding as it falls due and keeping every circuit 30 s at least. Run on the loopback chain:
  23 circuits, three 10 MB fetches and 20 isolated pages, none ended. The node looks for padding due every 20 ms
  (`node` `circuits.rs`, `PADDING`), so a middle's cells go out near their drawn times, not together at each
  second's tick. A short circuit is held silent to a drawn time, from 30 to 60 s after its build, and not padded
  in between (the Cryptographer, 2026-12-13): what marks a short circuit to its guard is when it ends, and an end
  at exactly 30 s would mark it too; and padding the gap at the opening's rate would cost about 450 cells a
  circuit against the design's 32. That a relay pads goes in its notice with protocol 15, beside the notice's
  other changes (P1, H1); until then every relay that carries circuits runs a build that pads, since one of an
  earlier build ends a circuit that asks it for a machine. Left: FRONT (machine 2), tuned in Maybenot's simulator
  first.
- **P6. A second post-quantum assumption for the relay's key.** The client's first encapsulation, to the relay's
  onion key, adds an HQC-256 ciphertext (code-based, chosen by NIST in March 2025 as a backup to ML-KEM; standard
  pending), so recorded circuits stay closed if lattices fall. The forward-secret half stays ML-KEM. Cost: HQC-256's
  public key (about 7.2 kB) in every notice and its ciphertext (about 14.5 kB; the published figures differ by
  revision of the specification, so the August 2025 one is to be read before a number is fixed) in every hop's
  handshake, about 15 more cells a hop: about 7.2 kB a notice and 43 kB a three-hop build. It waits for NIST's
  standard and an implementation tested against its vectors; no size is fixed before then. Ruled (the
  Cryptographer, 2026-12-13): on the onion key's encapsulation only; the forward-secret half stays ML-KEM, and
  one-way route packets stay ML-KEM alone, where 14.5 kB a hop is too dear. The shared secret binds both KEMs'
  ciphertexts and the key, as X-Wing does, so each KEM stands alone:
  `S = TupleHash256("null0z-hybrid", ss_mlkem_static, ss_hqc, ss_mlkem_eph, ct_mlkem_static, ct_hqc, ct_mlkem_eph,
  H(onion_key))`, the tag reserved now. A break of lattices then opens nothing recorded, and HQC's secret lives a
  day, as the onion key does.

Order: P2 and P4 can be built in the client once the client knows bond heights and terms; P1 gives it those
without trusting a node and is the largest piece; P3 is the coin's decision on the multiple; P5 and P6 stand apart.

### The owner's decisions (2026-12-13)

P1 to P6 are approved, and so are the fixes for hijacked relays and the pay by role and term below. Numbers marked
provisional stay the owner's to change. P1, P3, H1, H2 and the pay are consensus changes, for protocol 15 or
later; P2, P4 and H4 are client rules; P5 and P6 are the Cryptographer's to specify.

### Hijacked relays: what happened to Tor, and the fix here

**What happened** (Tor's notice and an affected operator's post-mortem on tor-relays, October 2026):

- **Entry.** One operator's password was reused for SSH login, sudo and a backup's passphrase. The attacker
  logged in on the first try on 28 August and waited. An SSH backdoor (Ebury, a library that hooks `sshd`, missed
  by the package checks) was on the host.
- **The change.** No key was stolen and no binary changed: the attacker put `ExitPolicy` lines at the top of the
  relay's configuration and reloaded it. The exits opened SSH, Telnet, IRC, RDP and plaintext mail and closed
  encrypted mail, drawing exactly the traffic a man in the middle can use. About a dozen served false SSH host
  keys.
- **Reaction.** A user saw a changed host key about a day in, and scanned with exitmap. The health team saw the
  policy change and reached the operator on the third day. The authorities voted the relays out that evening, and
  none was in the consensus by the fifth day. The operator's "offline" master keys sat in a backup on the same
  server.

So the lever was not the relay's keys: **whoever controls a relay's configuration file decides what it carries**,
and the network learns of a change only when someone is hurt by it. A host taken over cannot be made safe by
anything on that host. What the chain can do is take the lever away from the host, make every change public and
slow, and let the owner and the checkers end a relay at once.

- **H1. What an exit carries is set on the chain, by the bond's owner.** An exit's places (section 8) go in a
  transaction signed by the key that owns the bond (ML-DSA-87 and SLH-DSA, held by the operator's wallet, never on
  the relay's host), not in the relay's settings. A client takes an exit's places from the chain entry and ignores
  the notice's own list: the host keeps the identity key and can sign any notice, so the notice is not compared, it
  is not read. `node --exits` becomes what the node checks against the chain, not what it announces. A host taken over can no
  longer open a single new place: the attack above needed nothing else.
- **H2. Changes are slow and public.** A change that widens an exit's places takes effect a day of blocks after
  it is mined (provisional); one that narrows them takes effect at once. Opening a port whose protocol does not authenticate its server on first contact (SSH's first
  key, Telnet, plaintext mail and chat, RDP) to more than the places listed one by one is refused by the rule: no
  exit may list such a port for every address. The owner's wallet watches its own relays' entries and says at once
  when one changes; the day's delay is the owner's time to revoke. Port 80 is allowed, as Tor allows it (decided
  2026-12-13 with exits to the open web): plain HTTP authenticates no server either, but refusing it would end exits
  to the web. H1 to H4 are the protection, and the client's `WarnPlaintextPorts` and `RejectPlaintextPorts`.
- **H3. Revocation by the owner, at once and everywhere.** A transaction signed by the bond's owner ends a relay's
  registration from the next block: every node stops passing its notices and every client (P1) drops it, with no
  vote and no wait. A new lasting key can be registered to the same bond once the host is rebuilt (`wallet
  relay-revoke`, `relay-rekey`, to build). Tor needed three days of votes; here it is one block. Both are signed
  as a spend is, ML-DSA-87 and SLH-DSA both, by the bond output's owner address, which the rule checks, so no one
  rekeys another's bond; the relay's identity key never suffices. Each binds the bond's outpoint, the network,
  the hash of the relay key it replaces (and a rekey the new key), so an old rekey replayed cannot bring back a
  stolen key, nor an old revoke end the rebuilt relay (the Cryptographer, 2026-12-13).
- **H4. Checkers look at what exits return.** Among an exit's checks (section 11), some fetch a listed place
  through the exit and fetch it again directly, comparing a hash of what comes back and, for SSH and TLS, the
  server's key. When three of an exit's five checkers report a difference in one stretch, every client stops using
  it as an exit at the next block, by the same count every client makes from the reports in the chain. Not a proof:
  the same trust as the checks that set pay, a majority of secret, randomly drawn checkers. A server key that
  differs from the one the destination publishes is the strong signal and counts above a content hash, which
  differs for honest reasons (pages that change). What is lost is the exit's use, never the bond. A provable form
  was weighed and is not practical (the Cryptographer, 2026-12-13): receipts signed by the exit prove only
  tampering inside a stream, never a redirection; they cost a 4.6 kB signature a stream; and signing only checked
  streams would tell the exit which ones are checks.
- **H5. Keys off the host and a host that is hard to enter.** The bond's key lives in a wallet on another machine,
  and nothing a relay needs asks for it, so a relay's host holds nothing that controls the bond or the policy.
  `docs/running.md` gains a relay operator's minimum: SSH by key only, no password on the host, no backups of keys
  on it, `sshd -T` checked, the node's release checked with `wallet release-check`.

What stays true: a party in control of a host can read and drop what that relay handles, as a hostile relay can.
Every layer of a circuit and every service's traffic is end-to-end encrypted, so it sees what a relay sees and no
more, and H3 and H4 bound how long it lasts. Traffic to key-address services, the network's main use, cannot be
redirected at all: it is authenticated by the service's own key.

### Pay by role and term, in step with the coin's worth (approved; numbers provisional)

The owner's direction: relays, guards, and relays committed for longer earn more, and the pay works whatever the
coin is worth. It replaces the rule that a longer term earns nothing more (2026-12-11). The whole of it is in
`design/relay-pool.md` ("Weights within the payout"); in short:

- **What tracks the coin's worth is the bond controller** (whitepaper 3.3a): the least bond `B` moves each period
  toward a target number of relays `T`, and the pay unit is `P = 0.0007 · B`. If the coin is worth too little to
  run a relay on, relays leave and `B` falls; if it is worth more, relays come and `B` rises. It reads no price: a
  price feed is a central party that can be bought or attacked (section 17), and difficulty is no measure of worth
  here, since merged miners bring Monero's hashing at almost no added cost. This section's first draft had a second
  controller on the relay count beside it; it is dropped, so the signal is built once.
- **A relay's weight** is `standing × term × position`:
  - `standing`, `min(1, bond / B_ref)`, the controller's guard against bonds posted at a dip;
  - `term`, from 1 at the least term to 2 at a year: coins locked longer are a longer promise to stay, which is
    what a client's guard needs;
  - `position`, 1.5 for a guard (P2's rule, and its checks passed in the first position) once the first-position
    check exists (section 11), 1 otherwise. Until then no guard weight is paid, since pay without a check is pay
    for being listed.
- **`term × position` is at most 2** (provisional), so the most a bonded coin earns stays 7.3% a year, not
  10.95%. Resistance to many relays of one party rests on P3, P4 and the share caps (one bond a relay, a /16 at 5%,
  families), not on what a bond costs: pay that rewards locked coins also pays an attacker who locks them.
- **A period's total** stays `min(0.5% of the pool, Σ weights × P)`; when the pool falls short, each relay's pay
  scales down in proportion.
- **No new coins.** It all comes out of the relays' pool, taken from the miner's share of each block, so the supply
  stays Bitcoin's.

Sources for this section: Tor proposals 355 and 359 and the relay-keys, key-certificate, padding and DoS
specifications (spec.torproject.org); tor-announce for 0.4.8.17 (2025-06-30) and 0.4.9.5 (2026-02-12); tor-relays,
post-quantum TLS among relays (2026-02-27, and June 2026) and the October 2026 exit notice, an affected operator's post-mortem and the replies in that thread; the Tor blog on CGO
(2025-11-24), Arti 1.6.0, 2.5.0 and 2.6.0, and "Tor is still safe" (2024); the security release 0.4.9.17
(forum.torproject.org); consensus-health.torproject.org (2026-12-13); arXiv 2509.10755 (directory authorities
flooded, 2025); The Hacker News, "Attackers hijacked over 300 Tor exit relays" (October 2026); NIST IR 8545 and the
HQC specifications (2023-04-30, 2025-08-22).

## Sources

- Tor specifications, spec.torproject.org:
  - cells, relay cells, CREATE2 and ntor v3;
  - rend-spec (onion addresses, descriptors, the HSDir ring);
  - path-spec, guard-spec, padding-spec, flow control;
  - proposals 289, 324, 327, 329, 333, 340, 355 and 359.
- Tor ChangeLog (C tor 0.4.8.17 to 0.4.9.17) and Arti CHANGELOG to 2.9.0 (2026-12-01).
- Tor Project blog: "Introducing CGO" (2025-11-24), "Introducing proof-of-work defense for onion services"
  (2023-08-23), "Tor is still safe" (2024-09), "Tor network community health update" (2023).
- Relay scan of hybrid TLS groups, tor-relays list, 2026-06-18.
- Dingledine, Mathewson and Syverson, "Tor: the second-generation onion router", USENIX Security 2004.
- Tor Metrics (bandwidth, relays, OnionPerf), metrics.torproject.org, 2026-11-01 to 2026-12-10; the consensus of
  2026-12-13; Tor's relay requirements, community.torproject.org/relay/relays-requirements.
- Tang and Goldberg, "An improved algorithm for Tor circuit scheduling" (EWMA), CCS 2010; Jansen et al., "KIST",
  ACM TOPS 2018 and arXiv 1709.01044; Tor proposals 316 (FlashFlow), 324 (congestion control) and 329 (conflux).
- Nym, "Roadmap 2026" (2026-03-13); Session Technology Foundation statement (2026-04); Oxen's move to the Session
  Token (2025); GnosisDAO GIP-98 (HOPR, 2025); Tor Project, "Tor network community health update" (2023-11-20);
  reports on I2P's botnet flood (2026-02-11); Mysterium's settled claim in Germany; Messari, Zcash holder report
  Q3 2026; the EU's Regulation 2024/1624; the US cases on Tornado Cash and Samourai; CoinGecko prices, December 2026.
- Borisov, Danezis, Mittal and Tabriz, "Denial of service or denial of security? How attacks on reliability can
  compromise anonymity", CCS 2007.
- Degabriele, Melloni, Münch and Stam, "Counter Galois Onion", IACR ePrint 2025/583.
- Schanck, Whyte and Zhang, "Circuit-extension handshakes for Tor achieving forward secrecy in a quantum world",
  PoPETs 2016.
- Schwabe, Stebila and Wiggers, "Post-quantum TLS without handshake signatures" (KEMTLS), CCS 2020.
- Anderson and Biham, "Two practical and provably secure block ciphers: BEAR and LION", FSE 1996.
- Danezis and Goldberg, "Sphinx: a compact and provably secure mix format", IEEE S&P 2009.
- Eaton, Stebila and Stracovsky, "Post-quantum key-blinding for authentication in anonymity networks", LATINCRYPT
  2021.
- Biryukov, Pustogarov and Weinmann, "Trawling for Tor hidden services", IEEE S&P 2013; Sanatinia and Noubir,
  "HOnions", arXiv 1610.06140 (2016); Eaton, Sasy and Goldberg, PIROS, ACNS 2022.
- Tor rend-spec (deriving keys, descriptor encryption, the outer descriptor), srv-spec and proposal 250; dir-spec
  on the HSDir flag; Tor's status page on the network attack of 2022-06-09 to 2023-05.
- Denis, Eaton, Lepoint and Wood, draft-irtf-cfrg-signature-key-blinding-11 (2026-08-23); "blHelium", IACR ePrint
  2024/945.
- Schanzenbach, Grothoff and Fix, "The GNU Name System", RFC 9498 (2023).
- Namecoin FAQ; Kalodner et al., "An empirical study of Namecoin and lessons for decentralized namespace design",
  WEIS 2015; J. Rand, "Namecoin anonymity", 34C3 (2017); ENS documentation (commitments, prices, expiry); Handshake
  protocol summary and whitepaper; "We tracked 133,000 Ethereum names", Decrypt (2020); the Zcash naming service
  proposal, Zcash community forum (2026-03-09).
- Lee, Kim and Kang, "Onions Got Puzzled", USENIX Security 2025.
- Lopes et al., flow correlation on onion-service sessions, NDSS 2024.
- RECTor, arXiv 2512.00436 (2025).
- Cao and Green, attacks on Nym's reputation system, PoPETs 2026.2 (IACR ePrint 2026/101); Nym's operator
  documentation (rewards, network monitor, December 2026).
- Diaz, Halpin and Kiayias, decentralized reliability estimation for mixnets, arXiv 2406.06760 (v3, 2026).
- Traudt, Jansen and Johnson, "FlashFlow", arXiv 2004.09583; Tor proposal 316.
- Jansen, Miller, Syverson and Ford, "TEARS", HotPETs 2014, and the incentive schemes it surveys.
- HOPR RFC-0005 (proof of relay); Session network documentation (service-node testing); Yu and Haines, IACR
  ePrint 2026/773.
- IETF Privacy Pass, RFCs 9576 to 9578, and the history of draft-ietf-privacypass-arc-protocol.
- Rial, Piotrowska and Halpin, "Outfox: a postquantum packet format for layered mixnets", arXiv 2412.19937 (2025).
- Stainton, "Post Quantum Sphinx", IACR ePrint 2023/1960; Katzenpost's KEM Sphinx specification (2026);
  Infeld, Stainton, Ryge et al., "Echomix", arXiv 2501.02933 (2025).
- Chen, Asoni, Barrera, Danezis and Perrig, "HORNET", CCS 2015.
- Rogaway and Zhang, "Onion-AE", PoPETs 2018; Degabriele and Stam, "Untagging Tor", Eurocrypt 2018.
- For section 20: Tor Metrics (users, relays and bridges, 2026-11-01 to 2026-12-12); Tor's guard and directory
  specifications (guard-spec, dir-spec client operation); tor-relays list, fallback directories (2021-04) and the
  release of 2026-05-07; tor-bugs, bootstrap bytes (2019-12); Arti 2.9.0 (2026-12-02), its FAQ and `arti-client`;
  Tor Project blog, "Tor VPN beta" (2026-09-09); Tor Browser's design document and its signature and update
  documents; Orbot for iOS on its memory limit; Nym's pay-as-you-go and zk-nyms; Session's staking documents;
  i2pd's configuration and I2P's restrictive-countries page.
- Berger, Lemoudden and Buchanan, "Post Quantum Migration of Tor", arXiv 2503.10238 (2025).
- Balumuri, Eaton and Lamontagne, IACR ePrint 2024/945; "Don't Prove ML-DSA, Rerandomize It", IACR ePrint 2026/3219.
