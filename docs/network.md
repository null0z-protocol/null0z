# The Null0z network: circuits, streams and services

The Null0z network is a general routing network: two-way circuits through three relays, every hop keyed with
ML-KEM-1024; streams over them; services at addresses that are keys; and the coin's chain as its directory, its
randomness and its relays' pay. It builds on `crates/route` (packets wrapped for three relays), the relays registered
by bond with their notices, and the relays' checks (spec, "Network").

| Part | State |
|---|---|
| Handshake, layer, cells, messages, a relay's circuit table (`crates/circuit`) | Built |
| Circuits over the node's links, streams, flow control, exits (feature `circuits`; section 8) | Built |
| NLZ Router (`nlz-router`): SOCKS5 and HTTP `CONNECT` (sections 16 and 17) | Built |
| Circuit padding: machine 1 and a relay's padding budget | Built |
| Machine 3 (the middle's side built, not yet asked for by clients), FRONT | Designed |
| Daily onion keys, declared families, steady-rate links | Designed |
| Relay checks by packets that ask for an answer, counted by the chain for pay (section 11) | Built |
| Directory ring and its messages (section 9) | Built |
| Services' introduction and rendezvous (section 9); probe checks and weights (section 11) | Designed |
| `.nlz` names on the chain; relays with no address of their own; QUIC; hole punching; static sites | Proposals |

## 1. What the network is for, and what it does not hide

The network carries payments, wallets' reads of the chain, and any stream a program opens, all in cells of one size,
so a watcher of a link cannot tell them apart. Each kind hides better the more traffic of every kind it carries.

What no key fixes:

- **Timing at both ends.** A watcher of both ends of a fast circuit can match them by when cells move, as with Tor.
  Payments therefore keep their slow first leg (Dandelion++) and are not sent as a fast stream. Padding a circuit's
  opening does not change this; only padding that reshapes whole flows could, at a cost in bandwidth (section 3).
- **Who holds both ends.** A party holding a share `f` of the relays, drawn evenly, holds the first and last hop of
  a path about `f²` of the time. Bonds make relays cost money; they do not stop a party that pays for many. The
  relay checks (section 11) make idle relays earn nothing.
- **A new network hides little until many use it.** An anonymity set is the people using the network at the same
  time, not the number of relays.
- **Building shows in the counts of cells.** A middle relay sees four cells go out and two come back when a circuit
  is extended through it, so it knows it is not the last hop, and when the circuit grew, as in Tor.
- **A relay knows its place in a circuit.** Each is told how many relays came before it (`before`, for the path
  rules), and a padding `Machine` comes only to the middle, as in Tor.
- **Paid relays draw operators who come for the pay.** No authority removes relays. In its place are the bond's
  cost, the checks, and the rule that what a relay is paid does not grow with how many relays one party runs (spec,
  "Terms").

## 2. The directory is the chain

There is no directory authority. What a client needs to build a path comes from the chain it already checks by
proof of work, and from notices signed by keys the chain names.

- **Relays.** A relay is a registration in the chain's state: a bond, the relay's lasting key (ML-DSA-87) and its
  term.
- **Onion keys.** A relay's onion key (ML-KEM-1024) is in its notice, signed by its lasting key; `crates/route` and
  the circuits share it. A relay makes a new onion key every 24 hours and signs a notice for it, keeps the old key
  one more day for circuits built from older notices, then wipes it. A client takes an onion key only from a notice
  whose name the chain registered, never on a peer's word.
- **Settled registrations.** A notice counts only for a bond 12 blocks deep, so the registry a path is drawn from
  survives a short reorganization. The chain's consensus is part of the anonymity system.
- **Randomness.** Block IDs seed the service directory ring and the checkers' draw. The ring's seed is the ID of the
  block 12 before each period (a day of blocks), and a relay is placed on the ring only after holding its bond for
  two whole periods (section 9). Each stretch's draw is seeded by the block 10 before it, hashed with the checkers'
  reveals (section 11). The seed is unknown when a relay registers, so no relay can be placed next to a service in
  advance. A miner can grind block IDs, but each try costs the work of a block it throws away.

### Choosing a path

1. Three relays, drawn from those registered whose notices are current.
2. No relay twice on one path.
3. No two relays on a path from one /16 (IPv4) or /32 (IPv6).
4. **Families.** No two relays of one family on a path.
   - *Declared.* A relay's notice may carry a signature by a family key; relays whose notices are signed by one
     family key are one family (as Tor's Happy Families). One key covers any number of relays.
   - *Seen on the chain.* Relays bonded from one owner's address, or whose bonds were paid from the same
     transparent coins, are one family whether declared or not.
   - *The limit.* An operator who declares nothing and bonds from shielded coins cannot be named as a family; the
     /16 rule, the weight caps and the cost of its bonds bound it. Grouping relays by behaviour (failing together,
     the same hours up) is a hint a client may use, never a chain rule: it can be faked both ways.
5. **Guards.** A client keeps its first hop (a guard) for 60 days. It lists three guards and uses the first that
   is up. A first hop drawn anew for every circuit would sooner or later be the attacker's; with a guard, the client
   is exposed for the whole period or not at all. Section 14 gives the rules for replacing a guard early.
6. **Weight.** A relay's weight is the throughput its probes measured (section 11), as recorded on the chain beside
   its checks, never a figure the relay states. No relay weighs more than 4 times the median relay, and no /16 more
   than 5% of all. Where no measured weights are on the chain, paths are drawn evenly from relays with a current
   notice. A client drops a relay its own circuits keep failing through (path bias). Section 14 gives what weighting
   costs in privacy.

## 3. Cells and links

A cell is 1,014 bytes on a link:

| Field | Bytes |
|---|---|
| Circuit number on this link (little-endian) | 4 |
| Suite | 1 |
| Command | 1 |
| Body | 1,008 |

The link (`crates/link`, ML-KEM-1024 and AES-256-GCM) carries a cell as one peer message: the kind byte, then the
cell. Its padding puts a 4-byte length in front and rounds the message up to 1,024 bytes. On the wire a cell is a
4-byte length, then 1,040 sealed bytes (1,024 and the 16-byte tag), the same on every link.

**Suite.** The suite byte names the primitives a cell and a handshake are under. Suite 1 is ML-KEM-1024,
TupleHash256 and AES-256. A node drops a cell of a suite it does not run. A second suite (a hybrid KEM, or a faster
cell cipher) can run beside the first and replace it.

**Commands.**

| Byte | Command | What it carries |
|---|---|---|
| 0 | Create | A part of a client's half of a handshake |
| 1 | Created | A part of the relay's half |
| 2 | Relay | A body under the circuit's layers |
| 3 | Destroy | The circuit is over |
| 4 | Pad | Nothing; it keeps the link's rate |

Create and Created carry the halves in order, the last part filled with zeros: 4 cells for the client's half (3,136
bytes), 2 for the relay's (1,600 bytes).

**Steady rate.** Each link between relays sends cells at a steady rate, with Pad cells when there is nothing to
send, so a watcher of a link cannot tell an idle link from a used one, nor when a burst ends. It does not hide when a
burst starts.

- *Steps.* 16, 64, 256, 1,024, 4,096, 16,384 and 65,536 cells a second, about 16 kB/s to 66 MB/s each way. A link
  moves up a step once its queue has held more than a tenth of a second's worth at the current step for one second,
  and down only after running below a quarter of the rate for ten minutes. A step shows, within about a second, that
  a link's load passed it: not which circuit, nor by how much.
- *Budget.* The Pad cells a relay sends are a budget `P` for the whole relay, set by its operator (default 256 cells
  a second, about 0.67 TB a month each way), shared evenly among its open links. A link's floor is `P` over the links
  open, rounded down to a power of two, as low as one cell every 8 seconds. So a relay's Pad traffic is `P` whatever
  the network's size, until it has more than `8P` links; beyond that each link adds 125 bytes a second.
- *Client links* send at the lowest step only while a circuit is open.
- *Without the steady rate,* a link sends an empty message at random, one second in ten.

**Padding a circuit** (section 19). The steady rate does not hide a circuit's shape from the guard, or from a watcher
at the client: how many cells go each way and when is what website fingerprinting reads.

- The padding cell is `Drop`, sealed for one hop, which drops it; to every relay before it, it is any other cell.
- What to send and when is a padding machine the client and its middle relay agree by a `Machine` message, as in
  Tor's circuit padding framework and Maybenot. Machine 1, the opening, makes every build and first stream look
  alike in counts and timing. Machine 3 shapes what the middle sends toward the client as RegulaTor does, a rate that
  rises with a burst and decays after, padding where no real cell waits; the client shapes what it sends up. It
  costs a relay about 1.8 times the client traffic it carries as a guard or middle. Padding runs by default on every
  circuit; relays are paid for it from the relays' pool.
- **A relay's cap.** Every relay keeps a soft cap on the padding it sends, set by its operator, beside machine 1's
  per-minute budget, and a hard limit above it.
  - At the cap the relay relays every real cell, answers a new machine request with 0, and keeps padding the
    circuits it pads until they close. At the hard limit it stops and sends a 0 on each circuit.
  - FRONT answered 0: the circuit is kept, never rebuilt, and the client's half of FRONT still runs.
  - Machine 3 answered 0 by the middle, before any stream: the client asks its guard to run machine 3. If the guard
    has no room, the client builds through another middle, at most twice, then uses the circuit unpadded.
  - Only the middle is redrawn, by the same draw less the relay that answered 0. A 0 never moves a guard, never
    counts against path bias or the relay, and never touches the exit's draw. The client keeps no memory of which
    relays had room.
  - With `m` the share of middles one party runs and `c` the share of honest middles at their caps, the final
    middle is that party's with chance `m (1 + q + q²)`, `q = (1 - m) c`: at most `3m`. A middle alone sees neither
    end.

## 4. The handshake

The handshake gives each hop a pair of keys known only to the client and that relay, authenticated by the relay's
onion key and forward-secret: two ML-KEM-1024 encapsulations and no signature (`crates/circuit/src/handshake.rs`):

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

`name` is the relay's name: the first half of the hash of its lasting key, as the chain registered it. The client
hashes the name it chose, the relay its own. Both sides refuse a key that is not a valid ML-KEM-1024 key; the client
compares the confirmation in constant time.

**Authentication.** Only the holder of `sk_relay` gets `s1`, and the confirmation shows the client the relay has it.
The relay's name is in `S`, as ntor binds the relay's identity: a relay that names another's onion key in its notice
and passes the handshakes on gets a confirmation under the other's name, which the client refuses, so the path rules
hold for the relays actually reached. `pk_relay` is in a notice signed by a key the chain registered with a bond. The
client is not authenticated.

**Forward secrecy.** `s2` comes from a key that lives only for the handshake, so a recording of the handshake and
`sk_relay` stolen later do not give `S`; `sk_relay` is replaced daily (section 2). The secrets and the hop's keys are
wiped (`Zeroizing`); `dk` lives in ML-KEM's own key type, which the library does not wipe.

**Construction.** A KEM-only authenticated key exchange in the form of KEMTLS, the shape of "PQ-KEM-2" in Tor's
proposal 355, at ML-KEM-1024 alone: category 5, no elliptic curve. Everything either side sent is in `S`, so a byte
changed on the way gives a confirmation the client refuses. There is no silent fallback: the suite is in `S`, and a
client refuses a reply under any suite but the one it chose from the relay's signed notice. A notice that lists
several suites has the list hashed into `S`. A relay answers about 14,000 handshakes a second on one core.

**Extending.** The client makes the first hop with Create and Created cells over its link to the guard, and each
later hop by an Extend message to the last hop so far: the next relay's 32-byte name and the client's half, 3,168
bytes in 4 bodies. That hop links to the named relay (or uses its link), sends Create cells with a new circuit
number on that link, and returns the relay's half as an Extended message. A relay learns only the relays before and
after it.

**Bounds.**

- A relay holds at most 8,192 circuits, those whose handshake is under way included; one link at most 1,024 of them.
- One link may have at most 4 handshakes begun and not finished, each to come whole within 30 s.
- A relay that has passed back an Extended refuses a second Created on that circuit and ends it. A client refuses an
  Extended it did not ask for.

## 5. The layer

Each hop has two layers, one each way (`crates/circuit/src/layer.rs`): a wide-block cipher on the 1,008-byte body,
with a key that moves on after every cell. The cipher is LIONESS, the body cipher of Sphinx, over a left part `L` of
32 bytes and the rest `R`:

```
R ^= AES-256-CTR( TupleHash256("cell"; k, 1, L)[0..32] )
L ^= TupleHash256("cell"; k, 2, R)[0..32]
R ^= AES-256-CTR( TupleHash256("cell"; k, 3, L)[0..32] )
L ^= TupleHash256("cell"; k, 4, R)[0..32]
k  = TupleHash256("cell"; k, "next")[0..32]        then the old k is wiped
```

The counter starts from a zero IV. Opening runs the rounds backwards. Each end keeps a running hash of every body
the layer carried, which an authenticated Sendme carries (section 7).

**Recognition.** A sender puts 32 zero bytes at the start of every body (encode, then encipher). Under a wide-block
cipher any change gives a random body, so a body opens with 32 zero bytes only if it is the one sent, except once in
2^256. The zeros are both the "recognized" field and the authentication.

- **No tagging.** A relay that changes a byte of a cell turns the whole body to noise for every hop after it. The
  last relay, or the client coming back, finds no zeros and ends the circuit. A mark one relay puts on a cell for
  another to read becomes an ended circuit, which a relay can cause anyway by dropping cells.
- **Order.** A layer opens each cell once, in order. A cell dropped, repeated, moved or turned back opens to noise.
- **Forward secrecy within a circuit.** A key read from a relay's memory opens only cells to come.

A layer costs about 8 µs a cell on one core, about 1 Gbit/s of bodies: enough for a gigabit relay on a core or two.

## 6. Messages

A body a hop recognizes holds:

| Field | Bytes |
|---|---|
| Zeros | 32 |
| Kind (top bit: the message goes on in the next body) | 1 |
| Stream, little-endian (0 for the circuit itself) | 4 |
| Length of this part, little-endian | 2 |
| Part, then zeros | up to 969 |

A message longer than a body goes in consecutive bodies, nothing between them (`message.rs`); the longest is sixteen
bodies, 15,504 bytes. A body that is not the next part of the message being gathered, too long, or of an unknown
kind ends the circuit.

| Kind | Name | What it does |
|---|---|---|
| 1 | Extend | Extends the circuit (4 bodies) |
| 2 | Extended | The relay's half back (2 bodies) |
| 3 | Begin | Opens a stream: a service's address and port, or at an exit a host and port |
| 4 | Connected | The stream is open |
| 5 | Data | A stream's bytes, one body each, so streams interleave |
| 6 | End | The stream is over |
| 7 | Sendme | The window for more (section 7) |
| 8 | Drop | Nothing: dropped by its hop; covers traffic, serves in checks |
| 9 | Machine | The padding machine to run, or 0; answered with the one run, or 0 |
| 10, 11 | Publish, Published | A sealed descriptor to keep at a directory; 1 if kept (section 9) |
| 12, 13 | Fetch, Found | A descriptor asked of a directory by index and place; it, or nothing |

## 7. Circuits in the node

A relay's node runs the relay end of circuits (feature `circuits` of `node` and `peer`). A wallet, or `nlz-router`, a
local SOCKS5 proxy beside `node` and `wallet`, runs the client end (`circuit::client::Client`), which builds a
circuit hop by hop, opens streams, and refuses an `Extended` it did not ask for.

**Circuit numbers** are chosen by the side that makes the circuit on a link. The side whose name is the lesser of
the link's two sets the top bit, so the two never collide. A side takes the first number free from a random start,
so a number does not count the circuits a link has carried.

**Cells.** A cell is a peer message of its own (kind 29), padded by the link to 1,024 bytes as every message is.
`circuit::relay::Relay`, the circuit table, takes cells in and gives cells out; the node holds it behind a lock of
its own. Its onion key is the one its packets use (`route`).

**Extending.** A relay extends a circuit only to a node it is linked to whose name a current notice on the chain
carries; it does not dial out for an `Extend`. A circuit passes at most eight relays (`relay::LONGEST`, Tor's eight
`RELAY_EARLY` cells), so a client cannot loop one cell round the same relays, each pass a circuit with its own share
of the queue. A relay that extends writes how many relays come before the next into the last byte of the
handshake's last part, which the handshake does not fill; the eighth relay refuses to extend. The first relay reads
0, a client that writes more only shortens its own circuit, and a relay that does not keep the count sends 0 on.

**Ending.** A `Destroy` is passed on both ways. A relay ends a circuit on a body it cannot recognize with no hop
after it, a broken message or a failed handshake. A link that goes ends every circuit on it, and each other end is
told.

**Limits.** A relay holds at most 8,192 circuits, handshakes under way included (`relay::MOST`), 1,024 through one
link (`relay::LINK`) and 4 unfinished handshakes from one link (`relay::PARTS`), each given 30 s (`relay::HALF`). A
client puts new streams on a circuit for 10 minutes after its first (`MaxCircuitDirtiness`).

**Link queues.** Each link has a queue of 16,384 cells (about 16 MB) and a thread that writes it. Cells enter the
queues under the table's lock in the order their layers were put on, since a hop's keys move on with each cell. Each
circuit has its own line in a link's queue and the writer takes one cell from each in turn (Tor's round-robin
scheduler), so a circuit that ignores its window waits behind its own cells. A slow peer holds up no other link:

- A circuit may hold its window and 64 cells more of a link's queue, which an honest one never fills; one that does
  is closed, never the link, which would let anyone cut a client off.
- A full queue, or all queues past 262,144 cells (about 256 MB), close the circuit whose oldest queued cell has
  waited longest (`circuit::ages`), as Tor's out-of-memory handler does; closing the largest would let an attacker
  pick the victim.
- A link whose peer takes no bytes for 30 s fails its write and ends.
- Reading is never held back for a slow link, so one slow peer cannot stall every link that feeds it.

**Flow control** (`flow.rs`). A circuit's congestion window is at most 1,000 `Data` bodies; a stream's window is
Tor's fixed 500.

- **Congestion control** is Tor's proposal 324 (Vegas), at Tor's exit values halved for cells twice the size. The
  window times the least round trip (kept for the circuit's life) over the smoothed one is what the path carries;
  the rest waits in queues. The window starts at 64 and doubles each round trip until more than 96 wait, then is
  what the path carries plus 96. After that, once a window: under 96 waiting it grows by 16, past 128 it shrinks by
  16, past 160 it falls to what the path carries plus 144. It stays within 64 and 1,000.
- The end taking a circuit's bodies sends a `Sendme` for every 16 handed on, carrying the layer's digest at the
  sixteenth taken (`Layer::digest`): a hash of the layer's key and a running hash of every body it carried. Only by
  taking the bodies can the far end make it, so it cannot answer for bodies still on the way. A wrong digest ends the
  circuit (Tor's authenticated SENDME, proposal 289).
- Each sixteenth body ends in 16 random bytes (`message::NONCE`), so one who knows a stream's bytes cannot work the
  digest out ahead (Tor's sniper attack).
- Answering only for bodies handed on keeps what an end holds within the window. A sender past a circuit's or a
  stream's window ends the circuit. Bodies of a stream that ends are dropped and count as handed on.
- A stream's `Sendme` comes every 50 bodies handed on to what it reaches, so a slow reader there slows the sender.
- A relay holds at most 65,536 bodies (about 64 MB); past that it closes the circuit whose oldest held body has
  waited longest, and logs it.
- A circuit has at most 256 streams.

## 8. Streams and what they reach

**Services inside the network** (section 9) are what the network is for: a program offers a port at a key address,
and clients reach it with six hops between them, neither knowing where the other is.

**Exits to the ordinary internet are each operator's choice, off by default**, as in Tor, Nym and Lokinet: the
exit's address is the one blamed for what leaves it. An exit is never the coin's default and runs only where its
host's terms allow one. A node is an exit only when `node --exits` gives it places or ports.

- An exit opens streams to places its operator lists by address and port, and to the open web on the ports its
  policy accepts. A listed place may be on the machine itself or a private network; it is then open to every
  client, and the node says so when it starts.
- A place not accepted is refused under the table's lock, before any thread or connection. An exit has at most
  1,024 streams open, 32 on one circuit; each takes two threads. A stream being looked up or connected counts as
  open, since a lookup has no time limit of its own.
- A `Begin` names an address or a name, and a port. The exit resolves a name itself, judges each address, and
  connects to the address judged, so a name cannot lead it into a private range. An address the strict parser
  refuses (`0x7f.1`, `2130706433`) is taken as a name. A `.nlz` name is never looked up on the open web: the exit
  refuses it, and `nlz-router` refuses it before any circuit.
- Refused always, as Tor's `ExitPolicyRejectPrivate`: Tor's private ranges (`private_nets`: 0.0.0.0/8, 10.0.0.0/8,
  127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, `::/8`, `fc00::/7`, `fe80::/10`, `fec0::/10`,
  `ff00::/8`; `::/8` holds the IPv4-mapped and NAT64 ranges), and 100.64.0.0/10, multicast, broadcast,
  192.0.0.0/24 (a cloud's metadata service among them), 198.18.0.0/15 and 240.0.0.0/4; a 6to4 address is judged by
  the IPv4 address inside it; and the relay's own address. A stream that reaches the exit's own machine at any of its
  addresses (one address at both ends of the connection) is refused too. These bind the port policy, not the places
  an operator lists.
- **The default policy**, `--exits reduced`, is Tor's `ReducedExitPolicy` (Tor 0.4.9.18, `policies.c`) without
  clear-text logins an exit taken over would read (Telnet 23, POP3 110, IMAP 143; 993 and 995 stay) and ports whose
  abuse brings complaints to the host (SSH 22, RDP 3389, IRC 6660 to 6669). Port 80 is accepted;
  `nlz-router`'s `WarnPlaintextPorts` and `RejectPlaintextPorts` serve a user who wants them. Port 25 is in neither
  list. An operator may list other ports and ranges instead (`--exits 80,443,8000-8100`).
- The port policy is the exit's whole rule. There is no gate on TLS server names: a hello naming another site
  reaches nothing an exit would not carry anyway, and the gate would refuse TLS 1.2 and real Encrypted Client Hello.
- The policy is the node's setting, and a client is given its exit by name; a refusal, sooner than a failed
  connection, shows which places are accepted. In the bond's entry, signed by the bond's owner, with a wider policy
  taking effect a day after it is posted, it lets a client pick an exit that takes its place and a refusal say
  nothing the chain does not.
- An exit answers any request at `node --notice <place>`, port 80 of its address, with one plain page, as Tor's
  `DirPortFrontPage`: the address is an exit of the Null0z network, a relay for others' traffic, whose operator
  cannot see or identify who sent it. It names no person. On Linux the service is given
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` to take port 80 without root.

**Payments do not go as a stream.** A wallet sends a payment by a circuit to its third relay, as a stream to that
relay's node, which waits a random 0 to 30 s and puts it on its Dandelion++ stem, as `route`'s packets do. The slow
first leg stays, so a payment is never matched to its sender by the timing of one fast stream. Wallets' reads of the
chain go by circuits as streams to a relay's node. A wallet gives each kind of its traffic (payments, chain reads,
payment requests) its own SOCKS login, so `nlz-router`'s `IsolateSOCKSAuth` never puts two kinds, nor a kind and a
visit, on one circuit.

## 9. Services at key addresses

A service is a program reachable inside the network at an address that is the hash of a key, as Tor's onion
services are. Neither the client nor the service learns where the other is. The crate `service` holds the address,
the directory ring, the descriptor and the directory's store; the node answers as a directory (`circuits.rs`).

### The address

- A service holds an ML-DSA-87 identity key made from a seed of its own; a node's identity (`keys::Identity`) serves
  the same way.
- Its *name* is the first 32 bytes of `TupleHash256("name"; key)` (`keys::node_name`, as a node's name is).
- Its address is `base32(name || checksum || version) + ".nlz"`:
  - the checksum is the first 2 bytes of `TupleHash256("check"; "service", name, version)`;
  - the version is 1;
  - base32 is RFC 4648's alphabet in lower case, without padding: 35 bytes make 56 letters (`LETTERS`).
- Parsing takes upper case, and refuses another length, another suffix, a letter outside the alphabet, another
  version or a wrong checksum.
- The address commits to the key; the key itself, 2,592 bytes, travels in the descriptor.

### Periods and the directory ring

- A *period* is a day of blocks: `PERIOD` = 86,400 s divided by the block target (288 blocks at 300 s). Period `p`
  starts at height `p * PERIOD`.
- The ring of a period holds every relay registered two whole periods before it begins: a relay whose registration
  height `since` satisfies `since + 2 * PERIOD <= p * PERIOD`. A name ground for a place after the seed is known
  comes too late for that period's ring.
- Its *seed* is the ID of the block 12 blocks before the period begins. A miner can bias it only by discarding blocks
  it found, a block's reward for each try, and only among relays bonded before. The seed is final only as deep as the
  chain: a reorganization deeper than 12 blocks across a period's start changes the ring, and services upload again
  to the new one.
- Each relay sits at `TupleHash256("ring"; relay name, seed)` (first 32 bytes), sorted, each relay once.
- A descriptor has `REPLICAS` = 2 indexes, `TupleHash256("index"; address name, period, replica)` (first 32 bytes;
  period as u64 little-endian, replica one byte). For each replica, the `SPREAD` = 4 relays at or after the index on
  the ring keep it, none taken twice: 8 directories in all (`service::directories`, in the order a client asks).
- A client draws directories from the relays *fit* for it: those bonded two whole periods that passed the checks of
  the last stretch (section 11).
- A directory keeps an index only if it is one of the `ARC` = 32 relays at or after the index on the ring of
  registered relays (`service::keeps`), for this period or for the next once the next period's seed is on the chain.
  Since the fit relays are a part of the registered ones, 32 (four times the 8 a client asks) leaves room for
  registered relays that are not yet fit.

### The descriptor

Every period a service publishes a descriptor, the same for each replica but for the index it is sealed under.
What is signed, little-endian:

| Field | Bytes |
|---|---|
| version (1) | 1 |
| period | 8 |
| revision | 8 |
| height, the chain's tip when it was made | 8 |
| identity key | 2,592 |
| number of introduction points, at most `POINTS` = 3 | 1 |
| each point: relay name, then the service's ML-KEM-1024 onion key for that point | 32 + 1,568 |
| `pay`: the port at which the service answers payment requests, 0 for none | 2 |
| effort: the work the service asks of an introduction, in leading zero bits | 4 |

- The ML-DSA-87 signature (4,627 bytes) follows, under the context `null0z-service`, over
  `TupleHash256("service"; network, body)`, so a descriptor counts on one network only.
- The revision rises with every upload.
- **Sealing.** Body and signature are sealed under AES-256-GCM-SIV (RFC 8452) with the key
  `TupleHash256("descriptor"; address name, period, revision)` (first 32 bytes) and the all-zero nonce. GCM-SIV keeps
  a repeated nonce from giving the key stream away, and the revision gives each upload a key of its own. The sealed
  blob is `index (32) || revision (u64) || ciphertext || tag (16)`; index and revision are in the open and are the
  associated data, so a directory cannot pass a blob off under another index or revision.
- **Size.** A blob is at most `descriptor::MOST` = 15,432 bytes, what one `Publish` carries after its stamp and block
  ID. A full descriptor is about 12 kB.
- **Freshness.** A client takes a descriptor only if its height is at most `AHEAD` = 2 blocks above the client's tip
  and at least the tip minus `FRESH` (three hours of blocks, 36 at 300 s), whatever its revision.
- **Effort.** A client refuses a descriptor that asks more than `EFFORT` = 22 bits, so a false or hostile descriptor
  cannot make every visitor burn a core.
- A client's verdict on a blob is `Forged` (wrong index, broken seal, key not hashing to the address, bad signature,
  period or revision not matching), `Stale` or `Dear`.
- **Restricted discovery** (Tor's client authorization): a service may give its clients a secret that enters both the
  index and the sealing key. One who knows the address but not the secret can neither find the descriptor nor
  contest its slots.
- **Timing.** A service uploads when it starts, then at a random time every 60 to 120 minutes, and uploads the next
  period's descriptor before that period begins. Uploads and fetches go over circuits of their own that end at the
  directory, so a directory sees a circuit, not who asks.

### The wire messages

Directory messages travel on a circuit to its last hop, which is the directory.

| Kind | Code | Data |
|---|---|---|
| `Publish` | 10 | stamp (8) \| ID of one of the last `RECENT` blocks (64) \| sealed blob |
| `Published` | 11 | one byte: the answer code |
| `Fetch` | 12 | index (32) \| place (1) |
| `Found` | 13 | the blob kept at that place, highest revision at place 0; empty if none |

- **The stamp.** Its work is the leading zero bits of the first 8 bytes of
  `TupleHash256("publish"; stamp, block ID, TupleHash256("publish"; blob))`, at least `WORK` = 20. The blob is hashed
  once, so a full descriptor costs no more to stamp than an empty one; the stamp is good for that blob and so for its
  index alone. The block must be one of the active chain's last `RECENT` = 12 blocks, so no stamp is made before its
  hour or used again later.
- **Answer codes.** 0: kept, or the same blob is kept already. 1 to 254: the bits a stamp must show to be kept now,
  `WORK` if the stamp shows less, or one more than the least work it would displace. `NEVER` = 255: no work would keep
  it (a malformed message, a blob over `descriptor::MOST`, a block that is not recent, or an index outside this
  directory's arc). The service stamps again at the asked work, up to a bound of its own.
- **Per circuit.** A circuit carries at most `DIRECTORY` = 16 `Publish` or `Fetch` messages to its last hop; one more
  ends the circuit. A service publishes to one directory a circuit and a client fetches once or twice.

### What a directory keeps

- At most `KEPT` = 4 blobs an index and `MOST` = 4,096 in all (about 50 MB), each for `HOLD` = 3 hours from when it was
  kept; republishing the same blob does not extend it.
- The stamp is checked first, one hash, before the chain or the ring is read.
- When an index is full, a new blob must show more work than the least-work blob at that index, which it replaces.
  When the store is full, the same holds against the least-work blob anywhere. A flood thus raises the price for the
  flooder as for the service, rather than ending the service at a fixed price.
- Blobs at an index are ordered by revision, then work, highest first; `Fetch` sees only those within `HOLD`.

### How a client checks a descriptor

- A descriptor counts only if its index is right, its seal opens under the revision it carries, its key hashes to the
  address and its signature holds. No directory can forge one; it can only withhold one or hand over an older one,
  which freshness bounds to three hours.
- The client asks the directories of both replicas, opens each blob a directory holds at the index, place by place,
  and uses the newest that holds; it asks a directory of each replica before using one. A descriptor of another
  period fails, since its index and key belong to that period.
- **Enumeration.** A directory holds pairs of an index and a sealed blob. Neither reveals the address to one without
  it, and the next period's index and key bear no relation to this one's; no address is on the chain. Against
  listing services, sealing gives what Tor v3's blinded keys give.
- **Withholding.** An attacker must hold all 8 directories, placed by a seed fixed after every relay in the ring was
  bonded. With a share `s` of the directories that is about `s^8` a period; holding one of the 8 is about `8s`.

### Introduction and rendezvous

1. The client builds a circuit to a rendezvous relay R and gives it a 32-byte cookie.
2. It builds a circuit to one of the service's introduction points and sends R's name, the cookie, and the client's
   half of a handshake to the service's onion key for that point.
3. The introduction point passes this to the service over the circuit the service keeps to it. The service keeps
   every introduction it took under that onion key for as long as the key lives, and drops one it has seen.
4. The service builds a circuit to R and sends the cookie and its half of the handshake.
5. R joins the two circuits. Client and service share a hop of their own, end to end, with 6 relays between them.

This is Tor's rend-spec, with this document's handshake in place of hs-ntor.

**Against floods.** An introduction carries a stamp of work whose size the client chooses; the service answers the
largest first, as Tor's proposal 327 does. The descriptor's effort suggests the size. The defence sleeps until load
comes; the suggested effort is set again every 300 s and cut to two thirds when the queue is short; a full queue
drops its lower half; each stamp is bound to the service and to a seed that changes every two hours, and nonces seen
are remembered.

**Vanguards.** A service keeps four second-hop relays for a week (Tor's vanguards-lite, proposal 333), so guard
discovery takes weeks and not hours.

**Payment requests.** A service whose descriptor has a `pay` port answers there, over a circuit, with a payment
request signed by the identity key its address hashes: a fresh address from a batch made beforehand, the amount, the
memo and an expiry. Its server holds view keys alone. A service without a `pay` entry takes no requests.

### Names

No `.nlz` name resolves. `circuit::nlz` judges a host as the network's own when its last label, after
trailing dots and space, is `nlz` in any case; such a host is refused by NLZ Router and never sent to an exit's
resolver, and exits refuse it too. Names, as designed, are optional and sit on the chain as records under an index
`TupleHash256("name-index"; w, length)` with `w = Argon2id(name, fixed salt, 64 MiB)`, so the chain holds no names
and each guess costs half a second; the record's sealed part holds the address name, and the service's open
descriptor lists its names back, so a name counts only if the service claims it. A name is registered by commit and
reveal, changed under a one-time WOTS+ signature, priced yearly by length into the relays' pool, and drawn from
`a-z`, `0-9` and `-` with a fixed list of reserved names. A named service may publish its descriptor unsealed, which
a directory checks against the address name.

### Limits

- **Uploads cannot be checked.** With no post-quantum key blinding, a directory cannot verify a sealed upload without
  the address. Anyone who knows the address of an unnamed service, and not a restricted-discovery secret, can
  fill its index with made-up blobs, so keeping a known service's descriptor in place is a contest of live work. The
  client's checks keep a false blob from being used; they do not keep it from displacing the real one.
- **Fetches are seen.** A directory sees each fetch of an index it holds; no private information retrieval hides it.
- **Introduction stamps are SHAKE256**, not memory-hard: a GPU computes them far faster than a phone.
- **The ring follows the chain**: a reorganization deeper than 12 blocks across a period's start moves the
  directories.

### Attacks and answers

| Attack | Answer |
|---|---|
| Harvesting addresses from directories | Index and blob are a hash and a seal of the address; none is on the chain |
| Placing directories beside a service | A block ID seeds the ring; relays registered two periods before; `money::BOND` |
| Withholding a descriptor | 8 directories in 2 replicas, all asked; relays checked each stretch (section 11) |
| Handing over an old descriptor | Highest revision taken; none older than `FRESH` |
| Filling a sealed index with false blobs | 4 kept an index, the least work displaced only by more |
| Flooding a directory | A stamp under a recent block; `DIRECTORY` a circuit; queues and `HOLD` (section 7) |
| Flooding introduction points | Stamps of work the client chooses, the largest answered first |
| Replaying an introduction | Each onion key keeps the introductions it saw while it lives |
| Locating a service through its guard | Vanguards |

## 10. The website as a service

The site is the first service: `nlz-router` serves its static files, and its service address is given on the clear
site beside the explorer's figures. The explorer adds what the chain shows: relays registered, notices current, the
share of checks passed each period (where checks measure relaying), and the circuits and cells a relay reports of
itself, labelled as reported.

## 11. Checking a relay

A relay is paid for passing traffic on. A period is `money::WEEK` (2,016 blocks); a stretch is `money::STRETCH` (84
blocks, 24 a period).

**What the chain counts** (`coinbase::checks`).

- At a stretch's first block, the lot draws for every registered relay one of the others to check it: the checker
  is the `TupleHash256("lot"; block ID, name)` mod (relays − 1)-th of the others.
- The checker probes the relay by circuits (`node`'s `probe`), 4 a stretch, each drawn evenly for one of the stretch's
  first 69 blocks and started up to an eighth of a stretch's planned time after that block comes. Its client end
  enters over a client's link by one of its three guards, drawn for each probe from those apart from the relay; the
  relay checked is the middle; the far end is drawn from the relays apart from both, never the checker itself. A guard
  is kept 60 days, in the file `guards` of the node's directory, dropped sooner only when its relay is no longer
  registered; one that is away is kept. The stream is a chain read at the far end's own node, as a wallet reads the
  chain: the link to that node, which must show it is the far end by its signature, then headers from far enough back
  to make 20 to 400 bodies, or for one probe in four a transfer drawn log-uniform from 100 to 10,000. The far end's
  node takes such a stream as a peer from outside, at most 2 a circuit and 64 at once, one more ending the oldest,
  apart from its peers' places.
- Each step has 30 s: the guard's link and first hop, each Extend, the stream's opening, each answer's next cell after
  the one before; a probe has 600 s in all. A probe that ends before the Extend to the relay checked is sent was not
  run, and is drawn again for a later block while the stretch has one. After that Extend, a refusal, a `Destroy` or
  silence fails it, so a relay cannot choose which probes count; only the far end's own word that it ends the stream,
  which shows the relay passed the cells on, leaves the probe not run. The circuit runs the padding machine every
  client's runs, and is kept up to 10 minutes after its read, as a client keeps one.
- The check passes on 3 probes passed and fails on 2 failed. With fewer run by the stretch's end, the relay is left
  out of the report, which counts as a report not made for the checker and does not judge the relay. A build without
  circuits still checks by a packet that asks for an answer (`crates/route`), in the stretch's first quarter.
- Until the chain counts probes, what these checks leave open: the lot is public, so a checker can report a pass it
  never probed for a relay it favours; the checker's guard sees a relay's address as its client and can tell that its
  circuits are likely probes, and a far end can tell the chain reads it serves, each for its own share of the probes;
  a relay that passes cells on slowly, each within 30 s, passes; the first position is not probed; and dropping about
  a tenth of circuits is within the 3-of-4 rule.
- In the next stretch it puts in a block a report: key 2,592 | stretch u64 | entries u16 | (name 32 | passed u8)
  each, at most `ENTRIES` (256) | signature 4,627. The report is signed under ML-DSA-87 with the checker's lasting key,
  context `null0z-report`.
- When the reports' stretch closes, each pair drawn counts:
  - for the relay checked, a pass only if its checker reported one;
  - for the checker, the report it owed.
- A relay's pay of a period is its full pay times three shares, each whole at 90% or more:
  - the checks of it reported that it passed;
  - the reports it owed that it made;
  - the checks of it drawn out of a whole period's (`STRETCHES`).

  A relay no check of which was reported earns nothing.

**Probes counted by the chain** (designed, with a reset). A check is a circuit the relay cannot tell from a
client's: the relay passes its cells on rather than answering them, and the far end returns a receipt the checker
verifies and its report cites.

**The draw.**

- Each relay commits, in its first report of a period, to the end `h_n` of a hash chain
  `h_{i-1} = TupleHash256("lot"; h_i)` over a secret seed of its own, and reveals `h_{n-s}` in its report of
  stretch `s`.
- The stretch's seed is `TupleHash256("lot"; the ID of the block 10 before the stretch, every checker reveal in
  reports at least 10 blocks deep at that block)`. A miner that can steer `b` bits of it, by withholding its block or
  its own reveal, raises the chances in "The bound" by at most `2^b`. No delay function is used.
- Checker C's lot for relay R is `v = TupleHash256("lot"; h_{n-s}, the stretch's seed, name_R)`. C probes R when
  `v < T`, with `T` set so each relay is drawn by 12 checkers a stretch on average. No one knows C's draws before its
  reveal; anyone can then check the reveal against the commitment and the draw against the block.
- Of the checkers drawn for R, the `k` = 5 with the lowest `v` are counted. With fewer than five (0.76% of
  stretches), the stretch counts neither for nor against R.
- **Withholding.** A report that leaves out a relay its seed draws is invalid, and each omission is a failed duty of
  the checker. A withheld slot stays one of the five and is filled with the stretch's median of all relays' scores,
  so withholding moves R only toward the middle. A later reveal fixes every earlier draw of the period, so a report
  held back is found; sending none costs at least a failed duty.

**Positions probed.** A position is paid only if it can be probed as real use:

| Position | Probe | Paid |
|---|---|---|
| Middle | C's relay, R, X | Yes |
| Rendezvous | C's client end reaches C's own service through R | Yes |
| Last hop to a relay's node | None: R holds the chain and could answer alone | No |
| First (guard) | None: R sees the probe come from a listed relay address | No |
| Introduction point, descriptor directory, exit | None | No |

A relay that refuses clients as a guard keeps its pay; its clients' path-bias count drives them off.

**The middle probe.** C's client end, inside C's relay, builds a circuit through that relay, R, and a third relay X
drawn evenly as a client draws a hop. R sees a relay-to-relay circuit, as for any client's middle hop. C sends bodies
sealed for X: a request of 1 to 4 bodies, then 20 to 400 more at a client's pace. One probe in four is a transfer:
after the request, as fast as the window allows, a number of bodies drawn log-uniform from 100 to 10,000; first body
to last Sendme is its throughput. Every other probe gives a latency, first body to first Sendme. Each probe starts at
a time drawn evenly over the stretch from C's seed. Every drawn checker runs 4 probes of R a stretch (about 12
checkers, since none knows whether its lot is among the five lowest), about 20 GB a month a relay with far ends and
first hops. A probe tests one relay; a failure never blames a whole path.

**The rendezvous probe.** C runs a real service with its own descriptor. Its client end picks R as the rendezvous and
goes through one of the service's introduction points; the service's circuit to R is built after the introduction
arrives; paths are those of section 9, with C's own relay never next to R; traffic goes both ways, shaped as streams.
Bodies cross R under a hop only C's two ends hold, so R cannot make them up.

**The receipt.** Both parts come from the far end and pass R twice: in a middle probe, X's half of the Extend
handshake, whose confirmation hashes secrets only X and C hold; and the Sendmes (X's, or C's own end-to-end in a
rendezvous probe), each carrying `Layer::digest`, a hash of the running hash of every body the hop opened and of the
layer's next key. A probe passes when the confirmation comes within 30 s of the Extend and each Sendme within 30 s of
the last body it acknowledges, so a slow uplink lowers R's throughput and does not fail it. A probe the checker could
not run (its relay down, no path) is reported not run: the slot takes the stretch's median, and it counts as no
report made for the checker's pay.

**Blame by pair.** C's report lists each probe with its X (2 bytes, the relay's place in the registry) and whether
it passed. After the stretch every relay's far-end pass rate is known from all reports. A probe through R to an X
whose far-end rate is below the median of all far ends is left out of R's count; a far-end failure behind a middle
whose middle rate is below the median is left out of X's.

**The score.** R's score for the stretch is `m × e^FAR`: `m` is the median of its five counted checkers' shares of
middle probes passed, `e` its pass rate as a far end over all reports. `FAR` = 1, so dropping as a far end costs
about one part in as many relays as there are for each relay dropped behind. No power of the score is taken.

**The report.** C's report of a stretch carries its reveal (and in the period's first, the commitment) and, for each
R drawn, the probes with their X, which passed, the transfers' throughput, and the least time from C's `Create` to
R's `Created` (data only, unpaid). It is signed with C's lasting key (ML-DSA-87, context `null0z-report`) and carried
in a block of the next stretch. Anyone can recompute which probes were due; what came back is C's signed word.

**Pay.**

- A score at 90% of the stretch's median score or more earns full pay; below, pay falls linearly to nothing at zero.
  The band absorbs honest spread and a few bad far ends, and is set from the spread measured on the test network.
- A relay whose median counted transfer is under 50 kB/s fails the stretch for pay, judged only on three counted
  transfers or more.
- A relay's pay of a period is scaled by the reports it made of those it owed, whole at 90% or more. A relay of which
  no check was reported earns nothing.
- Deregistration counts the same probes after the pair rule, slots not run left out.

**Weight.** R's path weight (section 2) is the median of its five checkers' throughputs, lowered by its latency
against the median relay's, capped at 4 times the median relay's; one /16 group's weights are capped at 5% of all.

**The bound.** Moving a median of five takes three of the five. For a party with a share `f` of the relays:

| f | 5% | 10% | 20% | 30% |
|---|---|---|---|---|
| Three or more of R's five checkers | 0.12% | 0.86% | 5.8% | 16% |
| Pay a median relay keeps, framed by far ends | 100% | 100% | 89% | 78% |

The first row is the share of stretches in which the party can frame or pass a chosen relay. As far ends,
dropping only R's circuits lowers R's pass share by about `f`, for pay of `(1 - f) / 0.9` of full when below 1; the
same holds for X framed by middles. Above 30% a party controls this as it would control paths.

**Not checked.** Content (only X opens a probe's bodies). Two relays of one owner as C's first hop and R, which see a
relay-to-relay circuit: `f` of the time. One machine under many names behind forwarders: it gains no pay for each
coin bonded and each name costs a bond, but it weakens the /16 cap, which weight by bond and families bound.

**What probes put in consensus:** the commitment and reveals; the stretch's seed; the five lowest lots, the withheld
slot's median and the omission rule; the pair rule both ways and `m × e^FAR`; the median band; the weights and their
caps. Already in consensus: route layers bound to the relay's name (a `route` layer's secret hashes the relay's name
with its onion key, as `circuit::handshake::joined` does, the next hop found by the name its link proved; a notice whose
route key another relay's notice holds is refused).

## 12. Packets and circuits, side by side

`crates/route`'s packets carry one ML-KEM-1024 ciphertext for each hop, as every post-quantum successor of Sphinx
does (KEM Sphinx, Outfox, the proposals for Lightning): a KEM ciphertext cannot be re-randomized the way Sphinx's one
group element is. At ML-KEM-1024 a three-layer Outfox header is 6,592 bytes, with a decapsulation at every hop: the
right cost for a payment, sent once and able to wait, but not for every packet of a stream. A stream needs a
circuit: one handshake a hop, then cells under symmetric keys alone (HORNET, Tor).

Both use the one onion key a relay has: packets for a payment's slow first leg, circuits for streams and services.
Both bind the relay's name into each hop's secret (section 11). A packet's rules:

- **Kind and size bound.** Each layer's head is sealed with the packet's kind (one-way or asking for an answer) and
  its size as associated data. Every hop pads to the size the sender chose, so a packet padded, trimmed or passed on
  as the other kind fails at the next head and is dropped.
- **Answers once, in order.** A way back passes chunk `n` only if it is the next it expects, and is dropped after
  `CHUNKS` chunks or at `BACK` (120 s). Only the sender opens the first chunk, which gives the length; a chunk past it,
  or a number twice, makes the wallet drop the path.
- **Replays.** A node remembers each packet that opened, by the first 32 bytes of its layer's sealed secret, for at
  least `BACK`, up to 65,536; when all are younger a new packet is dropped, so none is opened twice.
- **Not closed:** a last node and an entry working together can signal by the number and timing of chunks, as in
  Tor.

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

## 14. Speed

**Measured.** On one machine over loopback (`circuits_measured` in `crates/node`): a three-hop build in 2.3 to 2.7
ms, a cell's round trip 0.3 ms, one circuit 22 MB/s, one link 70,000 cells/s, 1,000 circuits on a link as fast as
one. Over the internet (round trips 25 to 122 ms): a build at its floor `3·r1 + 2·r2 + r3`, 0.6 to 0.9 s; a page's
first byte 0.5 to 0.7 s; a stream 0.33 to 3.2 MB/s; a relay 100 to 485 MB of memory.

**What sets it.**

1. **The link's steps** (section 3) go up to 65,536 cells a second, just under a link's ceiling: up within about a
   second of a queue forming, down after ten minutes of the fast step's Pad cells, so a burst's end does not show.
2. **Weighted paths**, by probe-measured throughput with the caps of section 11; nothing a relay states counts.
3. **Guards that stay** 60 days, not replaced for seeming slow, which would let a party that slows guards steer a
   client's redraws. A guard is replaced when the chain says so (weight under a quarter of the median two periods
   running, notice lapsed, bond gone), or when down or failing path bias at most once a week; a third failure in the
   week leaves the client without circuits, and it says so.
4. **Launch guards** (`peer::launch`): until 2027-12-14 00:00 UTC guards and the wallet's first relay come from a list
   in the signed release, drawn by operator evenly; a client with none usable fails closed. One operator's relays are
   kin and never two hops of a path (`peer::apart` also keeps one bond and one /16 to a path). The wallet reads the
   end by `chain::End::earliest`, the router by its clock.
5. **Cells** of 1,014 bytes in 1,024-byte messages; a handshake of 4 cells out and 2 back a hop.
6. **`TCP_NODELAY`** on every node link, so a message of several cells does not wait a round trip on each link.
7. **Circuits built ahead**, so a stream waits for a Begin, not a build.
8. **Flow control** (section 7): window from 64 bodies, a Sendme each 16, 500 a stream, 1,000 a circuit. A circuit
   across distant relays is bound by its round trip; circuits add up.

## 15. What differs from paid privacy networks

Pay is for probes a relay cannot tell from real circuits, scored by secret checkers, with no central monitor (section
11). Each relay has a bond on the chain behind it, and pay follows the coins bonded, not the relays run. Users pay
nothing; relays are paid by the period from the block reward. The first traffic is the coin's own, and the network
rides on the coin's chain.

## 16. The client program

`nlz-router [--browser] [-f <settings>] [<listen>] [<exit name> <place>=<name>... [<middle name>]]` is NLZ Router,
the network's client: a SOCKS5 proxy on the user's machine (RFC 1928 and 1929, `CONNECT` only, to an IPv4 or IPv6
address or a name), and an HTTP `CONNECT` proxy if the settings ask for one. It carries no one else's traffic. `-f`
reads Tor-form settings (section 17); `<listen>` replaces their `SocksPort`, `127.0.0.1:9055` if neither gives one.
Then come the exit's name (64 hex digits), four nodes or more as `<place>=<name>`, and optionally a middle, for
testing. A `public-test-network` build needs no exit or nodes: that network's servers are built in, the last its exit.

- **Relays.** Each node named must sign the link's name over the encrypted link; the client asks it for the relays'
  notices and checks each signature. At least four nodes must answer; a relay counts if more than half know it, by
  the latest of their notices of it. A node that leaves out more than a quarter of the relays most others list is
  named and not counted, and three must be left (three asked and two left on the `public-test-network` build). That a
  bond is on the chain is the nodes' word: the client follows no chain.
- **Path.** Three relays, none twice, no two in one /16 (loopback excepted), none bonded in the same transaction as
  another. The exit is named, since a notice does not yet list its places (section 8); the middle is drawn afresh for
  each circuit.
- **Guards.** Three guards, drawn evenly from the relays that count and apart from each other, are kept in the file
  `state` (`Guard <name> added=<time> listed=<time>`), the draw time moved back up to six days so the file does not
  date the first run. A guard is kept 60 days, dropped sooner only when its relay has not counted for 20 days or
  `ExcludeNodes` names it. The client uses the first guard that counts, is apart from the exit and answers; one that
  does not answer is passed over and kept, so cutting the link never forces a new draw (section 14).
- **Circuits.** Built ahead of need over the one link to the guard. A stream takes a not-yet-dirty circuit of its
  isolation group, else a clean one (replaced at once), else one built for it. A circuit takes new streams for
  `MaxCircuitDirtiness` and closes with its last stream. One clean circuit is kept while streams come within
  `CircuitsAvailableTimeout`, none after `DormantClientTimeout`. A stream unanswered within `CircuitStreamTimeout`
  tries another circuit, twice at most. The program ends when the link to the guard does.
- **Isolation.** Streams differing in any isolation flag of their port never share a circuit (local address and SOCKS
  login by default). Group keys are never logged; at most 64 groups have circuits, and a stream of one more is
  refused. With the exit named, groups are apart at the middle and the places reached, not at the exit.
- **Streams** are flow-controlled end to end: a slow local reader slows the far end. The link sends `Quiet` every
  `KeepalivePeriod`.
- **Files.** The data directory is `DataDirectory`, else `%LOCALAPPDATA%\nlz-router` on Windows and `~/.nlz-router`
  elsewhere. It holds `state`, `control_auth_cookie`, browser profiles and `browser.log`; the first two are written
  whole and renamed into place, owner-only on Unix, with the folder's permissions on Windows.

**What it trusts.** A majority of the nodes asked says which relays exist: if most are one party's, that party
chooses the middle. The client warns at start that it is for testing, not privacy one depends on.

## 17. Tor's settings

`nlz-router -f <file>` reads Tor's form: one `Option value` a line, `#` comments, times with `seconds`, `minutes`,
`hours` or `days` (seconds if none), flags `0` or `1`. A torrc's lines for these options carry over unchanged. Any
other option stops the client with its line number and reason. Path settings are off by default and warned of at
each start when set. No log line names a place a stream asks for (Tor's `SafeLogging`, always on).

**Taken**

| Setting | Here (default) |
|---|---|
| `SocksPort` | A place, or a port on 127.0.0.1, then isolation flags; each line adds a port. Default `127.0.0.1:9055`. SOCKS4 gets SOCKS4's refusal, an HTTP request a page saying the port is SOCKS5 |
| Isolation flags | `IsolateClientAddr`, `IsolateSOCKSAuth` (on; `No` before either turns it off), `IsolateDestAddr`, `IsolateDestPort`, `SessionGroup=<n>` (n at least 0). Each port is its own group unless `SessionGroup` joins them |
| `HTTPTunnelPort` | Same form; `CONNECT` only, other methods answered 405. None by default |
| `SocksPolicy` | `accept` or `reject` an address, `address/bits` or `*`, commas between; first match decides, none matching lets in. A non-loopback proxy with no policy stops the client |
| `SocksTimeout` | 120 s: to ask, then for the stream to open (SOCKS code 6, HTTP 504) |
| `SafeSocks`, `TestSocks`, `WarnUnsafeSocks` | 0, 0, 1. A stream asked by address alone is warned of at most once in five minutes, refused under `SafeSocks` (SOCKS code 2); `TestSocks` logs each request as safe or unsafe. Names are resolved by the exit |
| `WarnPlaintextPorts`, `RejectPlaintextPorts` | Warn on 23, 109, 110, 143, reject none; a rejected port gets SOCKS code 2 or HTTP 403 |
| `CircuitBuildTimeout`, `NewCircuitPeriod`, `MaxCircuitDirtiness`, `CircuitsAvailableTimeout` | 60 s (fixed, not learned), 30 s, 10 minutes, 30 minutes |
| `MaxClientCircuitsPending` | 32, from 1 to 1024 |
| `CircuitStreamTimeout` | 10 s; 0 means 10 s |
| `DormantClientTimeout` | 24 hours, at least 10 minutes; an open stream keeps the client awake |
| `KeepalivePeriod` | 5 minutes; above zero and under 20 minutes |
| `HeartbeatPeriod` | 6 hours; 0 for never, else at least 30 minutes. Logs circuits, clean ones, streams, groups |
| `EntryNodes` | Names, commas between, `$` optional: tried in order in place of the kept guards; `state` is not written |
| `ExcludeNodes` | Same form: left out of every position; a kept guard it names is replaced |
| `Socks5Proxy` (`Socks5ProxyUsername` and `Socks5ProxyPassword` both or neither), `HTTPSProxy` (`HTTPSProxyAuthenticator user:password` after it) | One proxy for every link the client makes; the guard sees the proxy's address. The HTTPS login is HTTP Basic, readable on the way to the proxy, as in Tor |
| `ControlPort`, `CookieAuthentication`, `CookieAuthFile` | Loopback place or port, no flags, once; `1` only; `control_auth_cookie` in the data directory by default |
| `DataDirectory` | Section 16 |
| `Log` | `<severity> stderr`, `stdout` or `file <path>` (appended), `debug` to `err`; default `notice stderr` |

**The control port.** The cookie is 32 random bytes, new each start, compared in constant time, wiped at exit.
Before it: `PROTOCOLINFO` once (`METHODS=COOKIE`, its file, `VERSION Tor="0.4.8.0 (nlz-router-0.1.0)"`),
`AUTHENTICATE` with the cookie in hex, `QUIT`; lines of 512 bytes, 30 s in all. Any other first line, such as a web
page's request, closes the connection unanswered; a wrong cookie is answered after 1 s on that connection alone. At
most 16 connections. After it: `GETINFO` of `version`, `status/bootstrap-phase`,
`status/circuit-established`, `network-liveness`, `dormant`, `net/listeners/socks`, `net/listeners/httptunnel`,
`net/listeners/control`, `nlz/state`, `nlz/pinned` (hops named by hand), `nlz/relays` and `nlz/exit` (the guard and
middle are never named); `SETEVENTS` with no events; `QUIT`; `SIGNAL NEWNYM`, which stops existing circuits taking new
streams, keeps the guard and builds a clean circuit, at most once in 10 s. All else is refused.

**Refused**, each with its reason: `StrictNodes` (no looser `ExcludeNodes` to make strict); `MiddleNodes` (a fixed
middle is for tests, on the command line); `UseEntryGuards`, `NumEntryGuards`, `NumPrimaryGuards`, `GuardLifetime`,
`UseGuardFraction` (one guard design for every client); `EnforceDistinctSubnets` (the /16 rule holds for all);
`GeoIPFile`, `GeoIPv6File`, `GeoIPExcludeUnknown` (choosing by country singles a client out); `TrackHostExits`,
`TrackHostExitsExpire` (ties visits together); `ReducedConnectionPadding`, `ReducedCircuitPadding` (who pads less
stands out); `UseBridges`, `Bridge`, `ClientTransportPlugin` (bridges need their own design); `HashedControlPassword`
(weaker than a cookie new each start); `Sandbox` (use the operating system's own).

**Not taken.** Every other option, among them `TransPort`, `DNSPort`, `MapAddress` (exits resolve names, section 8),
`ExitNodes` (the exit is named), `ReachableAddresses`, `Socks4Proxy`, padding options (link messages are always
padded) and onion-service options (section 9). The chain and the nodes asked replace directory authorities; the
builds `test-network` and `public-test-network` replace `Testing*`.

**Relays** are `node`, set by flags: `node <listen> --relay <place>` (`ORPort`, `Address`); `--exits` with places,
ports, port ranges and `reduced`, private ranges always refused (`ExitPolicy`, section 8); `--bandwidth
<rate>[,<burst>]` in Tor's amounts (`2MB`), burst not below rate, circuit cells only (`RelayBandwidthRate`, `Burst`);
`--accounting <amount>` per calendar month (UTC), kept in the file `accounting`, past which a new circuit's `Create` is
answered `Destroy` (`AccountingMax`); `--queues <amount>`, 262,144 cells by default, past which the longest-waiting
circuit closes (`MaxMemInQueues`); `--notice <place>`, the exit's page (`DirPortFrontPage`); `--unlisted`, the place
given to no one (`PublishServerDescriptor`).

## 18. NLZ Router: the client people download

Relaying is `node --relay` with a bond on the chain; NLZ Router (`crates/router`) is the client and never relays.

**One click.** With `--browser`, once connected, the client opens the user's own browser set up for it
(`router::browser`, which the desktop app calls too): Chrome, else Edge, else Firefox, found where each installs, in a
profile of its own under the data directory (`browser-chrome`, `browser-edge`, `browser-firefox`), so the user's usual
profile is untouched. It opens `https://null0z.org/check`, which shows the address a site sees and whether it is a
Null0z exit. The client prints `browser: <kind>` or `no-browser: <reason>` as the first word of a line and keeps
running either way; the proxy's address is printed only when no browser opened, and the browser's output goes to
`browser.log`.

- *Chrome and Edge:* `--proxy-server=socks5://<proxy>`, `--webrtc-ip-handling-policy=disable_non_proxied_udp`,
  `--disable-features=MediaRouter,DialMediaRouteProvider,msImplicitSignin` (Cast, which otherwise connects to devices on
  the local network around the proxy; Edge's implicit sign-in, which otherwise signs a new profile in to the Windows
  user's Microsoft account and syncs its browsing), `--user-data-dir`; the profile's `Preferences` set the same WebRTC
  policy and `https_only_mode_enabled`, and its `Local State` sets Secure DNS strict at a loopback port of the client's
  that refuses every connection, so every name the browser would look up itself fails, with no fallback to the system's
  resolver: WebRTC's STUN and TURN names among them, which the WebRTC policy alone leaves to the system's DNS.
- A browser with Secure DNS on connects to that port within seconds of starting; one with it turned off whatever its
  profile says (by a policy, a managed computer or parental controls) never does. So the client first runs the browser
  headless, on no page, in a profile of its own set the same way (`browser-chrome-check`, `browser-edge-check`), and
  opens it only once it has connected; one that has not within 30 s is never opened, and a `no-browser:` line says
  why. A profile whose Secure DNS was changed, or that is signed in to an account, is not opened.
- *Firefox:* a `user.js`: SOCKS5 with names through it, no exceptions or direct fallback, `network.trr.mode` 5, WebRTC
  off, prefetching, the predictor and speculative connections off, captive-portal and connectivity checks off,
  `dom.security.https_only_mode`.
- Edge opens plain pages despite its setting, so under `--browser` the proxy rejects port 80, and the client says so
  when Edge opens. No system-wide browser policy is changed.

A browser pointed at the proxy by hand leaks through DNS, WebRTC and its fingerprint unless set as above. Edge left to
itself signs a new profile in to the Windows user's Microsoft account and syncs its browsing, tying it to a person; the
client turns that off and does not open a profile signed in to an account.

## 19. Defences

### Against a quantum attacker

Nothing rests on an elliptic curve or RSA: hop handshakes and links are ML-KEM-1024 (section 4, `crates/link`), a
relay's lasting key is ML-DSA-87 on the chain beside a bond spent only under ML-DSA-87 and SLH-DSA, cells are
AES-256 inside LIONESS (section 5), about 128 bits against Grover's search, and a service address names an ML-DSA-87
key (section 9). ML-KEM is the one single point, so once NIST's HQC standard and an implementation tested against
its vectors exist, the encapsulation to a relay's onion key adds an HQC-256 ciphertext, its key in the notice and
replaced daily with the onion key:
`S = TupleHash256("null0z-hybrid", ss_mlkem_static, ss_hqc, ss_mlkem_eph, ct_mlkem_static, ct_hqc, ct_mlkem_eph,
H(onion_key))`. The forward-secret half and route packets stay ML-KEM alone.

### Against a classical attacker

**The directory.** No authority exists to seize or flood. Each block header commits to the Merkle root of the
registered relays (name, bond, term, height registered); a client checks the headers' work and takes each relay with
its path from any node. A phone checks headers from a checkpoint in its release and a sample after it. Limit: a
party with most of the work can lie about the registry.

**Sybil relays.** One bond a relay; families are read from how bonds were paid (section 2); no /16 holds over 5% of
the weight. Weight comes from probes, at most 4 times the median (section 11) and a fixed multiple of the bond, so
share of paths is bounded by share of coins bonded; new relays ramp in (below). Limit: a party that bonds and waits
loses only the use of its coins.

**Guards.** A client draws its guard evenly among aged relays whose bond has been held two whole periods and whose
term runs 60 days past the draw, keeps it 60 days, and never replaces it for being down; below 50 aged relays the
launch guards (`peer::launch`) stand in. Services keep vanguards-lite (section 9). Limit: no full vanguards. The
directory ring is seeded by the ID of the block 12 before each period, and holds a relay only after two whole
periods of bond (section 2).

**Tagging and stolen keys.** A changed cell is noise to every later hop (section 5). Onion keys last a day
(section 2).

**Correlation.** Cells are one size, links between relays run at steady rates in steps of four from a per-relay
padding budget (section 3), and a payment's first leg is slow. Limit: a party seeing both ends of a circuit matches
it by timing; the defence is independent operators of guards and exits.

**Website fingerprinting.** Client and middle pad with `Drop` cells sealed for the middle. A one-byte `Machine`
message (kind 9) names the machine, or 0 to stop or refuse; every number is fixed in `circuit::pad`, none sent.

- *Machine 1, the opening,* on every circuit: after the last `Extended` the client sends at least 8 cells and the
  middle 24 within 2 s, real cells counting; one opening a circuit. A circuit is kept, silent, to a time drawn from
  30 to 60 s after its build.
- *Machine 2, FRONT:* at a circuit's first stream each end draws `N` in `1..=N_max` (client 600, middle 900) and `w`
  in 1 to 14 s, and sends `N` cells at Rayleigh times of scale `w`.
- *Machine 3, the shape:* toward the client the middle sends each surge on one decaying rate, holding real cells
  above it and padding below it; the client sends one cell per `RATIO` received. The constants are RegulaTor's
  heavy setting with counts halved (`RATE` 138.5, `DECAY` 0.94, `SURGE` 3.55 s, `BUDGET` 1,775, `RATIO` 3.95,
  `WAIT` 1.77 s).
- Machine 1 is always on; machines 2 and 3 are on for every circuit that carries streams, each once it passes
  test 6.
- *Budget.* A relay pads in a minute at most a quarter of what it relayed the minute before plus `relay::PADS`
  (1,440 cells); a shape takes its drawn budget whole; what a stopped machine did not send goes back. Past that or
  its operator's soft cap it answers 0 and pads live circuits on; at the hard limit it stops and sends 0 on each.
  On a 0 for machine 1 or 2 the client uses the circuit as it is; for machine 3 it asks its guard to shape, then
  rebuilds through another middle at most twice, keeping no record of who refused. Padding never counts in checks
  or pay.
- Limit: FRONT blurs the strongest classifiers without stopping them; the shape costs about 80% more bandwidth.

**Denial of service.** Descriptor uploads and introductions carry stamps of work (section 9); nodes limit each
address. Limit: a flood from many addresses meets only the relay's capacity.

**Hijacked hosts.** Nothing on a relay's host controls what it carries:

- An exit's places (section 8) are set by a transaction from the bond's owner (ML-DSA-87 and SLH-DSA, a wallet off
  the host); clients read them from the chain, not the notice. Widening takes effect a day of blocks after it is
  mined, narrowing at once. No exit lists for every address a port whose protocol does not authenticate its server
  on first contact (SSH, Telnet, plaintext mail and chat, RDP); port 80 is allowed. The owner's wallet reports
  changes; clients have `WarnPlaintextPorts` and `RejectPlaintextPorts`.
- A rekey (`wallet relay-rekey`), signed by the bond's owner, moves the whole bond to a new name of the same owner,
  term ending no sooner; from the next block the old name and its channels leave the registry, and the new one
  starts at age 0. A revocation (`relay-revoke`) rekeys to `coinbase::revoked`, which no key matches.
- Limit: whoever holds a host reads and drops what that relay handles, as a hostile relay does.

### Removing bad relays

No one holds a key to remove a relay.

- **Exit checks.** Each stretch an exit's checkers fetch, through it and directly, a place it carries with one key,
  and a plain-HTTP page from the pinned Tranco list, also through two other exits. A differing key, or a 200 where
  both others redirect to HTTPS, goes in the checker's signed report. Three of five reporting a key end the exit
  role until a stretch with fewer; a stripped redirect reported by over half the checkers' ramped weight (8 or
  more) ends it for a period, three periods running for the term. The bond is untouched.
- **Age and ramp.** A week adds to age when the relay was judged in 8 of its 24 stretches and passed half; one
  judged less neither adds nor breaks. Age survives renewal and restarts when the name lapses, changes owner or is
  deregistered. Path weight is `min(1, (age + 1) / 8) × w`; from 50 aged relays, ramping ones together hold at most a
  tenth of the aged weight, scaled alike. Checkers are drawn by ramp; probes ignore it.
- **Surge bond.** The `j`-th new registration in the last 2,016 blocks posts at least `B · 2^(j/J)` (`chain::pow2`),
  `J = max(50, R/10)`, `R` the controller's live relay count. A relay stays registered while its bond address holds
  half of what it posted.
- **Exclusion lists.** `ExcludeList <https URL> <key hash>` follows a signed list (ML-DSA-87, expiry within 30
  days) fetched over a circuit every 6 hours. All lists together exclude at most a fifth of guard and of exit weight
  and leave 3 exits; a listed guard is replaced at most once in 30 days.

### Pay by role and term

The least bond `B` moves each period toward a target number of relays, reading no price; the pay unit is
`P = 0.0007 · B`. A relay's weight is `min(1, bond / B_ref) × term × position`: `term` from 1 at the least term to 2
at a year, `position` 1.5 for a guard once the first-position check exists (section 11), `term × position` at most 2.
A period pays `min(0.5% of the relays' pool, Σ weights × P)`, scaled down alike when short, by checks passed.

## Sources

- Tor specifications, spec.torproject.org: cells, ntor v3, rend-spec, path-spec, guard-spec, dir-spec,
  padding-spec; proposals 250, 289, 316, 324, 327, 329, 333, 340, 355, 359.
- Dingledine, Mathewson and Syverson, "Tor: the second-generation onion router", USENIX Security 2004.
- Anderson and Biham, "Two practical and provably secure block ciphers: BEAR and LION", FSE 1996.
- Danezis and Goldberg, "Sphinx: a compact and provably secure mix format", IEEE S&P 2009.
- Degabriele, Melloni, Münch and Stam, "Counter Galois Onion", IACR ePrint 2025/583.
- Rogaway and Zhang, "Onion-AE", PoPETs 2018.
- Degabriele and Stam, "Untagging Tor", Eurocrypt 2018.
- Schanck, Whyte and Zhang, "Circuit-extension handshakes for Tor achieving forward secrecy in a quantum world",
  PoPETs 2016.
- Schwabe, Stebila and Wiggers, "Post-quantum TLS without handshake signatures", CCS 2020.
- Eaton, Stebila and Stracovsky, "Post-quantum key-blinding for authentication in anonymity networks",
  LATINCRYPT 2021.
- NIST, IR 8545 and the HQC specification, 2025.
- Biryukov, Pustogarov and Weinmann, "Trawling for Tor hidden services", IEEE S&P 2013.
- Borisov, Danezis, Mittal and Tabriz, "Denial of service or denial of security?", CCS 2007.
- Lee, Kim and Kang, "Onions Got Puzzled", USENIX Security 2025.
- Traudt, Jansen and Johnson, "FlashFlow", arXiv 2004.09583, 2020.
- Tang and Goldberg, "An improved algorithm for Tor circuit scheduling", CCS 2010.
- Jansen et al., "KIST", ACM TOPS 2018.
- Pulls and Witwer, "Maybenot: a framework for traffic analysis defenses", WPES 2023.
- Gong and Wang, "Zero-delay lightweight defenses against website fingerprinting", USENIX Security 2020.
- Holland and Hopper, "RegulaTor: a straightforward website fingerprinting defense", PoPETs 2022.
- Rial, Piotrowska and Halpin, "Outfox", arXiv 2412.19937, 2025.
- Stainton, "Post Quantum Sphinx", IACR ePrint 2023/1960.
- Chen, Asoni, Barrera, Danezis and Perrig, "HORNET", CCS 2015.
