# Running a Null0z node, mining and the wallet

The coin is Null0z and its unit is NLZ. This is the test network: 5-second blocks, and a reward can be spent 2 blocks after it is mined. Its coins are
worth nothing. The real rules (5-minute blocks, 200 blocks before a reward can be spent) are the build without
`--features test-network`.

The public test network is a third build, `--features public-test-network`: 60-second blocks, 20 blocks before
a reward can be spent, and a network name of its own, so its nodes and the 5-second network's refuse each
other. Build it into a directory of its own (`--target-dir target/public-test`). `tools\start-public.cmd` is its one
click: it keeps everything in `data-public` and listens on port 18445, so it runs beside the other
(`start <directory> <port>` is what it calls).

## Checking a download

A released program comes with a file beside it, `<program>.sig`: the release key's two signatures over the
program, one under ML-DSA-87 and one under SLH-DSA. The release key of each network is built into the
`wallet` program (`release/testnet-1.key` for the public test network; the main network's is made offline
before launch), so the check takes no key from outside and a key file put beside a forged release cannot
make it pass:

```
wallet release-check node wallet
```

It names each file the key signed under both schemes and stops at the first it did not: do not run that one.
The first `wallet` cannot check itself; check it with one you built from the source. On the public test network
a `wallet` of release 25 or before checks releases up to 26, and one of release 26 or later checks release 26b and
later. Whoever holds the release
key's words signs with `wallet release-sign <release number> node wallet < release.words` (the number, the network and each file's name are signed with it, so a file of an older release shows its number at the check), and `wallet release-key` prints the
key's public text. A build with no release key for its network (the main network today, the 5-second test
network always) refuses every check.

`release\make.cmd` makes the public test network's release for Windows under `target\release-public`: the app
(`null0z-apps` at the commit `release\app` names), the four programs, `Console.cmd` (one click, nothing to build: it runs `start data 18445`), the file `peers` naming the
nodes to join first (`release\peers`, one a line, each as `<address>=<name>`) and a note, as a folder and a zip.
Sign every file in the folder before the zip is given out.

`release/chain` names the public test network's current chain, one line. It changes each time the network
starts again from nothing, so a machine that updates itself from the source knows to set its old chain aside
then (keeping the node's `identity` and `peers` and the wallet's words). The two updaters do this:
`tools/update.sh` for a Linux user service (`NULL0Z_ROOT`, `NULL0Z_SERVICE`) and `tools/update-miner.ps1` for a
Windows scheduled task (`NULL0Z_ROOT`); each follows the tag `deployed`, which moves once the relays have passed a
release, rebuilds, and sets the chain aside when `release/chain` changes. Clone its source at that tag:
`git clone --branch deployed https://github.com/null0z-protocol/null0z.git src`.

## One click

Double-click `tools\start.cmd`. The first time it builds the programs (which needs Rust, a C compiler and CMake; after
that it needs nothing). A new folder starts as a wallet: it makes one, showing the 24 words and asking for three of
them back (the 4th, 11th and 19th), or restores one from its words, then asks for a passphrase. `node` in its list
runs a node, or a node that mines to the wallet on one thread, with the threads, fast mode, a relay's place and
whether it is listed as choices. Every list takes `help`, `back` and `quit`. A folder from before, with words and
no `run` file, starts a node that mines to it on one thread, as it always did.
The node takes about 265 MB of memory for mining, and 1.3 GB more (2.2 GB at its most) for the checkers of merged
blocks it makes ready as it starts; it takes only the processor time nothing else wants.
The node has a window of its own for its log (on Linux the file `node.log` in the directory): the coin's name and what the node is as it starts, each block found, the chain's height and difficulty at each
new block, and once a minute the speed over ten seconds, a minute and a quarter of an hour. The window's last
line is the status, written over every ten seconds: the speed, the height, the difficulty, a bar of how much of
the work a block takes on average has been done since the last one, the peers, the transactions waiting and the
blocks found that are still in the chain. A node told of peers mines only once one has said its last block and no
pinned peer's is ahead: blocks mined while the chain is still being fetched would be replaced. Each minute it writes
the seconds a block takes it alone to the file `alone` of its directory, which the list's Run a node line shows. In the wallet's window a command is a word or its first letter, and a bar fills while a payment
is proven. The first window is the wallet's, and nothing the node says breaks into what is typed there; a
passphrase is not shown as it is typed and its line is wiped. `q` stops the node; a wallet window closed any
other way leaves the node running until its own window is closed. Type a letter and Enter: `b` balance, `a` my address, `p`
pay privately, `t` my public (transparent) address, `u` unshield (pay a public address in the open), `h` hide
(shield the public coins into private notes), `s` sent, `r` received, `l` seal the words, `q` stop and close. The
balance shows private coins and public ones apart. Everything it keeps is in the directory
`data`; `data\words` is the wallet's seed sealed under the passphrase you chose at the first start (a words file
from an earlier version holds the 24 words in plain text until you type `l`). Write the 24 words down when they
are shown: the passphrase only opens this file, and the words alone recover the coins. The rest of this page is
the same things by hand.

One role alone: `tools\start.cmd wallet`, `miner` or `node` (in a released folder, `Wallet.cmd`, `Miner.cmd`
and `Node.cmd` beside `Console.cmd`). `wallet` runs no node and mines nothing: it reads the chain from the first
node in `data\peers`, through three relays from its second run on. `miner` runs the node mining in its own window,
with no wallet menu, to this computer's wallet or, if it has none, to an address pasted the first time (on the
wallet, `a`). `node` runs a node that does not mine, a relay if the file `data\relay` holds the place others
reach it at (its bond is made with `wallet relay-bond`, "A relay" below).

To join other computers, write their addresses in the file `data\peers`, one a line (`192.168.1.20:18444`), and
start again. One is enough: nodes tell each other of the rest. A node remembers the nodes it has heard of
(`data\chain\peers`), so it finds them again by itself. Your node takes connections on port 18444, and
Windows may ask once whether to allow that. Computers on other networks reach yours only if your router sends
that port to it.

## Build

Rust, a C compiler and CMake are needed (RandomX is C++).

```
cargo build --release --features test-network -p node -p wallet --target-dir target/test-network
```

The two programs are `target/test-network/release/node` and `wallet`.

## A wallet

```
wallet new > my.words
wallet address 0 < my.words > my.addr
```

`my.words` is the 24 words: whoever has them has the coins, and nothing recovers them if they are lost. Every
command that needs the words reads them from standard input. `my.addr` is an address to be paid at; it is safe
to give out.

A wallet made now was paid nothing before the release's checkpoint, so it can read the chain from there:
`wallet birthday > my.birthday` writes that height, kept beside the store (`my.birthday` for `my.store`). Without the
file the wallet reads from the first block. A birthday given for restored words can hide coins paid before it, never
lose them: removing the file and reading again shows them.

## A node, and mining

```
node chain 127.0.0.1:18444
node chain 127.0.0.1:18444 --mine my.addr
node chain 127.0.0.1:18444 --mine my.addr --threads 4
node chain 127.0.0.1:18444 --merge --mine my.addr
node chain 127.0.0.1:18444 --archive --merge
merger 192.168.1.21:18500 merger-data <your node's name>
node chain 127.0.0.1:18444 --merge --mergers 192.168.1.21:18500,192.168.1.22:18500 --mine my.addr
node chain2 127.0.0.1:18445 127.0.0.1:18444
```

`node --version` says the network, the protocol and the commit the program was built from, and checks that it
refuses a payment with no proof.

`chain` is the directory the node keeps the chain in. The address is where it listens. Any further addresses are
nodes to connect to. `--mine` pays rewards and fees to the address in the file: privately to one `wallet address` writes, the default, or in the open to one `wallet public-address` writes (protocol 15), which a pool or an exchange can show; the node says which as it starts. Mining uses one thread unless
`--threads` gives more; a mining node takes about 265 MB (measured on one thread), and each thread after the first 256 MB more. The node prints a log with the time (UTC) on each line: each
block it finds, where the chain is at each new block, and once a minute its speed over ten seconds, a minute and a quarter of an hour; on a terminal the last line is a status written over as it changes. When no block has come for six blocks' time
it says why, as far as it can tell: no peer, a peer on a newer protocol, mining paused, or peers that have
no newer block either. `--merge`, before `--mine`, also merges up to 8 waiting payments of two notes into one proof for the
next block (`docs/block.md`): it takes every core for about 16 seconds a payment and several gigabytes, so it
is off unless asked for. `--archive`, first of all, keeps every block for good, so new nodes can check the chain from
its first block; with `--merge` it also merges the payments of old blocks, one block at a time, and deletes
the proofs the merges stand for: about a tenth of the storage. `--mergers`, after `--merge`, gives the merging to other machines
of yours, each running `merger <address> <directory> <your node's name>` (build it with `-p node`). The link to a merger is encrypted, and each
end shows who it is: the merger prints its name, and `--mergers 192.168.1.21:18500=<name>` takes parts from that
merger alone; the merger works for the nodes named alone, and with `--anyone` in place of names for anyone who
reaches it (a job is bytes from whoever sends it). A machine that merges should be built for its own processor,
`cargo build --release --config .cargo/native.toml --target-dir target/native -p node`: on a processor with
512-bit instructions a merge job then takes 10 s, not 14 s. Programs built so run only on processors like the
one they were built on; the merges they make are the same.

## A node on a Linux server

A first node at a known address is what others name to join the network. It does not mine: hosts forbid
mining on rented servers, and a node that only checks and passes on blocks and payments needs little. 4 cores,
8 GB of memory and 100 GB of fast disk are enough for a test network. These steps are written for Ubuntu 24.04
and the public test network, and are what the first node runs on (2026-12-11: 6 cores, 12 GB; the build took
3 min 26 s with `-j 3`, and the node holds 2.1 GB as an archive node). The build and a mining node with a wallet reading it run on Ubuntu 24.04 at each
push (`.github/workflows/linux.yml`, first passed 2026-12-11); a payment's proof had not been made on Linux when this was written. Building the programs fits in 16 GB; if the compiler is killed on a
smaller server, build with `-j 2` or add swap. The tests need more: compiled and run in parallel they outgrew
16 GB, and pass with 12 GB of swap, two compilers at a time and one test at a time (39 minutes).

The processor must show three instructions to the server. This prints `aes`, `avx2` and `pclmulqdq`:

```
grep -o -w 'avx2\|aes\|pclmulqdq' /proc/cpuinfo | sort -u
```

If one is missing the programs stop with "illegal instruction". Remove the last two lines of
`.cargo/config.toml` (the `x86_64` section) and build again: everything works, and proofs are checked and made
several times slower.

The compiler, CMake and Rust (the version is taken from `rust-toolchain.toml`), then the programs:

```
sudo apt update && sudo apt install -y build-essential cmake git curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
git clone https://github.com/null0z-protocol/null0z.git && cd null0z
cargo build --release --locked --features public-test-network -p node -p wallet --target-dir target/public-test
```

Run it under a user of its own, started again if it stops, as the file `/etc/systemd/system/null0z.service`:

```
[Unit]
Description=Null0z node (public test network)
After=network-online.target
Wants=network-online.target

[Service]
User=null0z
ExecStart=/home/null0z/null0z/target/public-test/release/node /home/null0z/chain 0.0.0.0:18445
Restart=always
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/home/null0z/chain
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```
sudo systemctl enable --now null0z
journalctl -u null0z -f
```

Open port 18445 for TCP in the host's firewall and the server's (`sudo ufw allow 18445/tcp`). The log's third
line gives the node's name, 64 hex digits kept in the file `identity` of its directory (`node --name <directory>`
prints it alone). Others join with the
address and the name, so that nothing standing in the server's place is taken for it:

```
node chain 0.0.0.0:18445 --mine my.addr 203.0.113.7:18445=<name>
```

The public test network's first node is `5.180.151.214:18445=9d8623d35a3aed44bb54378f34a5e84fc16ceae79493b3d0ecbbbc8ab75769e3`
(an archive node; `release/peers` and the released folder name it).

## A relay

A wallet sends each payment wrapped for three relays, so that no node it talks to learns which address sent
it (spec: "Network"). A relay is a node registered on the chain: a bond, locked in a transparent output, names
the relay's identity key. The relay signs a notice of its place and its routing key every ten minutes, nodes
pass notices on and keep only those the chain stands behind, and relays keep a link to each other. A wallet
draws three relays at random from the notices whose bonds it saw on the chain itself, and joins the first.
With fewer than three it sends by its node's peers, as before. Running many relays costs many bonds.

A path needs three relays; each should be on another host and in another place, since a party that sees two
ends of a path sees who paid. A bond is at least the period's, 1 NLZ at the start, and the chain holds it for 26
periods of 2,016 blocks (388 on the public test network, 20 on the 5-second one), then renews it for as long again until
its owner ends it. A relay is paid at the end of each period for the checks of it that passed and the reports it
made; its pay is added to its bond. A proved wrong takes the pay of the last 13 periods, never the bond (spec, "How a
relay is paid").

The machine: a node with a public IPv4 address and port 18445 open. The node holds about 1.6 GB and up to
2.2 GB, so 4 GB of memory, 2 to 4 cores and 40 GB of disk; build with `-j 2` and 4 GB of swap if it has less
than 8 GB. The steps are those of "A node on a Linux server", with the relay's place and the first node in the
service's command line:

```
ExecStart=/home/null0z/null0z/target/public-test/release/node /home/null0z/chain 0.0.0.0:18445 --relay 203.0.113.7:18445 5.180.151.214:18445=9d8623d35a3aed44bb54378f34a5e84fc16ceae79493b3d0ecbbbc8ab75769e3
```

`203.0.113.7` is the server's own public address. The flags come in the order of the node's usage line (`--relay` before `--archive`); one out of place is refused. `node --name <directory>`, given the node's directory, prints the
relay's name; scripts read it there, not from the start-up lines, which are for people.

A relay holds no coins: the file `identity` in its directory is the one secret to keep. Its bond is posted from the
private balance of a wallet, which owns it: on the same computer, as the desktop app's Relay screen does, or on another. The wallet lists the public addresses it can hold a
bond at, one for each relay:

```
wallet relay-owners my.store <node> < my.words
```

The relay signs the one it is given, so that nobody else can register it, and prints its word (the node may be running).
The word lasts six days:

```
node --word /home/null0z/chain <owner address> > relay.word
```

With that file beside the wallet, the bond is posted:

```
wallet relay-bond my.store <node> relay.word 1 < my.words
```

A word out of date is refused; `node --word` makes a new one at any time, so its owner may post a bond for that relay again
once the old one is over. A relay that changes hands starts with a new `identity`.

Once the bond's block is mined the relay says so to the network by itself, within ten seconds. `wallet relays my.store
<node>` lists every relay registered: what its bond holds, the block its term ends at, whether it is this wallet's and
where it takes connections.

To take the coins back, `wallet relay-end my.store <node> <relay name>` has the chain not renew the bond at its term's end. It
then comes back to the private balance by itself in two notes: the bond and the older pay at the end, and the pay of the last 13
periods 13 periods later, since a proved wrong may take that until then. A bond that holds less than the period's at
its end, its pay counted, is returned the same way.

Once relays are registered, a wallet told of a node on another machine reads the chain through three of them
from its second run on (the relays it knows are kept beside the store, in `my.store.relays`): the node that
serves the blocks sees a relay, not the wallet. A wallet whose node is on the same machine reads from it
directly. If one of the relays it keeps does not answer, or stops in the middle of a reading, the wallet goes on by
the next of the three; with none left it says so and reads from the node itself.

A relay whose link to a node ends is forgotten by that node until the relay signs a newer notice, so one that
stops is soon no longer offered to wallets. A payment already wrapped for one that stopped is lost on the way
and sent again by the wallet the next time it runs: two blocks or more later in the open, and for a private
payment once its relays can hold it no longer, six blocks. A first relay that is full or out of reach is passed
over at once for the next of the three the wallet keeps (the file `<store>.firsts`, sealed; `docs/network.md`,
section 4).

### Keeping a relay's machine (the least an operator does)

A relay's machine taken over is a relay in someone else's hands. In October 2026 more than 300 of Tor's exit
relays were taken over this way: one password, used for SSH, for `sudo` and for a backup, let an attacker in
weeks before it acted, and all it changed was the relay's settings, to draw traffic it could intercept
(`docs/network.md`, section 7). The rules below close that way in; the protocol's part, revocation in one block, comes
with protocol 15.

- **On a server, the bond's wallet is not on the relay's machine.** `relay-bond`, `relay-end` and every other wallet
  command run from another machine; the relay needs only its directory and its `identity`. No words, no store and no
  backup of either are kept on it. The desktop app's Relay screen posts the bond for such a relay from the word it
  prints.
- **SSH by key only.** In `/etc/ssh/sshd_config`: `PasswordAuthentication no`, `KbdInteractiveAuthentication no`,
  `PermitRootLogin prohibit-password` (or `no`). Check what `sshd` actually runs with, not the file:

  ```
  sshd -T | grep -E 'passwordauthentication|kbdinteractiveauthentication|permitrootlogin'
  ```

- **No secret on the machine opens anything else.** No password used on it is used anywhere else, `sudo` included;
  no keys or backups of other machines are kept on it.
- **The node's programs from a signed release** (`wallet release-check`, above) or built from the source. A
  library that hooks `sshd`, as in the case above, passes the package manager's own checks; a machine in doubt is
  rebuilt, not cleaned.
- **Watched from outside.** `wallet relays my.store <node>` run from another machine shows what the chain holds for
  the relay; a relay that is not where it should be, or a notice that changes when no one changed it, is a reason
  to stop.
- **If it was taken over:** revoke it at once, from the wallet that owns its bond:

  ```
  wallet relay-revoke my.store <node> <relay name> < my.words
  ```

  From the next block the name is no relay and no node lists it; the bond stays locked to its term. Then take the
  machine off the network, rebuild it from nothing and start the node with a new directory, so with a new `identity`.
  The new relay signs the address the bond is held at, which `wallet relays` shows, and the bond moves to it:

  ```
  node --word <new directory> <owner address> > relay.word
  wallet relay-rekey my.store <node> <old relay name> relay.word < my.words
  ```

  The bond's term goes on as it was. A rekey works from a revoked name too, and straight from a live one when a host is
  moved.

## Merge mining with Monero

A node started with `--p2pool <place>` answers the calls `P2Pool` makes of a chain it merge-mines, so Monero's
miners can mine Null0z with the same work (spec: "Consensus", merge mining). On the machine that runs `monerod`
and `P2Pool`:

```
node data 0.0.0.0:18445 --p2pool 127.0.0.1:18446
p2pool --host 127.0.0.1 --wallet <Monero address> --merge-mine http://127.0.0.1:18446 <Null0z address>
```

The Null0z address is one `wallet address` writes; every block of this chain found by way of `P2Pool` pays it.
The node prints `P2POOL` as it starts. Keep the place on `127.0.0.1` or behind a firewall: anyone who reaches it
can ask for blocks to be made. A node can mine on its own threads (`--mine`) and through `P2Pool` at once; the
chain takes whichever block comes first.

## For an exchange

A node started with `--rpc <place>` answers Bitcoin's JSON-RPC calls for the transparent pool, so an exchange's
Bitcoin code can follow deposits and send withdrawals: `getblockcount`, `getbestblockhash`, `getblockhash`,
`getblock` (verbosity 0, 1 or 2), `getblockchaininfo`, `gettxout`, `sendrawtransaction`, `validateaddress`,
`estimatesmartfee`, `getmempoolinfo`, `getconnectioncount`, `getnetworkinfo`, `getmininginfo` and
`getnetworkhashps`. The place must be on this computer
(`127.0.0.1` or `::1`). Each start writes a fresh cookie to `.cookie` in the node's directory, `__cookie__:` and 64
hex digits, used as the user and password of HTTP Basic authentication, as Bitcoin Core's cookie is:

```
node data 0.0.0.0:18445 --rpc 127.0.0.1:18447
curl -u "$(cat data/.cookie)" --data '{"method":"getblockcount","params":[]}' http://127.0.0.1:18447/
```

Hashes are 128 hex digits (IDs are 64 bytes) and amounts are in NLZ. The node holds no keys: `wallet rpc <store>
<node> <place>` answers the wallet's calls the same way (`getnewaddress`, `getreceivedbyaddress`, `getbalance`,
`sendtoaddress`, `gettransaction`, `listtransactions`), with the words on standard input and its cookie beside the
store. `exchanges.md` is the whole guide: deposits, confirmations, withdrawals and audits.
`sendrawtransaction` takes a transaction in its wire form, in hex, stamps it and sends it on. `validateaddress` takes a unified address for its
transparent receiver. `estimatesmartfee` gives the floor of a transaction with two outputs, not a rate a
kilobyte. Provisional.

`wallet serve <store> <node>` is the wallet for the desktop app: a process of its own answering one JSON line per
request on standard input and output, the words sealed under a passphrase in the file `words` beside the store,
asked for again for each payment. Unlocked it holds the view keys alone, and it locks after ten minutes idle.
Its calls are listed at the top of `crates/wallet/src/serve.rs`. Provisional.

A site that takes the wallet as an account shows an `nlz:login` link, as a button or a QR code. The wallet shows the
site and what it asks, signs with an address made for that site alone, and the answer goes to the site. It is a
signature of its own kind: it moves nothing and is good at no other site. The same words give the same address on every
device, so the first sign-in to a site on a device has the wallet read the chain again for coins already paid there. A
site checks an answer with `login check <site> <link>`, the answer on standard input, which prints the address
(`crates/login`).

Anyone who sees a QR code can answer it first, with a wallet of their own. So before a site keeps an address that came
by a code, it asks "Is this your wallet?" and shows the four numbers `login check` prints as `marks:`. The wallet shows
its own four once it has answered. A link opened on the same device needs none.

A page open on a phone gives the same request as `https://null0z.org/open#login?…`: what follows `nlz:`, after the `#`.
Android hands that link to the wallet and to no other app. On a phone with no wallet it opens a page that says where to
get one, and what follows the `#` is sent to no server. A QR code keeps the `nlz:` form.

An `nlz:action` link asks the account to approve one action at the site, which the wallet tells in its own words before
it signs: "Give boat 412 to tnlz1…". It is good for two minutes and once. No coin and no token leaves by the signature,
and the wallet refuses an action that goes with a transaction. `login check` checks these answers too, and
`login read <link>` prints what a wallet reads in a link. A server with many to check keeps `login serve` open, which
does both, one after another.

## Over Tor

Tor hides where a node or a wallet is. Run Tor yourself (the Tor expert bundle or Tor Browser's `tor`); its
SOCKS proxy listens on `127.0.0.1:9050` (Tor Browser's on `9150`).

```
node chain 127.0.0.1:18444 --tor 127.0.0.1:9050 abcdefgh.onion:18444
wallet --tor 127.0.0.1:9050 balance my.store abcdefgh.onion:18444 < my.words
```

- `--tor <proxy>` comes first after the address (node) or before the command (wallet). Every link the program
  makes then goes by the proxy. A peer or node may be named by an onion address or an ordinary one; the name
  is handed to Tor, never looked up on your machine. If the proxy is not running the link fails: nothing is
  sent outside Tor.
- A payment goes by three relays registered on the chain, drawn by the wallet, and so does the reading of the
  chain it is made from, unless the node is on your computer. With fewer than three the wallet sends nothing and
  says why; a reading such as `balance` finds the relays first. `wallet --direct <command>` reads from and sends
  to the node as it is instead, which tells the node the payment came from your address.
- A node has a name, 64 hex digits it prints when it starts and keeps for good (the file `identity` in its
  directory holds the secret behind it: keep it private). To be sure your node talks to one node and no
  other, name that peer with its name after its address: `192.168.1.20:18444=5c06...a93a`. The link ends at
  once if what answers there is not that node.
- A node behind Tor tells no peer where it listens and records no place for a peer.
- To take connections, make an onion service in Tor's `torrc` and listen only on this machine:

  ```
  HiddenServiceDir C:\tor\coin
  HiddenServicePort 18444 127.0.0.1:18444
  ```

  Tor writes the onion address in `C:\tor\coin\hostname`. Give that address to the nodes that should join you.
- Tor's own keys are elliptic-curve, so recorded Tor traffic can be opened by a quantum computer later and
  show which address reached which node. Use it against today's observers; the coin's own protection of
  where a payment came from is the first leg each payment takes from node to node (`docs/spec.md`,
  "Network"), which needs no setting.
- With `--tor` a payment still takes its three relays: Tor carries it from the wallet to the first relay, so
  that relay sees a Tor exit's address instead of the wallet's, and the relays carry it on as before. A relay's
  pay is by its bond and the checks it passes, not by the payments it carries, so Tor in front takes nothing
  from it.
- **Recommended on the public test network**, while one operator runs every relay: its first relay and its
  last are then one party, which could tie the payment to your address; Tor keeps your address from both.
- Run against Tor itself on 2026-12-14 (Tor 0.4.9.18, the expert bundle of Tor Browser 16.0.4): ten of ten
  circuits, each on its own SOCKS credentials, reached a relay's port 18445 through an exit.
- Not built: nodes telling each other of onion addresses (name your peers by hand), I2P, and padding (the
  sizes of messages show).

## Wallet commands

`<store>` is a file the wallet keeps its view of the chain in (made if it is not there). `<node>` is a node's
address, or several with commas between; one honest node among them is enough. Amounts are in coins: `2.5`.

| Command | What it does |
|---|---|
| `wallet balance <store> <node>` | What the wallet holds: notes, savings, public coins |
| `wallet received <store> <node>` | Each note held, with its place and memo; change marked `, change` |
| `wallet sent <store> <node>` | Each payment sent, and whether it is mined |
| `wallet pay <store> <node> <address file> <amount> [memo]` | A private payment; proving takes about 6 seconds. One more than a transaction's 16 notes hold goes in several, sent together, each a note to the payee with the memo and a fee of its own; each but the last pays a round amount and keeps the rest as change. One that stops part way says how many went, and they stand, and how much was not sent |
| `wallet pay <store> <node> <list file>` | Pays up to 15 people in one payment, with one proof: the list has a line for each, `<address file> <amount> [memo]`. A list one transaction's notes cannot hold goes as a payment to each, in as many transactions as each takes |
| `wallet public-address <index>` | A transparent address, for coins held in the open: 88 characters, `nlz1q…` (`tnlz1q…` on the public test network), the form an exchange asks for. The wallet reads addresses 0 to 3, and `address`, `public-address` and `unified-address` refuse any other index |
| `wallet unified-address <index>` | Address `index`'s transparent and shielded receivers in one Bech32m text, about 2,800 characters (`nlzu1…`, `tnlzu1…` on the public test network): `pay` takes it and pays the shielded receiver; an exchange may read the transparent one alone (provisional) |
| `wallet unshield <store> <node> <address file> <amount>` | Pays a transparent address, in the open, in several transactions when 16 notes do not hold it. The pool hides which note paid, not the amount: one shielded and the same amount unshielded soon after are as good as one payment between the two addresses, so let time pass and amounts differ |
| `wallet pay-public <store> <node> <address file> <amount>` | Pays a transparent address from the public coins, in the open, in several transactions when one cannot hold the coins it takes. It spends the fewest coins of one address it needs, the largest first and none worth less than its fee, from the address that pays with the fewest, and the change goes to an address never used; the rest of that address's coins are left for the next payment, so an address holding several pays several times a block. If no one address holds enough it takes several, which shows them as one holder's |
| `wallet fee <store> <node> pay <address file> <amount> [memo]` (or `unshield ...`) | Prints the fee that payment would pay, with its coins chosen as for the payment; proves, sends and keeps nothing. Too little to pay is said the same way |
| `wallet move <store> <node> [now]` | What `start` runs in the background: moves the one note due from a pool before the newest, each at a block drawn for it; `now` moves every such note at once. |
| `wallet shield <store> <node> [address index [amount]]` | Moves the public coins of one address, that one or the one that holds most, into a private note; run it again for the next address once it is mined, so no transaction links two addresses. With an amount (not `all`, the default) it moves that much, and the rest comes back in the open, to an address never used; an amount more than the address holds takes the coins of the others that hold most, each address in transactions of its own, which shows them to be one wallet's. A transaction shields 40 coins at most, the largest first |
| `wallet save <store> <node> <backup address file> <amount>` | Saves that much: the wallet's to take back at any time, the backup wallet's too once the lock opens |
| `wallet take <store> <node> <place>` | Moves the saved note at that place into a plain note |
| `wallet renew <store> <node> <backup address file> <place>` | Saves a saved note again, with a new lock |
| `wallet disclose <store> <node> <place>` | Prints what shows someone else the note at that place |
| `wallet report <store> <node> <from place> <to place>` | The same for every note held whose place, as `received` shows it, is from the first up to the second, one a line; the wallet's own change is left out |
| `wallet swap-secret <secret file> <lock file> [sha256 \| keccak256]` | For an atomic swap: makes a secret to keep and its lock to give the other side; SHA-256 unless asked (Bitcoin, Litecoin, EVM's SHA-256), Keccak-256 for EVM contracts that use it |
| `wallet swap-htlc <bitcoin \| bitcoin-test \| litecoin \| litecoin-test \| evm> <lock file> <claim key> <refund key> <locktime>` | Prints the other chain's half: for Bitcoin and Litecoin the script and P2WSH address from the two compressed public keys in hex and a block height; for EVM the values for an HTLC contract whose claim takes a `bytes32` preimage, from two addresses and a Unix time |
| `wallet swap-hex <secret file>` | Prints the secret as 64 hex digits, the form the other chain claims with |
| `wallet swap-import <hex secret> <lock file> <secret file>` | Takes a secret read off the other chain (from the claim's witness or input), checks it opens the lock, and writes the secret file for `swap-claim` |
| `wallet swap-lock <store> <node> <address file> <amount> <lock file> <blocks>` | Pays the address a note locked to the lock: theirs with the secret, yours again after that many blocks |
| `wallet swap-claim <store> <node> <place> <secret file>` | Takes a note locked to you, showing the secret on the chain; `balance` lists such notes under Swapped and `received` gives their places |
| `wallet swap-refund <store> <node> <place>` | Takes back a note you locked, from its lock's height, if it was not claimed |
| `wallet swap-watch <node> <lock file> <secret file>` | Needs no words: writes the lock's secret if the chain shows it, once the other side has claimed |
| `wallet multi-address <k> <multi file> <member address file>...` | Makes the address any k of the members sign for, from each member's `public-address` file; writes the multi file and prints the address. Pay to it like any public address |
| `wallet multi-spend <node> <multi file> <address file> <amount> <spend file>` | Needs no words: writes a spend of as few of the address's coins as pay the amount, the largest first, the rest back to it |
| `wallet multi-sign <node> <spend file> [<code> [--carried]]` | Takes a spend that only pays in the open. Without the code, shows what the spend pays, what each output carries, each coin it spends that is not a plain coin of the address on the node's chain, and the code that names it; with the code, one member signs, with its words; k members in turn, in any order. A spend of a coin that is not a plain coin of the address is signed only with `--carried` |
| `wallet multi-send <node> <spend file>` | Needs no words: sends the spend once k have signed (from block 1,000 on the public test network) |
| `wallet login <link>`, `wallet login <store> <link> <site> [<address index>]` | The first shows which site a sign-in link is from, what it asks and where the answer goes. The second signs, the site written out as the first shows it, and prints the answer, to be sent there. It signs with the address used at that site last, at a new site with one made for it alone, or with address 0 to 3 if one is given |
| `wallet approve <link>`, `wallet approve <link> <site>` | The first shows which site an action link is from, which address it asks and what it does. The second signs as that address, the site written out as the first shows it, and prints the answer, to be sent there |
| `wallet check <node> <file> [address file]` | Needs no words: says whether the chain holds each disclosed payment |

Each takes the words on standard input except `check` and those said to need none, for example `wallet balance my.store 127.0.0.1:18444 < my.words`.
The fee is the fee of the transaction's shape, printed before proving: the floor while recent blocks are under
half full, and up to 16 times it as they fill.

A node named on the command line is tried again every 30 seconds while the link is down. Nodes tell each other
where they take connections, so a node told of one finds the others.

## Savings, and getting coins back without the words

Make a second wallet (`wallet new`), keep its words somewhere else, and give its address 0 to `save`. A saved
note is still the first wallet's: `take` moves it back at any time. If the first wallet's words are lost, the
second wallet finds the note from its own words alone (`balance` lists it as saved by another wallet,
`received` gives its place and the block its lock opens) and `take` moves it into the second wallet from that
block on. The lock is 105,120 blocks, about a year; `balance` says when a saved note is within 26,280 blocks of
it, and `renew` saves it again. On the test network the two numbers are 40 and 10, so the whole of it can be
tried in minutes.

Whoever holds the backup wallet's words can take the savings once the lock opens, so keep them as safe as the
first. A saving costs the fee of four outputs, a taking that of two.

## Fast mode

`node ... --mine <file> [--threads <number>] --fast` mines in RandomX's fast mode: the same hashes, about six
times as many (measured on one thread: 320 to 420 a second, against 53 to 62 in light mode), for a 2 GB dataset
for each mining thread, built in about 25 seconds when the node starts and again when the key changes. With
`start`, put a file named `fast` in the data directory (`data-public\fast` for the public test network). Light
mode stays the default: it needs 256 MB and leaves the computer as it was.

## Not built yet

Swaps, a first node everyone can find (someone must run one at a known address).
A disclosure opens a note the wallet still holds, not one it has spent.
