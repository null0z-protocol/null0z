# Running a Null0z node, mining and the wallet

The coin is Null0z and its unit is NLZ. This is the test network: 5-second blocks, and a reward can be spent 2 blocks after it is mined. Its coins are
worth nothing. The real rules (5-minute blocks, 200 blocks before a reward can be spent) are the build without
`--features test-network`.

The public test network is a third build, `--features public-test-network`: a block every 10 seconds from block 8,100
(one every 60 seconds until then), about 20 minutes before a reward can be spent, and a network name of its own, so its
nodes and the 5-second network's refuse each other. Build it into a directory of its own (`--target-dir
target/public-test`). `tools\start-public.cmd` is its one click: it keeps everything in `data-public` and listens on
port 18445, so it runs beside the other (`start <directory> <port>` is what it calls).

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
a `wallet` of release 25 or before checks releases up to 26, and one of release 26 or later checks release 27 and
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

A node's program from before a chain's folder had `headers` in it cannot read what a newer one saved. Whoever goes back to
such a program has the chain set aside and fetched again from the first block; `identity`, `peers` and `votes` stay.

## One click

Double-click `tools\start.cmd`. The first time it builds the programs (which needs Rust, a C compiler and CMake; after
that it needs nothing). A new folder starts as a wallet: it makes one, showing the 24 words and asking for three of
them back (the 4th, 11th and 19th), or restores one from its words, then asks for a passphrase. `node` in its list
runs a node, or a node that mines to the wallet on one thread, with the threads, fast mode, a relay's place and
whether it is listed as choices. Every list takes `help`, `back` and `quit`. A folder from before, with words and
no `run` file, starts a node that mines to it on one thread, as it always did.
The node takes about 265 MB of memory for mining; it takes only the processor time nothing else wants.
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
`data`; `data\words` is the wallet's seed sealed under the passphrase you chose at the first start, of letters,
digits and signs on an English keyboard alone, so it types the same on any computer (a words file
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
node chain 127.0.0.1:18444 --archive
node chain2 127.0.0.1:18445 127.0.0.1:18444
```

`node --version` says the network, the protocol and the commit the program was built from, and checks that it
refuses a payment with no proof.

`chain` is the directory the node keeps the chain in. The address is where it listens. Any further addresses are
nodes to connect to. `--mine` pays rewards and fees to the address in the file: privately to one `wallet address` writes, the default, or in the open to one `wallet public-address` writes (protocol 15), which a pool or an exchange can show; the node says which as it starts. Mining uses one thread unless
`--threads` gives more; a mining node takes about 265 MB (measured on one thread), and each thread after the first 256 MB more. The node prints a log with the time (UTC) on each line: each
block it finds, where the chain is at each new block, and once a minute its speed over ten seconds, a minute and a quarter of an hour; on a terminal the last line is a status written over as it changes. When no block has come for six blocks' time
it says why, as far as it can tell: no peer, a peer on a newer protocol, mining paused, or peers that have
no newer block either. `--archive`, first of all, keeps every block for
good, so new nodes can check the chain from its first block.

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

Anyone can put a contract on the chain, and every node runs its program. On a server that program runs under a user of
its own, with no network, no home folders and no file it could change. The system starts it whenever the node calls, by the two
files `tools/null0z-machine.socket`, which names the node's user, and `tools/null0z-machine@.service`, which names the node's
program:

```
sudo cp tools/null0z-machine.socket tools/null0z-machine@.service /etc/systemd/system/
```

In the node's service the command line then has `--machine /run/null0z-machine` before `--archive`, and `[Unit]` has
`Requires=null0z-machine.socket` and `After=null0z-machine.socket`. The log says at the start where contracts run. Without
`--machine` the node starts that process itself, under its own user.

The machine runs the file in `ExecStart`, and the node the program it started from: put a new build in place and restart
`null0z` together, or a block with calls between the two meets two versions, and the node stops until it is restarted.

```
sudo systemctl enable --now null0z-machine.socket null0z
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
ends of a path sees who paid. A bond is at least the period's, 1 NLZ at the start. The chain holds it for 26 periods of
2,016 blocks (388 on the public test network, 20 on the 5-second one), and on the public test network a bond posted or
renewed from block 5,388 on for one period, each time to a period's end. It then renews it until its owner ends it. A
bond of one period is renewed also if the period's bond has risen above what it was posted with. A relay is paid at the
end of each period for the checks of it that passed and the reports it made; its pay is added to its bond. What a relay
can lose is in the spec ("How a relay is paid"): two notices signed for one time take its pay of the last 13 periods, on
the public test network from block 5,388 of the last two.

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

The relay signs the one it is given, so that nobody else can register it, and prints its word. The node is started first
and has caught up with the chain; then the word is made on its folder, while it runs. It lasts six days:

```
node --word /home/null0z/chain <owner address> > relay.word
```

With that file beside the wallet, the bond is posted:

```
wallet relay-bond my.store <node> relay.word 1 < my.words
```

A word out of date is refused; `node --word` makes a new one at any time, so its owner may post a bond for that relay again
once the old one is over. A relay that changes hands starts with a new `identity`.

A word made earlier is good for the bond all the same, and a later one brings the relay's links for the draw:
`wallet relay-rekey my.store <node> <relay name> relay.word`. The bond stays that relay's own and gets the word's new
chain of checks with them.

Once the bond's block is mined the relay says so to the network by itself, within ten seconds. `wallet relays my.store
<node>` lists every relay registered: what its bond holds, the block its term ends at, whether it is this wallet's and
where it takes connections.

To take the coins back, `wallet relay-end my.store <node> <relay name>` has the chain not renew the bond at its term's
end. It then comes back to the private balance by itself with its pay: where relays vote, all of it 13 periods after the
term ends, since a proved wrong may take from it until then, and on the public test network two periods after, for a
term that ends from block 5,388 on, and up to about an hour more once relays make the blocks. Before relays vote, the
bond and the older pay come at the end of the term, and the pay of the last 13 periods 13 periods later. A bond that is
not renewed because it holds too little is returned the same way.

Once relays are registered, a wallet told of a node on another machine reads the chain through three of them
from its second run on (the relays it knows are kept beside the store, in `my.store.relays`): the node that
serves the blocks sees a relay, not the wallet. A wallet whose node is on the same machine reads from it
directly. If one of the relays it keeps does not answer, or stops in the middle of a reading, the wallet goes on by
the next of the three, and with none left by up to two others; with none of these it says so and reads from the node
itself.

A relay whose link to a node ends is forgotten by that node until the relay signs a newer notice, so one that
stops is soon no longer offered to wallets. A payment already wrapped for one that stopped is lost on the way
and sent again by the wallet the next time it runs: two blocks or more later in the open, and for a private
payment once its relays can hold it no longer, six blocks. A first relay that is full or out of reach is passed
over at once for the next of the three the wallet keeps (the file `<store>.firsts`, sealed; `docs/network.md`,
section 4).

### Where relays make the blocks

On the public test network relays make the blocks from block 8,100, one every 10 seconds. While votes are on trial
there, the relays take blocks only from those their operators have named (the file `ours`). The turn of any other relay
passes. A relay needs three things for it.

1. **The release, before block 7,712.** Stop the node, put the new programs in place of the old and start it on the same
   folder with the same command. `node --version` says protocol 23. A machine that follows the tag `deployed` does it by
   itself.
2. **A right clock.** A relay's clock has to be right within three seconds: keep the computer's time service
   on. The node does not set the clock. Its log has one of two lines, once an hour at most, if something is wrong:

   - `this computer's clock is about 40 seconds behind the other relays' clocks` (or `ahead of` them): set the time by a
     time server and turn the time service on. On Linux, `timedatectl set-ntp true`, and `timedatectl` shows whether the
     clock is synchronized; on Windows, Settings, "Time & language", "Date & time", "Sync now". The node need not be
     started again; it says once that the clock is right again.
   - `the other relays did not take this relay's last 3 blocks: this computer's clock may be off`: look at the clock
     first, as above. If it is right, look at the connection: blocks that reach the others late are not taken either. A
     block that leaves out payments the others have waited with is refused too, which passes by itself once this node
     has them.
3. **A new word for its bond, from block 7,712 on and best before block 8,100.** It carries the relay's links for the
   draw. A relay without them votes and makes blocks, but has no part of the fees that are set aside for voting. A word
   brought later counts from the next period that is not drawn yet. On the relay, while the node runs:

   ```
   node --word /home/null0z/chain <owner address> > relay.word
   ```

   The owner address is the one the bond is held at (`wallet relays`). Making the word takes a while: the relay hashes
   ten million links. If it says that the word carries no links, the last final block is still below 7,712. The file is
   written all the same: do not use that one, and make the word again later. Then, from the wallet that owns the bond:

   ```
   wallet relay-rekey my.store <node> <relay name> relay.word < my.words
   ```

   The relay keeps its bond, its name and its vote.

**A relay that is off.** Terms and pay periods count steps of 60 seconds, not blocks: a period is 388 steps, about six
and a half hours, as before. A restart costs nothing but the turns it misses. A bond is not renewed at its term's end if
the relay passed no check in the whole of the last period, while at least six reports judged it and another relay passed
one. Its coins come back to the wallet that posted it about 14 hours after the term's end, and the relay needs a new
bond to vote and make blocks again. A relay that is back in time to pass one check in the period keeps its place. End a
relay that is to stay off with `wallet relay-end`.

**Its folder.**

- Never start a relay from an older copy of its folder.
- Never run one relay's key in two places.

Either can make it sign two votes against each other, which costs its bond. A relay that finds its files older than its
own last vote puts them aside and stays silent until a later decision, and then votes again by itself.

**If blocks stop.** Relays that were off come back by themselves: start them on their own folders. Ten minutes after the
last final block, or an hour if that one was mined, mined blocks carry payments until the relays are back. If relays
with more than a third of the coins that vote are silent because their files were put aside or lost, no block becomes
final by itself: a release then names a final block, and the network goes on from there.

### When the relays are on another chain

The relays vote each block final, and a node follows them by itself as long as that takes back no more than 288 of its
blocks, a day of them. If it would take back more, as after a day in which the node and the relays did not reach each
other, the node stays where it is and says so in its log, once:

```
the relays voted block 1c9f... final, but this node keeps its own chain and votes no more. To take it, this node would give up the last 301 blocks of its own chain, more than it gives up by itself. ...
```

A payment on one of the two chains need not be on the other. Compare with what others see (the explorer, another node)
and choose:

- **Stay:** nothing to do. The node goes on with its own chain.
- **Follow the relays:** move the chain out of the node's folder. It fetches the relays' from the first block on. Everything
  else in the folder stays where it is, above all `identity` and `votes`: a relay without its file of votes could vote
  twice, which costs its bond.

  ```
  sudo systemctl stop null0z
  cd /home/null0z/chain
  sudo mkdir left && sudo mv snapshot headers final proofs merges *.blocks left/
  sudo systemctl start null0z
  ```

  Once the node is at the network's last block, `left` can be deleted.

A release may name a final block by its height and ID. A node on a chain that goes past that height without the block
stops there, says so once and mines no more; its status line then ends in `stopped: not the release's chain`:

```
this node's chain goes past height 5210 without the block its release names there, 1c9f...: that chain is not the network's. ...
```

It goes over to the release's chain by itself once a peer has that, unless a final block of its own is on another. Then
the chain is moved out of its folder as above. Below that height such a node says this, once, if it has peers and none
of them leads it to the block:

```
no peer leads this node's chain to the block its release names at height 5210, 1c9f...: until one does, this chain may not be the network's. ...
```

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
- **The folder is never put back from a copy, nor copied to a second machine.** Its files `votes` and `votes2` say what the
  relay signed last. With old ones, or with two nodes on one key, the relay can sign two votes against each other, and that
  costs its bond. After a lost disk the `identity` alone is enough: without these files the relay is silent until a
  decision made after its start.
- **Watched from outside.** `wallet relays my.store <node>` run from another machine shows what the chain holds for
  the relay; a relay that is not where it should be, or a notice that changes when no one changed it, is a reason
  to stop.
- **If it was taken over:** revoke it at once, from the wallet that owns its bond:

  ```
  wallet relay-revoke my.store <node> <relay name> < my.words
  ```

  From the next block the name is no relay and no node lists it; the bond stays locked to its term. Then take the
  machine off the network, rebuild it from nothing and start the node with a new directory, so with a new `identity`.
  Once the new relay has caught up with the chain it signs the address the bond is held at, which `wallet relays` shows,
  and the bond moves to it:

  ```
  node --word <new directory> <owner address> > relay.word
  wallet relay-rekey my.store <node> <old relay name> relay.word < my.words
  ```

  The bond's term goes on as it was. A rekey works from a revoked name too, and straight from a live one when a host is
  moved.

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

An `nlz:action` link asks the account to approve one action at the site, which the wallet tells in its own words before
it signs: "Give boat 412 to tnlz1…". It is good for two minutes and once. No coin and no token leaves by the signature.
`login check` checks these answers too, and `login read <link>` prints what a wallet reads in a link. A server with many
to check keeps `login serve` open, which does both, one after another.

Where coins, tokens or things on the chain move, the link names a transaction by its ID, and the site hands out a draft
of it. The wallet compares the draft with the link and with its own reading of the chain, line by line, and shows what
leaves and what comes. It signs that transaction and no other, and sends it once the site has taken the answer. A
site makes the same comparison with `login draft` before it shows a link.

An `nlz:call` link asks the account to call a full contract ([full-contracts.md](full-contracts.md)). The wallet makes
the call itself first and shows what it gives, what comes back and what the contracts pay to others. A site can pay the
fee: its link then names a coin of its own, which carries nothing, and the most the fee may be, and after them the word
`calls` where the site makes the call and the account only gives and gets back. The wallet refuses such a call if it
keeps anything it is given. The wallet answers with
the transaction, which may be mined for 24 blocks at most. The site checks that with `login call <site> <link>` and
gives the transaction back after the word `taken`: what `back` names there, or where the site pays, what `wallet
call-pay` prints, with its coin signed. The wallet signs and sends it then, and nothing before. A coin stands in one
open link at a time. A call the contract refuses costs its fee: the site's
where the site pays, and else the account's.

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
| `wallet sent <store> <node>` | Each payment sent, and whether it is mined; one that can be cancelled with its ID |
| `wallet pay <store> <node> <address file> <amount> [memo]` | A private payment; proving takes about 6 seconds. One more than a transaction's 16 notes hold goes in several, sent together, each a note to the payee with the memo and a fee of its own; each but the last pays a round amount and keeps the rest as change. One that stops part way says how many went, and they stand, and how much was not sent |
| `wallet pay <store> <node> <list file>` | Pays up to 15 people in one payment, with one proof: the list has a line for each, `<address file> <amount> [memo]`. A list one transaction's notes cannot hold goes as a payment to each, in as many transactions as each takes |
| `wallet public-address <index>` | A transparent address, for coins held in the open: 88 characters, `nlz1q…` (`tnlz1q…` on the public test network), the form an exchange asks for. The wallet reads addresses 0 to 3, and `address`, `public-address` and `unified-address` refuse any other index |
| `wallet unified-address <index>` | Address `index`'s transparent and shielded receivers in one Bech32m text, about 2,800 characters (`nlzu1…`, `tnlzu1…` on the public test network): `pay` takes it and pays the shielded receiver; an exchange may read the transparent one alone (provisional) |
| `wallet unshield <store> <node> <address file> <amount>` | Pays a transparent address 0.00001 NLZ or more, in the open, in several transactions when 16 notes do not hold it. The pool hides which note paid, not the amount: one shielded and the same amount unshielded soon after are as good as one payment between the two addresses, so let time pass and amounts differ |
| `wallet pay-public <store> <node> <address file> <amount>` | Pays a transparent address 0.00001 NLZ or more from the public coins, in the open, in several transactions when one cannot hold the coins it takes. It spends the fewest coins of one address it needs, the largest first and none worth less than its fee, from the address that pays with the fewest, and the change goes to an address never used; the rest of that address's coins are left for the next payment, so an address holding several pays several times a block. If no one address holds enough it takes several, which shows them as one holder's |
| `wallet cancel <store> <node> <ID>` | Cancels a `pay-public` payment not mined two blocks after it was sent: the largest of its coins goes back to the wallet, at an address never used, less a fee. Once that is mined the payment never can be, and the rest of its coins are free; until then it waits, and if it is mined first it stands |
| `wallet fee <store> <node> pay <address file> <amount> [memo]` (or `unshield ...`) | Prints the fee that payment would pay, with its coins chosen as for the payment; proves, sends and keeps nothing. Too little to pay is said the same way |
| `wallet move <store> <node> [now]` | What `start` runs in the background: moves the one note due from a pool before the newest, each at a block drawn for it; `now` moves every such note at once. |
| `wallet shield <store> <node> [address index [amount]]` | Moves the public coins of one address, that one or the one that holds most, into a private note; run it again for the next address once it is mined, so no transaction links two addresses. With an amount (not `all`, the default) it moves that much, and the rest comes back in the open, to an address never used; an amount more than the address holds takes the coins of the others that hold most, each address in transactions of its own, which shows them to be one wallet's. A transaction shields 40 coins at most, the largest first |
| `wallet shield-to <store> <node> <address file> <amount> [memo]` | Pays a private address from the public coins, in one transaction: the amount arrives as one note, with the memo, and the coins, their change (to an address never used) and so the amount are in the open. The coins are chosen as for one `pay-public` transaction, 40 at most. `wallet shield-to <store> <node> <list file>` pays up to 15 addresses in one transaction, the list as `pay` takes it |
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
| `wallet escrow-pay <store> <node> <seller's address file> <amount> <arbiter's address file> <blocks> [memo]` | Pays the seller a note locked as `swap-lock` locks one, to a secret the words make again, yours after that many blocks (more than 12, so a claim is mined in time); the arbiter gets a note of the least value whose memo carries the secret |
| `wallet escrow-list <store> <node>` | Each escrow the wallet is in: paid, held for it (and whether released), and each secret it holds, with the lock a seller and an arbiter compare, the letter before it too, and the block from which the buyer may take it back: a seller ships only when both show the same lock and that block leaves time for a release |
| `wallet escrow-release <store> <node> <place> <seller's address file>` | The buyer or the arbiter sends the seller the secret of the escrow at that place, in a memo |
| `wallet escrow-claim <store> <node> <place>` | The seller takes the note at that place with the secret a release brought |
| `wallet escrow-refund <store> <node> <place>` | The buyer takes the note back from its lock's height, if it was not claimed |
| `wallet item-buy <store> <node> <seller's address file> <seller's public address file> <amount> <blocks>` | Pays the seller a note locked to a secret the words make again, yours after that many blocks (more than 48); its memo names your public address 0, which takes the item, and the seller's, which takes it back |
| `wallet item-sell <store> <node> <place> <item>` | The seller locks the item, by its code from `item-list`, for the payment at that place: the buyer's with the secret until 36 blocks before the payment is the buyer's again, the seller's from then. The lock holds the fee of its claim besides |
| `wallet item-claim <store> <node> <place>` | The buyer takes the item locked for its payment at that place; the claim shows the secret. Check the item in `item-list` first |
| `wallet item-take <store> <node> <place>` | The seller takes the payment at that place with the secret the buyer's claim showed |
| `wallet item-refund <store> <node> <place>` | The buyer takes the payment back from its height, or the seller the item from its own |
| `wallet item-shield <store> <node> <item>` | Takes the token or object, by its code from `item-list`, into the private balance. The coin that carries it pays the fee, at least its deposit; what bears a mark stays in the open |
| `wallet item-pay <store> <node> <place> <address file> [<amount> [<memo>]]` | Pays the token or object in the note at that place, or that amount of the token (1 for an object), to a private address, with its deposit and 0.0001 NLZ beside it, or what the wallet has left, half of that where a part of the token stays. A new owner with no coins pays the fees from that, to pay it on or to take it into the open. The rest stays in the wallet |
| `wallet item-unshield <store> <node> <place> <public address file> [<amount>]` | Takes it, or that amount of the token, out of the private balance to a public address, with its deposit |
| `wallet item-give <store> <node> <item> <public address file>` | Gives the token's coin or the object of that code to a public address, the coin under it with it. The fee is paid from your other public coins |
| `wallet item-list <store> <node>` | The wallet's tokens and objects, those in its notes by the note's place and those in the open each with its code, an NFT with its number and card too, and its trades: the lock a buyer and a seller compare, both heights, and what is locked |
| `wallet nft-file <folder> <file>...` | Needs no words: puts each picture (PNG, JPEG, WebP), table or card into the folder under its name and prints the name. A table goes in after its pictures, a card after its pictures and tables ([nfts.md](nfts.md)) |
| `wallet nft-make <store> <node> <folder> <card's name> <number> [<address>]` | Makes the NFT of that number with the card in the folder, for your public address 0, which is its issuer and pays its deposit and the fee. The address is where the folder is served |
| `wallet offer-make <store> <node> <item> <price> <offer file> [<public address file>]` | Offers the item of that code to whoever pays your public address 0 the price in NLZ, or to the one buyer named alone, and writes the offer into a new file for the buyer (`-` writes none). `item-list` shows it as offered until it is sold or taken back, also in a wallet made again from its words |
| `wallet offer-show <offer file>` | Needs no words: says what is offered, for how much and by whom |
| `wallet offer-buy <store> <node> <offer file>` | Pays the price from your public coins and brings the item to your public address 0, or to the address of yours it is offered to, in one transaction: both happen or neither |
| `wallet offer-cancel <store> <node> <item>` | Takes back an item you offer that is not sold, by its code in `item-list` |
| `wallet sale-make <store> <node> <place> <price> [<amount>]` | Puts the token or object in the note at that place, or that amount of the token, up for the price in NLZ, privately, with the coins `item-pay` would send along. `item-list` shows it as for sale, also in a wallet made again from its words |
| `wallet sale-file <store> <node> <place> <offer file>` | Writes the offer of what is for sale at that place into a new file, for whoever may buy: nothing in it tells your address. The first offer may be good for a while only, and the command then says how many more notes the chain must take before one written again is good for as long as the sale is |
| `wallet sale-show <offer file>` | Needs no words: says what is offered and for how much |
| `wallet sale-buy <store> <node> <offer file>` | Pays the price from your private balance and takes the item into it, in one payment: both happen or neither, and the seller need not be there |
| `wallet sale-cancel <store> <node> <place>` | Takes back what is for sale at that place and not sold. `item-pay` and `item-unshield` do so too, on its way to another |
| `wallet rule-show <rule or contract file>` | Needs no words: prints the rule |
| `wallet rule-new <store> <node> <rule file> <contract file>` | Makes a private contract of a rule and writes it into a new file for those who take part. Who has the file sees what the contract holds and can call it as its rule allows |
| `wallet rule-join <store> <node> <contract file>` | Follows a contract from now on. It prints the rule, what the contract holds, and this wallet's name in it, to give to whoever pays in |
| `wallet rule-list <store> <node>` | The contracts this wallet follows, by number, with what each holds, from which block that can be taken back and whether by this wallet; and what it paid into any that nobody has taken, with the block each comes back at |
| `wallet rule-file <store> <node> <number> <contract file>` | Writes a contract into a new file again |
| `wallet rule-pay <store> <node> <number> <coins> <block> [item=<place>[:<amount>]] [<name>=<value>]...` | Pays coins from your private balance into a contract, and with them the token or object in the note at a place. From that block on you can take back what nobody has taken. Say each word of the rule's state: a number, an amount as `2.5NLZ`, a name, or `me` for this wallet's |
| `wallet rule-call <store> <node> <number> [stays=<coins>] [amount=<amount>] [ends] [to=<address file>:<coins>] [gives=<amount>] [item=<place>[:<amount>]] [<name>=<value>]...` | Calls a contract. It stays as it is but for what you say: the coins and the amount it holds after, a word of its state, or that it ends. What leaves it goes to the address after `to`, the rest to you. Each condition of the rule is printed with yes or no, and nothing is sent if one is no |
| `wallet rule-back <store> <node> <place>` | Takes back what you paid into a contract and nobody has taken, from its block on, by its place in `rule-list` |
| `wallet contract-put <store> <node> <program file> <coins> <words> [<item>[=<amount>]]...` | Puts a full contract on the chain ([full-contracts.md](full-contracts.md)) and calls it with the coins and the words, in hex or `-` for none, and with your items by their codes from `item-list`, of a token all of it or that amount. Your public address 0 makes the call, pays for it and gets what comes back. The call is done on your computer first: a no is not sent, and what comes back is printed. The chain then holds the contract to that, less a hundredth of the coins and tokens: with less the call takes its fee alone |
| `wallet contract-call <store> <node> <contract> <coins> <words> [<item>[=<amount>]]...` | Calls the contract at that address the same way |
| `wallet contract-show <node> <contract> [<key>]...` | Needs no words: the contract's program, its coins and its size as the node has them, and what lies under each key, in hex |
| `wallet multi-address <k> <multi file> <member address file>...` | Makes the address any k of the members sign for, from each member's `public-address` file; writes the multi file and prints the address. Pay to it like any public address |
| `wallet multi-spend <node> <multi file> <address file> <amount> <spend file>` | Needs no words: writes a spend of as few of the address's coins as pay the amount, the largest first, the rest back to it |
| `wallet multi-sign <node> <spend file> [<code> [--carried]]` | Takes a spend that only pays in the open. Without the code, shows what the spend pays, what each output carries, each coin it spends that is not a plain coin of the address on the node's chain, and the code that names it; with the code, one member signs, with its words; k members in turn, in any order. A spend of a coin that is not a plain coin of the address is signed only with `--carried` |
| `wallet multi-send <node> <spend file>` | Needs no words: sends the spend once k have signed (from block 1,000 on the public test network) |
| `wallet login <link>`, `wallet login <store> <link> <site> [<address index>]` | The first shows which site a sign-in link is from, what it asks and where the answer goes. The second signs, the site written out as the first shows it, and prints the answer, to be sent there. It signs with the address used at that site last, at a new site with one made for it alone, or with address 0 to 3 if one is given |
| `wallet approve <link>`, `wallet approve <link> <site>` | The first shows which site an action link is from, which address it asks and what it does. The second signs as that address, the site written out as the first shows it, and prints the answer, to be sent there |
| `wallet call-pay <site> <link> <file>` | For a site that pays the fee of the call its link asks for: the file is what the wallet sent. Checks it, signs the site's coin at address 0 to 3 of these words and prints the transaction in hex, which the wallet takes |
| `wallet contract-word <file> [<call> <address index> <code>]` | Takes a transaction that only pays in the open. Without the code, shows what the transaction in the file pays, the contracts it calls, and for each the code that names the word to it; with them, signs that address's word to the contract of that call and adds it to the call's arguments. Give it last: a change to the transaction voids it |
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
