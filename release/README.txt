Null0z (NLZ), public test network 1

This is a test network. Its coins are worth nothing and it may be started again from nothing at any time.

Before running anything, check that the programs are the released ones. Each comes with a file beside it,
<program>.sig. The test network's release key is built into the wallet program (its text is
release/testnet-1.key in the source, github.com/null0z-protocol/null0z, and on null0z.org). With a wallet
program you built from the source:

    wallet release-check node.exe wallet.exe start.exe

It names each file the key signed and stops at the first it did not: do not run that one.

BUILDINFO.txt says what built the programs: the commit, the compilers and the SHA-256 of each. The same commit
built with release\make.cmd, the same Rust and the same MinGW gives the same bytes, so a program can be checked
against its source as well as against the key.

To run: double-click Null0z.cmd. The first time it makes a wallet and shows 24 words. Write them down:
nothing else recovers the wallet. It then asks for a passphrase, which seals the words on this computer.
A second window shows the node's log; it mines on one thread at low priority and joins the nodes named in the
file peers. Type a letter and Enter: b balance, a my address, p pay, s sent, r received, q stop and close.
A reward can be spent 20 blocks after it is mined; blocks come about once a minute.

Needs: Windows 10 or later, a 64-bit processor from 2013 or later (AVX2), 4 GB of memory free.
Windows may ask once whether the node may take connections on port 18445.

Everything else, by hand: docs/running.md in the source.
