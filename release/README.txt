Null0z (NLZ), public test network 1

This is a test network. Its coins are worth nothing and it may be started again from nothing at any time.

Before running anything, check that the files are the released ones. Each comes with a file beside it,
<file>.sig. The test network's release key is built into the wallet program (its text is
release/testnet-1.key in the source, github.com/null0z-protocol/null0z, and on null0z.org). With a wallet
program you built from the source:

    wallet release-check node.exe wallet.exe start.exe Null0z.cmd Wallet.cmd Miner.cmd Node.cmd README.txt peers BUILDINFO.txt

It names each file the key signed, with the release's number, and stops at the first it did not: do not run
that one, nor anything in the folder.

BUILDINFO.txt says what built the programs: the commit, the compilers and the SHA-256 of each. The same commit
built with release\make.cmd, the same Rust and the same MinGW gives the same bytes, so a program can be checked
against its source as well as against the key.

To run, double-click one of:

    Null0z.cmd   wallet, node and miner together
    Wallet.cmd   the wallet alone; reads the chain from the nodes in peers, mines nothing
    Miner.cmd    mining alone, to this computer's wallet or to an address pasted the first time
    Node.cmd     a node that does not mine; a relay if the file data\relay holds its public place

The first wallet run makes a wallet and shows 24 words. Write them down: nothing else recovers the wallet.
It then asks for a passphrase, which seals the words on this computer. In the wallet, type a word or its first
letter and Enter; anything else lists them. Mining uses one thread at low priority. A reward can be spent 20
blocks after it is mined; blocks come about once a minute.

Needs: Windows 10 or later, a 64-bit processor from 2013 or later (AVX2), 4 GB of memory free.
Windows may ask once whether the node may take connections on port 18445.

Everything else, by hand: docs/running.md in the source.
