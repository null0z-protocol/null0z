Null0z (NLZ), public test network 1

This is a test network. Its coins are worth nothing and it may be started again from nothing at any time.

Unpack the whole zip first: the programs need each other and the file peers beside them.

Before running anything, check that the files are the released ones. First, the download's SHA-256 against
the one null0z.org gives for it. Then the signatures: each file comes with a file beside it, <file>.sig, under
the test network's release key (its text is release/testnet-1.key in the source,
github.com/null0z-protocol/null0z, and on null0z.org). The key is built into the wallet program, but the wallet
in this download cannot vouch for its own download: check with a wallet you already trust, one built from the
source or from an earlier release you checked. Releases up to 26 are checked with a wallet of release 25 or
before, release 27 and later with one of release 26 or later:

    <trusted wallet> release-check null0z.exe null0z-picture.exe node.exe wallet.exe start.exe Console.cmd Wallet.cmd
        Miner.cmd Node.cmd README.txt peers BUILDINFO.txt

It names each file the key signed, with the release's number, and stops at the first it did not: do not run
that one, nor anything in the folder.

BUILDINFO.txt says what built the programs: the commit, the compilers and the SHA-256 of each. The same commit
built with release\make.cmd, the same Rust and the same MinGW gives the same bytes, so a program can be checked
against its source as well as against the key.

The app starts null0z-picture.exe by itself to open the pictures of NFTs.

To run, double-click one of:

    null0z.exe   the app: the wallet and a node in one window
    Console.cmd  the same by typed commands: a wallet first; a node, or a node that mines, if chosen in its list
    Wallet.cmd   the wallet alone; reads the chain from the nodes in peers, mines nothing
    Miner.cmd    mining alone, to this computer's wallet or to an address pasted the first time
    Node.cmd     a node that does not mine; a relay if the file data\relay holds its public place

The first run makes a wallet or restores one from its 24 words. A new wallet's words are shown once and three of
them are typed back. Write them down: nothing else recovers the wallet.
It then asks for a passphrase, which seals the words on this computer. In every list, type a word or its first
letters and Enter; help, back and quit work in each. Mining is off until chosen under node; it then uses one thread
at low priority. A reward can be spent 20 blocks after it is mined; blocks come about once a minute.

Needs: Windows 10 or later, a 64-bit processor from 2013 or later (AVX2), 4 GB of memory free.
Windows may ask once whether the node may take connections on port 18445. If another program holds that port,
the node takes the next free one and says which. A second copy on one computer needs a folder of its own, or it
would share the first copy's chain: mkdir data2, copy peers data2, then start.exe data2 18446.

Everything else, by hand: docs/running.md in the source.
