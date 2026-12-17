#!/bin/sh
# Keeps an unattended Linux miner of the public test network current (docs/running.md): the source at the
# tag `deployed`, which moves once the relays have passed a release, rebuilt when it moves; the chain set aside when
# the network starts a new one (release/chain changes), keeping the node's identity and peers; the miner's user
# service running. A commit that is not a fast-forward of the one built is refused, and an older one is never gone
# back to. Everything it does goes in update.log.
#
# Layout under $NULL0Z_ROOT ($HOME/null0z if unset): src (`git clone --branch deployed` of the repository),
# bin, chain, address. The miner is the user service $NULL0Z_SERVICE (null0z-miner if unset), running
# $NULL0Z_ROOT/bin/node on that chain.
# Run it every 10 minutes from a user timer: a oneshot service with ExecStart=/bin/sh <this file>, Nice=19, and a
# timer with OnBootSec=1min and OnUnitActiveSec=10min.
root=${NULL0Z_ROOT:-$HOME/null0z}
service=${NULL0Z_SERVICE:-null0z-miner}
src=$root/src
bin=$root/bin
chain=$root/chain
log=$root/update.log
say() { echo "$(date -u '+%F %TZ')  $*" >>"$log"; }
export PATH=$HOME/.cargo/bin:$PATH

git -C "$src" fetch -q --force origin refs/tags/deployed:refs/tags/deployed || say 'GitHub not reached; trying again next time'
have=$(git -C "$src" rev-parse HEAD)
want=$(git -C "$src" rev-parse -q --verify 'refs/tags/deployed^{commit}') || want=$have
git -C "$src" merge-base --is-ancestor "$want" "$have" && want=$have
restart=
# Only a fast-forward is taken: a rewritten history is refused and the miner keeps its last build.
if [ "$have" != "$want" ] && ! git -C "$src" merge -q --ff-only "$want" 2>/dev/null; then
    say "refused $(echo "$want" | cut -c1-7): not a fast-forward of $(echo "$have" | cut -c1-7)"
elif [ "$have" != "$want" ] || [ ! -x "$bin/node" ]; then
    say "building $(echo "$want" | cut -c1-7) (was $(echo "$have" | cut -c1-7))"
    if ! (cd "$src" && cargo build --release --locked --features public-test-network -p node -p wallet \
        --target-dir target/public-test) >"$root/build.log" 2>&1; then
        say 'the build failed (build.log); the miner keeps running the last build'
        exit 1
    fi
    mkdir -p "$bin"
    for p in node wallet; do cp "$src/target/public-test/release/$p" "$bin/$p.new" && mv -f "$bin/$p.new" "$bin/$p"; done
    restart="a new build"
fi

name=$(cat "$src/release/chain")
mark=$root/chain-name
if [ -f "$mark" ] && [ "$(cat "$mark")" != "$name" ] && [ -d "$chain" ]; then
    systemctl --user stop "$service"
    old=$root/old-$(date +%Y%m%d-%H%M)
    mv "$chain" "$old" && mkdir -m 700 "$chain"
    for f in identity peers; do [ -f "$old/$f" ] && cp -p "$old/$f" "$chain/"; done
    say "new chain ($name); the old one is in $old"
    restart="a new chain"
fi
echo "$name" >"$mark"

if [ -n "$restart" ]; then
    systemctl --user restart "$service" && say "started the miner ($(git -C "$src" rev-parse --short HEAD)): $restart"
elif ! systemctl --user is-active -q "$service"; then
    systemctl --user start "$service" && say 'started the miner'
fi
