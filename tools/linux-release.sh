#!/bin/sh
# Builds the Linux package of a public-test release from the checkout it is run in, the same on any machine: the
# paths of cargo's sources and of the checkout are written as "cargo" and "null0z", so two builds of one commit with
# the same compilers give the same bytes. Run on the servers before signing and in CI, whose hashes are published
# beside the signed files.
set -e
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
cd "$(dirname "$0")/.."
C=$HOME/.cargo
W=$(pwd)
export CFLAGS="-ffile-prefix-map=$C=cargo -ffile-prefix-map=$W=null0z"
export CXXFLAGS="$CFLAGS"
F=public-test-network
T=target/release-public
# The programs are stripped after the build, on the copies below.
export CARGO_PROFILE_RELEASE_STRIP=false CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
mkdir -p $T
nice cargo build --release --locked --offline -j "${JOBS:-3}" --features $F -p node -p wallet -p start \
  --target-dir $T --config "target.x86_64-unknown-linux-gnu.rustflags=['--remap-path-prefix=$C=cargo','--remap-path-prefix=$W=null0z']" \
  >$T/build.log 2>&1 || { tail -20 $T/build.log; exit 1; }
tail -1 $T/build.log
D=$T/null0z-testnet-1
rm -rf $D && mkdir -p $D
for f in node wallet start; do cp $T/release/$f $D/; strip $D/$f; done
cp release/peers $D/
{
  echo commit $(git rev-parse HEAD)
  echo command tools/linux-release.sh, which runs cargo build --release --locked --offline --features $F -p node -p wallet -p start
  echo with CARGO_PROFILE_RELEASE_STRIP=false and CARGO_PROFILE_RELEASE_DEBUG=line-tables-only, then strip on each
  echo paths of cargo\'s sources written as cargo, of the checkout as null0z
  rustc -V
  rustc -vV | sed 1d
  cargo -V
  gcc --version | head -1
  strip --version | head -1
  cmake --version | head -1
  echo
  echo SHA-256
  cd $D && sha256sum node wallet start && cd - >/dev/null
  sha256sum Cargo.lock
} > $D/BUILDINFO.txt
sed -n '/^SHA-256/,$p' $D/BUILDINFO.txt
