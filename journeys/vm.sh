#!/bin/bash
# Run the end-user journeys (REL-JOUR) in a throwaway Lima VM. Never on this machine.
#
#   journeys/vm.sh <lima-vm> [--only <text>]
#
# macOS guests get binaries built here (they have no Rust toolchain): muzzle, a second build that
# differs only in its commit stamp (the "reinstalled from source" journey), and
# xtask. Linux guests build from a synced copy of the tree. journeys/guest.sh then sets the guest up
# and runs the suite, as CI does on GitHub's runners.
set -euo pipefail
vm=$1; shift
repo=$(cd "$(dirname "$0")/.." && pwd)
os=$(limactl shell "$vm" -- uname -s)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/src"
cp -R "$repo/journeys" "$stage/src/"
if [ "$os" = Darwin ]; then
  # The same builds as CI's journeys job.
  (cd "$repo" && cargo build -q -p muzzle -p xtask && \
    MUZZLE_BUILD_COMMIT=journey-rebuilt cargo build -q -p muzzle --target-dir target/journey-alt)
  cp "$repo/target/debug/muzzle" "$stage/muzzle-release"
  cp "$repo/target/journey-alt/debug/muzzle" "$stage/muzzle-rebuilt"
  cp "$repo/target/debug/xtask" "$stage/journey-xtask"
  limactl shell "$vm" -- rm -rf /tmp/journey-stage
  limactl copy -r "$stage" "$vm:/tmp/journey-stage"
else
  (cd "$repo" && git ls-files -co --exclude-standard -z | COPYFILE_DISABLE=1 tar --null -T - --no-xattrs -czf - 2>/dev/null) \
    | limactl shell "$vm" -- bash -c 'mkdir -p ~/muzzle && tar -xzf - -C ~/muzzle 2>/dev/null' 
  limactl shell "$vm" -- bash -lc 'cd ~/muzzle && cargo build -q -p muzzle -p xtask'
  limactl shell "$vm" -- bash -c "rm -rf /tmp/journey-stage && mkdir -p /tmp/journey-stage/src && cp -R ~/muzzle/journeys /tmp/journey-stage/src/ && cp ~/muzzle/target/debug/muzzle /tmp/journey-stage/muzzle-release && cp ~/muzzle/target/debug/muzzle /tmp/journey-stage/muzzle-rebuilt && cp ~/muzzle/target/debug/xtask /tmp/journey-stage/journey-xtask"
fi
limactl copy "$repo/journeys/guest.sh" "$vm:/tmp/journey-guest.sh"
limactl shell "$vm" -- sudo JOURNEY_THROWAWAY=1 bash /tmp/journey-guest.sh /tmp/journey-stage "$@"
