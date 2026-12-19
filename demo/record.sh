#!/bin/sh
# Records the README demo (REL-REPO-005): asciinema rec of demo/fake-agent.sh under muzzle run,
# in a scratch git repo with its own muzzle config. Output: demo/muzzle.cast.
set -eu

main() {
    here=$(cd "$(dirname "$0")" && pwd)
    command -v asciinema >/dev/null || { echo "needs asciinema" >&2; exit 1; }
    command -v muzzle >/dev/null || { echo "needs muzzle on PATH" >&2; exit 1; }
    work=$(mktemp -d "${TMPDIR:-/tmp}/muzzle-demo.XXXXXX")
    git init -q "$work/repo"
    git -C "$work/repo" commit -q --allow-empty -m init
    git -C "$work/repo" remote add origin https://github.com/muzzle-sh/demo.git
    cp "$here/fake-agent.sh" "$work/repo/agent.sh"
    cd "$work/repo"
    muzzle init --yes >/dev/null 2>&1 || true
    asciinema rec --overwrite --idle-time-limit 2 --title "muzzle demo" \
        --command "muzzle run -- sh ./agent.sh" "$here/muzzle.cast"
    echo "recorded $here/muzzle.cast (scratch repo left in $work)"
}

main "$@"
