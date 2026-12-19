#!/bin/sh
# The `make bench` npm workload (REL-BENCH-002): writes into $1 a project whose 20 dependencies
# are local tarballs, with its lockfile, so `npm ci --offline` needs no registry and no cache.
# The content is fixed; only the tarballs' timestamps vary between runs.
set -eu
out=$1
mkdir -p "$out/src" "$out/vendor"
deps=""
i=1
while [ $i -le 20 ]; do
    n=$(printf 'bench-dep-%02d' $i)
    d="$out/src/$n"
    mkdir -p "$d/lib"
    printf '{"name":"%s","version":"1.0.%d","main":"index.js","license":"MIT"}\n' "$n" $i >"$d/package.json"
    printf 'module.exports = require("./lib/impl.js");\n' >"$d/index.js"
    j=0
    while [ $j -lt 40 ]; do
        printf 'exports.f%d = (x) => [%d, x, "%s"].join(":");\n' $j $j "$n"
        j=$((j + 1))
    done >"$d/lib/impl.js"
    printf '# %s\n\nA fixed dependency for the muzzle bench.\n' "$n" >"$d/README.md"
    (cd "$d" && npm pack --silent --pack-destination "$out/vendor" >/dev/null)
    deps="$deps${deps:+,}\"$n\":\"file:vendor/$n-1.0.$i.tgz\""
    i=$((i + 1))
done
printf '{"name":"bench-npm","version":"1.0.0","private":true,"dependencies":{%s}}\n' "$deps" >"$out/package.json"
rm -rf "$out/src"
(cd "$out" && npm install --package-lock-only --offline --no-audit --no-fund -q >/dev/null)
