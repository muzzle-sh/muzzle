#!/bin/sh
# Builds the .deb and .rpm packages (REL-INST-009..011) from the release's static binaries.
#
#   build-packages.sh <tag> <x86_64 binary> <aarch64 binary> <out dir>
#   build-packages.sh --version-only <tag>      print the package version for a tag
#
# Run from the repository root with `nfpm` on PATH and LICENSE, NOTICE and
# THIRD_PARTY_LICENSES.html present. Completions come from whichever binary runs here.
set -eu

# v0.1.0 -> 0.1.0; v0.1.0-rc.1 -> 0.1.0~rc.1, which dpkg and rpm sort before 0.1.0.
pkg_version() {
    v=${1#v}
    case $v in
        *-*) printf '%s~%s\n' "${v%%-*}" "${v#*-}" ;;
        *) printf '%s\n' "$v" ;;
    esac
}

main() {
    if [ "${1:-}" = --version-only ]; then
        pkg_version "$2"
        return
    fi
    [ $# -eq 4 ] || { echo "usage: $0 <tag> <x86_64 binary> <aarch64 binary> <out dir>" >&2; exit 2; }
    tag=$1 x86=$2 arm=$3 out=$4
    root=$(pwd)
    version=$(pkg_version "$tag")
    mkdir -p "$out"
    out=$(cd "$out" && pwd)

    # Downloaded workflow artifacts lose the executable bit: work on executable copies.
    bins=$(mktemp -d)
    cp "$x86" "$bins/x86_64" && cp "$arm" "$bins/aarch64"
    chmod 755 "$bins/x86_64" "$bins/aarch64"
    x86=$bins/x86_64 arm=$bins/aarch64
    gen=""
    for b in "$x86" "$arm"; do
        if "$b" version >/dev/null 2>&1; then gen=$b; break; fi
    done
    [ -n "$gen" ] || { echo "neither binary runs here; can't generate completions" >&2; exit 1; }
    comp=$(mktemp -d)
    "$gen" completions bash >"$comp/muzzle.bash"
    "$gen" completions zsh >"$comp/_muzzle"
    "$gen" completions fish >"$comp/muzzle.fish"

    # nfpm names the architectures like Go (amd64, arm64) and translates them for rpm
    # (x86_64, aarch64).
    for pair in "amd64:$x86" "arm64:$arm"; do
        arch=${pair%%:*} bin=${pair#*:}
        stage=$(mktemp -d)
        cp "$bin" "$stage/muzzle"
        chmod 755 "$stage/muzzle"
        cp "$root/LICENSE" "$root/NOTICE" "$root/THIRD_PARTY_LICENSES.html" "$stage/"
        cp -R "$comp" "$stage/completions"
        cp "$root/packaging/nfpm/apparmor-muzzle" "$root/packaging/nfpm/postinstall-deb.sh" "$stage/"
        chmod 644 "$stage/apparmor-muzzle"
        chmod 755 "$stage/postinstall-deb.sh"
        # Whatever the umask, installed files are root-owned 0644 (the binary 0755).
        chmod 644 "$stage/LICENSE" "$stage/NOTICE" "$stage/THIRD_PARTY_LICENSES.html" "$stage"/completions/*
        for packager in deb rpm; do
            (cd "$stage" && NFPM_ARCH=$arch NFPM_VERSION=$version \
                nfpm package --config "$root/packaging/nfpm/nfpm.yaml" --packager "$packager" --target "$out/")
        done
        rm -rf "$stage"
    done
    rm -rf "$comp" "$bins"
    ls "$out"/*.deb "$out"/*.rpm
}

main "$@"
