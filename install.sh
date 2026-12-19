#!/bin/sh
# muzzle installer: curl -fsSL https://github.com/muzzle-sh/muzzle/releases/latest/download/install.sh | sh
#
# Every statement lives in a function called on the last line, so a truncated download runs
# nothing (REL-INST-003). The archive is verified before any binary is written (REL-INST-004):
# SHA256SUMS.minisig against the key below with minisign, or else OpenSSL >= 3.0, and then
# the archive's SHA-256. On macOS without either, the unpacked binary must pass codesign
# (pinned to the muzzle-sh Team ID) and Gatekeeper (REL-INST-007).
#
# Options: --prefix DIR (default ~/.local/bin), --version vX.Y.Z (default latest),
#          --insecure-skip-signature (still checks SHA-256).

set -eu

# The release public key (minisign). Also published in README.md and SECURITY.md.
MUZZLE_PUBKEY="RWQPK9JExNrr0XsBYeGQqKxCU9Xaeo9lfepqIqFWG8vg47Stpfw5Pi0/"
# The muzzle-sh Apple Developer Team ID that signs the macOS binary.
MUZZLE_TEAM_ID="87XR536Q2X"
MUZZLE_REPO="https://github.com/muzzle-sh/muzzle"

say() {
    printf 'muzzle-install: %s\n' "$*" >&2
}

die() {
    say "$*"
    exit 1
}

usage() {
    cat >&2 <<'USAGE'
usage: install.sh [--prefix DIR] [--version vX.Y.Z] [--insecure-skip-signature]
USAGE
}

detect_target() {
    os=$(uname -s)
    arch=$(uname -m)
    case "$arch" in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) die "unsupported architecture: $arch" ;;
    esac
    case "$os" in
        Linux) target="$arch-unknown-linux-musl" ;;
        Darwin) target="universal2-apple-darwin" ;;
        *) die "unsupported OS: $os" ;;
    esac
}

fetch() {
    curl -fsSL --proto '=https' --tlsv1.2 "$1" -o "$2" || die "download failed: $1"
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        openssl dgst -sha256 -r "$1" | cut -d' ' -f1
    fi
}

# OpenSSL >= 3.0 verifies Ed25519 with `pkeyutl -rawin`; 1.1.1 has no -rawin, and LibreSSL has
# neither BLAKE2b nor Ed25519.
openssl_usable() {
    command -v openssl >/dev/null 2>&1 || return 1
    v=$(openssl version 2>/dev/null) || return 1
    case "$v" in
        "OpenSSL 3"* | "OpenSSL 4"*) return 0 ;;
        *) return 1 ;;
    esac
}

b64d() {
    printf '%s' "$1" | openssl base64 -d -A
}

hex_of() {
    od -An -tx1 | tr -d ' \n'
}

# Verify a minisign signature with OpenSSL: Ed25519 over BLAKE2b-512 of the file ("ED"), or
# over the file itself (legacy "Ed"); then the trusted comment's global signature.
verify_openssl() {
    file=$1
    sig=$2
    w="$tmp/v"
    mkdir "$w"
    b64d "$MUZZLE_PUBKEY" >"$w/pk"
    [ "$(head -c 2 "$w/pk")" = "Ed" ] || return 1
    sigline=$(sed -n '2p' "$sig")
    trusted=$(sed -n '3p' "$sig")
    globline=$(sed -n '4p' "$sig")
    case "$trusted" in
        "trusted comment: "*) ;;
        *) return 1 ;;
    esac
    b64d "$sigline" >"$w/sigblob"
    alg=$(head -c 2 "$w/sigblob")
    [ "$(head -c 10 "$w/sigblob" | tail -c 8 | hex_of)" = "$(head -c 10 "$w/pk" | tail -c 8 | hex_of)" ] || return 1
    tail -c +11 "$w/sigblob" >"$w/sig"
    # SubjectPublicKeyInfo for an Ed25519 key, then the 32 key bytes.
    printf '\060\052\060\005\006\003\053\145\160\003\041\000' >"$w/pub.der"
    tail -c +11 "$w/pk" >>"$w/pub.der"
    case "$alg" in
        ED) openssl dgst -blake2b512 -binary "$file" >"$w/msg" ;;
        Ed) cp "$file" "$w/msg" ;;
        *) return 1 ;;
    esac
    openssl pkeyutl -verify -pubin -keyform DER -inkey "$w/pub.der" -rawin \
        -in "$w/msg" -sigfile "$w/sig" >/dev/null 2>&1 || return 1
    cp "$w/sig" "$w/global"
    printf '%s' "${trusted#trusted comment: }" >>"$w/global"
    b64d "$globline" >"$w/globsig"
    openssl pkeyutl -verify -pubin -keyform DER -inkey "$w/pub.der" -rawin \
        -in "$w/global" -sigfile "$w/globsig" >/dev/null 2>&1 || return 1
}

no_verifier() {
    say "can't verify the release signature: neither minisign nor OpenSSL >= 3.0 is installed."
    say "install minisign (https://jedisct1.github.io/minisign/: 'brew install minisign',"
    say "'apt install minisign', 'dnf install minisign', 'pacman -S minisign') and run this again,"
    say "or rerun with --insecure-skip-signature to rely on the SHA-256 check alone."
    exit 1
}

main() {
    prefix="$HOME/.local/bin"
    version=""
    skip_sig=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"; prefix=$2; shift ;;
            --version) [ $# -ge 2 ] || die "--version needs vX.Y.Z"; version=$2; shift ;;
            --insecure-skip-signature) skip_sig=1 ;;
            -h | --help) usage; exit 0 ;;
            *) usage; exit 2 ;;
        esac
        shift
    done
    detect_target
    if [ -n "$version" ]; then
        base="$MUZZLE_REPO/releases/download/$version"
    else
        base="$MUZZLE_REPO/releases/latest/download"
    fi
    archive="muzzle-$target.tar.gz"
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/muzzle-install.XXXXXX")
    trap 'rm -rf "$tmp"' EXIT INT TERM
    fetch "$base/$archive" "$tmp/$archive"
    fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
    fetch "$base/SHA256SUMS.minisig" "$tmp/SHA256SUMS.minisig"

    # 1. The signature over SHA256SUMS.
    mac_fallback=0
    if [ "$skip_sig" = 1 ]; then
        say "WARNING: --insecure-skip-signature: the release signature is not checked, only SHA-256."
    elif command -v minisign >/dev/null 2>&1; then
        minisign -Vm "$tmp/SHA256SUMS" -P "$MUZZLE_PUBKEY" -x "$tmp/SHA256SUMS.minisig" >/dev/null \
            || die "signature verification failed: SHA256SUMS is not signed by the muzzle release key"
    elif openssl_usable; then
        verify_openssl "$tmp/SHA256SUMS" "$tmp/SHA256SUMS.minisig" \
            || die "signature verification failed: SHA256SUMS is not signed by the muzzle release key"
    elif [ "$os" = Darwin ]; then
        mac_fallback=1
    else
        no_verifier
    fi

    # 2. The archive's SHA-256.
    want=$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
    [ -n "$want" ] || die "$archive is not listed in SHA256SUMS"
    got=$(sha256_of "$tmp/$archive")
    [ "$want" = "$got" ] || die "SHA-256 mismatch for $archive"

    # 3. Unpack privately; on the macOS fallback, check the signature and notarization.
    mkdir "$tmp/x"
    tar -xzf "$tmp/$archive" -C "$tmp/x" || die "can't unpack $archive"
    [ -f "$tmp/x/muzzle" ] || die "$archive has no muzzle binary"
    if [ "$mac_fallback" = 1 ]; then
        codesign --verify --strict \
            -R="anchor apple generic and certificate leaf[subject.OU] = \"$MUZZLE_TEAM_ID\"" \
            "$tmp/x/muzzle" || die "the binary is not signed by the muzzle-sh Developer ID"
        # `--type execute` judges app bundles only; a notarized command-line binary is accepted
        # under the primary-signature context.
        spctl --assess --type open --context context:primary-signature "$tmp/x/muzzle" \
            || die "Gatekeeper rejects the binary (not notarized)"
    fi

    # 4. Install, never with sudo.
    mkdir -p "$prefix" || die "can't create $prefix"
    cp "$tmp/x/muzzle" "$prefix/.muzzle.new"
    chmod 755 "$prefix/.muzzle.new"
    mv -f "$prefix/.muzzle.new" "$prefix/muzzle"
    for f in LICENSE NOTICE THIRD_PARTY_LICENSES.html; do
        if [ -f "$tmp/x/$f" ]; then
            mkdir -p "$prefix/../share/muzzle"
            cp "$tmp/x/$f" "$prefix/../share/muzzle/$f"
        fi
    done
    say "installed $prefix/muzzle"
    case ":$PATH:" in
        *":$prefix:"*) ;;
        *) say "$prefix is not on your PATH; add it, for example: export PATH=\"$prefix:\$PATH\"" ;;
    esac
}

main "$@"
