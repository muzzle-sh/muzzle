#!/bin/sh
# Installs a built .deb (on this Ubuntu host) or .rpm (in a fedora:latest container) and checks
# it works (REL-CI-007). Used by the release workflow's dry run and post-release smoke jobs.
#
#   smoke-package.sh <dir with the packages and SHA256SUMS> deb|rpm
set -eu

check() {
    (cd "$dir" && grep " $1\$" SHA256SUMS | sha256sum -c -)
}

main() {
    dir=$(cd "$1" && pwd)
    case $2 in
        deb)
            arch=$(dpkg --print-architecture)
            f=$(cd "$dir" && ls muzzle_*_"$arch".deb)
            check "$f"
            (cd "$dir" && sudo apt-get install -y "./$f")
            /usr/bin/muzzle version
            /usr/bin/muzzle doctor
            test -f /usr/share/doc/muzzle/LICENSE
            test -f /usr/share/bash-completion/completions/muzzle
            (cd "$(mktemp -d)" && /usr/bin/muzzle run --non-interactive -- /bin/sh -c 'echo inside muzzle')
            ;;
        rpm)
            f=$(cd "$dir" && ls muzzle-*."$(uname -m)".rpm)
            check "$f"
            docker run --rm -v "$dir:/pkgs:ro" fedora:latest sh -euc "
                dnf install -y /pkgs/$f
                /usr/bin/muzzle version
                test -x /usr/bin/muzzle
                test -f /usr/share/doc/muzzle/LICENSE
                test -f /usr/share/zsh/site-functions/_muzzle
                test -f /usr/share/bash-completion/completions/muzzle"
            ;;
        *)
            echo "usage: $0 <dir> deb|rpm" >&2
            exit 2
            ;;
    esac
}

main "$@"
