#!/bin/bash
# Set up a throwaway VM for the end-user journeys (REL-JOUR) and run them, as root. The VM is a
# Lima guest (journeys/vm.sh) or a GitHub-hosted runner (ci.yml): this script creates OS users,
# edits /etc/hosts and changes system trust, so it refuses to run without JOURNEY_THROWAWAY=1.
#
#   sudo JOURNEY_THROWAWAY=1 journeys/guest.sh <stage-dir> [--only <text>]
#
# <stage-dir> holds muzzle-release, muzzle-rebuilt (the same muzzle built with another commit
# stamp), journey-xtask, and src/journeys.
set -euo pipefail
if [ "${JOURNEY_THROWAWAY:-}" != 1 ]; then
  echo "journeys/guest.sh: this changes OS users, /etc/hosts and system trust; run it only in a throwaway VM (set JOURNEY_THROWAWAY=1 there)" >&2
  exit 2
fi
[ "$(id -u)" = 0 ] || { echo "journeys/guest.sh: run as root" >&2; exit 2; }
S=$(cd "$1" && pwd); shift
TOKEN=ghp_Journey000000000000000000000000000000
R=/var/muzzle-journeys
echo "muzzle end-user journey VM: OS users, /etc/hosts and system trust here are disposable" > /etc/muzzle-journey-vm
install -d -m 755 /usr/local/libexec /usr/local/bin "$R"
install -m 755 "$S/muzzle-release" /usr/local/libexec/muzzle-release
install -m 755 "$S/muzzle-rebuilt" /usr/local/libexec/muzzle-rebuilt
install -m 755 "$S/journey-xtask" /usr/local/bin/journey-xtask
rm -rf "$R/src" && cp -R "$S/src" "$R/src"
if [ "$(uname -s)" = Linux ] && ! { command -v gh && command -v gnome-keyring-daemon && command -v dbus-run-session; } >/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gh gnome-keyring dbus >/dev/null
fi
# The stand-in GitHub: restart it, then trust its fresh CA and point the names at it.
pkill -f 'journey-xtask journey-github' 2>/dev/null || true
rm -f "$R/ca.pem" "$R/requests.log"
nohup /usr/local/bin/journey-xtask journey-github "$R" "$TOKEN" > "$R/server.log" 2>&1 &
for _ in $(seq 50); do [ -s "$R/ca.pem" ] && [ -s "$R/ip" ] && break; sleep 0.2; done
[ -s "$R/ca.pem" ] || { cat "$R/server.log"; exit 1; }
ip=$(cat "$R/ip")
sed -i.bak '/# muzzle-journey$/d; /# airlock-journey$/d' /etc/hosts
echo "$ip github.com api.github.com codeload.github.com # muzzle-journey" >> /etc/hosts
if [ "$(uname -s)" = Darwin ]; then
  # macOS changes certificate trust only after a password dialog, which a headless VM can't
  # show (and SIP keeps the authorization rules as they are). So the VM's tools trust the stand-in
  # through SSL_CERT_FILE / GIT_SSL_CAINFO, which muzzle also honors upstream (EGR-TRUST-003),
  # and `muzzle trust install` can't complete here: that dialog is a manual check.
  chmod 644 "$R/ca.pem"
  touch "$R/ca-env"
  dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true
else
  rm -f "$R/ca-env"
  cp "$R/ca.pem" /usr/local/share/ca-certificates/muzzle-journey.crt
  update-ca-certificates --fresh >/dev/null 2>&1
  # What `muzzle doctor` tells an Ubuntu 23.10+ user to do (the .deb does it for /usr/bin):
  # let muzzle create the user namespace for a session's private /tmp (LNX-TMP-004).
  if [ -d /etc/apparmor.d ] && command -v apparmor_parser >/dev/null; then
    printf 'abi <abi/4.0>,\ninclude <tunables/global>\n\nprofile muzzle /usr/local/bin/muzzle flags=(unconfined) {\n  userns,\n}\n' > /etc/apparmor.d/muzzle
    apparmor_parser -r /etc/apparmor.d/muzzle
  fi
fi
cd /
MUZZLE_REPO="$R/src" /usr/local/bin/journey-xtask journeys "$@"
