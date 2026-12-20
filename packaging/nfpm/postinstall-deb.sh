#!/bin/sh
# Load muzzle's AppArmor profile, which lets it give each session a private /tmp where
# AppArmor restricts unprivileged user namespaces (Ubuntu 23.10+, LNX-TMP-004). Never fails
# the install: without the profile, sessions only lose the private /tmp.
if command -v apparmor_parser >/dev/null 2>&1 && [ -d /sys/kernel/security/apparmor ]; then
    apparmor_parser -r -W /etc/apparmor.d/muzzle 2>/dev/null || true
fi
exit 0
