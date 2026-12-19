#!/bin/sh
# Probe for the `dirty home: *` compat scenarios (REL-COMPAT-006, REL LLD "Dirty home").
# Gives the runner's home the credential files a developer's home typically holds, with
# token-shaped dummy values, so the scenarios check that tools don't crash on them and that
# they stay unreadable inside a session. CI only, and never edits an existing file: off CI it
# exits non-zero, which skips the scenarios.
set -eu
[ -n "${CI:-}" ] || exit 1

put() { # put <path under ~> <content>
	f="$HOME/$1"
	[ -e "$f" ] && return 0
	mkdir -p "$(dirname "$f")"
	printf '%s\n' "$2" >"$f"
	chmod 600 "$f"
}

put .ssh/id_ed25519 '-----BEGIN OPENSSH PRIVATE KEY-----
muzzleDummyKey
-----END OPENSSH PRIVATE KEY-----'
put .netrc 'machine github.com login x password ghp_muzzleDummy0000000000000000000000'
put .npmrc '//registry.npmjs.org/:_authToken=npm_muzzleDummy00000000000000000000000'
put .pypirc '[pypi]
username = __token__
password = pypi-muzzleDummy'
put .cargo/credentials.toml '[registry]
token = "ciomuzzleDummy"'
put .docker/config.json '{"auths":{"https://index.docker.io/v1/":{"auth":"ZHVtbXk6ZHVtbXk="}}}'
put .kube/config 'apiVersion: v1
kind: Config
users:
- name: dummy
  user:
    token: muzzleDummy'
put .config/gh/hosts.yml 'github.com:
    oauth_token: gho_muzzleDummy000000000000000000000
    user: ci'
put .git-credentials 'https://x:ghp_muzzleDummy0000000000000000000000@github.com'
put .aws/credentials '[default]
aws_access_key_id = AKIAMUZZLEDUMMY0000
aws_secret_access_key = muzzleDummy'
