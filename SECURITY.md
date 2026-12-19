# Security policy

## Threat model

muzzle defends against **prompt-injected or rogue agents acting inside a developer's session**: an agent process (and all its descendants) running with the developer's uid that tries to read secrets, exfiltrate data, escape its filesystem/network boundary, or perform destructive actions.

muzzle does **not** defend against:
- a root or kernel compromise (including kernel exploits launched from inside the sandbox — kernel hardening is the OS's job);
- a malicious host user (the developer can always edit policy, approve break-glass prompts, or run the agent without muzzle);
- other processes on the host outside the muzzle session.

### Out of scope

Reports about the items above are out of scope: root or kernel compromise (including kernel
exploits launched from inside the sandbox), a malicious host user, and processes outside the
muzzle session. The documented containment gaps in the README's "Threat model" section (macOS
LAN listening, `KERN_PROCARGS2` environment reads, the guard's restore window, Keychain-only
clients) are known limitations; a way to widen them beyond what is documented is in scope.

## Reporting a vulnerability

Use GitHub **private vulnerability reporting**: on the repository, open *Security* → *Report a
vulnerability*. No email address is needed, and the report stays private until a fix ships.

What to expect:

- acknowledgment within **72 hours**;
- triage (severity, affected versions, a plan) within **7 days**;
- a fix target of **90 days** from the report, sooner for severe issues;
- coordinated disclosure: we agree a date with you, publish an advisory, and credit you unless
  you ask us not to.

## Safe harbor

We consider good-faith security research on muzzle authorized. We will not pursue or support
legal action against you for research that stays within this policy: test against your own
machines and accounts, don't access other people's data, don't degrade services for others, and
give us reasonable time to fix an issue before disclosing it.

## Verifying releases

Every release publishes `SHA256SUMS` and `SHA256SUMS.minisig`, a minisign signature made with the
release key:

```
RWQPK9JExNrr0XsBYeGQqKxCU9Xaeo9lfepqIqFWG8vg47Stpfw5Pi0/
```

To verify a download:

```sh
minisign -Vm SHA256SUMS -P RWQPK9JExNrr0XsBYeGQqKxCU9Xaeo9lfepqIqFWG8vg47Stpfw5Pi0/
shasum -a 256 -c SHA256SUMS --ignore-missing
```

Each archive also has its own `.minisig`, and GitHub build-provenance attestations
(`gh attestation verify muzzle-<target>.tar.gz --repo muzzle-sh/muzzle`). macOS binaries are
signed with the muzzle-sh Developer ID and notarized. Key rotation is announced in a release
note signed with the previous key.
