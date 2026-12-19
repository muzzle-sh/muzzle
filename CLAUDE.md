# muzzle

Open-source (Apache-2.0) v1 of a single static binary that sandboxes local AI coding agents (`claude`, `codex`, custom MCP scripts) on macOS and Linux: OS-level containment, out-of-process credential injection, exfiltration guardrails, break-glass approvals, and tamper-evident session audit.

This repo is **only the open-source v1**. It must not implement Enterprise Control Plane capabilities (fleet policy rollout, OIDC secret vending, SIEM streaming, org-wide kill-switch, SSO/SCIM/RBAC), but must expose clean extension points so a closed-source enterprise layer can be built on top without changing the OSS CLI interface. See `docs/high-level-design.md` § Non-Goals.

## LID Mode: Full

## Linked-Intent Development (MANDATORY)

**Every change follows the linked-intent workflow described in `CONTRIBUTING.md`.** All changes flow through the arrow of intent in one direction:

```
HLD → LLDs → EARS → Tests → Code
```

- **New features and refactors**: full seven-phase workflow (HLD check → LLD check/draft → EARS → intent-narrowing edge audit → tests-first → code → optimization loop where performance targets apply).
- **Bug fixes**: walk the arrow like any other change — find where behavior diverged from intent and cascade from there. No short-circuit.
- **If unsure**: use the full workflow.

Get each phase reviewed before starting the next. Mutation, not accumulation — docs reflect current intent, not history.

### Navigation

| What you need | Where to look |
|---|---|
| High-level design | `docs/high-level-design.md` |
| Low-level designs | `docs/llds/` |
| EARS specs | `docs/specs/` |

### Terminology

- **HLD**: High-Level Design — single project-level doc at `docs/high-level-design.md`.
- **LLD**: Low-Level Design — detailed component design doc in `docs/llds/`. One per intent component.
- **EARS**: Easy Approach to Requirements Syntax — structured one-line requirements with globally unique IDs in `docs/specs/`. Markers: `[x]` implemented, `[ ]` active gap, `[D]` deferred.
- **Arrow**: the unidirectional chain from vision to code (HLD → LLDs → EARS → Tests → Code). Strictly a DAG of intent.
- **Arrow segment**: the territory owned by one LLD — the LLD itself plus the specs, tests, and code that cite its EARS IDs. Within-segment cascade is free; across-segment cascade pauses.
- **Cascade**: propagating a change downstream through the arrow so adjacent levels stay coherent.

### Code annotations

Annotate code and tests with `@spec` comments citing EARS IDs:

```
// @spec AUTH-UI-001, AUTH-UI-002
```

Place the annotation at the *entry point of the behavior's implementation graph* — the topmost function or module owning the specified behavior, not every helper. When a behavior spans multiple subsystems (UI + API + database, for example), annotate at the entry point in each subsystem. Tests follow the same rule: annotate the test that directly exercises the spec, not every inner assertion.
