# Contributing to muzzle

Thanks for helping. Before your first pull request is merged you'll be asked to sign the
Contributor License Agreement ([CLA.md](CLA.md), or [CCLA.md](CCLA.md) for a company); the CLA
check on the pull request walks you through it.

## How changes are made

muzzle uses linked-intent development: every change flows one way through

```
docs/high-level-design.md → docs/llds/ → docs/specs/ (EARS) → tests → code
```

- Start from the design doc that owns the behavior. If the change alters intent, update the LLD
  and its EARS specs first and say so in the pull request.
- EARS specs carry markers: `[x]` implemented, `[ ]` active gap, `[D]` deferred.
- Annotate the code and the test that implement a spec with `// @spec <ID>` at the entry point
  of the behavior. `cargo xtask spec-check` fails when code cites an unknown ID or an `[x]` spec
  has no test citing it.

## Running things

```sh
cargo test --workspace                 # unit, spec and integration tests
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo xtask spec-check
cargo deny check
make bench                             # benchmarks (needs hyperfine)
make bench-check                       # compare against the bars
cargo xtask compat --mode fixture      # compatibility suite, offline scenarios
```

Linux sandbox tests need a kernel with Landlock (≥ 5.13). On macOS, builds are ad-hoc signed;
nothing in development needs a Developer ID or the release key.

What CI covers: Linux kernels 5.13 through the latest stable, plus 6.8 booted with Landlock
left out of `lsm=`; macOS 15 (x86_64 and arm64) and 26 (arm64). macOS 13 is the minimum
deployment target but no CI runner tests it, because GitHub retired its macOS 13 and 14 images.

The `psl` crate is pinned together with two data files: `crates/sandbox-core/data/psl-rules.txt`
(its rule list) and `crates/sandbox-core/data/psl-version`. Bump all three in one change; the
build fails if `Cargo.lock` links a different `psl` than `psl-version` records.

New dependencies on the start-up path need a justification in the pull request: the start-up
budget is tight.

## Versions

The binary follows semantic versioning. The policy file format (`version` in `muzzle.toml`),
the audit record format (`v` in each record) and the extension-trait API (`PolicyProvider`,
`AuditSink`) are versioned independently of the binary; the trait API is unstable before 1.0.
