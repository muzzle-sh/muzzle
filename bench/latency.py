#!/usr/bin/env python3
"""Per-request latency for `make bench` (REL-BENCH-002).

Usage: latency.py <tunnel|intercept|intercept_scrub> <muzzle> <workdir>

Runs the `latency` example of the egress crate (crates/egress/examples/latency.rs): muzzle's
real proxy, CA, credential substitution and response scrubber, in-process, against a local TLS
fixture, 10 000 keep-alive requests per mode. A run of the muzzle binary can't reach a local
fixture: the proxy refuses loopback destinations (EGR-REQ-006) by design. Prints the JSON
fragment `"<mode>": {"added_p50_ms": ..., "added_p99_ms": ...}` that bench/run.sh embeds.
"""

import os
import subprocess
import sys

MODES = ("tunnel", "intercept", "intercept_scrub")


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in MODES:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    mode = sys.argv[1]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    exe = os.path.join(root, "target", "release", "examples", "latency")
    if not os.path.exists(exe):
        subprocess.run(
            ["cargo", "build", "-q", "--profile", "bench", "--locked", "-p", "egress",
             "--example", "latency"],
            cwd=root,
            check=True,
        )
    out = subprocess.run([exe, mode], capture_output=True, text=True, timeout=600)
    if out.returncode != 0:
        sys.stderr.write(out.stderr)
        return 1
    print(out.stdout.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
