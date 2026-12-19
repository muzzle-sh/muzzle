"""End-to-end delta to the agent's exec (REL-BENCH-002): launch time to the probe's own clock
stamp, through `muzzle run` and directly, 50 runs each after 3 warm-ups. Prints p50 p95 in ms."""
import os
import subprocess
import sys
import time


def stamps(cmd):
    out = []
    for i in range(53):
        start = time.time_ns()
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, check=True)
        if i >= 3:
            out.append((int(r.stdout.split()[-1]) - start) / 1e6)
    return sorted(out)


def main():
    muzzle, probe = sys.argv[1], sys.argv[2]
    direct = stamps([probe])
    wrapped = stamps([muzzle, "run", "--non-interactive", "--quiet", "--", probe])
    pick = lambda v, q: v[min(len(v) - 1, int(q * len(v)))]
    print(f"{pick(wrapped, 0.5) - pick(direct, 0.5):.3f} {pick(wrapped, 0.95) - pick(direct, 0.95):.3f}")


if __name__ == "__main__":
    main()
